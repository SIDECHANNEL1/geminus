//go:build !notsnet

package p2p

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"tailscale.com/tsnet"
)

const (
	defaultTSNetStartupTimeout      = 15 * time.Second
	defaultTSNetStartupPollInterval = 25 * time.Millisecond

	tsnetUserLogWindow            = time.Minute
	tsnetUserLogMaxLinesPerWindow = 5
)

var (
	errTSNetDirLocked = errors.New("p2p: tailscale tsnet state directory is locked")

	tsnetStartupTimeout      = defaultTSNetStartupTimeout
	tsnetStartupPollInterval = defaultTSNetStartupPollInterval
	tsnetNowFn               = time.Now

	tsnetCaseInsensitiveURLRE = regexp.MustCompile(`(?i)https?://\S+`)
	tsnetLoginDomainRE        = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)*login\.tailscale\.com(?:/\S*)?`)
	tsnetCaseInsensitiveKeyRE = regexp.MustCompile(`(?i)tskey-\S*`)

	tsnetUserLogMu          sync.Mutex
	tsnetUserLogSink        func(string)
	tsnetUserLogNowFn       = time.Now
	tsnetUserLogWindowStart time.Time
	tsnetUserLogCount       int
	tsnetUserLogSeen        map[string]struct{}

	tsnetLockMu     sync.Mutex
	lockedTSNetDirs = make(map[string]struct{})
)

func tsnetAvailable() bool { return true }

// SetTSNetUserLogSink routes redacted, deduplicated, rate-limited tsnet
// user-facing messages to fn instead of os.Stderr while active, returning a
// restore func.
func SetTSNetUserLogSink(fn func(string)) func() {
	tsnetUserLogMu.Lock()
	prev := tsnetUserLogSink
	tsnetUserLogSink = fn
	tsnetUserLogMu.Unlock()
	return func() {
		tsnetUserLogMu.Lock()
		tsnetUserLogSink = prev
		tsnetUserLogMu.Unlock()
	}
}

func resetTSNetUserLogLimiter() {
	tsnetUserLogMu.Lock()
	tsnetUserLogWindowStart = time.Time{}
	tsnetUserLogCount = 0
	tsnetUserLogSeen = nil
	tsnetUserLogMu.Unlock()
}

func redactTSNetLogLine(s string) string {
	if s == "" {
		return ""
	}
	s = RedactTailscaleSecrets(s)
	s = tsnetCaseInsensitiveURLRE.ReplaceAllString(s, "[REDACTED-TAILSCALE-AUTH-URL]")
	s = tsnetLoginDomainRE.ReplaceAllString(s, "[REDACTED-TAILSCALE-AUTH-URL]")
	s = tsnetCaseInsensitiveKeyRE.ReplaceAllString(s, "[REDACTED-TSKEY]")
	return s
}

func tsnetUserLogf(format string, args ...any) {
	raw := fmt.Sprintf(format, args...)
	if strings.TrimSpace(raw) == "" {
		return
	}
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.TrimRight(raw, "\r\n")
	if raw == "" {
		return
	}

	lines := strings.Split(raw, "\n")

	tsnetUserLogMu.Lock()
	defer tsnetUserLogMu.Unlock()

	nowFn := tsnetUserLogNowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	if tsnetUserLogWindowStart.IsZero() || now.Before(tsnetUserLogWindowStart) || now.Sub(tsnetUserLogWindowStart) >= tsnetUserLogWindow {
		tsnetUserLogWindowStart = now
		tsnetUserLogCount = 0
		tsnetUserLogSeen = make(map[string]struct{}, tsnetUserLogMaxLinesPerWindow)
	}
	if tsnetUserLogSeen == nil {
		tsnetUserLogSeen = make(map[string]struct{}, tsnetUserLogMaxLinesPerWindow)
	}

	sink := tsnetUserLogSink
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r")
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		sanitized := redactTSNetLogLine(trimmed)
		if _, dup := tsnetUserLogSeen[sanitized]; dup {
			continue
		}
		if tsnetUserLogCount >= tsnetUserLogMaxLinesPerWindow {
			continue
		}
		tsnetUserLogSeen[sanitized] = struct{}{}
		tsnetUserLogCount++
		if sink != nil {
			sink(sanitized)
			continue
		}
		if os.Stderr != nil {
			_, _ = fmt.Fprint(os.Stderr, "tsnet: "+sanitized+"\n")
		}
	}
}

// newTailscaleServer builds a tsnet.Server for a Tailscale transport spec.
// When spec.StateDir is empty, callers resolve the single host state directory
// (<HERMES_HOME>/p2p/tsnet/host); multi-listener nodes with more than one tsnet
// listener must supply unique StateDir paths (enforced in ServeMultiListeners).
func newTailscaleServer(spec TransportSpec, defaultHostname string) *tsnet.Server {
	hostname := strings.TrimSpace(spec.Hostname)
	if hostname == "" {
		hostname = strings.TrimSpace(defaultHostname)
	}
	if hostname == "" {
		hostname = defaultTSNetHostname()
	}
	return &tsnet.Server{
		Hostname:   hostname,
		Dir:        strings.TrimSpace(spec.StateDir),
		AuthKey:    resolveTailscaleAuthKey(spec),
		ControlURL: strings.TrimSpace(spec.ControlURL),
		Logf:       func(string, ...any) {},
		UserLogf:   tsnetUserLogf,
	}
}

type tsnetDirLock struct {
	dir  string
	file *os.File
	once sync.Once
}

func tryLockTSNetDir(dir string) (*tsnetDirLock, error) {
	normDir, err := normalizeTSNetStateDir(dir)
	if err != nil {
		return nil, err
	}
	if normDir == "" {
		return nil, fmt.Errorf("%w: empty tailscale tsnet state_dir", ErrInvalidTransport)
	}
	tsnetLockMu.Lock()
	if _, dup := lockedTSNetDirs[normDir]; dup {
		tsnetLockMu.Unlock()
		return nil, errTSNetDirLocked
	}
	tsnetLockMu.Unlock()

	if err := os.MkdirAll(normDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tailscale tsnet state_dir %q: %w", normDir, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(normDir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod tailscale tsnet state_dir %q: %w", normDir, err)
		}
	}
	lockPath := filepath.Join(normDir, ".geminus-tsnet.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open tailscale tsnet lock %q: %w", lockPath, err)
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("chmod tailscale tsnet lock %q: %w", lockPath, err)
		}
	}
	if err := acquireOSFileLock(f); err != nil {
		_ = f.Close()
		return nil, err
	}

	tsnetLockMu.Lock()
	if _, dup := lockedTSNetDirs[normDir]; dup {
		tsnetLockMu.Unlock()
		_ = releaseOSFileLock(f)
		_ = f.Close()
		return nil, errTSNetDirLocked
	}
	lockedTSNetDirs[normDir] = struct{}{}
	tsnetLockMu.Unlock()
	return &tsnetDirLock{dir: normDir, file: f}, nil
}

func (l *tsnetDirLock) Release() error {
	if l == nil {
		return nil
	}
	var err error
	l.once.Do(func() {
		tsnetLockMu.Lock()
		delete(lockedTSNetDirs, l.dir)
		tsnetLockMu.Unlock()
		err = errors.Join(releaseOSFileLock(l.file), l.file.Close())
	})
	return err
}

func tightenTSNetStateDirFiles(dir string) {
	if runtime.GOOS == "windows" || strings.TrimSpace(dir) == "" {
		return
	}
	_ = os.Chmod(dir, 0o700)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			_ = os.Chmod(filepath.Join(dir, e.Name()), 0o600)
		}
	}
}

func authKeyEnvName(spec TransportSpec) string {
	envName := strings.TrimSpace(spec.AuthKeyEnv)
	if envName == "" {
		return defaultTSAuthKeyEnv
	}
	return envName
}

func randomTSNetSuffix() string {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "tmp"
	}
	return hex.EncodeToString(b[:])
}

func extractTSNetAddrHost(rawAddr string) string {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.TrimSpace(h)
	}
	return strings.Trim(addr, "[]")
}

func resolveEffectiveTSNetHostname(spec TransportSpec, defaultHostname string, forDial bool) string {
	def := strings.TrimSpace(defaultHostname)
	if def == "" {
		def = defaultTSNetHostname()
	}
	explicit := strings.TrimSpace(spec.Hostname)
	if explicit == "" {
		return def
	}
	// Route synthesis sets TransportSpec.Hostname to the remote peer's host
	// alongside Addr="<peer>:8653". Never name the local client tsnet node after
	// the remote target peer; reuse the single host-derived default node name.
	if forDial {
		if addrHost := extractTSNetAddrHost(spec.Addr); addrHost != "" && strings.EqualFold(explicit, addrHost) {
			return def
		}
	}
	return explicit
}

func acquireTSNetStateDir(spec TransportSpec, defaultHostname string, isListener bool) (dir, hostname string, ephemeral bool, cleanup func(), err error) {
	hostname = resolveEffectiveTSNetHostname(spec, defaultHostname, !isListener)
	dir, err = normalizeTSNetStateDir(spec.StateDir)
	if err != nil {
		return "", "", false, nil, fmt.Errorf("%w: invalid tailscale tsnet state_dir %q: %v", ErrInvalidTransport, spec.StateDir, err)
	}
	if dir == "" {
		dir, err = resolveDefaultTSNetStateDir()
		if err != nil {
			return "", "", false, nil, fmt.Errorf("%w: resolve tailscale tsnet state_dir: %v", ErrInvalidTransport, err)
		}
	}

	lock, lerr := tryLockTSNetDir(dir)
	if lerr == nil {
		return dir, hostname, false, func() { _ = lock.Release() }, nil
	}
	if !errors.Is(lerr, errTSNetDirLocked) {
		return "", "", false, nil, lerr
	}
	if isListener {
		return "", "", false, nil, fmt.Errorf("%w: tailscale tsnet state_dir %q is already in use by another process", ErrInvalidTransport, dir)
	}
	if resolveTailscaleAuthKey(spec) == "" {
		return "", "", false, nil, fmt.Errorf("%w: tailscale tsnet state_dir %q is already in use by another geminus process (use default mode=system, set %s for concurrent ephemeral clients, or configure a separate state_dir)", ErrInvalidTransport, dir, authKeyEnvName(spec))
	}

	tmpDir, terr := os.MkdirTemp("", "geminus-tsnet-*")
	if terr != nil {
		return "", "", false, nil, fmt.Errorf("create ephemeral tailscale tsnet state_dir: %w", terr)
	}
	_ = os.Chmod(tmpDir, 0o700)
	ephHost := fmt.Sprintf("%s-%s", hostname, randomTSNetSuffix())
	return tmpDir, ephHost, true, func() { _ = os.RemoveAll(tmpDir) }, nil
}

type tsnetServerInstance interface {
	Start() error
	StatusWithoutPeers(ctx context.Context) (*TailscaleStatus, error)
	Inspector() (TailscaleInspector, error)
	Dial(ctx context.Context, network, address string) (net.Conn, error)
	Listen(network, addr string) (net.Listener, error)
	Close() error
}

type realTSNetServer struct {
	srv *tsnet.Server
}

func (s *realTSNetServer) Start() error {
	return s.srv.Start()
}

func (s *realTSNetServer) StatusWithoutPeers(ctx context.Context) (*TailscaleStatus, error) {
	lc, err := s.srv.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, err
	}
	return convertIPNStatus(st), nil
}

func (s *realTSNetServer) Inspector() (TailscaleInspector, error) {
	return NewTSNetTailscaleInspector(s.srv)
}

func (s *realTSNetServer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return s.srv.Dial(ctx, network, address)
}

func (s *realTSNetServer) Listen(network, addr string) (net.Listener, error) {
	return s.srv.Listen(network, addr)
}

func (s *realTSNetServer) Close() error {
	return s.srv.Close()
}

var newTSNetServerInstance = func(spec TransportSpec, defaultHostname string, ephemeral bool) tsnetServerInstance {
	srv := newTailscaleServer(spec, defaultHostname)
	srv.Ephemeral = ephemeral
	return &realTSNetServer{srv: srv}
}

func isTSNetSelfKeyExpired(self TailscalePeerStatus, now time.Time) bool {
	if self.Expired {
		return true
	}
	if self.KeyExpiry != nil && !self.KeyExpiry.IsZero() && !self.KeyExpiry.After(now) {
		return true
	}
	return false
}

func formatTSNetNeedsLoginError(detail string) error {
	return fmt.Errorf(
		"%w: embedded Tailscale (mode=tsnet) %s; use default mode=system with OS Tailscale ('tailscale up') or run interactive 'geminus p2p tsnet-login'",
		ErrTailscaleNeedsLogin,
		detail,
	)
}

func formatTSNetStartupTimeoutError(lastState, authKey string, timeout time.Duration) error {
	state := strings.TrimSpace(lastState)
	switch state {
	case "NeedsLogin", "NeedsMachineAuth":
		if authKey != "" {
			return formatTSNetNeedsLoginError(fmt.Sprintf("remained in %s after %s (auth key may be invalid/expired or machine approval is required)", state, timeout))
		}
		return formatTSNetNeedsLoginError(fmt.Sprintf("is not logged in (state: %s)", state))
	default:
		if state == "" {
			state = "unknown"
		}
		return fmt.Errorf(
			"%w: embedded Tailscale (mode=tsnet) did not reach Running within %s (last state: %s); use default mode=system or run interactive 'geminus p2p tsnet-login'",
			ErrTailscaleUnavailable,
			timeout,
			state,
		)
	}
}

func startAndVerifyTSNetServer(ctx context.Context, srv tsnetServerInstance, spec TransportSpec) error {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := tsnetStartupTimeout
	if timeout <= 0 {
		timeout = defaultTSNetStartupTimeout
	}
	poll := tsnetStartupPollInterval
	if poll <= 0 {
		poll = defaultTSNetStartupPollInterval
	}
	nowFn := tsnetNowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	authKey := resolveTailscaleAuthKey(spec)
	startupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := srv.Start(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: start embedded tsnet: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()))
	}

	var lastState string
	for {
		st, err := srv.StatusWithoutPeers(startupCtx)
		if err != nil {
			if errors.Is(err, ErrTailscaleNeedsLogin) || errors.Is(err, ErrTailscaleNotLoggedIn) || errors.Is(err, ErrTailscaleKeyExpired) {
				return err
			}
			if startupCtx.Err() != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return formatTSNetStartupTimeoutError(lastState, authKey, timeout)
			}
			return fmt.Errorf("%w: query embedded tsnet status: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()))
		}

		if st != nil {
			state := strings.TrimSpace(st.BackendState)
			lastState = state

			if st.Self != nil && isTSNetSelfKeyExpired(*st.Self, nowFn()) {
				return fmt.Errorf(
					"%w (%w): embedded Tailscale (mode=tsnet) node key has expired; use default mode=system with OS Tailscale ('tailscale up') or run interactive 'geminus p2p tsnet-login'",
					ErrTailscaleNeedsLogin,
					ErrTailscaleKeyExpired,
				)
			}

			switch state {
			case "Running":
				return nil
			case "NeedsLogin", "NeedsMachineAuth":
				if authKey == "" {
					return formatTSNetNeedsLoginError(fmt.Sprintf("is not logged in (state: %s)", state))
				}
			case "Stopped":
				return fmt.Errorf(
					"%w: embedded Tailscale (mode=tsnet) backend is stopped; use default mode=system or run interactive 'geminus p2p tsnet-login'",
					ErrTailscaleUnavailable,
				)
			}
		}

		if !sleepContext(startupCtx, poll) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return formatTSNetStartupTimeoutError(lastState, authKey, timeout)
		}
	}
}

type tsnetPoolKey struct {
	stateDir   string
	controlURL string
	authKeyEnv string
}

type tsnetPoolEntry struct {
	key       tsnetPoolKey
	spec      TransportSpec
	inst      tsnetServerInstance
	cleanup   func()
	upMu      sync.Mutex
	upDone    bool
	upErr     error
	closed    atomic.Bool
	closeOnce sync.Once
}

func (e *tsnetPoolEntry) close() error {
	var err error
	e.closeOnce.Do(func() {
		e.closed.Store(true)
		if e.inst != nil {
			err = e.inst.Close()
		}
		if e.cleanup != nil {
			e.cleanup()
		}
	})
	return err
}

type tsnetClientPool struct {
	mu      sync.Mutex
	entries map[tsnetPoolKey]*tsnetPoolEntry
}

var defaultTSNetClientPool = &tsnetClientPool{
	entries: make(map[tsnetPoolKey]*tsnetPoolEntry),
}

func poolKeyForSpec(spec TransportSpec) (tsnetPoolKey, error) {
	dir, err := normalizeTSNetStateDir(spec.StateDir)
	if err != nil {
		return tsnetPoolKey{}, fmt.Errorf("%w: invalid tailscale tsnet state_dir %q: %v", ErrInvalidTransport, spec.StateDir, err)
	}
	if dir == "" {
		dir, err = resolveDefaultTSNetStateDir()
		if err != nil {
			return tsnetPoolKey{}, fmt.Errorf("%w: resolve tailscale tsnet state_dir: %v", ErrInvalidTransport, err)
		}
	}
	return tsnetPoolKey{
		stateDir:   dir,
		controlURL: strings.TrimSpace(spec.ControlURL),
		authKeyEnv: authKeyEnvName(spec),
	}, nil
}

func (p *tsnetClientPool) evictIfMatch(key tsnetPoolKey, entry *tsnetPoolEntry) {
	p.mu.Lock()
	if p.entries[key] == entry {
		delete(p.entries, key)
	}
	p.mu.Unlock()
}

func (p *tsnetClientPool) acquire(ctx context.Context, spec TransportSpec) (*tsnetPoolEntry, error) {
	key, err := poolKeyForSpec(spec)
	if err != nil {
		return nil, err
	}

	defaultHost := defaultTSNetHostname()

	p.mu.Lock()
	entry := p.entries[key]
	if entry == nil {
		dir, hostname, ephemeral, cleanup, aerr := acquireTSNetStateDir(spec, defaultHost, false)
		if aerr != nil {
			p.mu.Unlock()
			return nil, aerr
		}
		instSpec := spec
		instSpec.StateDir = dir
		instSpec.Hostname = hostname
		entry = &tsnetPoolEntry{
			key:     key,
			spec:    instSpec,
			inst:    newTSNetServerInstance(instSpec, defaultHost, ephemeral),
			cleanup: cleanup,
		}
		p.entries[key] = entry
	}
	p.mu.Unlock()

	entry.upMu.Lock()
	if entry.closed.Load() {
		upErr := entry.upErr
		entry.upMu.Unlock()
		p.evictIfMatch(key, entry)
		if upErr != nil {
			return nil, upErr
		}
		return nil, ErrClosed
	}
	if !entry.upDone {
		if err := startAndVerifyTSNetServer(ctx, entry.inst, entry.spec); err != nil {
			entry.upErr = err
			_ = entry.close()
			p.evictIfMatch(key, entry)
			entry.upMu.Unlock()
			return nil, err
		}
		if entry.closed.Load() {
			entry.upMu.Unlock()
			p.evictIfMatch(key, entry)
			return nil, ErrClosed
		}
		tightenTSNetStateDirFiles(entry.spec.StateDir)
		entry.upDone = true
	}
	entry.upMu.Unlock()
	return entry, nil
}

func (p *tsnetClientPool) closeAll() error {
	p.mu.Lock()
	list := make([]*tsnetPoolEntry, 0, len(p.entries))
	for k, e := range p.entries {
		list = append(list, e)
		delete(p.entries, k)
	}
	p.mu.Unlock()

	var errs []error
	for _, e := range list {
		if err := e.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CloseTSNetClients shuts down all pooled client tsnet.Server instances and
// releases their state_dir locks / ephemeral directories.
func CloseTSNetClients() error {
	return defaultTSNetClientPool.closeAll()
}

type tsnetFrameConn struct {
	*tailscaleFrameConn
}

type tsnetStreamListener struct {
	ln        net.Listener
	srv       tsnetServerInstance
	inspector TailscaleInspector
	cleanup   func()
	closed    atomic.Bool
	once      sync.Once
}

func (l *tsnetStreamListener) Kind() string   { return "tailscale-tsnet" }
func (l *tsnetStreamListener) Addr() string   { return l.ln.Addr().String() }
func (l *tsnetStreamListener) IsShared() bool { return false }

func (l *tsnetStreamListener) Accept(ctx context.Context) (FrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if l.closed.Load() {
		return nil, ErrClosed
	}
	stop := context.AfterFunc(ctx, func() { _ = l.ln.Close() })
	conn, err := l.ln.Accept()
	stop()
	if err != nil {
		if l.closed.Load() && ctx.Err() == nil {
			return nil, ErrClosed
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return wrapTSNetAcceptedConn(ctx, conn, l.inspector), nil
}

func (l *tsnetStreamListener) Close() error {
	var err error
	l.once.Do(func() {
		l.closed.Store(true)
		var lnErr error
		if l.ln != nil {
			lnErr = l.ln.Close()
			if errors.Is(lnErr, net.ErrClosed) {
				lnErr = nil
			}
		}
		var srvErr error
		if l.srv != nil {
			srvErr = l.srv.Close()
		}
		err = errors.Join(lnErr, srvErr)
		if l.cleanup != nil {
			l.cleanup()
		}
	})
	return err
}

func extractRemoteNetIP(conn net.Conn) (netip.Addr, bool) {
	if conn == nil || conn.RemoteAddr() == nil {
		return netip.Addr{}, false
	}
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if parsed, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
			ip := parsed.Unmap().WithZone("")
			if ip.IsValid() {
				return ip, true
			}
		}
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	ip := parsed.Unmap().WithZone("")
	return ip, ip.IsValid()
}

func wrapTSNetAcceptedConn(ctx context.Context, conn net.Conn, inspector TailscaleInspector) FrameConn {
	peerIP, _ := extractRemoteNetIP(conn)
	localAddr := ""
	if conn != nil && conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}
	rep := TailscalePathReport{
		Kind:             PathUnknown,
		PeerIP:           peerIP,
		TargetAddr:       localAddr,
		InfeasibleReason: "Tailscale LocalAPI unavailable for target",
		CheckedAt:        time.Now(),
	}
	if inspector != nil && peerIP.IsValid() {
		if inspected, err := inspector.InspectPeerPathStatusOnly(ctx, peerIP); err == nil {
			inspected.TargetAddr = localAddr
			if !inspected.PeerIP.IsValid() {
				inspected.PeerIP = peerIP
			}
			rep = inspected
		}
	}
	return &tsnetFrameConn{
		tailscaleFrameConn: newTailscaleFrameConn(conn, "tailscale-tsnet", 0, inspector, peerIP, localAddr, rep),
	}
}

func dialTailscaleTSNet(ctx context.Context, spec TransportSpec) (FrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rawAddr := strings.TrimSpace(spec.Addr)
	host, port, err := net.SplitHostPort(rawAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tailscale tsnet addr %q: %v", ErrInvalidTransport, rawAddr, err)
	}
	validPort, err := parseDialPort(port)
	if err != nil {
		return nil, err
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("%w: tailscale tsnet dial addr %q is missing target host", ErrInvalidTransport, rawAddr)
	}
	requireDirect, err := specRequireDirect(spec)
	if err != nil {
		return nil, err
	}

	entry, err := defaultTSNetClientPool.acquire(ctx, spec)
	if err != nil {
		return nil, err
	}

	ins, _ := entry.inst.Inspector()

	var (
		peerIP   netip.Addr
		peerInfo TailscalePeerInfo
		hasPeer  bool
	)
	if parsedIP, perr := netip.ParseAddr(host); perr == nil {
		peerIP = parsedIP.Unmap().WithZone("")
	}

	overrideNode := ""
	if len(spec.Extra) > 0 {
		overrideNode = strings.TrimSpace(spec.Extra["tailscale_node"])
	}

	dialAddr := net.JoinHostPort(host, validPort)
	if ins != nil {
		if resolved, rerr := ins.ResolvePeer(ctx, host, overrideNode); rerr == nil {
			peerInfo = resolved
			hasPeer = true
			if resolved.IP.IsValid() {
				peerIP = resolved.IP.Unmap().WithZone("")
				dialAddr = net.JoinHostPort(peerIP.String(), validPort)
			}
			if strings.TrimSpace(resolved.DialAddr) != "" {
				dialAddr = strings.TrimSpace(resolved.DialAddr)
			}
		} else if errors.Is(rerr, ErrTailscaleNotLoggedIn) ||
			errors.Is(rerr, ErrTailscaleNeedsLogin) ||
			errors.Is(rerr, ErrTailscaleKeyExpired) ||
			errors.Is(rerr, ErrTailscalePeerOffline) ||
			errors.Is(rerr, ErrTailscaleAmbiguousPeer) {
			return nil, rerr
		}
	}

	targetAddr := dialAddr
	if peerIP.IsValid() {
		targetAddr = net.JoinHostPort(peerIP.String(), validPort)
	}

	populateReport := func(rep TailscalePathReport, inspectErr error) TailscalePathReport {
		if rep.Kind == "" {
			rep.Kind = PathUnknown
		}
		rep.TargetAddr = targetAddr
		if !rep.PeerIP.IsValid() && peerIP.IsValid() {
			rep.PeerIP = peerIP
		}
		if hasPeer {
			if rep.PeerDNSName == "" {
				rep.PeerDNSName = peerInfo.DNSName
			}
			if rep.PeerHostName == "" {
				rep.PeerHostName = peerInfo.HostName
			}
			if rep.KeyExpiryWarning == "" {
				rep.KeyExpiryWarning = peerInfo.KeyExpiryWarning
			}
		}
		if inspectErr != nil && rep.Kind == PathDirect {
			rep.Kind = PathUnknown
			rep.Endpoint = ""
		}
		return rep
	}

	if requireDirect && ins != nil && peerIP.IsValid() {
		preRep, preErr := ins.InspectPeerPath(ctx, peerIP)
		preRep = populateReport(preRep, preErr)
		if preRep.Kind != PathDirect {
			reason := strings.TrimSpace(preRep.InfeasibleReason)
			if reason == "" {
				reason = "direct UDP endpoint could not be verified"
			}
			return nil, fmt.Errorf("%w: %w: path to %s (%s) is %s (%s)", p2pwire.ErrFailClosed, ErrTailscaleDirectRequired, host, targetAddr, preRep.Kind, reason)
		}
		conn, derr := entry.inst.Dial(ctx, "tcp", dialAddr)
		if derr != nil {
			return nil, derr
		}
		return &tsnetFrameConn{
			tailscaleFrameConn: newTailscaleFrameConn(conn, "tailscale-tsnet", 0, ins, peerIP, targetAddr, preRep),
		}, nil
	}

	conn, err := entry.inst.Dial(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}

	if !peerIP.IsValid() {
		if remoteIP, ok := extractRemoteNetIP(conn); ok {
			peerIP = remoteIP
			targetAddr = net.JoinHostPort(peerIP.String(), validPort)
		}
	}

	rep := TailscalePathReport{
		Kind:             PathUnknown,
		PeerIP:           peerIP,
		TargetAddr:       targetAddr,
		InfeasibleReason: "Tailscale LocalAPI unavailable for target",
		CheckedAt:        time.Now(),
	}
	if ins != nil && peerIP.IsValid() {
		inspected, inspectErr := ins.InspectPeerPath(ctx, peerIP)
		rep = populateReport(inspected, inspectErr)
	} else {
		rep = populateReport(rep, nil)
	}

	if requireDirect && rep.Kind != PathDirect {
		_ = conn.Close()
		reason := strings.TrimSpace(rep.InfeasibleReason)
		if reason == "" {
			reason = "direct UDP endpoint could not be verified"
		}
		return nil, fmt.Errorf("%w: %w: path to %s (%s) is %s (%s)", p2pwire.ErrFailClosed, ErrTailscaleDirectRequired, host, targetAddr, rep.Kind, reason)
	}

	return &tsnetFrameConn{
		tailscaleFrameConn: newTailscaleFrameConn(conn, "tailscale-tsnet", 0, ins, peerIP, targetAddr, rep),
	}, nil
}

type tsnetTCPListener interface {
	Listen(network, addr string) (net.Listener, error)
}

func resolveTSNetListenAddr(rawAddr string) (string, error) {
	addr := strings.TrimSpace(rawAddr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("%w: invalid tailscale tsnet listen addr %q: %v", ErrInvalidTransport, addr, err)
	}
	if strings.TrimSpace(port) == "" {
		return "", fmt.Errorf("%w: invalid tailscale tsnet listen addr %q: port is required", ErrInvalidTransport, addr)
	}
	if host == "" {
		return ":" + port, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("%w: tailscale tsnet listen addr %q only accepts port-only (:port) or IP-literal bind addresses (got non-IP host %q)", ErrInvalidTransport, addr, host)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func listenTSNetOnServer(srv tsnetTCPListener, rawAddr string) (net.Listener, error) {
	bindAddr, err := resolveTSNetListenAddr(rawAddr)
	if err != nil {
		return nil, err
	}
	return srv.Listen("tcp", bindAddr)
}

// listenTailscaleTSNet brings up an embedded tsnet server within a bounded
// startup window (failing closed immediately on NeedsLogin/NeedsMachineAuth
// without an auth key or on expired keys) and listens on TCP.
// Bind address contract for spec.Addr:
//   - Port-only address (empty host, e.g. ":8653"): listens on ":"+port.
//   - IP-literal address (e.g. "100.64.0.1:8653" or "[fd7a:115c:a1e0::1]:8653"):
//     parsed via net.ParseIP and honored as net.JoinHostPort(ip.String(), port).
//   - Non-IP hostnames (e.g. "peer-a.ts.net:8653" or "localhost:8653"): rejected
//     with ErrInvalidTransport before starting tsnet.
func listenTailscaleTSNet(ctx context.Context, spec TransportSpec) (Listener, error) {
	if _, err := resolveTSNetListenAddr(spec.Addr); err != nil {
		return nil, err
	}
	defaultHost := defaultTSNetHostname()
	dir, hostname, _, cleanup, err := acquireTSNetStateDir(spec, defaultHost, true)
	if err != nil {
		return nil, err
	}
	srvSpec := spec
	srvSpec.StateDir = dir
	srvSpec.Hostname = hostname
	srv := newTSNetServerInstance(srvSpec, defaultHost, false)
	if err := startAndVerifyTSNetServer(ctx, srv, srvSpec); err != nil {
		_ = srv.Close()
		cleanup()
		return nil, err
	}
	tightenTSNetStateDirFiles(dir)
	ln, err := listenTSNetOnServer(srv, spec.Addr)
	if err != nil {
		_ = srv.Close()
		cleanup()
		return nil, err
	}
	ins, _ := srv.Inspector()
	return &tsnetStreamListener{
		ln:        ln,
		srv:       srv,
		inspector: ins,
		cleanup:   cleanup,
	}, nil
}
