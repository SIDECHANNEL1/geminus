package p2p

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

const maxConcurrentStreamConns = 32

// multiStringFlag allows repeatable --listen flags on geminised node.
type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, "; ") }
func (m *multiStringFlag) Set(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return errors.New("empty --listen value")
	}
	*m = append(*m, v)
	return nil
}

// ParseListenSpec parses either a JSON TransportSpec or a compact shorthand:
//
//	<driver>:key=value,key=value
//
// List values such as relays may be separated with '|':
//
//	nostr:relays=wss://r1|wss://r2,slot_in=<hex>,slot_out=<hex>
func ParseListenSpec(raw string) (TransportSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return TransportSpec{}, fmt.Errorf("%w: empty listen spec", ErrInvalidTransport)
	}
	if strings.HasPrefix(s, "{") {
		var spec TransportSpec
		if err := json.Unmarshal([]byte(s), &spec); err != nil {
			return TransportSpec{}, fmt.Errorf("%w: parse JSON listen spec: %v", ErrInvalidTransport, err)
		}
		if spec.NormalizedDriver() == "" {
			return TransportSpec{}, fmt.Errorf("%w: JSON listen spec requires driver", ErrInvalidTransport)
		}
		return spec, nil
	}
	driver, rest, ok := strings.Cut(s, ":")
	if !ok || strings.TrimSpace(driver) == "" || strings.TrimSpace(rest) == "" {
		return TransportSpec{}, fmt.Errorf("%w: expected <driver>:key=value,... or JSON spec, got %q", ErrInvalidTransport, raw)
	}
	spec := TransportSpec{Driver: strings.ToLower(strings.TrimSpace(driver))}
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return TransportSpec{}, fmt.Errorf("%w: invalid listen parameter %q (expected key=value)", ErrInvalidTransport, part)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "addr":
			spec.Addr = v
		case "url":
			spec.URL = v
		case "hop1":
			spec.Hop1 = v
		case "hop2":
			spec.Hop2 = v
		case "relays":
			for _, u := range strings.Split(v, "|") {
				if u = strings.TrimSpace(u); u != "" {
					spec.Relays = append(spec.Relays, u)
				}
			}
		case "slot_in":
			spec.SlotIn = v
		case "slot_out":
			spec.SlotOut = v
		case "proxy":
			spec.Proxy = v
		case "mode":
			spec.Mode = v
		case "hostname":
			spec.Hostname = v
		case "state_dir":
			spec.StateDir = v
		case "auth_key_env":
			spec.AuthKeyEnv = v
		case "control_url":
			spec.ControlURL = v
		default:
			if spec.Extra == nil {
				spec.Extra = make(map[string]string)
			}
			spec.Extra[k] = v
		}
	}
	return spec, nil
}

var (
	tsnetHermesHomeFn    = defaultTSNetHermesHome
	tsnetUserConfigDirFn = os.UserConfigDir
	tsnetOSHostnameFn    = os.Hostname
)

func expandLeadingTilde(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		if u, err := os.UserHomeDir(); err == nil && strings.TrimSpace(u) != "" {
			if p == "~" {
				return strings.TrimSpace(u)
			}
			return filepath.Join(strings.TrimSpace(u), p[2:])
		}
	}
	return p
}

func defaultTSNetHermesHome() (string, error) {
	if raw := strings.TrimSpace(os.Getenv("HERMES_HOME")); raw != "" {
		return expandLeadingTilde(raw), nil
	}
	if runtime.GOOS == "windows" {
		localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		userProfile := strings.TrimSpace(os.Getenv("USERPROFILE"))
		for _, c := range [][2]string{{localAppData, "hermes"}, {userProfile, ".hermes"}} {
			if c[0] == "" {
				continue
			}
			dir := filepath.Join(c[0], c[1])
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				return dir, nil
			}
		}
		if localAppData != "" {
			return filepath.Join(localAppData, "hermes"), nil
		}
		if userProfile != "" {
			return filepath.Join(userProfile, ".hermes"), nil
		}
		return "", errors.New("HERMES_HOME cannot be resolved")
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		return filepath.Join(home, ".hermes"), nil
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(strings.TrimSpace(home), ".hermes"), nil
	}
	return "", errors.New("HERMES_HOME cannot be resolved")
}

func resolveDefaultTSNetStateDir() (string, error) {
	homeFn := tsnetHermesHomeFn
	if homeFn == nil {
		homeFn = defaultTSNetHermesHome
	}
	if hermesHome, err := homeFn(); err == nil && strings.TrimSpace(hermesHome) != "" {
		return normalizeTSNetStateDir(filepath.Join(strings.TrimSpace(hermesHome), "p2p", "tsnet", "host"))
	}

	cfgFn := tsnetUserConfigDirFn
	if cfgFn == nil {
		cfgFn = os.UserConfigDir
	}
	cfgDir, err := cfgFn()
	if err != nil || strings.TrimSpace(cfgDir) == "" {
		return "", errors.New("cannot resolve HERMES_HOME or user config directory for tsnet state_dir")
	}
	return normalizeTSNetStateDir(filepath.Join(strings.TrimSpace(cfgDir), "geminus", "tsnet", "host"))
}

// DefaultTSNetStateDir returns the single host-level default embedded tsnet
// state directory (<HERMES_HOME>/p2p/tsnet/host, falling back to
// os.UserConfigDir()/geminus/tsnet/host only when HERMES_HOME cannot be resolved).
func DefaultTSNetStateDir() (string, error) {
	return resolveDefaultTSNetStateDir()
}

func sanitizeTSNetHostname(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "host"
	}
	var b strings.Builder
	prevDash := false
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "host"
	}
	return out
}

func defaultTSNetHostname() string {
	hostFn := tsnetOSHostnameFn
	if hostFn == nil {
		hostFn = os.Hostname
	}
	raw, err := hostFn()
	if err != nil {
		raw = ""
	}
	out := "geminus-" + sanitizeTSNetHostname(raw)
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" || out == "geminus" {
		return "geminus-host"
	}
	return out
}

// DefaultTSNetHostname returns the host-derived default embedded tsnet node
// name (geminus-<sanitized-os-hostname>).
func DefaultTSNetHostname() string {
	return defaultTSNetHostname()
}

func normalizeTSNetStateDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", nil
	}
	trimmed = expandLeadingTilde(trimmed)
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	}
	// Resolve symlinks on the nearest existing ancestor when StateDir does not exist yet.
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

// validateMultiListenerSpecs checks cross-listener invariants before any listener is opened.
// When multiple Tailscale tsnet listeners are configured, each must specify a non-empty,
// unique StateDir so they never collide on tsnet's single host default state directory.
func validateMultiListenerSpecs(specs []TransportSpec) error {
	tsnetSpecs := make([]TransportSpec, 0)
	for _, spec := range specs {
		if spec.NormalizedDriver() == "tailscale" && resolveTailscaleMode(spec) == tailscaleModeTSNet {
			tsnetSpecs = append(tsnetSpecs, spec)
		}
	}
	if len(tsnetSpecs) <= 1 {
		return nil
	}
	seenDirs := make(map[string]struct{}, len(tsnetSpecs))
	for _, spec := range tsnetSpecs {
		normDir, err := normalizeTSNetStateDir(spec.StateDir)
		if err != nil {
			return fmt.Errorf("%w: invalid tailscale tsnet state_dir %q: %v", ErrInvalidTransport, spec.StateDir, err)
		}
		if normDir == "" {
			return fmt.Errorf("%w: multiple tailscale tsnet listeners require a non-empty unique state_dir on every tsnet listener", ErrInvalidTransport)
		}
		if _, dup := seenDirs[normDir]; dup {
			return fmt.Errorf("%w: duplicate tailscale tsnet state_dir %q across multiple tsnet listeners", ErrInvalidTransport, normDir)
		}
		seenDirs[normDir] = struct{}{}
	}
	return nil
}

// ServeMultiListeners opens every configured transport listener concurrently
// and multiplexes all authenticated Layer 2 sessions into one shared handler,
// LocalStore, and msg1 replay guard so clients can switch transports mid-session
// while preserving sessionID continuity.
func ServeMultiListeners(
	ctx context.Context,
	specs []TransportSpec,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	connTimeout time.Duration,
	handler InteractiveTurnHandler,
	stdout io.Writer,
) error {
	return serveMultiListenersWithTimeouts(ctx, specs, localID, allowedPeers, tier, store, ownerPubs, emitCover, connTimeout, defaultStreamIdleTimeout, 0, handler, stdout)
}

func serveMultiListenersWithTimeouts(
	ctx context.Context,
	specs []TransportSpec,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	connTimeout time.Duration,
	idleTimeout time.Duration,
	turnTimeout time.Duration,
	handler InteractiveTurnHandler,
	stdout io.Writer,
) error {
	if len(specs) == 0 {
		return fmt.Errorf("%w: at least one listen spec is required", ErrInvalidTransport)
	}
	if !tier.IsPrivacyP2P() {
		return p2pwire.ErrFailClosed
	}
	if err := validateMultiListenerSpecs(specs); err != nil {
		return err
	}

	reg := DefaultRegistry()
	lc := ListenContext{
		LocalID:      localID,
		AllowedPeers: allowedPeers,
		Stdout:       stdout,
	}

	listeners := make([]Listener, 0, len(specs))
	readyLines := make([]string, 0, len(specs))
	closeListeners := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}

	for _, rawSpec := range specs {
		spec := rawSpec
		if tier == p2pwire.ModeP2PPrivacyTier2 {
			spec.Tier = 2
		}
		ln, lnTier, err := reg.Listen(ctx, spec, lc)
		if err != nil {
			closeListeners()
			return err
		}
		if tier == p2pwire.ModeP2PPrivacyTier2 && lnTier != p2pwire.ModeP2PPrivacyTier2 {
			_ = ln.Close()
			closeListeners()
			return fmt.Errorf("%w: tier 2 node forbids non-tier2 listener %q", ErrInvalidTransport, spec.Driver)
		}
		listeners = append(listeners, ln)
		readyLines = append(readyLines, fmt.Sprintf("READY %s %s\n", strings.ToUpper(ln.Kind()), ln.Addr()))
	}
	defer closeListeners()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, len(listeners))
	replay := newMsg1ReplayGuard(msg1ReplayCapacity)

	for _, ln := range listeners {
		ln := ln
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if ln.IsShared() {
				err = serveSharedListenerLoop(runCtx, ln, localID, allowedPeers, tier, store, ownerPubs, emitCover, replay, handler)
			} else {
				err = serveStreamListenerLoopWithTimeouts(runCtx, ln, localID, allowedPeers, tier, store, ownerPubs, emitCover, connTimeout, idleTimeout, turnTimeout, replay, handler)
			}
			if err != nil && runCtx.Err() == nil {
				select {
				case errCh <- err:
				default:
				}
				cancel()
			}
		}()
	}

	if stdout != nil {
		for _, line := range readyLines {
			_, _ = io.WriteString(stdout, line)
		}
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case err := <-errCh:
		cancel()
		closeListeners()
		<-done
		return err
	case <-ctx.Done():
		cancel()
		closeListeners()
		<-done
		return nil
	case <-done:
		select {
		case err := <-errCh:
			return err
		default:
			return nil
		}
	}
}

func serveSharedListenerLoop(
	ctx context.Context,
	ln Listener,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	replay *msg1ReplayGuard,
	handler InteractiveTurnHandler,
) error {
	for {
		fc, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrClosed) {
				return nil
			}
			return err
		}
		err = serveSharedBearerSessionsInteractive(ctx, fc, localID, allowedPeers, tier, store, ownerPubs, emitCover, replay, handler)
		_ = fc.Close()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !sleepContext(ctx, relayReconnectMinDelay) {
			return nil
		}
	}
}

func serveStreamListenerLoop(
	ctx context.Context,
	ln Listener,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	connTimeout time.Duration,
	replay *msg1ReplayGuard,
	handler InteractiveTurnHandler,
) error {
	return serveStreamListenerLoopWithTimeouts(ctx, ln, localID, allowedPeers, tier, store, ownerPubs, emitCover, connTimeout, defaultStreamIdleTimeout, 0, replay, handler)
}

func serveStreamListenerLoopWithTimeouts(
	ctx context.Context,
	ln Listener,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	connTimeout time.Duration,
	idleTimeout time.Duration,
	turnTimeout time.Duration,
	replay *msg1ReplayGuard,
	handler InteractiveTurnHandler,
) error {
	streamCtx, streamCancel := context.WithCancel(ctx)
	sem := make(chan struct{}, maxConcurrentStreamConns)
	var connWG sync.WaitGroup
	defer func() {
		streamCancel()
		connWG.Wait()
	}()

	for {
		fc, err := ln.Accept(streamCtx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			connWG.Add(1)
			go func(fc FrameConn) {
				defer connWG.Done()
				defer func() { <-sem }()
				defer func() { _ = fc.Close() }()
				stopConn := context.AfterFunc(streamCtx, func() { _ = fc.Close() })
				defer stopConn()

				hsCtx, hsCancel := context.WithTimeout(streamCtx, connTimeout)
				stopHS := context.AfterFunc(hsCtx, func() { _ = fc.Close() })
				ep, err := acceptSessionGuarded(hsCtx, fc, localID, allowedPeers, tier, store, replay)
				stopHS()
				hsCancel()
				if err != nil {
					return
				}
				_ = serveEndpointTurns(streamCtx, ep, ownerPubs, emitCover, true, idleTimeout, turnTimeout, func() { _ = fc.Close() }, handler)
			}(fc)
		default:
			// Shed excess connections cleanly before spawning a goroutine.
			_ = fc.Close()
		}
	}
}
