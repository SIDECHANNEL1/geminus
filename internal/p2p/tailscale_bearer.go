package p2p

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

const (
	tailscaleModeTSNet  = "tsnet"
	tailscaleModeSystem = "system"
	defaultTSAuthKeyEnv = "TS_AUTHKEY"
)

func init() {
	if err := RegisterTransport(tailscaleDriver{}); err != nil {
		panic(err)
	}
}

// ResolveTailscaleMode returns the normalized Tailscale mode ("system" or "tsnet"),
// defaulting an empty spec.Mode to "system".
func ResolveTailscaleMode(spec TransportSpec) string {
	return resolveTailscaleMode(spec)
}

func resolveTailscaleMode(spec TransportSpec) string {
	m := strings.ToLower(strings.TrimSpace(spec.Mode))
	if m == "" {
		return tailscaleModeSystem
	}
	return m
}

func resolveTailscaleAuthKey(spec TransportSpec) string {
	envName := strings.TrimSpace(spec.AuthKeyEnv)
	if envName == "" {
		envName = defaultTSAuthKeyEnv
	}
	return strings.TrimSpace(os.Getenv(envName))
}

var noDNSResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
		return nil, errors.New("p2p: external DNS queries are disabled for Tailscale IP-literal dials")
	},
}

func defaultTailscaleSystemDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   wsDialTimeout,
		KeepAlive: tailscaleSystemTCPKeepAlive,
		Resolver:  noDNSResolver,
	}
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	setTailscaleConnKeepAlive(conn, tailscaleSystemTCPKeepAlive)
	return conn, nil
}

func defaultTailscaleSystemListenTCP(ctx context.Context, network, address string) (net.Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lc := net.ListenConfig{
		KeepAlive: tailscaleSystemTCPKeepAlive,
	}
	return lc.Listen(ctx, network, address)
}

var (
	tailscaleSystemDialContext = defaultTailscaleSystemDialContext
	tailscaleSystemListenTCP   = defaultTailscaleSystemListenTCP
)

type tailscaleDriver struct {
	inspector TailscaleInspector
}

func (tailscaleDriver) Name() string                { return "tailscale" }
func (tailscaleDriver) Tier() p2pwire.TransportMode { return p2pwire.ModeP2PPrivacyTier1 }

func (d tailscaleDriver) effectiveInspector() (TailscaleInspector, bool) {
	if d.inspector != nil {
		return d.inspector, true
	}
	return activeSystemTailscaleInspector()
}

func specRequireDirect(spec TransportSpec) (bool, error) {
	if len(spec.Extra) == 0 {
		return false, nil
	}
	raw, ok := spec.Extra["require_direct"]
	if !ok {
		return false, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	switch strings.ToLower(trimmed) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%w: invalid tailscale require_direct %q (must be true or false)", ErrInvalidTransport, raw)
	}
}

type systemDialTargetKind uint8

const (
	systemDialLoopbackIP systemDialTargetKind = iota + 1
	systemDialTailscaleIP
	systemDialPeerName
)

type parsedSystemDialSpec struct {
	kind         systemDialTargetKind
	ip           netip.Addr
	peerName     string
	overrideNode string
	port         string
}

func parseBareIPAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

func isValidTailscalePeerLabel(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return strings.Trim(h, ".") != ""
}

func parseDialPort(portStr string) (string, error) {
	p := strings.TrimSpace(portStr)
	if p == "" {
		return "", fmt.Errorf("%w: empty tailscale port", ErrInvalidTransport)
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return "", fmt.Errorf("%w: invalid tailscale dial port %q", ErrInvalidTransport, portStr)
	}
	return strconv.Itoa(n), nil
}

func parseListenPort(portStr string) (string, error) {
	p := strings.TrimSpace(portStr)
	if p == "" {
		return "", fmt.Errorf("%w: empty tailscale listen port", ErrInvalidTransport)
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 0 || n > 65535 {
		return "", fmt.Errorf("%w: invalid tailscale listen port %q", ErrInvalidTransport, portStr)
	}
	return strconv.Itoa(n), nil
}

func parseSystemTailscaleDialSpec(spec TransportSpec) (parsedSystemDialSpec, error) {
	rawAddr := strings.TrimSpace(spec.Addr)
	rawHost := strings.TrimSpace(spec.Hostname)
	explicitOverride := ""
	if len(spec.Extra) > 0 {
		explicitOverride = strings.TrimSpace(spec.Extra["tailscale_node"])
	}

	if rawAddr == "" && rawHost == "" {
		return parsedSystemDialSpec{}, fmt.Errorf("%w: tailscale dial requires addr or hostname", ErrInvalidTransport)
	}

	var addrHost string
	portStr := strconv.Itoa(DefaultTailscalePort)

	if rawAddr != "" {
		if ip, ok := parseBareIPAddr(rawAddr); ok {
			addrHost = ip.String()
		} else if strings.HasPrefix(rawAddr, ":") {
			h, p, err := net.SplitHostPort(rawAddr)
			if err != nil || h != "" {
				return parsedSystemDialSpec{}, fmt.Errorf("%w: invalid tailscale addr %q", ErrInvalidTransport, rawAddr)
			}
			validPort, perr := parseDialPort(p)
			if perr != nil {
				return parsedSystemDialSpec{}, perr
			}
			if rawHost == "" {
				return parsedSystemDialSpec{}, fmt.Errorf("%w: tailscale dial addr %q is missing target host", ErrInvalidTransport, rawAddr)
			}
			addrHost = rawHost
			portStr = validPort
		} else if h, p, err := net.SplitHostPort(rawAddr); err == nil {
			validPort, perr := parseDialPort(p)
			if perr != nil {
				return parsedSystemDialSpec{}, perr
			}
			h = strings.TrimSpace(h)
			if h == "" {
				if rawHost == "" {
					return parsedSystemDialSpec{}, fmt.Errorf("%w: tailscale dial addr %q is missing target host", ErrInvalidTransport, rawAddr)
				}
				h = rawHost
			}
			addrHost = h
			portStr = validPort
		} else if strings.ContainsAny(rawAddr, ":[]/\\ \t\r\n") {
			return parsedSystemDialSpec{}, fmt.Errorf("%w: invalid tailscale addr %q", ErrInvalidTransport, rawAddr)
		} else {
			addrHost = rawAddr
		}
	} else {
		addrHost = rawHost
	}

	overrideNode := explicitOverride
	if overrideNode == "" && rawHost != "" && addrHost != "" && !strings.EqualFold(rawHost, addrHost) {
		if !isValidTailscalePeerLabel(rawHost) {
			if _, ok := parseBareIPAddr(rawHost); !ok {
				return parsedSystemDialSpec{}, fmt.Errorf("%w: invalid tailscale hostname %q", ErrInvalidTransport, rawHost)
			}
		}
		overrideNode = rawHost
	}

	if ip, err := netip.ParseAddr(addrHost); err == nil {
		norm := ip.Unmap().WithZone("")
		if norm.IsUnspecified() {
			return parsedSystemDialSpec{}, fmt.Errorf("%w: tailscale dial forbids unspecified IP %s", ErrInvalidTransport, norm)
		}
		if norm.IsLoopback() {
			return parsedSystemDialSpec{
				kind: systemDialLoopbackIP,
				ip:   norm,
				port: portStr,
			}, nil
		}
		if IsTailscaleIP(norm) {
			return parsedSystemDialSpec{
				kind:         systemDialTailscaleIP,
				ip:           norm,
				peerName:     norm.String(),
				overrideNode: overrideNode,
				port:         portStr,
			}, nil
		}
		return parsedSystemDialSpec{}, fmt.Errorf("%w: tailscale system dial rejects non-Tailscale IP %s", ErrInvalidTransport, norm)
	}

	if !isValidTailscalePeerLabel(addrHost) {
		return parsedSystemDialSpec{}, fmt.Errorf("%w: invalid tailscale peer host %q", ErrInvalidTransport, addrHost)
	}
	return parsedSystemDialSpec{
		kind:         systemDialPeerName,
		peerName:     addrHost,
		overrideNode: overrideNode,
		port:         portStr,
	}, nil
}

type parsedSystemListenSpec struct {
	autoBind    bool
	loopback    bool
	tailscaleIP bool
	ip          netip.Addr
	port        string
}

func parseSystemTailscaleListenSpec(spec TransportSpec) (parsedSystemListenSpec, error) {
	raw := strings.TrimSpace(spec.Addr)
	if raw == "" {
		return parsedSystemListenSpec{
			autoBind: true,
			port:     strconv.Itoa(DefaultTailscalePort),
		}, nil
	}

	var host, portStr string
	if ip, ok := parseBareIPAddr(raw); ok {
		host = ip.String()
		portStr = strconv.Itoa(DefaultTailscalePort)
	} else {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return parsedSystemListenSpec{}, fmt.Errorf("%w: invalid tailscale listen addr %q: %v", ErrInvalidTransport, raw, err)
		}
		validPort, perr := parseListenPort(p)
		if perr != nil {
			return parsedSystemListenSpec{}, perr
		}
		host = strings.TrimSpace(h)
		portStr = validPort
	}

	if host == "" {
		return parsedSystemListenSpec{
			autoBind: true,
			port:     portStr,
		}, nil
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return parsedSystemListenSpec{}, fmt.Errorf("%w: tailscale system listen requires a Tailscale IP literal, loopback IP literal, or :port (got non-IP host %q)", ErrInvalidTransport, host)
	}
	norm := ip.Unmap().WithZone("")
	if norm.IsUnspecified() {
		return parsedSystemListenSpec{}, fmt.Errorf("%w: tailscale system listen forbids wildcard bind address %q", ErrInvalidTransport, raw)
	}
	if norm.IsLoopback() {
		return parsedSystemListenSpec{
			loopback: true,
			ip:       norm,
			port:     portStr,
		}, nil
	}
	if IsTailscaleIP(norm) {
		return parsedSystemListenSpec{
			tailscaleIP: true,
			ip:          norm,
			port:        portStr,
		}, nil
	}
	return parsedSystemListenSpec{}, fmt.Errorf("%w: tailscale system listen rejects non-Tailscale LAN/WAN bind IP %s", ErrInvalidTransport, norm)
}

func (tailscaleDriver) Validate(spec TransportSpec, forListen bool) error {
	mode := resolveTailscaleMode(spec)
	switch mode {
	case tailscaleModeSystem, tailscaleModeTSNet:
	default:
		return fmt.Errorf("%w: invalid tailscale mode %q (must be system or tsnet)", ErrInvalidTransport, spec.Mode)
	}
	if _, err := specRequireDirect(spec); err != nil {
		return err
	}

	if mode == tailscaleModeTSNet {
		addr := strings.TrimSpace(spec.Addr)
		if addr == "" {
			return fmt.Errorf("%w: tailscale tsnet mode requires addr (host:port or :port)", ErrInvalidTransport)
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("%w: invalid tailscale addr %q: %v", ErrInvalidTransport, addr, err)
		}
		return nil
	}

	if forListen {
		_, err := parseSystemTailscaleListenSpec(spec)
		return err
	}
	_, err := parseSystemTailscaleDialSpec(spec)
	return err
}

func (d tailscaleDriver) Dial(ctx context.Context, spec TransportSpec, _ DialContext) (FrameConn, error) {
	switch resolveTailscaleMode(spec) {
	case tailscaleModeSystem:
		return d.dialSystem(ctx, spec)
	case tailscaleModeTSNet:
		return dialTailscaleTSNet(ctx, spec)
	default:
		return nil, fmt.Errorf("%w: unsupported tailscale mode %q", ErrInvalidTransport, spec.Mode)
	}
}

func (d tailscaleDriver) dialSystem(ctx context.Context, spec TransportSpec) (FrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := parseSystemTailscaleDialSpec(spec)
	if err != nil {
		return nil, err
	}
	requireDirect, err := specRequireDirect(spec)
	if err != nil {
		return nil, err
	}

	ins, overridden := d.effectiveInspector()

	if parsed.kind == systemDialLoopbackIP {
		dialAddr := net.JoinHostPort(parsed.ip.String(), parsed.port)
		rep := TailscalePathReport{
			Kind:             PathUnknown,
			PeerIP:           parsed.ip,
			TargetAddr:       dialAddr,
			InfeasibleReason: "loopback IP literal dialed without live Tailscale LocalAPI verification",
			CheckedAt:        time.Now(),
		}
		var attachedIns TailscaleInspector
		if overridden && ins != nil {
			attachedIns = ins
			if inspected, ierr := ins.InspectPeerPath(ctx, parsed.ip); ierr == nil {
				inspected.TargetAddr = dialAddr
				if !inspected.PeerIP.IsValid() {
					inspected.PeerIP = parsed.ip
				}
				rep = inspected
			}
		}
		if requireDirect && rep.Kind != PathDirect {
			return nil, fmt.Errorf("%w: %w: path to %s is %s (%s)", p2pwire.ErrFailClosed, ErrTailscaleDirectRequired, dialAddr, rep.Kind, rep.InfeasibleReason)
		}
		conn, derr := tailscaleSystemDialContext(ctx, "tcp", dialAddr)
		if derr != nil {
			return nil, derr
		}
		return newTailscaleFrameConn(conn, "tailscale-system", tailscaleSystemTCPKeepAlive, attachedIns, parsed.ip, dialAddr, rep), nil
	}

	if ins == nil {
		return nil, fmt.Errorf("%w: Tailscale inspector unavailable", ErrTailscaleUnavailable)
	}
	peerInfo, err := ins.ResolvePeer(ctx, parsed.peerName, parsed.overrideNode)
	if err != nil {
		return nil, err
	}

	targetAddr := net.JoinHostPort(peerInfo.IP.String(), parsed.port)
	dialAddr := targetAddr
	if strings.TrimSpace(peerInfo.DialAddr) != "" {
		dialAddr = strings.TrimSpace(peerInfo.DialAddr)
	} else if !IsTailscaleIP(peerInfo.IP) {
		return nil, fmt.Errorf("%w: resolved peer IP %s is outside Tailscale ranges", ErrTailscalePeerNotFound, peerInfo.IP)
	}

	populateReport := func(rep TailscalePathReport, inspectErr error) TailscalePathReport {
		rep.TargetAddr = targetAddr
		if !rep.PeerIP.IsValid() {
			rep.PeerIP = peerInfo.IP
		}
		if rep.PeerDNSName == "" {
			rep.PeerDNSName = peerInfo.DNSName
		}
		if rep.PeerHostName == "" {
			rep.PeerHostName = peerInfo.HostName
		}
		if rep.KeyExpiryWarning == "" {
			rep.KeyExpiryWarning = peerInfo.KeyExpiryWarning
		}
		if inspectErr != nil && rep.Kind == PathDirect {
			rep.Kind = PathUnknown
			rep.Endpoint = ""
		}
		return rep
	}

	if requireDirect {
		preRep, preErr := ins.InspectPeerPath(ctx, peerInfo.IP)
		preRep = populateReport(preRep, preErr)
		if preRep.Kind != PathDirect {
			reason := strings.TrimSpace(preRep.InfeasibleReason)
			if reason == "" {
				reason = "direct UDP endpoint could not be verified"
			}
			return nil, fmt.Errorf("%w: %w: path to %s (%s) is %s (%s)", p2pwire.ErrFailClosed, ErrTailscaleDirectRequired, parsed.peerName, targetAddr, preRep.Kind, reason)
		}
		conn, derr := tailscaleSystemDialContext(ctx, "tcp", dialAddr)
		if derr != nil {
			return nil, derr
		}
		return newTailscaleFrameConn(conn, "tailscale-system", tailscaleSystemTCPKeepAlive, ins, peerInfo.IP, targetAddr, preRep), nil
	}

	conn, err := tailscaleSystemDialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}

	rep, inspectErr := ins.InspectPeerPath(ctx, peerInfo.IP)
	rep = populateReport(rep, inspectErr)

	return newTailscaleFrameConn(conn, "tailscale-system", tailscaleSystemTCPKeepAlive, ins, peerInfo.IP, targetAddr, rep), nil
}

func (d tailscaleDriver) Listen(ctx context.Context, spec TransportSpec, _ ListenContext) (Listener, error) {
	switch resolveTailscaleMode(spec) {
	case tailscaleModeSystem:
		return d.listenSystem(ctx, spec)
	case tailscaleModeTSNet:
		return listenTailscaleTSNet(ctx, spec)
	default:
		return nil, fmt.Errorf("%w: unsupported tailscale mode %q", ErrInvalidTransport, spec.Mode)
	}
}

func (d tailscaleDriver) listenSystem(ctx context.Context, spec TransportSpec) (Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := parseSystemTailscaleListenSpec(spec)
	if err != nil {
		return nil, err
	}

	ins, overridden := d.effectiveInspector()

	if parsed.loopback {
		bindAddr := net.JoinHostPort(parsed.ip.String(), parsed.port)
		ln, lerr := tailscaleSystemListenTCP(ctx, "tcp", bindAddr)
		if lerr != nil {
			return nil, lerr
		}
		if verr := verifySystemBoundAddr(ln, true); verr != nil {
			_ = ln.Close()
			return nil, verr
		}
		var attachedIns TailscaleInspector
		if overridden {
			attachedIns = ins
		}
		return newTailscaleSystemListener([]net.Listener{ln}, attachedIns), nil
	}

	if ins == nil {
		return nil, fmt.Errorf("%w: Tailscale inspector unavailable", ErrTailscaleUnavailable)
	}
	localIPs, err := ins.LocalBindIPs(ctx)
	if err != nil {
		return nil, err
	}

	if parsed.tailscaleIP {
		owned := false
		for _, lip := range localIPs {
			if lip.Unmap().WithZone("") == parsed.ip {
				owned = true
				break
			}
		}
		if !owned {
			return nil, fmt.Errorf("%w: Tailscale bind IP %s is not assigned to this host", ErrInvalidTransport, parsed.ip)
		}
		bindAddr := net.JoinHostPort(parsed.ip.String(), parsed.port)
		ln, lerr := tailscaleSystemListenTCP(ctx, "tcp", bindAddr)
		if lerr != nil {
			return nil, lerr
		}
		if verr := verifySystemBoundAddr(ln, false); verr != nil {
			_ = ln.Close()
			return nil, verr
		}
		return newTailscaleSystemListener([]net.Listener{ln}, ins), nil
	}

	// parsed.autoBind: bind strictly to each verified host Tailscale IP literal.
	lns := make([]net.Listener, 0, len(localIPs))
	closeOpened := func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}
	portToUse := parsed.port
	for idx, lip := range localIPs {
		norm := lip.Unmap().WithZone("")
		if !IsTailscaleIP(norm) {
			continue
		}
		bindAddr := net.JoinHostPort(norm.String(), portToUse)
		ln, lerr := tailscaleSystemListenTCP(ctx, "tcp", bindAddr)
		if lerr != nil {
			if idx > 0 && len(lns) > 0 && isSecondaryFamilyBindUnsupported(lerr) {
				continue
			}
			closeOpened()
			return nil, lerr
		}
		if verr := verifySystemBoundAddr(ln, false); verr != nil {
			_ = ln.Close()
			closeOpened()
			return nil, verr
		}
		if portToUse == "0" {
			if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
				portToUse = strconv.Itoa(tcpAddr.Port)
			}
		}
		lns = append(lns, ln)
	}
	if len(lns) == 0 {
		return nil, fmt.Errorf("%w: failed to bind any verified local Tailscale interface IP", ErrTailscaleUnavailable)
	}
	return newTailscaleSystemListener(lns, ins), nil
}

func isSecondaryFamilyBindUnsupported(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}

func verifySystemBoundAddr(ln net.Listener, allowLoopback bool) error {
	if ln == nil || ln.Addr() == nil {
		return fmt.Errorf("%w: tailscale system listener has nil bound address", ErrInvalidTransport)
	}
	var ip netip.Addr
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		parsed, ok := netip.AddrFromSlice(tcpAddr.IP)
		if !ok {
			return fmt.Errorf("%w: invalid bound TCP IP on %q", ErrInvalidTransport, ln.Addr().String())
		}
		ip = parsed.Unmap().WithZone("")
	} else {
		host, _, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			return fmt.Errorf("%w: invalid bound listener address %q: %v", ErrInvalidTransport, ln.Addr().String(), err)
		}
		parsed, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: non-IP bound listener address %q", ErrInvalidTransport, ln.Addr().String())
		}
		ip = parsed.Unmap().WithZone("")
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("%w: tailscale system listener bound wildcard address %q", ErrInvalidTransport, ln.Addr().String())
	}
	if allowLoopback && ip.IsLoopback() {
		return nil
	}
	if IsTailscaleIP(ip) {
		return nil
	}
	return fmt.Errorf("%w: tailscale system listener bound non-Tailscale address %q", ErrInvalidTransport, ln.Addr().String())
}

type tailscaleAcceptedConn struct {
	conn net.Conn
	err  error
}

type tailscaleSystemListener struct {
	lns       []net.Listener
	inspector TailscaleInspector
	acceptCh  chan tailscaleAcceptedConn
	closeCh   chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newTailscaleSystemListener(lns []net.Listener, inspector TailscaleInspector) *tailscaleSystemListener {
	l := &tailscaleSystemListener{
		lns:       lns,
		inspector: inspector,
		acceptCh:  make(chan tailscaleAcceptedConn, 32),
		closeCh:   make(chan struct{}),
	}
	for _, ln := range lns {
		ln := ln
		l.wg.Add(1)
		go l.acceptWorker(ln)
	}
	return l
}

func (l *tailscaleSystemListener) Kind() string   { return "tailscale-system" }
func (l *tailscaleSystemListener) IsShared() bool { return false }
func (l *tailscaleSystemListener) Addr() string   { return l.lns[0].Addr().String() }

// BoundAddrs returns all bound TCP socket addresses (e.g. Tailscale IPv4 and IPv6).
func (l *tailscaleSystemListener) BoundAddrs() []string {
	out := make([]string, 0, len(l.lns))
	for _, ln := range l.lns {
		out = append(out, ln.Addr().String())
	}
	return out
}

func (l *tailscaleSystemListener) acceptWorker(ln net.Listener) {
	defer l.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case l.acceptCh <- tailscaleAcceptedConn{err: err}:
			case <-l.closeCh:
			}
			return
		}
		if l.closed.Load() {
			_ = conn.Close()
			return
		}
		select {
		case l.acceptCh <- tailscaleAcceptedConn{conn: conn}:
		case <-l.closeCh:
			_ = conn.Close()
			return
		}
	}
}

func (l *tailscaleSystemListener) Accept(ctx context.Context) (FrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if l.closed.Load() {
		return nil, ErrClosed
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closeCh:
		return nil, ErrClosed
	case item := <-l.acceptCh:
		if item.err != nil {
			if l.closed.Load() {
				return nil, ErrClosed
			}
			return nil, item.err
		}
		return l.wrapConn(ctx, item.conn), nil
	}
}

func (l *tailscaleSystemListener) wrapConn(ctx context.Context, conn net.Conn) FrameConn {
	var peerIP netip.Addr
	if conn.RemoteAddr() != nil {
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			if parsed, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
				peerIP = parsed.Unmap().WithZone("")
			}
		} else if h, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
			if parsed, perr := netip.ParseAddr(h); perr == nil {
				peerIP = parsed.Unmap().WithZone("")
			}
		}
	}
	localAddr := ""
	if conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}
	rep := TailscalePathReport{
		Kind:       PathUnknown,
		PeerIP:     peerIP,
		TargetAddr: localAddr,
		CheckedAt:  time.Now(),
	}
	if l.inspector != nil && peerIP.IsValid() {
		if inspected, err := l.inspector.InspectPeerPathStatusOnly(ctx, peerIP); err == nil {
			inspected.TargetAddr = localAddr
			if !inspected.PeerIP.IsValid() {
				inspected.PeerIP = peerIP
			}
			rep = inspected
		}
	}
	return newTailscaleFrameConn(conn, "tailscale-system", tailscaleSystemTCPKeepAlive, l.inspector, peerIP, localAddr, rep)
}

func (l *tailscaleSystemListener) Close() error {
	var closeErr error
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
		var errs []error
		for _, ln := range l.lns {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		l.wg.Wait()
		for {
			select {
			case item := <-l.acceptCh:
				if item.conn != nil {
					_ = item.conn.Close()
				}
			default:
				closeErr = errors.Join(errs...)
				return
			}
		}
	})
	return closeErr
}
