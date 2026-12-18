package p2p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTailscalePort is the fixed TCP port bound on verified host Tailscale
	// interface IPs in system mode and dialled when TransportSpec omits a port.
	DefaultTailscalePort = 8653

	defaultTailscalePreflightTimeout  = 3 * time.Second
	defaultTailscaleDiscoProbeTimeout = 1500 * time.Millisecond
	tailscaleKeyExpiryWarnHorizon     = 7 * 24 * time.Hour
	tailscaleSystemTCPKeepAlive       = 15 * time.Second
)

var (
	tailscaleIPv4Prefix = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleIPv6Prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	tailscaleURLRedactRE = regexp.MustCompile(`https?://\S+`)
	tailscaleKeyRedactRE = regexp.MustCompile(`tskey-\S+`)
)

var (
	// ErrTailscaleUnavailable indicates tailscaled (or the tailscale CLI in
	// notsnet builds) is missing, stopped, or unreachable.
	ErrTailscaleUnavailable = errors.New("p2p: tailscale daemon unavailable")
	// ErrTailscaleNotLoggedIn indicates local Tailscale is unauthenticated.
	ErrTailscaleNotLoggedIn = errors.New("p2p: tailscale is not logged in")
	// ErrTailscaleNeedsLogin wraps ErrTailscaleNotLoggedIn for NeedsLogin /
	// NeedsMachineAuth states so callers checking either sentinel match.
	ErrTailscaleNeedsLogin = fmt.Errorf("%w: interactive login required", ErrTailscaleNotLoggedIn)
	// ErrTailscaleKeyExpired indicates the local or target peer Tailscale node key expired.
	ErrTailscaleKeyExpired = errors.New("p2p: tailscale node key expired")
	// ErrTailscalePeerOffline indicates the resolved Tailscale peer is offline.
	ErrTailscalePeerOffline = errors.New("p2p: tailscale peer is offline")
	// ErrTailscalePeerNotFound indicates no tailnet peer matched the requested name or IP.
	ErrTailscalePeerNotFound = errors.New("p2p: tailscale peer not found")
	// ErrTailscaleAmbiguousPeer indicates multiple tailnet nodes share HostName without a unique MagicDNS label.
	ErrTailscaleAmbiguousPeer = errors.New("p2p: ambiguous tailscale peer hostname")
	// ErrTailscaleDirectRequired indicates require_direct=true rejected a DERP, PeerRelay, or unverified path.
	ErrTailscaleDirectRequired = errors.New("p2p: direct tailscale UDP P2P path required")
)

// IsPermanentTailscaleError reports whether err is a non-transient Tailscale
// readiness, authentication, key-expiry, peer-resolution, or policy failure
// that must fail closed immediately without reconnect backoff retries.
func IsPermanentTailscaleError(err error) bool {
	return errors.Is(err, ErrTailscaleUnavailable) ||
		errors.Is(err, ErrTailscaleNotLoggedIn) ||
		errors.Is(err, ErrTailscaleNeedsLogin) ||
		errors.Is(err, ErrTailscaleKeyExpired) ||
		errors.Is(err, ErrTailscaleAmbiguousPeer) ||
		errors.Is(err, ErrTailscalePeerNotFound) ||
		errors.Is(err, ErrTailscaleDirectRequired)
}

// RedactTailscaleSecrets scrubs login/auth URLs and tskey-* tokens from diagnostic strings.
func RedactTailscaleSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = tailscaleURLRedactRE.ReplaceAllString(s, "[REDACTED-TAILSCALE-AUTH-URL]")
	s = tailscaleKeyRedactRE.ReplaceAllString(s, "[REDACTED-TSKEY]")
	return s
}

// IsTailscaleIP reports whether ip belongs to Tailscale's assigned IPv4 CGNAT
// range (100.64.0.0/10) or Tailscale's IPv6 ULA prefix (fd7a:115c:a1e0::/48).
func IsTailscaleIP(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return false
	}
	return tailscaleIPv4Prefix.Contains(ip) || tailscaleIPv6Prefix.Contains(ip)
}

// TailscalePathKind classifies the verified Layer 1 Tailscale transport path.
type TailscalePathKind string

const (
	PathUnknown TailscalePathKind = "unknown"
	PathDirect  TailscalePathKind = "direct"
	PathDERP    TailscalePathKind = "derp"
)

// TailscalePathReport records authoritative Tailscale LocalAPI + Disco path
// verification for a connected peer. PathDirect is set strictly when LocalAPI
// or Disco proves a non-empty direct UDP endpoint with empty PeerRelay.
type TailscalePathReport struct {
	Kind             TailscalePathKind `json:"kind"`
	SelfDNSName      string            `json:"self_dns_name,omitempty"`
	SelfHostName     string            `json:"self_host_name,omitempty"`
	PeerDNSName      string            `json:"peer_dns_name,omitempty"`
	PeerHostName     string            `json:"peer_host_name,omitempty"`
	PeerIP           netip.Addr        `json:"peer_ip,omitempty"`
	TargetAddr       string            `json:"target_addr,omitempty"`
	Endpoint         string            `json:"endpoint,omitempty"`
	DERPRegionID     int               `json:"derp_region_id,omitempty"`
	DERPRegionCode   string            `json:"derp_region_code,omitempty"`
	PeerRelay        string            `json:"peer_relay,omitempty"`
	Latency          time.Duration     `json:"latency,omitempty"`
	InfeasibleReason string            `json:"infeasible_reason,omitempty"`
	KeyExpiryWarning string            `json:"key_expiry_warning,omitempty"`
	CheckedAt        time.Time         `json:"checked_at,omitempty"`
}

// IsDirect reports whether the connection was verified as direct UDP P2P.
func (r TailscalePathReport) IsDirect() bool {
	return r.Kind == PathDirect
}

// IsRelayed reports whether traffic is relayed via Tailscale DERP or PeerRelay.
func (r TailscalePathReport) IsRelayed() bool {
	return r.Kind == PathDERP
}

// DERPLabel renders a compact DERP region identifier (e.g. "tok#7" or "tok").
func (r TailscalePathReport) DERPLabel() string {
	code := strings.TrimSpace(r.DERPRegionCode)
	switch {
	case code != "" && r.DERPRegionID > 0:
		return fmt.Sprintf("%s#%d", code, r.DERPRegionID)
	case code != "":
		return code
	case r.DERPRegionID > 0:
		return fmt.Sprintf("derp#%d", r.DERPRegionID)
	case strings.TrimSpace(r.PeerRelay) != "":
		return "peer-relay"
	default:
		return "unknown"
	}
}

// NetworkPathSummary returns the human-readable path truth verdict for /proof.
// A relayed or unverified session is never labelled as direct P2P.
func (r TailscalePathReport) NetworkPathSummary() string {
	switch r.Kind {
	case PathDirect:
		return "DIRECT P2P (verified via Tailscale LocalAPI + Disco)"
	case PathDERP:
		if strings.TrimSpace(r.PeerRelay) != "" {
			return "RELAYED via Tailscale DERP / PeerRelay (NOT direct P2P — direct UDP path infeasible)"
		}
		return "RELAYED via Tailscale DERP (NOT direct P2P — direct UDP path infeasible)"
	default:
		return "UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)"
	}
}

// StatusValue formats the compact /status path=... token.
func (r TailscalePathReport) StatusValue() string {
	switch r.Kind {
	case PathDirect:
		return "direct"
	case PathDERP:
		return fmt.Sprintf("relayed(tailscale-derp:%s)", r.DERPLabel())
	default:
		return "unknown(unverified)"
	}
}

// FormatBannerLine renders a single-line connect/transition path summary.
func (r TailscalePathReport) FormatBannerLine() string {
	rtt := ""
	if r.Latency > 0 {
		rtt = fmt.Sprintf(", %s", formatPathRTT(r.Latency))
	}
	switch r.Kind {
	case PathDirect:
		return fmt.Sprintf("◆ P2P DIRECT P2P · tailscale-system (direct %s%s) · Noise_IK(X25519+ML-KEM-768)", r.Endpoint, rtt)
	case PathDERP:
		return fmt.Sprintf("⚠ P2P RELAYED via Tailscale DERP (%s%s) — direct UDP P2P infeasible on this network; E2EE protected by WireGuard + PQ Noise_IK", r.DERPLabel(), rtt)
	default:
		return "⚠ P2P path UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)"
	}
}

func formatPathRTT(d time.Duration) string {
	if d <= 0 {
		return "n/a"
	}
	ms := float64(d) / float64(time.Millisecond)
	return fmt.Sprintf("%.1fms", ms)
}

// PathReporter is optionally implemented by Tailscale FrameConn bearers to
// surface and re-evaluate direct-vs-DERP path truth.
type PathReporter interface {
	PathReport() TailscalePathReport
	InspectPath(ctx context.Context, allowDiscoProbe bool) (TailscalePathReport, error)
}

// BearerPathReport returns the cached TailscalePathReport from fc if it implements PathReporter.
func BearerPathReport(fc FrameConn) (TailscalePathReport, bool) {
	if fc == nil {
		return TailscalePathReport{Kind: PathUnknown}, false
	}
	pr, ok := fc.(PathReporter)
	if !ok {
		return TailscalePathReport{Kind: PathUnknown}, false
	}
	return pr.PathReport(), true
}

// InspectBearerPath re-evaluates live path truth on fc if it implements PathReporter.
func InspectBearerPath(ctx context.Context, fc FrameConn, allowDiscoProbe bool) (TailscalePathReport, bool, error) {
	if fc == nil {
		return TailscalePathReport{Kind: PathUnknown}, false, nil
	}
	pr, ok := fc.(PathReporter)
	if !ok {
		return TailscalePathReport{Kind: PathUnknown}, false, nil
	}
	rep, err := pr.InspectPath(ctx, allowDiscoProbe)
	return rep, true, err
}

// TailscaleStatus is a build-tag-neutral snapshot of local tailscaled status.
type TailscaleStatus struct {
	BackendState   string
	TailscaleIPs   []netip.Addr
	MagicDNSSuffix string
	Self           *TailscalePeerStatus
	Peers          []TailscalePeerStatus
}

// TailscalePeerStatus describes one node in TailscaleStatus.
type TailscalePeerStatus struct {
	ID           string
	HostName     string
	DNSName      string
	TailscaleIPs []netip.Addr
	Online       bool
	Active       bool
	CurAddr      string
	Relay        string
	PeerRelay    string
	Expired      bool
	KeyExpiry    *time.Time
}

// TailscalePingResult is a build-tag-neutral snapshot of one Disco ping probe.
type TailscalePingResult struct {
	IP             string
	NodeIP         string
	NodeName       string
	Err            string
	Latency        time.Duration
	Endpoint       string
	PeerRelay      string
	DERPRegionID   int
	DERPRegionCode string
}

// TailscaleStatusSource abstracts the underlying LocalAPI or CLI status/ping transport.
type TailscaleStatusSource interface {
	Status(ctx context.Context) (*TailscaleStatus, error)
	PingDisco(ctx context.Context, peerIP netip.Addr) (*TailscalePingResult, error)
}

// TailscalePeerInfo holds a deterministically resolved, online tailnet peer.
type TailscalePeerInfo struct {
	HostName         string
	DNSName          string
	IP               netip.Addr
	TailscaleIPs     []netip.Addr
	Online           bool
	CurAddr          string
	Relay            string
	PeerRelay        string
	KeyExpiryWarning string
	// DialAddr optionally overrides net.JoinHostPort(IP.String(), port) in
	// unit/integration tests that redirect Tailscale peers to ephemeral loopback ports.
	DialAddr string
}

// TailscaleInspector resolves tailnet peers, local bind IPs, and direct-vs-DERP path truth.
type TailscaleInspector interface {
	LocalBindIPs(ctx context.Context) ([]netip.Addr, error)
	ResolvePeer(ctx context.Context, peerName, overrideNode string) (TailscalePeerInfo, error)
	InspectPeerPath(ctx context.Context, peerIP netip.Addr) (TailscalePathReport, error)
	InspectPeerPathStatusOnly(ctx context.Context, peerIP netip.Addr) (TailscalePathReport, error)
}

// InspectPeerPath queries ins for authoritative direct-vs-DERP path truth for peerIP.
func InspectPeerPath(ctx context.Context, ins TailscaleInspector, peerIP netip.Addr) (TailscalePathReport, error) {
	if ins == nil {
		return TailscalePathReport{
			Kind:             PathUnknown,
			PeerIP:           peerIP.Unmap().WithZone(""),
			InfeasibleReason: "Tailscale inspector unavailable",
			CheckedAt:        time.Now(),
		}, nil
	}
	return ins.InspectPeerPath(ctx, peerIP)
}

// TailscaleInspectorOptions configures timeouts and clock hooks for NewTailscaleInspectorWithOptions.
type TailscaleInspectorOptions struct {
	PreflightTimeout  time.Duration
	DiscoProbeTimeout time.Duration
	Now               func() time.Time
}

type localTailscaleInspector struct {
	src              TailscaleStatusSource
	preflightTimeout time.Duration
	discoTimeout     time.Duration
	nowFn            func() time.Time
}

// NewTailscaleInspector wraps src with deterministic peer resolution, bind-IP
// filtering, preflight readiness checks, and bounded <=1.5s Disco path classification.
func NewTailscaleInspector(src TailscaleStatusSource) TailscaleInspector {
	return NewTailscaleInspectorWithOptions(src, TailscaleInspectorOptions{})
}

// NewTailscaleInspectorWithOptions wraps src with custom bounded timeouts/clock.
// DiscoProbeTimeout is strictly capped at 1.5s.
func NewTailscaleInspectorWithOptions(src TailscaleStatusSource, opts TailscaleInspectorOptions) TailscaleInspector {
	preflight := opts.PreflightTimeout
	if preflight <= 0 {
		preflight = defaultTailscalePreflightTimeout
	}
	disco := opts.DiscoProbeTimeout
	if disco <= 0 || disco > defaultTailscaleDiscoProbeTimeout {
		disco = defaultTailscaleDiscoProbeTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &localTailscaleInspector{
		src:              src,
		preflightTimeout: preflight,
		discoTimeout:     disco,
		nowFn:            nowFn,
	}
}

func (i *localTailscaleInspector) preflightStatus(ctx context.Context) (*TailscaleStatus, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if i.src == nil {
		return nil, "", fmt.Errorf("%w: no Tailscale status source configured", ErrTailscaleUnavailable)
	}
	sctx, cancel := context.WithTimeout(ctx, i.preflightTimeout)
	defer cancel()

	st, err := i.src.Status(sctx)
	if err != nil {
		if errors.Is(err, ErrTailscaleUnavailable) || errors.Is(err, ErrTailscaleNotLoggedIn) || errors.Is(err, ErrTailscaleKeyExpired) {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("%w: query tailscaled status: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()))
	}
	if st == nil {
		return nil, "", fmt.Errorf("%w: tailscaled returned nil status", ErrTailscaleUnavailable)
	}

	state := strings.TrimSpace(st.BackendState)
	switch state {
	case "Running":
	case "NeedsLogin", "NeedsMachineAuth":
		return nil, "", fmt.Errorf("%w: Tailscale is not logged in (state: %s). Run 'tailscale up' and retry", ErrTailscaleNeedsLogin, state)
	default:
		if state == "" {
			state = "unknown"
		}
		return nil, "", fmt.Errorf("%w: local tailscaled is not running (state: %s)", ErrTailscaleUnavailable, state)
	}

	var expiryWarn string
	now := i.nowFn()
	if st.Self != nil {
		if st.Self.Expired || (st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() && !st.Self.KeyExpiry.After(now)) {
			return nil, "", fmt.Errorf("%w: local Tailscale node key has expired; run 'tailscale up' to re-authenticate", ErrTailscaleKeyExpired)
		}
		if st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() {
			rem := st.Self.KeyExpiry.Sub(now)
			if rem > 0 && rem <= tailscaleKeyExpiryWarnHorizon {
				expiryWarn = fmt.Sprintf("local Tailscale key expires in %s (%s)", rem.Round(time.Minute), st.Self.KeyExpiry.UTC().Format(time.RFC3339))
			}
		}
	}
	return st, expiryWarn, nil
}

func (i *localTailscaleInspector) LocalBindIPs(ctx context.Context) ([]netip.Addr, error) {
	st, _, err := i.preflightStatus(ctx)
	if err != nil {
		return nil, err
	}
	candidates := make([]netip.Addr, 0, len(st.TailscaleIPs)+2)
	candidates = append(candidates, st.TailscaleIPs...)
	if st.Self != nil {
		candidates = append(candidates, st.Self.TailscaleIPs...)
	}

	seen := make(map[netip.Addr]struct{}, len(candidates))
	var v4, v6 []netip.Addr
	for _, raw := range candidates {
		ip := raw.Unmap().WithZone("")
		if !IsTailscaleIP(ip) {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	out = append(out, v4...)
	out = append(out, v6...)
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: local tailscaled reported zero verified Tailscale interface IPs", ErrTailscaleUnavailable)
	}
	return out, nil
}

func (i *localTailscaleInspector) ResolvePeer(ctx context.Context, peerName, overrideNode string) (TailscalePeerInfo, error) {
	st, expiryWarn, err := i.preflightStatus(ctx)
	if err != nil {
		return TailscalePeerInfo{}, err
	}

	query := strings.TrimSpace(overrideNode)
	if query == "" {
		query = strings.TrimSpace(peerName)
	}
	if query == "" {
		return TailscalePeerInfo{}, fmt.Errorf("%w: empty Tailscale peer name", ErrInvalidTransport)
	}

	peers := sortedPeersCopy(st.Peers)
	matched, explicitIP, err := matchTailscalePeer(peers, query)
	if err != nil {
		return TailscalePeerInfo{}, err
	}

	label := peerDisplayName(matched, query)
	now := i.nowFn()
	if matched.Expired || (matched.KeyExpiry != nil && !matched.KeyExpiry.IsZero() && !matched.KeyExpiry.After(now)) {
		return TailscalePeerInfo{}, fmt.Errorf("%w: Tailscale key for peer %q expired; re-authenticate Tailscale on %s", ErrTailscaleKeyExpired, label, label)
	}
	if !matched.Online {
		return TailscalePeerInfo{}, fmt.Errorf("%w: Tailscale peer %q is offline", ErrTailscalePeerOffline, label)
	}

	var chosenIP netip.Addr
	if explicitIP.IsValid() {
		chosenIP = explicitIP
	} else {
		var ok bool
		chosenIP, ok = selectPreferredTailscaleIP(matched.TailscaleIPs)
		if !ok {
			return TailscalePeerInfo{}, fmt.Errorf("%w: Tailscale peer %q has no valid Tailscale IP in 100.64.0.0/10 or fd7a:115c:a1e0::/48", ErrTailscalePeerNotFound, label)
		}
	}

	validIPs := make([]netip.Addr, 0, len(matched.TailscaleIPs))
	for _, ip := range matched.TailscaleIPs {
		u := ip.Unmap().WithZone("")
		if IsTailscaleIP(u) {
			validIPs = append(validIPs, u)
		}
	}

	return TailscalePeerInfo{
		HostName:         strings.TrimSpace(matched.HostName),
		DNSName:          trimMagicDNSDot(matched.DNSName),
		IP:               chosenIP,
		TailscaleIPs:     validIPs,
		Online:           matched.Online,
		CurAddr:          strings.TrimSpace(matched.CurAddr),
		Relay:            strings.TrimSpace(matched.Relay),
		PeerRelay:        strings.TrimSpace(matched.PeerRelay),
		KeyExpiryWarning: expiryWarn,
	}, nil
}

func (i *localTailscaleInspector) InspectPeerPath(ctx context.Context, peerIP netip.Addr) (TailscalePathReport, error) {
	return i.inspectPeerPath(ctx, peerIP, true)
}

func (i *localTailscaleInspector) InspectPeerPathStatusOnly(ctx context.Context, peerIP netip.Addr) (TailscalePathReport, error) {
	return i.inspectPeerPath(ctx, peerIP, false)
}

func (i *localTailscaleInspector) inspectPeerPath(ctx context.Context, peerIP netip.Addr, allowDiscoProbe bool) (TailscalePathReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := i.nowFn()
	normIP := peerIP.Unmap().WithZone("")
	base := TailscalePathReport{
		Kind:      PathUnknown,
		PeerIP:    normIP,
		CheckedAt: now,
	}
	if !normIP.IsValid() || i.src == nil {
		base.InfeasibleReason = "Tailscale LocalAPI unavailable for target"
		return base, nil
	}

	sctx, scancel := context.WithTimeout(ctx, i.preflightTimeout)
	st, err := i.src.Status(sctx)
	scancel()
	if err != nil || st == nil || strings.TrimSpace(st.BackendState) != "Running" {
		if err != nil {
			base.InfeasibleReason = "Tailscale LocalAPI status unavailable: " + RedactTailscaleSecrets(err.Error())
		} else {
			base.InfeasibleReason = "Tailscale LocalAPI not in Running state"
		}
		return base, nil
	}

	if st.Self != nil {
		base.SelfDNSName = trimMagicDNSDot(st.Self.DNSName)
		base.SelfHostName = strings.TrimSpace(st.Self.HostName)
		if st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() {
			rem := st.Self.KeyExpiry.Sub(now)
			if rem > 0 && rem <= tailscaleKeyExpiryWarnHorizon {
				base.KeyExpiryWarning = fmt.Sprintf("local Tailscale key expires in %s (%s)", rem.Round(time.Minute), st.Self.KeyExpiry.UTC().Format(time.RFC3339))
			}
		}
	}

	peer, found := findPeerByIP(st.Peers, normIP)
	if !found {
		base.InfeasibleReason = fmt.Sprintf("target IP %s not present in Tailscale netmap", normIP)
		return base, nil
	}

	base.PeerDNSName = trimMagicDNSDot(peer.DNSName)
	base.PeerHostName = strings.TrimSpace(peer.HostName)

	curAddr := strings.TrimSpace(peer.CurAddr)
	statusRelay := strings.TrimSpace(peer.Relay)
	statusPeerRelay := strings.TrimSpace(peer.PeerRelay)

	// Fast-path: LocalAPI Status already proves an active direct UDP endpoint with no PeerRelay.
	if curAddr != "" && statusPeerRelay == "" && isValidDirectEndpointAddr(curAddr) {
		base.Kind = PathDirect
		base.Endpoint = curAddr
		return base, nil
	}

	// Bounded <=1.5s Disco probe on initial connect / reconnect when CurAddr is empty.
	var pr *TailscalePingResult
	var pingErr error
	if allowDiscoProbe && curAddr == "" {
		pctx, pcancel := context.WithTimeout(ctx, i.discoTimeout)
		pr, pingErr = i.src.PingDisco(pctx, normIP)
		pcancel()
	}

	if pr != nil {
		if pr.Latency > 0 {
			base.Latency = pr.Latency
		}
		pingEndpoint := strings.TrimSpace(pr.Endpoint)
		pingPeerRelay := strings.TrimSpace(pr.PeerRelay)
		if pr.Err == "" && pingEndpoint != "" && pingPeerRelay == "" && isValidDirectEndpointAddr(pingEndpoint) {
			base.Kind = PathDirect
			base.Endpoint = pingEndpoint
			return base, nil
		}
		if pingPeerRelay != "" {
			base.Kind = PathDERP
			base.PeerRelay = pingPeerRelay
			base.DERPRegionID = pr.DERPRegionID
			base.DERPRegionCode = firstNonEmpty(strings.TrimSpace(pr.DERPRegionCode), statusRelay)
			base.InfeasibleReason = fmt.Sprintf("relayed via Tailscale PeerRelay (%s); direct UDP hole-punching did not converge", pingPeerRelay)
			return base, nil
		}
		if pr.DERPRegionID != 0 || strings.TrimSpace(pr.DERPRegionCode) != "" {
			base.Kind = PathDERP
			base.DERPRegionID = pr.DERPRegionID
			base.DERPRegionCode = firstNonEmpty(strings.TrimSpace(pr.DERPRegionCode), statusRelay)
			base.InfeasibleReason = buildDERPInfeasibleReason(pr, pingErr)
			return base, nil
		}
	}

	if statusPeerRelay != "" {
		base.Kind = PathDERP
		base.PeerRelay = statusPeerRelay
		base.DERPRegionCode = statusRelay
		base.InfeasibleReason = fmt.Sprintf("relayed via Tailscale PeerRelay (%s); direct UDP path inactive", statusPeerRelay)
		return base, nil
	}

	if curAddr == "" && statusRelay != "" {
		base.Kind = PathDERP
		base.DERPRegionCode = statusRelay
		base.InfeasibleReason = buildDERPInfeasibleReason(pr, pingErr)
		return base, nil
	}

	base.Kind = PathUnknown
	switch {
	case pr != nil && strings.TrimSpace(pr.Err) != "":
		base.InfeasibleReason = "Tailscale Disco probe inconclusive: " + RedactTailscaleSecrets(strings.TrimSpace(pr.Err))
	case pingErr != nil:
		base.InfeasibleReason = "Tailscale Disco probe inconclusive: " + RedactTailscaleSecrets(pingErr.Error())
	default:
		base.InfeasibleReason = "Tailscale LocalAPI reported neither a direct UDP endpoint nor an active DERP relay"
	}
	return base, nil
}

func buildDERPInfeasibleReason(pr *TailscalePingResult, pingErr error) string {
	if pr != nil && strings.TrimSpace(pr.Err) != "" {
		return fmt.Sprintf("direct UDP hole-punching did not converge (%s)", RedactTailscaleSecrets(strings.TrimSpace(pr.Err)))
	}
	if pingErr != nil {
		return "direct UDP hole-punching did not converge within Disco probe window (UDP blocked or symmetric NAT)"
	}
	return "direct UDP hole-punching did not converge (UDP blocked or symmetric NAT)"
}

func isValidDirectEndpointAddr(addr string) bool {
	if ap, err := netip.ParseAddrPort(strings.TrimSpace(addr)); err == nil {
		ip := ap.Addr().Unmap()
		return ip.IsValid() && !ip.IsUnspecified() && ap.Port() > 0
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsValid() || ip.IsUnspecified() {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port > 0 && port <= 65535
}

func sortedPeersCopy(in []TailscalePeerStatus) []TailscalePeerStatus {
	out := make([]TailscalePeerStatus, len(in))
	copy(out, in)
	sort.Slice(out, func(i, j int) bool {
		di := strings.ToLower(trimMagicDNSDot(out[i].DNSName))
		dj := strings.ToLower(trimMagicDNSDot(out[j].DNSName))
		if di != dj {
			return di < dj
		}
		hi := strings.ToLower(strings.TrimSpace(out[i].HostName))
		hj := strings.ToLower(strings.TrimSpace(out[j].HostName))
		if hi != hj {
			return hi < hj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func matchTailscalePeer(peers []TailscalePeerStatus, query string) (TailscalePeerStatus, netip.Addr, error) {
	q := strings.TrimSpace(query)
	if ip, err := netip.ParseAddr(q); err == nil {
		norm := ip.Unmap().WithZone("")
		if !IsTailscaleIP(norm) {
			return TailscalePeerStatus{}, netip.Addr{}, fmt.Errorf("%w: IP %s is not a Tailscale address", ErrInvalidTransport, norm)
		}
		if peer, ok := findPeerByIP(peers, norm); ok {
			return peer, norm, nil
		}
		return TailscalePeerStatus{}, netip.Addr{}, fmt.Errorf("%w: no Tailscale peer owns IP %s", ErrTailscalePeerNotFound, norm)
	}

	trimmedQuery := trimMagicDNSDot(q)
	// Full MagicDNS FQDN match when query contains a dot.
	if strings.Contains(trimmedQuery, ".") {
		var fqdnMatches []TailscalePeerStatus
		for _, p := range peers {
			dns := trimMagicDNSDot(p.DNSName)
			if dns != "" && strings.EqualFold(dns, trimmedQuery) {
				fqdnMatches = append(fqdnMatches, p)
			}
		}
		if len(fqdnMatches) == 1 {
			return fqdnMatches[0], netip.Addr{}, nil
		}
		if len(fqdnMatches) > 1 {
			return TailscalePeerStatus{}, netip.Addr{}, fmt.Errorf("%w: multiple Tailscale nodes share DNSName %q", ErrTailscaleAmbiguousPeer, trimmedQuery)
		}
		return TailscalePeerStatus{}, netip.Addr{}, fmt.Errorf("%w: Tailscale peer %q not found in tailnet status", ErrTailscalePeerNotFound, q)
	}

	// Precedence 1 (after caller's override selection): unique MagicDNS first label.
	var dnsMatches []TailscalePeerStatus
	for _, p := range peers {
		label := magicDNSFirstLabel(p.DNSName)
		if label != "" && strings.EqualFold(label, trimmedQuery) {
			dnsMatches = append(dnsMatches, p)
		}
	}
	if len(dnsMatches) == 1 {
		return dnsMatches[0], netip.Addr{}, nil
	}
	if len(dnsMatches) > 1 {
		return TailscalePeerStatus{}, netip.Addr{}, ambiguousPeerError(q, dnsMatches)
	}

	// Precedence 2: exact case-insensitive HostName match ONLY if unique across all peers.
	var hostMatches []TailscalePeerStatus
	for _, p := range peers {
		if strings.EqualFold(strings.TrimSpace(p.HostName), trimmedQuery) {
			hostMatches = append(hostMatches, p)
		}
	}
	if len(hostMatches) == 1 {
		return hostMatches[0], netip.Addr{}, nil
	}
	if len(hostMatches) > 1 {
		return TailscalePeerStatus{}, netip.Addr{}, ambiguousPeerError(q, hostMatches)
	}

	return TailscalePeerStatus{}, netip.Addr{}, fmt.Errorf("%w: Tailscale peer %q not found in local tailnet status", ErrTailscalePeerNotFound, q)
}

func ambiguousPeerError(query string, candidates []TailscalePeerStatus) error {
	names := make([]string, 0, len(candidates))
	for _, c := range candidates {
		dns := trimMagicDNSDot(c.DNSName)
		if dns != "" {
			names = append(names, dns)
			continue
		}
		if ip, ok := selectPreferredTailscaleIP(c.TailscaleIPs); ok {
			names = append(names, fmt.Sprintf("%s(%s)", strings.TrimSpace(c.HostName), ip))
			continue
		}
		names = append(names, strings.TrimSpace(c.HostName))
	}
	sort.Strings(names)
	return fmt.Errorf("%w: Tailscale hostname %q is ambiguous across nodes [%s]; configure explicit tailscale_node", ErrTailscaleAmbiguousPeer, query, strings.Join(names, ", "))
}

func findPeerByIP(peers []TailscalePeerStatus, target netip.Addr) (TailscalePeerStatus, bool) {
	norm := target.Unmap().WithZone("")
	for _, p := range peers {
		for _, ip := range p.TailscaleIPs {
			if ip.Unmap().WithZone("") == norm {
				return p, true
			}
		}
	}
	return TailscalePeerStatus{}, false
}

func selectPreferredTailscaleIP(ips []netip.Addr) (netip.Addr, bool) {
	for _, raw := range ips {
		ip := raw.Unmap().WithZone("")
		if ip.Is4() && tailscaleIPv4Prefix.Contains(ip) {
			return ip, true
		}
	}
	for _, raw := range ips {
		ip := raw.Unmap().WithZone("")
		if ip.Is6() && tailscaleIPv6Prefix.Contains(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func trimMagicDNSDot(dns string) string {
	return strings.TrimSuffix(strings.TrimSpace(dns), ".")
}

func magicDNSFirstLabel(dns string) string {
	trimmed := trimMagicDNSDot(dns)
	if trimmed == "" {
		return ""
	}
	label, _, _ := strings.Cut(trimmed, ".")
	return strings.TrimSpace(label)
}

func peerDisplayName(p TailscalePeerStatus, fallback string) string {
	if dns := trimMagicDNSDot(p.DNSName); dns != "" {
		return dns
	}
	if h := strings.TrimSpace(p.HostName); h != "" {
		return h
	}
	return fallback
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

var (
	systemTailscaleInspectorMu       sync.RWMutex
	systemTailscaleInspectorOverride TailscaleInspector
)

// SetSystemTailscaleInspector overrides the process-wide system TailscaleInspector
// (for deterministic unit/integration tests without a live tailscaled daemon) and
// returns a restore callback.
func SetSystemTailscaleInspector(ins TailscaleInspector) func() {
	systemTailscaleInspectorMu.Lock()
	prev := systemTailscaleInspectorOverride
	systemTailscaleInspectorOverride = ins
	systemTailscaleInspectorMu.Unlock()
	return func() {
		systemTailscaleInspectorMu.Lock()
		systemTailscaleInspectorOverride = prev
		systemTailscaleInspectorMu.Unlock()
	}
}

// SystemTailscaleInspector returns the active system-mode TailscaleInspector.
func SystemTailscaleInspector() TailscaleInspector {
	ins, _ := activeSystemTailscaleInspector()
	return ins
}

func activeSystemTailscaleInspector() (TailscaleInspector, bool) {
	systemTailscaleInspectorMu.RLock()
	override := systemTailscaleInspectorOverride
	systemTailscaleInspectorMu.RUnlock()
	if override != nil {
		return override, true
	}
	return newDefaultSystemTailscaleInspector(), false
}

// tailscaleFrameConn wraps a length-prefixed stream FrameConn with live
// Tailscale direct-vs-DERP PathReporter state.
type tailscaleFrameConn struct {
	*SOCKS5FrameConn
	inspector  TailscaleInspector
	peerIP     netip.Addr
	targetAddr string

	pathMu sync.RWMutex
	report TailscalePathReport
}

func newTailscaleFrameConn(
	conn net.Conn,
	kind string,
	keepAlive time.Duration,
	inspector TailscaleInspector,
	peerIP netip.Addr,
	targetAddr string,
	initial TailscalePathReport,
) *tailscaleFrameConn {
	inner := WrapNamedStreamFrameConn(conn, kind)
	if keepAlive > 0 {
		setTailscaleConnKeepAlive(conn, keepAlive)
	}
	if initial.Kind == "" {
		initial.Kind = PathUnknown
	}
	if initial.TargetAddr == "" {
		initial.TargetAddr = targetAddr
	}
	if !initial.PeerIP.IsValid() && peerIP.IsValid() {
		initial.PeerIP = peerIP.Unmap().WithZone("")
	}
	return &tailscaleFrameConn{
		SOCKS5FrameConn: inner,
		inspector:       inspector,
		peerIP:          peerIP.Unmap().WithZone(""),
		targetAddr:      targetAddr,
		report:          initial,
	}
}

func setTailscaleConnKeepAlive(conn net.Conn, period time.Duration) {
	if ka, ok := conn.(interface {
		SetKeepAlive(bool) error
		SetKeepAlivePeriod(time.Duration) error
	}); ok {
		_ = ka.SetKeepAlive(true)
		_ = ka.SetKeepAlivePeriod(period)
	}
}

func (c *tailscaleFrameConn) PathReport() TailscalePathReport {
	c.pathMu.RLock()
	defer c.pathMu.RUnlock()
	return c.report
}

func (c *tailscaleFrameConn) InspectPath(ctx context.Context, allowDiscoProbe bool) (TailscalePathReport, error) {
	if c.inspector == nil || !c.peerIP.IsValid() {
		return c.PathReport(), nil
	}
	var (
		rep TailscalePathReport
		err error
	)
	if allowDiscoProbe {
		rep, err = c.inspector.InspectPeerPath(ctx, c.peerIP)
	} else {
		rep, err = c.inspector.InspectPeerPathStatusOnly(ctx, c.peerIP)
	}
	if rep.TargetAddr == "" {
		rep.TargetAddr = c.targetAddr
	}
	if !rep.PeerIP.IsValid() {
		rep.PeerIP = c.peerIP
	}
	c.pathMu.Lock()
	if rep.KeyExpiryWarning == "" && c.report.KeyExpiryWarning != "" {
		rep.KeyExpiryWarning = c.report.KeyExpiryWarning
	}
	c.report = rep
	c.pathMu.Unlock()
	return rep, err
}

// JSON / CLI parsers shared with -tags notsnet and unit tests.

type tailscaleCLIStatusJSON struct {
	BackendState   string                            `json:"BackendState"`
	TailscaleIPs   []string                          `json:"TailscaleIPs"`
	MagicDNSSuffix string                            `json:"MagicDNSSuffix"`
	Self           *tailscaleCLIPeerStatusJSON       `json:"Self"`
	Peer           map[string]*tailscaleCLIPeerStatusJSON `json:"Peer"`
}

type tailscaleCLIPeerStatusJSON struct {
	ID           string     `json:"ID"`
	HostName     string     `json:"HostName"`
	DNSName      string     `json:"DNSName"`
	TailscaleIPs []string   `json:"TailscaleIPs"`
	Online       bool       `json:"Online"`
	Active       bool       `json:"Active"`
	CurAddr      string     `json:"CurAddr"`
	Relay        string     `json:"Relay"`
	PeerRelay    string     `json:"PeerRelay"`
	Expired      bool       `json:"Expired"`
	KeyExpiry    *time.Time `json:"KeyExpiry"`
}

func parseTailscaleStatusJSON(raw []byte) (*TailscaleStatus, error) {
	var parsed tailscaleCLIStatusJSON
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse tailscale status JSON: %w", err)
	}
	out := &TailscaleStatus{
		BackendState:   parsed.BackendState,
		TailscaleIPs:   parseAddrStrings(parsed.TailscaleIPs),
		MagicDNSSuffix: parsed.MagicDNSSuffix,
	}
	if parsed.Self != nil {
		self := convertCLIPeerStatus(*parsed.Self)
		out.Self = &self
	}
	if len(parsed.Peer) > 0 {
		out.Peers = make([]TailscalePeerStatus, 0, len(parsed.Peer))
		for k, p := range parsed.Peer {
			if p == nil {
				continue
			}
			cp := convertCLIPeerStatus(*p)
			if cp.ID == "" {
				cp.ID = k
			}
			out.Peers = append(out.Peers, cp)
		}
		out.Peers = sortedPeersCopy(out.Peers)
	}
	return out, nil
}

func convertCLIPeerStatus(in tailscaleCLIPeerStatusJSON) TailscalePeerStatus {
	var expiry *time.Time
	if in.KeyExpiry != nil {
		t := *in.KeyExpiry
		expiry = &t
	}
	return TailscalePeerStatus{
		ID:           in.ID,
		HostName:     in.HostName,
		DNSName:      in.DNSName,
		TailscaleIPs: parseAddrStrings(in.TailscaleIPs),
		Online:       in.Online,
		Active:       in.Active,
		CurAddr:      in.CurAddr,
		Relay:        in.Relay,
		PeerRelay:    in.PeerRelay,
		Expired:      in.Expired,
		KeyExpiry:    expiry,
	}
}

func parseAddrStrings(list []string) []netip.Addr {
	if len(list) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, ip.Unmap().WithZone(""))
		}
	}
	return out
}

func parseTailscalePingOutput(raw string) (*TailscalePingResult, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "timed out") {
			return &TailscalePingResult{Err: RedactTailscaleSecrets(line)}, nil
		}
		if !strings.HasPrefix(lower, "pong from ") {
			continue
		}
		viaIdx := strings.Index(line, " via ")
		if viaIdx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[viaIdx+len(" via "):])
		via := rest
		var latency time.Duration
		if inIdx := strings.LastIndex(rest, " in "); inIdx >= 0 {
			via = strings.TrimSpace(rest[:inIdx])
			durStr := strings.TrimSpace(rest[inIdx+len(" in "):])
			if d, err := time.ParseDuration(durStr); err == nil {
				latency = d
			}
		}
		res := &TailscalePingResult{Latency: latency}
		switch {
		case strings.HasPrefix(via, "DERP(") && strings.HasSuffix(via, ")"):
			res.DERPRegionCode = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(via, "DERP("), ")"))
			return res, nil
		case strings.HasPrefix(strings.ToLower(via), "peer-relay"):
			inner := via
			if open := strings.IndexByte(via, '('); open >= 0 && strings.HasSuffix(via, ")") {
				inner = strings.TrimSpace(via[open+1 : len(via)-1])
			}
			if inner == "" {
				inner = via
			}
			res.PeerRelay = inner
			return res, nil
		case isValidDirectEndpointAddr(via):
			res.Endpoint = via
			return res, nil
		}
	}
	trimmed := RedactTailscaleSecrets(strings.TrimSpace(raw))
	if trimmed == "" {
		return nil, errors.New("empty tailscale ping output")
	}
	return &TailscalePingResult{Err: trimmed}, nil
}
