package chat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
)

func routeToTransportSpec(name string, r profile.TransportRouteConfig) p2p.TransportSpec {
	driver := strings.ToLower(strings.TrimSpace(r.Driver))
	if driver == "" {
		driver = strings.ToLower(strings.TrimSpace(name))
	}
	var extra map[string]string
	if len(r.Extra) > 0 {
		extra = make(map[string]string, len(r.Extra))
		for k, v := range r.Extra {
			extra[k] = v
		}
	}
	return p2p.TransportSpec{
		Driver:     driver,
		Tier:       r.Tier,
		Addr:       r.Addr,
		URL:        r.URL,
		Hop1:       r.Hop1,
		Hop2:       r.Hop2,
		Relays:     append([]string(nil), r.Relays...),
		SlotIn:     r.SlotIn,
		SlotOut:    r.SlotOut,
		Proxy:      r.Proxy,
		Mode:       r.Mode,
		Hostname:   r.Hostname,
		StateDir:   r.StateDir,
		AuthKeyEnv: r.AuthKeyEnv,
		ControlURL: r.ControlURL,
		Extra:      extra,
	}
}

func applyPeerTailscaleOverrides(peer profile.LocalP2PPeer, spec *p2p.TransportSpec) {
	if spec == nil || spec.NormalizedDriver() != "tailscale" {
		return
	}
	if node := strings.TrimSpace(peer.TailscaleNode); node != "" {
		if spec.Extra == nil {
			spec.Extra = map[string]string{}
		}
		if strings.TrimSpace(spec.Extra["tailscale_node"]) == "" {
			spec.Extra["tailscale_node"] = node
		}
	}
	if peer.RequireDirect != nil && *peer.RequireDirect {
		if spec.Extra == nil {
			spec.Extra = map[string]string{}
		}
		if strings.TrimSpace(spec.Extra["require_direct"]) == "" {
			spec.Extra["require_direct"] = "true"
		}
	}
}

func isExplicitLoopbackOnlyUDPPeer(peer profile.LocalP2PPeer) (p2p.TransportSpec, bool) {
	if peer.IsTier2() {
		return p2p.TransportSpec{}, false
	}
	udpAddr := strings.TrimSpace(peer.UDP)
	if udpAddr == "" {
		return p2p.TransportSpec{}, false
	}
	if strings.TrimSpace(peer.Relay) != "" ||
		strings.TrimSpace(peer.Hop1) != "" ||
		strings.TrimSpace(peer.Hop2) != "" ||
		len(peer.Transports) > 0 ||
		strings.TrimSpace(peer.TailscaleNode) != "" ||
		strings.TrimSpace(peer.TailscaleMode) != "" {
		return p2p.TransportSpec{}, false
	}
	def := strings.ToLower(strings.TrimSpace(peer.DefaultTransport))
	if def != "" && def != "udp" {
		return p2p.TransportSpec{}, false
	}
	host, port, err := net.SplitHostPort(udpAddr)
	if err != nil || strings.TrimSpace(port) == "" {
		return p2p.TransportSpec{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || !ip.Unmap().WithZone("").IsLoopback() {
		return p2p.TransportSpec{}, false
	}
	tier := peer.Tier
	if tier <= 0 {
		tier = 1
	}
	return p2p.TransportSpec{
		Driver: "udp",
		Tier:   tier,
		Addr:   udpAddr,
	}, true
}

func resolvePeerTransports(peer profile.LocalP2PPeer, requested string) (activeName string, activeSpec *p2p.TransportSpec, all map[string]p2p.TransportSpec, err error) {
	all = make(map[string]p2p.TransportSpec)
	for _, name := range peer.ListTransports() {
		if canon, route, ok := peer.ResolveTransport(name); ok {
			spec := routeToTransportSpec(canon, route)
			applyPeerTailscaleOverrides(peer, &spec)
			all[canon] = spec
		}
	}

	defRes, hasDef := peer.ResolveDefaultTransport()
	if hasDef {
		defSpec := routeToTransportSpec(defRes.Name, defRes.Route)
		applyPeerTailscaleOverrides(peer, &defSpec)
		if _, exists := all[defRes.Name]; !exists || defRes.IgnoredLegacyTransport {
			all[defRes.Name] = defSpec
		}
	}

	target := strings.ToLower(strings.TrimSpace(requested))
	if target == "" {
		if loopUDP, ok := isExplicitLoopbackOnlyUDPPeer(peer); ok {
			all["udp"] = loopUDP
			cp := loopUDP
			return "udp", &cp, all, nil
		}
		if !hasDef {
			if peer.IsTier2() {
				return "", nil, all, errors.New("fail-closed: Tier 2 peer has no Tor transport configured (set onion and tor_socks5)")
			}
			return "", nil, all, errors.New("fail-closed: could not synthesize default Tailscale transport for peer")
		}
		defSpec := routeToTransportSpec(defRes.Name, defRes.Route)
		applyPeerTailscaleOverrides(peer, &defSpec)
		all[defRes.Name] = defSpec
		cp := defSpec
		return defRes.Name, &cp, all, nil
	}

	// Explicit --transport <name> request: honor the exact named route configured on peer.
	if canon, route, ok := peer.ResolveTransport(target); ok {
		spec := routeToTransportSpec(canon, route)
		applyPeerTailscaleOverrides(peer, &spec)
		all[canon] = spec
		cp := spec
		return canon, &cp, all, nil
	}
	spec, ok := all[target]
	if !ok {
		names := sortedTransportNames(all)
		return "", nil, all, fmt.Errorf("transport %q is not configured for peer (available: %s)", target, strings.Join(names, ", "))
	}
	cp := spec
	return target, &cp, all, nil
}

func sortedTransportNames(m map[string]p2p.TransportSpec) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func p2pTransportName(cfg p2pConfig) string {
	if cfg.transportName != "" {
		return cfg.transportName
	}
	if cfg.transportSpec != nil {
		return cfg.transportSpec.NormalizedDriver()
	}
	spec, _, err := legacyTransportSpecFromConfig(cfg)
	if err != nil {
		return "unknown"
	}
	return spec.NormalizedDriver()
}

func transportSpecSummary(spec p2p.TransportSpec) string {
	switch spec.NormalizedDriver() {
	case "nostr":
		return fmt.Sprintf("nostr (%d relay(s))", len(spec.Relays))
	case "tailscale":
		mode := p2p.ResolveTailscaleMode(spec)
		return fmt.Sprintf("tailscale/%s (%s)", mode, spec.Addr)
	case "relay":
		return "relay (" + spec.URL + ")"
	case "relay2":
		return "relay2 (" + spec.Hop1 + " -> " + spec.Hop2 + ")"
	case "udp":
		return "udp (" + spec.Addr + ")"
	case "tor":
		return "tor (" + spec.Addr + ")"
	default:
		return spec.NormalizedDriver()
	}
}

func legacyTransportSpecFromConfig(cfg p2pConfig) (p2p.TransportSpec, bool, error) {
	hasUDP := cfg.udpAddr != ""
	hasRelay1 := cfg.relayURL != ""
	hasRelay2 := cfg.hop1URL != "" || cfg.hop2URL != ""
	hasTor := cfg.torSOCKS5 != "" || cfg.onionAddr != ""
	if hasRelay2 && (cfg.hop1URL == "" || cfg.hop2URL == "") {
		return p2p.TransportSpec{}, false, errors.New("--p2p-hop1 and --p2p-hop2 must both be set for 2-hop relay")
	}
	if hasTor && (cfg.torSOCKS5 == "" || cfg.onionAddr == "") {
		return p2p.TransportSpec{}, false, errors.New("--p2p-tor-socks5 and --p2p-onion must both be set for Tier 2 Tor mode")
	}
	bearers := 0
	for _, set := range []bool{hasUDP, hasRelay1, hasRelay2, hasTor} {
		if set {
			bearers++
		}
	}
	if bearers == 0 {
		return p2p.TransportSpec{}, false, errors.New("specify --p2p-udp, --p2p-relay, --p2p-hop1/--p2p-hop2, or --p2p-tor-socks5/--p2p-onion")
	}
	if bearers > 1 {
		return p2p.TransportSpec{}, false, errors.New("specify only one P2P bearer")
	}
	switch {
	case hasUDP:
		return p2p.TransportSpec{Driver: "udp", Tier: cfg.tier, Addr: cfg.udpAddr}, true, nil
	case hasRelay2:
		return p2p.TransportSpec{Driver: "relay2", Tier: cfg.tier, Hop1: cfg.hop1URL, Hop2: cfg.hop2URL, SlotIn: cfg.slotIn, SlotOut: cfg.slotOut}, true, nil
	case hasRelay1:
		return p2p.TransportSpec{Driver: "relay", Tier: cfg.tier, URL: cfg.relayURL, SlotIn: cfg.slotIn, SlotOut: cfg.slotOut}, true, nil
	case hasTor:
		return p2p.TransportSpec{Driver: "tor", Tier: 2, Proxy: cfg.torSOCKS5, Addr: cfg.onionAddr}, true, nil
	default:
		return p2p.TransportSpec{}, false, errors.New("no P2P bearer configured")
	}
}

func resolveP2PConfigSpec(cfg p2pConfig) (p2p.TransportSpec, p2pwire.TransportMode, error) {
	if cfg.transportSpec != nil {
		spec := *cfg.transportSpec
		if spec.Tier == 0 && cfg.tier != 0 {
			spec.Tier = cfg.tier
		}
		if cfg.tier == 2 && spec.NormalizedDriver() != "tor" {
			return p2p.TransportSpec{}, 0, errors.New("--p2p-tier 2 forbids direct transports (use a tor transport)")
		}
		_, tier, err := p2p.DefaultRegistry().Validate(spec, false)
		if err != nil {
			return p2p.TransportSpec{}, 0, err
		}
		return spec, tier, nil
	}
	spec, _, err := legacyTransportSpecFromConfig(cfg)
	if err != nil {
		return p2p.TransportSpec{}, 0, err
	}
	if cfg.tier == 2 && spec.NormalizedDriver() != "tor" {
		if spec.NormalizedDriver() == "udp" {
			return p2p.TransportSpec{}, 0, errors.New("--p2p-tier 2 forbids --p2p-udp (direct UDP exposes peer IP; use --p2p-tor-socks5 and --p2p-onion)")
		}
		return p2p.TransportSpec{}, 0, errors.New("--p2p-tier 2 forbids direct relays (use --p2p-tor-socks5 and --p2p-onion)")
	}
	if spec.NormalizedDriver() == "tor" {
		if err := p2p.ValidateOnionTarget(spec.Addr); err != nil {
			return p2p.TransportSpec{}, 0, fmt.Errorf("invalid --p2p-onion: %w", err)
		}
		return spec, p2pwire.ModeP2PPrivacyTier2, nil
	}
	return spec, p2pwire.ModeP2PPrivacyTier1, nil
}

func dialP2PBearer(
	ctx context.Context,
	cfg p2pConfig,
	localID *p2pcrypto.PeerIdentity,
	peerPub p2pcrypto.PeerPublic,
) (p2p.FrameConn, error) {
	spec, _, err := resolveP2PConfigSpec(cfg)
	if err != nil {
		return nil, err
	}
	fc, _, err := p2p.DialTransport(ctx, spec, p2p.DialContext{
		LocalID:   localID,
		RemotePub: peerPub,
	})
	return fc, err
}

// switchP2PTransport performs an explicit human OperatorSwitch to targetName,
// establishing a fresh PQ Noise_IK session over the new bearer. The connector
// owns publication and old-bearer cleanup; errors fail closed
// without any silent fallback to Honcho or plaintext.
func switchP2PTransport(
	ctx context.Context,
	activeTier p2pwire.TransportMode,
	cfg *p2pConfig,
	targetName string,
	localID *p2pcrypto.PeerIdentity,
	peerPub p2pcrypto.PeerPublic,
	store *p2pwire.LocalStore,
) (*p2p.Endpoint, p2pwire.TransportMode, error) {
	name := strings.ToLower(strings.TrimSpace(targetName))
	if name == "" {
		return nil, 0, errors.New("specify a transport name")
	}
	spec, ok := cfg.transports[name]
	if !ok {
		if len(cfg.transports) == 0 {
			return nil, 0, fmt.Errorf("transport %q is not configured (no alternate transports defined for this peer)", name)
		}
		return nil, 0, fmt.Errorf("transport %q is not configured (available: %s)", name, strings.Join(sortedTransportNames(cfg.transports), ", "))
	}
	if (cfg.tier == 2 || activeTier == p2pwire.ModeP2PPrivacyTier2) && spec.NormalizedDriver() != "tor" {
		return nil, 0, errors.New("fail-closed: Tier 2 session forbids switching to a non-anonymous transport")
	}

	hsCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	newBearer, newTier, err := p2p.DialTransport(hsCtx, spec, p2p.DialContext{
		LocalID:   localID,
		RemotePub: peerPub,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("dial %s: %w", name, err)
	}
	newEP, err := p2p.DialSession(hsCtx, newBearer, localID, peerPub, newTier, store)
	if err != nil {
		_ = newBearer.Close()
		return nil, 0, fmt.Errorf("handshake %s: %w", name, err)
	}
	newEP.Policy.OperatorSwitch(newTier)

	if newTier == p2pwire.ModeP2PPrivacyTier2 {
		cfg.tier = 2
	}
	cp := spec
	cfg.transportName = name
	cfg.transportSpec = &cp
	return newEP, newTier, nil
}
