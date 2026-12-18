package profile

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// DefaultTailscalePort is the fixed TCP port for Tailscale P2P sessions.
	DefaultTailscalePort = 8653

	// TailscaleModeSystem routes P2P traffic over the OS-managed Tailscale daemon.
	TailscaleModeSystem = "system"

	// TailscaleModeTSNet routes P2P traffic over an embedded userspace tsnet node.
	TailscaleModeTSNet = "tsnet"
)

// DefaultTransportResolution holds the default transport selected for a peer
// together with whether legacy relay/UDP/tsnet settings were ignored.
type DefaultTransportResolution struct {
	Name                   string
	Route                  TransportRouteConfig
	IgnoredLegacyTransport bool
	IgnoredLegacyReasons   []string
}

// Warning returns a user-facing notice when deprecated transport configuration
// was ignored in favour of default Tailscale P2P.
func (r DefaultTransportResolution) Warning() string {
	if !r.IgnoredLegacyTransport {
		return ""
	}
	detail := strings.Join(r.IgnoredLegacyReasons, ", ")
	if detail == "" {
		detail = "legacy transport"
	}
	return fmt.Sprintf(
		"notice: legacy transport config (%s) in geminus.json was not used; connected via default Tailscale P2P (run 'geminus p2p migrate-config --dry-run' to clean up, or pass '--transport <name>' to opt into a legacy transport explicitly).",
		detail,
	)
}

// TransportRouteConfig defines one named Layer 1 transport route for a peer in
// geminus.json. It stays inside internal/profile (foundation layer) with zero
// dependency on internal/p2p.
type TransportRouteConfig struct {
	Driver     string            `json:"driver,omitempty"`
	Tier       int               `json:"tier,omitempty"`
	Addr       string            `json:"addr,omitempty"`
	URL        string            `json:"url,omitempty"`
	Hop1       string            `json:"hop1,omitempty"`
	Hop2       string            `json:"hop2,omitempty"`
	Relays     []string          `json:"relays,omitempty"`
	SlotIn     string            `json:"slot_in,omitempty"`
	SlotOut    string            `json:"slot_out,omitempty"`
	Proxy      string            `json:"proxy,omitempty"`
	Mode       string            `json:"mode,omitempty"`
	Hostname   string            `json:"hostname,omitempty"`
	StateDir   string            `json:"state_dir,omitempty"`
	AuthKeyEnv string            `json:"auth_key_env,omitempty"`
	ControlURL string            `json:"control_url,omitempty"`
	Extra      map[string]string `json:"extra,omitempty"`
}

// LegacyTransportRoute synthesizes a TransportRouteConfig from legacy flat
// LocalP2PPeer fields so existing geminus.json and p2p/routes/*.json files work
// without migration.
func (p LocalP2PPeer) LegacyTransportRoute() (string, TransportRouteConfig, bool) {
	switch {
	case strings.TrimSpace(p.UDP) != "":
		return "udp", TransportRouteConfig{
			Driver: "udp",
			Tier:   p.Tier,
			Addr:   strings.TrimSpace(p.UDP),
		}, true
	case strings.TrimSpace(p.Hop1) != "" || strings.TrimSpace(p.Hop2) != "":
		return "relay2", TransportRouteConfig{
			Driver:  "relay2",
			Tier:    p.Tier,
			Hop1:    strings.TrimSpace(p.Hop1),
			Hop2:    strings.TrimSpace(p.Hop2),
			SlotIn:  strings.TrimSpace(p.SlotIn),
			SlotOut: strings.TrimSpace(p.SlotOut),
		}, true
	case strings.TrimSpace(p.Relay) != "":
		return "relay", TransportRouteConfig{
			Driver:  "relay",
			Tier:    p.Tier,
			URL:     strings.TrimSpace(p.Relay),
			SlotIn:  strings.TrimSpace(p.SlotIn),
			SlotOut: strings.TrimSpace(p.SlotOut),
		}, true
	case strings.TrimSpace(p.TorSOCKS5) != "" || strings.TrimSpace(p.Onion) != "":
		return "tor", TransportRouteConfig{
			Driver: "tor",
			Tier:   2,
			Proxy:  strings.TrimSpace(p.TorSOCKS5),
			Addr:   strings.TrimSpace(p.Onion),
		}, true
	default:
		return "", TransportRouteConfig{}, false
	}
}

// IsTier2 reports whether p is pinned to Tier 2 Tor anonymity and must never
// be downgraded to Tailscale or another Tier 1 transport.
func (p LocalP2PPeer) IsTier2() bool {
	return p.Tier == 2 ||
		strings.TrimSpace(p.Onion) != "" ||
		strings.TrimSpace(p.TorSOCKS5) != "" ||
		strings.EqualFold(strings.TrimSpace(p.DefaultTransport), "tor")
}

// ResolveDefaultTransport synthesizes the default transport for p using p.Name
// as the fallback Tailscale hostname. Tier 2 peers remain strictly on Tor; Tier 1
// peers default to Tailscale (mode=system, port 8653) and ignore legacy relay,
// UDP, Nostr, and per-peer tsnet settings with IgnoredLegacyTransport=true.
func (p LocalP2PPeer) ResolveDefaultTransport() (DefaultTransportResolution, bool) {
	return p.ResolveDefaultTransportFor(p.Name)
}

// ResolveDefaultTransportFor synthesizes the default transport for p using
// peerName when p.TailscaleNode is unset.
func (p LocalP2PPeer) ResolveDefaultTransportFor(peerName string) (DefaultTransportResolution, bool) {
	if p.IsTier2() {
		if torCfg, ok := findTransportRoute(p.Transports, "tor"); ok {
			route := cloneTransportRouteConfig(torCfg)
			route.Driver = "tor"
			route.Tier = 2
			if strings.TrimSpace(route.Proxy) == "" {
				route.Proxy = strings.TrimSpace(p.TorSOCKS5)
			}
			if strings.TrimSpace(route.Addr) == "" {
				route.Addr = strings.TrimSpace(p.Onion)
			}
			return DefaultTransportResolution{Name: "tor", Route: route}, true
		}
		if strings.TrimSpace(p.Onion) != "" || strings.TrimSpace(p.TorSOCKS5) != "" {
			return DefaultTransportResolution{
				Name: "tor",
				Route: TransportRouteConfig{
					Driver: "tor",
					Tier:   2,
					Proxy:  strings.TrimSpace(p.TorSOCKS5),
					Addr:   strings.TrimSpace(p.Onion),
				},
			}, true
		}
		return DefaultTransportResolution{}, false
	}

	var reasons []string
	def := strings.ToLower(strings.TrimSpace(p.DefaultTransport))
	if def != "" && def != "tailscale" {
		reasons = append(reasons, "default_transport="+def)
	}
	if strings.TrimSpace(p.Relay) != "" {
		reasons = append(reasons, "relay")
	}
	if strings.TrimSpace(p.Hop1) != "" || strings.TrimSpace(p.Hop2) != "" {
		reasons = append(reasons, "relay2")
	}
	if strings.TrimSpace(p.UDP) != "" {
		reasons = append(reasons, "udp")
	}
	tsCfg, hasTS := findTransportRoute(p.Transports, "tailscale")
	legacyTS := hasTS && isLegacyTSNetRoute(tsCfg)
	if legacyTS {
		reasons = append(reasons, "transports.tailscale(mode=tsnet)")
	}

	mode := TailscaleModeSystem
	if strings.EqualFold(strings.TrimSpace(p.TailscaleMode), TailscaleModeTSNet) {
		mode = TailscaleModeTSNet
	}

	var route TransportRouteConfig
	if hasTS && !legacyTS && strings.EqualFold(strings.TrimSpace(tsCfg.Mode), TailscaleModeSystem) && mode == TailscaleModeSystem {
		route = cloneTransportRouteConfig(tsCfg)
		route.Driver = "tailscale"
		route.Tier = 1
		route.Mode = TailscaleModeSystem
		route.StateDir = ""
		route.AuthKeyEnv = ""
		route.ControlURL = ""
		target := p.tailscaleTarget(peerName)
		host, addr := tailscaleHostAndAddr(target)
		if strings.TrimSpace(route.Addr) == "" {
			route.Addr = addr
		}
		if strings.TrimSpace(route.Hostname) == "" {
			if host != "" {
				route.Hostname = host
			} else if ah, _ := tailscaleHostAndAddr(route.Addr); ah != "" {
				route.Hostname = ah
			}
		}
		if strings.TrimSpace(route.Addr) == "" {
			return DefaultTransportResolution{}, false
		}
	} else {
		target := p.tailscaleTarget(peerName)
		host, addr := tailscaleHostAndAddr(target)
		if addr == "" {
			return DefaultTransportResolution{}, false
		}
		route = TransportRouteConfig{
			Driver:   "tailscale",
			Tier:     1,
			Mode:     mode,
			Hostname: host,
			Addr:     addr,
		}
		if mode == TailscaleModeTSNet && p.resolvedHome != "" {
			route.StateDir = filepath.Join(p.resolvedHome, "p2p", "tsnet", "host")
		}
	}

	if p.RequireDirect != nil && *p.RequireDirect {
		if route.Extra == nil {
			route.Extra = map[string]string{}
		}
		route.Extra["require_direct"] = "true"
	}

	return DefaultTransportResolution{
		Name:                   "tailscale",
		Route:                  route,
		IgnoredLegacyTransport: len(reasons) > 0,
		IgnoredLegacyReasons:   reasons,
	}, true
}

// ListTransports returns sorted names of all transports configured on p,
// including any legacy flat bearer route and synthesized Tailscale default for
// named Tier 1 peers.
func (p LocalP2PPeer) ListTransports() []string {
	seen := make(map[string]bool)
	var out []string
	for k := range p.Transports {
		n := strings.ToLower(strings.TrimSpace(k))
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if legacyName, _, ok := p.LegacyTransportRoute(); ok && !seen[legacyName] {
		seen[legacyName] = true
		out = append(out, legacyName)
	}
	if !p.IsTier2() && p.tailscaleTarget(p.Name) != "" && !seen["tailscale"] {
		seen["tailscale"] = true
		out = append(out, "tailscale")
	}
	sort.Strings(out)
	return out
}

// DefaultTransportName returns the preferred transport name for p.
func (p LocalP2PPeer) DefaultTransportName() string {
	if def := strings.ToLower(strings.TrimSpace(p.DefaultTransport)); def != "" {
		return def
	}
	if legacyName, _, ok := p.LegacyTransportRoute(); ok {
		return legacyName
	}
	if len(p.Transports) == 0 && !p.IsTier2() && p.tailscaleTarget(p.Name) != "" {
		return "tailscale"
	}
	names := p.ListTransports()
	if len(names) > 0 {
		return names[0]
	}
	return ""
}

// ResolveTransport resolves a named transport (or the peer default when name is
// empty) into its canonical name and TransportRouteConfig.
func (p LocalP2PPeer) ResolveTransport(name string) (string, TransportRouteConfig, bool) {
	target := strings.ToLower(strings.TrimSpace(name))
	if target == "" {
		target = p.DefaultTransportName()
	}
	if target == "" {
		return "", TransportRouteConfig{}, false
	}
	if p.Transports != nil {
		for k, raw := range p.Transports {
			if strings.EqualFold(strings.TrimSpace(k), target) {
				cfg := cloneTransportRouteConfig(raw)
				if strings.TrimSpace(cfg.Driver) == "" {
					cfg.Driver = target
				}
				if cfg.Tier == 0 {
					cfg.Tier = p.Tier
				}
				if cfg.SlotIn == "" && p.SlotIn != "" {
					cfg.SlotIn = p.SlotIn
				}
				if cfg.SlotOut == "" && p.SlotOut != "" {
					cfg.SlotOut = p.SlotOut
				}
				return target, cfg, true
			}
		}
	}
	if legacyName, legacyCfg, ok := p.LegacyTransportRoute(); ok && legacyName == target {
		return legacyName, legacyCfg, true
	}
	if target == "tailscale" && !p.IsTier2() {
		if res, ok := p.ResolveDefaultTransport(); ok {
			return res.Name, res.Route, true
		}
	}
	return "", TransportRouteConfig{}, false
}

func (p LocalP2PPeer) tailscaleTarget(peerName string) string {
	if node := strings.TrimSpace(p.TailscaleNode); node != "" {
		return node
	}
	if name := strings.TrimSpace(peerName); name != "" {
		return name
	}
	return strings.TrimSpace(p.Name)
}

func tailscaleHostAndAddr(target string) (string, string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", ""
	}
	if h, port, err := net.SplitHostPort(target); err == nil {
		h = strings.TrimSpace(h)
		port = strings.TrimSpace(port)
		if port == "" {
			port = strconv.Itoa(DefaultTailscalePort)
		}
		if h == "" {
			return "", net.JoinHostPort("", port)
		}
		return h, net.JoinHostPort(h, port)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
	return host, net.JoinHostPort(host, strconv.Itoa(DefaultTailscalePort))
}

func isLegacyTSNetRoute(r TransportRouteConfig) bool {
	mode := strings.ToLower(strings.TrimSpace(r.Mode))
	if mode == TailscaleModeTSNet {
		return true
	}
	if mode == "" {
		return strings.TrimSpace(r.StateDir) != "" ||
			strings.TrimSpace(r.AuthKeyEnv) != "" ||
			strings.TrimSpace(r.ControlURL) != ""
	}
	return false
}

func findTransportRoute(transports map[string]TransportRouteConfig, target string) (TransportRouteConfig, bool) {
	for k, v := range transports {
		if strings.EqualFold(strings.TrimSpace(k), target) {
			return v, true
		}
	}
	return TransportRouteConfig{}, false
}

func cloneTransportRouteConfig(r TransportRouteConfig) TransportRouteConfig {
	out := r
	if r.Relays != nil {
		out.Relays = append([]string(nil), r.Relays...)
	}
	if r.Extra != nil {
		out.Extra = make(map[string]string, len(r.Extra))
		for k, v := range r.Extra {
			out.Extra[k] = v
		}
	}
	return out
}

func resolvePeerTransportPaths(p *LocalP2PPeer, home string) {
	if p == nil || len(p.Transports) == 0 {
		return
	}
	resolved := make(map[string]TransportRouteConfig, len(p.Transports))
	for k, cfg := range p.Transports {
		if cfg.StateDir != "" {
			cfg.StateDir = resolvePath(cfg.StateDir, home)
		}
		resolved[k] = cfg
	}
	p.Transports = resolved
}
