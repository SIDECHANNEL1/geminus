package profile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLocalP2PPeerLegacyAndMultiTransportResolution(t *testing.T) {
	legacy := LocalP2PPeer{
		Relay:   "wss://relay.example.com/geminise/relay",
		SlotIn:  "aa",
		SlotOut: "bb",
	}
	if got := legacy.DefaultTransportName(); got != "relay" {
		t.Fatalf("DefaultTransportName=%q want relay", got)
	}
	name, route, ok := legacy.ResolveTransport("")
	if !ok || name != "relay" || route.Driver != "relay" || route.URL != legacy.Relay {
		t.Fatalf("unexpected legacy route: ok=%v name=%q route=%+v", ok, name, route)
	}

	home := t.TempDir()
	cfg := LocalConfig{
		P2P: &LocalP2PConfig{
			Peers: map[string]LocalP2PPeer{
				"peer-a": {
					Relay:            "wss://relay.example.com/geminise/relay",
					SlotIn:           "11",
					SlotOut:          "22",
					DefaultTransport: "nostr",
					Transports: map[string]TransportRouteConfig{
						"nostr": {
							Relays: []string{"wss://relay.damus.io", "wss://nos.lol"},
						},
						"tailscale": {
							Mode:     "tsnet",
							Addr:     "peer-a:8653",
							StateDir: "p2p/tsnet/client",
						},
					},
				},
			},
		},
	}
	peer, ok := cfg.ResolveP2PPeerIn("peer-a", home)
	if !ok {
		t.Fatal("expected peer-a")
	}
	wantList := []string{"nostr", "relay", "tailscale"}
	if got := peer.ListTransports(); !reflect.DeepEqual(got, wantList) {
		t.Fatalf("ListTransports=%v want %v", got, wantList)
	}
	name, nostrRoute, ok := peer.ResolveTransport("")
	if !ok || name != "nostr" || nostrRoute.Driver != "nostr" || nostrRoute.SlotIn != "11" || nostrRoute.SlotOut != "22" {
		t.Fatalf("unexpected default nostr route: %+v", nostrRoute)
	}
	_, tsRoute, ok := peer.ResolveTransport("tailscale")
	if !ok || tsRoute.StateDir != filepath.Join(home, "p2p", "tsnet", "client") {
		t.Fatalf("unexpected tailscale StateDir: %+v", tsRoute)
	}
	if _, _, ok := peer.ResolveTransport("unknown"); ok {
		t.Fatal("expected unknown transport to fail resolution")
	}
}

func TestIdentityOnlyPeerDiscoveryAndTailscaleDefaultSynthesis(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "identity.key"), []byte(`{"id":"local"}`), 0o600)
	mustWriteFile(t, filepath.Join(home, HumanKeyFile), []byte(strings.Repeat("ab", 32)+"\n"), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "mirai.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)

	var cfg LocalConfig
	peers := cfg.ListP2PPeers(home)
	if !reflect.DeepEqual(peers, []string{"mirai"}) {
		t.Fatalf("ListP2PPeers=%v want [mirai]", peers)
	}
	if def := cfg.DefaultP2PPeerName(home); def != "mirai" {
		t.Fatalf("DefaultP2PPeerName=%q want mirai", def)
	}
	if exp := cfg.ExplicitDefaultP2PPeer(); exp != "" {
		t.Fatalf("ExplicitDefaultP2PPeer=%q want empty", exp)
	}

	peer, ok := cfg.ResolveP2PPeerIn("mirai", home)
	if !ok {
		t.Fatal("expected mirai to resolve from p2p/peers/mirai.pub.json")
	}
	if peer.Tier != 1 {
		t.Fatalf("Tier=%d want 1", peer.Tier)
	}
	if peer.Identity != filepath.Join(home, "p2p", "identity.key") {
		t.Fatalf("Identity=%q", peer.Identity)
	}
	if peer.OwnerKey != filepath.Join(home, HumanKeyFile) {
		t.Fatalf("OwnerKey=%q", peer.OwnerKey)
	}
	if peer.PeerPub != filepath.Join(home, "p2p", "peers", "mirai.pub.json") {
		t.Fatalf("PeerPub=%q", peer.PeerPub)
	}
	if peer.IgnoredLegacyTransport {
		t.Fatalf("unexpected IgnoredLegacyTransport on clean identity-only peer")
	}

	res, ok := peer.ResolveDefaultTransport()
	if !ok {
		t.Fatal("expected ResolveDefaultTransport to succeed")
	}
	if res.Name != "tailscale" || res.Route.Driver != "tailscale" || res.Route.Mode != TailscaleModeSystem {
		t.Fatalf("unexpected default route: %+v", res)
	}
	if res.Route.Hostname != "mirai" || res.Route.Addr != "mirai:8653" {
		t.Fatalf("unexpected hostname/addr: %+v", res.Route)
	}
	if res.IgnoredLegacyTransport {
		t.Fatalf("unexpected IgnoredLegacyTransport=true: %+v", res)
	}
	if got := peer.DefaultTransportName(); got != "tailscale" {
		t.Fatalf("DefaultTransportName=%q want tailscale", got)
	}
	name, route, ok := peer.ResolveTransport("")
	if !ok || name != "tailscale" || route.Addr != "mirai:8653" || route.Mode != TailscaleModeSystem {
		t.Fatalf("ResolveTransport(\"\")=%v %q %+v", ok, name, route)
	}
}

func TestOwnerKeyFallbackAndLocalP2POptions(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "identity.key"), []byte(`{"id":"local"}`), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "owner.key"), []byte(strings.Repeat("cd", 32)+"\n"), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "alpha.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "beta.pub.json"), []byte(`{"sign_pub":"bb"}`), 0o644)

	autoCheck := true
	cfg := LocalConfig{
		P2P: &LocalP2PConfig{
			TailscaleMode:   TailscaleModeTSNet,
			RequireDirect:   true,
			AutoUpdateCheck: &autoCheck,
			Peers: map[string]LocalP2PPeer{
				"alpha": {
					TailscaleNode: "fd7a:115c:a1e0::1",
				},
			},
		},
	}
	if got := cfg.EffectiveTailscaleMode(); got != TailscaleModeTSNet {
		t.Fatalf("EffectiveTailscaleMode=%q want tsnet", got)
	}
	if !cfg.P2PAutoUpdateCheckEnabled() {
		t.Fatal("expected P2PAutoUpdateCheckEnabled=true")
	}
	if got := (LocalConfig{}).EffectiveTailscaleMode(); got != TailscaleModeSystem {
		t.Fatalf("zero LocalConfig EffectiveTailscaleMode=%q want system", got)
	}
	if (LocalConfig{}).P2PAutoUpdateCheckEnabled() {
		t.Fatal("zero LocalConfig P2PAutoUpdateCheckEnabled should be false")
	}

	alpha, ok := cfg.ResolveP2PPeerIn("alpha", home)
	if !ok {
		t.Fatal("expected alpha")
	}
	if alpha.OwnerKey != filepath.Join(home, "p2p", "owner.key") {
		t.Fatalf("OwnerKey fallback=%q", alpha.OwnerKey)
	}
	res, ok := alpha.ResolveDefaultTransport()
	if !ok {
		t.Fatal("expected ResolveDefaultTransport for alpha")
	}
	if res.Route.Mode != TailscaleModeTSNet {
		t.Fatalf("Route.Mode=%q want tsnet", res.Route.Mode)
	}
	if res.Route.StateDir != filepath.Join(home, "p2p", "tsnet", "host") {
		t.Fatalf("Route.StateDir=%q", res.Route.StateDir)
	}
	if res.Route.Hostname != "fd7a:115c:a1e0::1" || res.Route.Addr != "[fd7a:115c:a1e0::1]:8653" {
		t.Fatalf("unexpected IPv6 tailscale target: %+v", res.Route)
	}
	if res.Route.Extra["require_direct"] != "true" {
		t.Fatalf("expected require_direct=true in Extra, got %+v", res.Route.Extra)
	}

	// geminus_human.key takes precedence over p2p/owner.key when both exist.
	mustWriteFile(t, filepath.Join(home, HumanKeyFile), []byte(strings.Repeat("ef", 32)+"\n"), 0o600)
	beta, ok := cfg.ResolveP2PPeerIn("beta", home)
	if !ok {
		t.Fatal("expected beta")
	}
	if beta.OwnerKey != filepath.Join(home, HumanKeyFile) {
		t.Fatalf("OwnerKey=%q want geminus_human.key", beta.OwnerKey)
	}
}

func TestResolveDefaultTransportIgnoresLegacyRelayAndTSNetWithWarning(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "identity.key"), []byte(`{"id":"local"}`), 0o600)
	mustWriteFile(t, filepath.Join(home, HumanKeyFile), []byte(strings.Repeat("11", 32)+"\n"), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "sibyl.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)

	cfg := LocalConfig{
		P2P: &LocalP2PConfig{
			Peers: map[string]LocalP2PPeer{
				"sibyl": {
					Relay:            "wss://sibyl.example/geminise/relay",
					SlotIn:           "11",
					SlotOut:          "22",
					DefaultTransport: "relay",
					Transports: map[string]TransportRouteConfig{
						"relay": {
							URL:     "wss://sibyl.example/geminise/relay",
							SlotIn:  "11",
							SlotOut: "22",
						},
						"tailscale": {
							Mode:     "tsnet",
							Addr:     "sibyl:8653",
							StateDir: "p2p/tsnet/sibyl",
						},
					},
				},
			},
		},
	}

	peer, ok := cfg.ResolveP2PPeerIn("sibyl", home)
	if !ok {
		t.Fatal("expected sibyl")
	}
	if !peer.IgnoredLegacyTransport || !strings.Contains(peer.LegacyTransportNotice, "migrate-config") {
		t.Fatalf("expected legacy warning on resolved peer: flag=%v notice=%q", peer.IgnoredLegacyTransport, peer.LegacyTransportNotice)
	}
	res, ok := peer.ResolveDefaultTransport()
	if !ok {
		t.Fatal("expected ResolveDefaultTransport")
	}
	if res.Name != "tailscale" || res.Route.Driver != "tailscale" || res.Route.Mode != TailscaleModeSystem {
		t.Fatalf("unexpected default route: %+v", res)
	}
	if res.Route.Addr != "sibyl:8653" || res.Route.StateDir != "" {
		t.Fatalf("expected system mode sibyl:8653 with empty StateDir: %+v", res.Route)
	}
	if !res.IgnoredLegacyTransport {
		t.Fatal("expected IgnoredLegacyTransport=true")
	}

	// Explicit ResolveTransport("relay") still works when explicitly requested.
	explicitName, explicitRoute, ok := peer.ResolveTransport("relay")
	if !ok || explicitName != "relay" || explicitRoute.Driver != "relay" {
		t.Fatalf("expected explicit ResolveTransport(relay) to still work: ok=%v name=%q route=%+v", ok, explicitName, explicitRoute)
	}

	// Other legacy defaults (relay2, nostr, udp) are also ignored in ResolveDefaultTransport.
	for _, tc := range []struct {
		name string
		peer LocalP2PPeer
	}{
		{name: "relay2", peer: LocalP2PPeer{Name: "p1", Hop1: "wss://h1", Hop2: "wss://h2", DefaultTransport: "relay2"}},
		{name: "nostr", peer: LocalP2PPeer{Name: "p2", DefaultTransport: "nostr"}},
		{name: "udp", peer: LocalP2PPeer{Name: "p3", UDP: "198.51.100.10:9000", DefaultTransport: "udp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := tc.peer.ResolveDefaultTransport()
			if !ok || r.Name != "tailscale" || r.Route.Mode != TailscaleModeSystem || !r.IgnoredLegacyTransport {
				t.Fatalf("%s: unexpected ResolveDefaultTransport ok=%v res=%+v", tc.name, ok, r)
			}
		})
	}
}

func TestResolveDefaultTransportPreservesExplicitSystemLoopbackAndTier2Tor(t *testing.T) {
	loopbackPeer := LocalP2PPeer{
		Name: "local-test",
		Transports: map[string]TransportRouteConfig{
			"tailscale": {
				Mode: "system",
				Addr: "127.0.0.1:43210",
			},
		},
	}
	res, ok := loopbackPeer.ResolveDefaultTransport()
	if !ok || res.Name != "tailscale" || res.Route.Addr != "127.0.0.1:43210" || res.IgnoredLegacyTransport {
		t.Fatalf("unexpected loopback system tailscale result: ok=%v res=%+v", ok, res)
	}

	onion := strings.Repeat("a", 56) + ".onion:443"
	for _, tc := range []struct {
		name   string
		peer   LocalP2PPeer
		wantOK bool
	}{
		{
			name: "tier2-flat-onion",
			peer: LocalP2PPeer{
				Name:      "anon-1",
				Tier:      2,
				TorSOCKS5: "127.0.0.1:9050",
				Onion:     onion,
			},
			wantOK: true,
		},
		{
			name: "implicit-onion-without-tier",
			peer: LocalP2PPeer{
				Name:  "anon-2",
				Onion: onion,
			},
			wantOK: true,
		},
		{
			name: "default-transport-tor",
			peer: LocalP2PPeer{
				Name:             "anon-3",
				DefaultTransport: "tor",
				Transports: map[string]TransportRouteConfig{
					"tor": {Proxy: "127.0.0.1:9050", Addr: onion},
				},
			},
			wantOK: true,
		},
		{
			name: "tier2-without-tor-fails-closed",
			peer: LocalP2PPeer{
				Name: "anon-incomplete",
				Tier: 2,
			},
			wantOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.peer.IsTier2() {
				t.Fatalf("expected IsTier2=true for %+v", tc.peer)
			}
			res, ok := tc.peer.ResolveDefaultTransport()
			if ok != tc.wantOK {
				t.Fatalf("ResolveDefaultTransport ok=%v want %v (res=%+v)", ok, tc.wantOK, res)
			}
			if ok && (res.Name != "tor" || res.Route.Driver != "tor" || res.Route.Tier != 2) {
				t.Fatalf("Tier 2 peer downgraded away from tor: %+v", res)
			}
		})
	}
}

func TestRouteFileWithoutLegacyBearersAndSafePeerNames(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "routes"))
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "identity.key"), []byte(`{"id":"local"}`), 0o600)
	mustWriteFile(t, filepath.Join(home, HumanKeyFile), []byte(strings.Repeat("22", 32)+"\n"), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "studio.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)
	mustWriteFile(t, filepath.Join(home, "p2p", "routes", "studio.json"), []byte(`{"tailscale_node":"studio-mac","runtime":"claude"}`), 0o600)

	var cfg LocalConfig
	peer, ok := cfg.ResolveP2PPeerIn("studio", home)
	if !ok {
		t.Fatal("expected studio route file without legacy bearers to resolve")
	}
	if peer.Runtime != "claude" || peer.PeerPub != filepath.Join(home, "p2p", "peers", "studio.pub.json") {
		t.Fatalf("unexpected studio peer: %+v", peer)
	}
	res, ok := peer.ResolveDefaultTransport()
	if !ok || res.Route.Hostname != "studio-mac" || res.Route.Addr != "studio-mac:8653" {
		t.Fatalf("unexpected studio route: ok=%v res=%+v", ok, res)
	}

	// Path traversal names must never resolve.
	for _, bad := range []string{"../geminus", "a/b", "..", "."} {
		if _, ok := cfg.ResolveP2PPeerIn(bad, home); ok {
			t.Fatalf("unsafe peer name %q should not resolve", bad)
		}
	}
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}
