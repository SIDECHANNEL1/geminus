package profile

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestPlanConfigMigrationStripsLegacyAndPreservesUIAndTier2(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "mirai.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)

	onion := strings.Repeat("b", 56) + ".onion:443"
	cfg := LocalConfig{
		Channel:       "beta",
		PinnedVersion: "0.9.0-beta.1",
		AutoUpdate:    boolPtr(false),
		Transport:     "",
		PostHuman:     boolPtr(true),
		Clawd:         boolPtr(true),
		P2P: &LocalP2PConfig{
			DefaultPeer: "mirai",
			Identity:    "p2p/identity.key",
			OwnerKey:    "geminus_human.key",
			StoreDir:    "p2p/store",
			Peers: map[string]LocalP2PPeer{
				"mirai": {
					Tier:             1,
					Relay:            "wss://sibyl.example/geminise/relay",
					Hop1:             "wss://hop1.example/v1/events",
					Hop2:             "wss://hop2.example/v1/events",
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
							Addr:     "mirai:8653",
							StateDir: "p2p/tsnet/mirai",
						},
					},
				},
				"studio": {
					TailscaleNode:    "studio-mac",
					Runtime:          "claude",
					CWD:              "/repo",
					DefaultTransport: "tailscale",
					Transports: map[string]TransportRouteConfig{
						"tailscale": {
							Mode: "system",
							Addr: "studio-mac:8653",
						},
						"nostr": {
							Relays: []string{"wss://nos.lol"},
						},
					},
				},
				"loopback": {
					Transports: map[string]TransportRouteConfig{
						"tailscale": {
							Mode: "system",
							Addr: "127.0.0.1:43210",
						},
					},
				},
				"ghost": {
					Tier:             2,
					TorSOCKS5:        "127.0.0.1:9050",
					Onion:            onion,
					DefaultTransport: "tor",
					Transports: map[string]TransportRouteConfig{
						"tor": {
							Driver: "tor",
							Tier:   2,
							Proxy:  "127.0.0.1:9050",
							Addr:   onion,
						},
					},
				},
			},
		},
	}

	plan := PlanConfigMigration(cfg, home)
	if !plan.Changed {
		t.Fatal("expected migration plan to report Changed=true")
	}
	if plan.FormatSummary() == "" || plan.FormatSummary() == "no migration needed" {
		t.Fatalf("expected non-empty summary, got %q", plan.FormatSummary())
	}

	// Deterministic output on repeated invocations.
	plan2 := PlanConfigMigration(cfg, home)
	if !reflect.DeepEqual(plan, plan2) {
		t.Fatalf("PlanConfigMigration not deterministic:\n%#v\nvs\n%#v", plan, plan2)
	}

	// Input cfg must not be mutated.
	if cfg.P2P.Peers["mirai"].Relay == "" {
		t.Fatal("PlanConfigMigration mutated input cfg")
	}

	// UI preferences preserved.
	if plan.After.Channel != "beta" || plan.After.PinnedVersion != "0.9.0-beta.1" {
		t.Fatalf("UI channel/pin altered: %+v", plan.After)
	}
	if plan.After.AutoUpdate == nil || *plan.After.AutoUpdate {
		t.Fatalf("AutoUpdate altered: %v", plan.After.AutoUpdate)
	}
	if plan.After.PostHuman == nil || !*plan.After.PostHuman {
		t.Fatalf("PostHuman altered: %v", plan.After.PostHuman)
	}
	if plan.After.Clawd == nil || !*plan.After.Clawd {
		t.Fatalf("Clawd altered: %v", plan.After.Clawd)
	}

	// Tier 1 peer mirai had deprecated fields stripped and is omitted because
	// p2p/peers/mirai.pub.json exists, yet still resolves cleanly via discovery.
	if _, exists := plan.After.P2P.Peers["mirai"]; exists {
		t.Fatalf("expected redundant mirai entry to be omitted, got %+v", plan.After.P2P.Peers["mirai"])
	}
	resolvedMirai, ok := plan.After.ResolveP2PPeerIn("mirai", home)
	if !ok || resolvedMirai.IgnoredLegacyTransport {
		t.Fatalf("migrated mirai did not resolve cleanly: ok=%v peer=%+v", ok, resolvedMirai)
	}

	// studio retained TailscaleNode, Runtime, CWD, and non-deprecated nostr map,
	// while stripping redundant default_transport and redundant tailscale boilerplate.
	studio, ok := plan.After.P2P.Peers["studio"]
	if !ok {
		t.Fatal("expected studio peer to remain")
	}
	if studio.TailscaleNode != "studio-mac" || studio.Runtime != "claude" || studio.CWD != "/repo" {
		t.Fatalf("studio overrides lost: %+v", studio)
	}
	if studio.DefaultTransport != "" {
		t.Fatalf("expected redundant DefaultTransport stripped, got %q", studio.DefaultTransport)
	}
	if _, hasTS := studio.Transports["tailscale"]; hasTS {
		t.Fatalf("expected redundant tailscale route stripped: %+v", studio.Transports)
	}
	if _, hasNostr := studio.Transports["nostr"]; !hasNostr {
		t.Fatalf("expected explicit alternate nostr transport preserved: %+v", studio.Transports)
	}

	// Non-default explicit loopback system addr preserved.
	if _, ok := plan.After.P2P.Peers["loopback"].Transports["tailscale"]; !ok {
		t.Fatalf("expected explicit custom loopback tailscale addr preserved")
	}

	// Tier 2 Tor peer preserved verbatim.
	ghost, ok := plan.After.P2P.Peers["ghost"]
	if !ok || !reflect.DeepEqual(ghost, cfg.P2P.Peers["ghost"]) {
		t.Fatalf("Tier 2 ghost peer mutated: got %+v want %+v", ghost, cfg.P2P.Peers["ghost"])
	}
	resGhost, ok := ghost.ResolveDefaultTransportFor("ghost")
	if !ok || resGhost.Name != "tor" || resGhost.Route.Tier != 2 {
		t.Fatalf("Tier 2 ghost downgraded: ok=%v res=%+v", ok, resGhost)
	}

	// Idempotent on already-migrated config.
	idem := PlanConfigMigration(plan.After, home)
	if idem.Changed {
		t.Fatalf("expected second PlanConfigMigration to have Changed=false, got changes=%v", idem.Changes)
	}
}

func TestPlanConfigMigrationOmitsEmptyP2PWhenIdentityOnlyDiscovered(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "identity.key"), []byte(`{"id":"local"}`), 0o600)
	mustWriteFile(t, filepath.Join(home, HumanKeyFile), []byte(strings.Repeat("33", 32)+"\n"), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "mirai.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)

	cfg := LocalConfig{
		Clawd: boolPtr(true),
		P2P: &LocalP2PConfig{
			Peers: map[string]LocalP2PPeer{
				"mirai": {
					Relay:            "wss://sibyl.example/geminise/relay",
					DefaultTransport: "relay",
					Transports: map[string]TransportRouteConfig{
						"tailscale": {Mode: "tsnet", StateDir: "p2p/tsnet/mirai", Addr: "mirai:8653"},
					},
				},
			},
		},
	}

	plan := PlanConfigMigration(cfg, home)
	if !plan.Changed {
		t.Fatal("expected Changed=true")
	}
	if plan.After.P2P != nil {
		t.Fatalf("expected empty P2P section to be cleared, got %+v", plan.After.P2P)
	}
	if plan.After.Clawd == nil || !*plan.After.Clawd {
		t.Fatalf("expected Clawd preserved, got %v", plan.After.Clawd)
	}
	if peers := plan.After.ListP2PPeers(home); !reflect.DeepEqual(peers, []string{"mirai"}) {
		t.Fatalf("ListP2PPeers=%v want [mirai]", peers)
	}
}

func TestMigrateLocalConfigDryRunAndApplyWith0600Backup(t *testing.T) {
	home := t.TempDir()
	mustMkdirAll(t, filepath.Join(home, "p2p", "peers"))
	mustWriteFile(t, filepath.Join(home, "p2p", "identity.key"), []byte(`{"id":"local"}`), 0o600)
	mustWriteFile(t, filepath.Join(home, HumanKeyFile), []byte(strings.Repeat("44", 32)+"\n"), 0o600)
	mustWriteFile(t, filepath.Join(home, "p2p", "peers", "mirai.pub.json"), []byte(`{"sign_pub":"aa"}`), 0o644)

	origJSON := `{
  "channel": "latest",
  "pinned_version": "0.8.0-beta.9",
  "post_human": true,
  "clawd": false,
  "p2p": {
    "default_peer": "mirai",
    "peers": {
      "mirai": {
        "relay": "wss://sibyl.example/geminise/relay",
        "slot_in": "aa",
        "slot_out": "bb",
        "default_transport": "relay",
        "transports": {
          "tailscale": {
            "mode": "tsnet",
            "addr": "mirai:8653",
            "state_dir": "p2p/tsnet/mirai"
          }
        }
      }
    }
  }
}
`
	cfgPath := filepath.Join(home, LocalConfigFile)
	mustWriteFile(t, cfgPath, []byte(origJSON), 0o600)

	// Dry-run must not modify geminus.json or create .bak.
	dry, err := MigrateLocalConfig(home, false)
	if err != nil {
		t.Fatalf("MigrateLocalConfig dry-run: %v", err)
	}
	if dry.Applied || !dry.Plan.Changed || dry.BackupPath != "" {
		t.Fatalf("unexpected dry-run result: %+v", dry)
	}
	if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create backup, err=%v", err)
	}
	rawAfterDry, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(rawAfterDry) != origJSON {
		t.Fatal("dry-run modified geminus.json")
	}

	// Apply must write 0600 backup with original bytes and 0600 migrated geminus.json.
	applied, err := MigrateLocalConfig(home, true)
	if err != nil {
		t.Fatalf("MigrateLocalConfig apply: %v", err)
	}
	if !applied.Applied || !applied.Plan.Changed || applied.BackupPath != cfgPath+".bak" {
		t.Fatalf("unexpected apply result: %+v", applied)
	}

	bakBytes, err := os.ReadFile(applied.BackupPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(bakBytes) != origJSON {
		t.Fatalf("backup mismatch:\ngot:\n%s\nwant:\n%s", string(bakBytes), origJSON)
	}

	if runtime.GOOS != "windows" {
		bakInfo, err := os.Stat(applied.BackupPath)
		if err != nil {
			t.Fatal(err)
		}
		if bakInfo.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode=%04o want 0600", bakInfo.Mode().Perm())
		}
		cfgInfo, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfgInfo.Mode().Perm() != 0o600 {
			t.Fatalf("migrated config mode=%04o want 0600", cfgInfo.Mode().Perm())
		}
	}

	migratedCfg, err := LoadLocalConfigFrom(cfgPath)
	if err != nil {
		t.Fatalf("LoadLocalConfigFrom migrated: %v", err)
	}
	peer, ok := migratedCfg.ResolveP2PPeerIn("mirai", home)
	if !ok {
		t.Fatal("expected mirai to resolve after migration")
	}
	if peer.IgnoredLegacyTransport {
		t.Fatalf("expected IgnoredLegacyTransport=false after migration, notice=%q", peer.LegacyTransportNotice)
	}
	res, ok := peer.ResolveDefaultTransport()
	if !ok || res.Name != "tailscale" || res.Route.Mode != TailscaleModeSystem || res.Route.Addr != "mirai:8653" {
		t.Fatalf("unexpected post-migration default transport: ok=%v res=%+v", ok, res)
	}

	// Second apply is a no-op.
	second, err := MigrateLocalConfig(home, true)
	if err != nil {
		t.Fatalf("second MigrateLocalConfig: %v", err)
	}
	if second.Applied || second.Plan.Changed {
		t.Fatalf("expected second apply to be no-op, got %+v", second)
	}
}

func TestMigrateLocalConfigMissingFileNoOp(t *testing.T) {
	home := t.TempDir()
	res, err := MigrateLocalConfig(home, true)
	if err != nil {
		t.Fatalf("MigrateLocalConfig missing file: %v", err)
	}
	if res.Applied || res.Plan.Changed {
		t.Fatalf("expected missing file to be no-op, got %+v", res)
	}
	if _, err := os.Stat(filepath.Join(home, LocalConfigFile)); !os.IsNotExist(err) {
		t.Fatalf("missing file should not be created, err=%v", err)
	}
}
