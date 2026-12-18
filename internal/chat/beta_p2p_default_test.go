package chat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/honcho/honchotest"
	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
	"github.com/SIDECHANNEL1/geminus/internal/updates"
	"github.com/SIDECHANNEL1/geminus/internal/version"
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

func TestChannelSwitchingRollbackAndVersionPinning(t *testing.T) {
	running(t, "0.7.0")
	w := newWorld(t)
	r := newReleases(t, w)
	cfgPath := filepath.Join(t.TempDir(), "geminus.json")
	t.Setenv(profile.EnvLocalConfig, cfgPath)

	r.publish("0.7.0", true)
	r.publish("0.8.0-beta.1", true)
	r.publish("0.8.0-beta.2", true)

	// On default latest channel, 0.7.0 stays on 0.7.0 (beta does not leak into latest).
	if code := w.run([]string{"update"}); code != 0 {
		t.Fatalf("update on latest exit %d: %s", code, w.errs)
	}
	w.expect("already the latest (0.7.0)")

	// Switch to beta channel -> upgrades to 0.8.0-beta.2.
	w.newApp()
	r.attach()
	if code := w.run([]string{"channel", "beta"}); code != 0 {
		t.Fatalf("channel beta exit %d: %s", code, w.errs)
	}
	w.expect("geminus 0.7.0 → 0.8.0-beta.2 (channel: beta)")
	if got := r.program(); got != "the program of 0.8.0-beta.2" {
		t.Fatalf("program after beta switch = %q", got)
	}

	// Running as 0.8.0-beta.2: pin to 0.8.0-beta.1 (downgrade pin).
	version.Version = "0.8.0-beta.2"
	w.newApp()
	r.attach()
	if code := w.run([]string{"update", "--pin", "0.8.0-beta.1"}); code != 0 {
		t.Fatalf("update --pin exit %d: %s", code, w.errs)
	}
	w.expect("geminus 0.8.0-beta.2 → 0.8.0-beta.1 (pinned)")
	if got := r.program(); got != "the program of 0.8.0-beta.1" {
		t.Fatalf("program after pin = %q", got)
	}

	// While pinned to 0.8.0-beta.1, normal update and auto-update must NOT move off the pin.
	version.Version = "0.8.0-beta.1"
	w.newApp()
	r.attach()
	if code := w.run([]string{"update"}); code != 0 {
		t.Fatalf("pinned update exit %d: %s", code, w.errs)
	}
	w.expect("pinned at 0.8.0-beta.1")
	if got := r.program(); got != "the program of 0.8.0-beta.1" {
		t.Fatalf("pinned binary changed unexpectedly: %q", got)
	}

	// Versions catalog shows both channels and all published versions.
	w.newApp()
	r.attach()
	if code := w.run([]string{"update", "--versions"}); code != 0 {
		t.Fatalf("update --versions exit %d: %s", code, w.errs)
	}
	w.expect("latest: 0.7.0")
	w.expect("beta:   0.8.0-beta.2")
	w.expect("0.8.0-beta.1 (current, pinned)")

	// Unpin resumes active channel (beta -> 0.8.0-beta.2).
	w.newApp()
	r.attach()
	if code := w.run([]string{"update", "--unpin"}); code != 0 {
		t.Fatalf("update --unpin exit %d: %s", code, w.errs)
	}
	w.expect("geminus 0.8.0-beta.1 → 0.8.0-beta.2 (channel: beta)")

	// Switch back from beta to mainstream latest channel -> cleanly downgrades back to 0.7.0!
	version.Version = "0.8.0-beta.2"
	w.newApp()
	r.attach()
	if code := w.run([]string{"channel", "latest"}); code != 0 {
		t.Fatalf("channel latest exit %d: %s", code, w.errs)
	}
	w.expect("geminus 0.8.0-beta.2 → 0.7.0 (channel: latest)")
	if got := r.program(); got != "the program of 0.7.0" {
		t.Fatalf("program after rollback to latest = %q", got)
	}
}

func TestDefaultP2PModeWithoutFlagAndOutOfTheBoxProof(t *testing.T) {
	// Zero Honcho configured; local P2P route exists -> `geminus sibyl` uses P2P by default!
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(profile.EnvHermesHome, home)
	t.Setenv("HONCHO_API_KEY", "")

	dir, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	intro, err := p2pcrypto.PairStaticIntroSecret(peerID, clientID.Public())
	if err != nil {
		t.Fatal(err)
	}
	udpPeer, err := p2p.NewUDPPeerEndpoint("127.0.0.1:0", "", "client", intro)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpPeer.Close() }()

	// Persist local config with a default P2P route for "sibyl".
	cfg := profile.LocalConfig{
		Channel: updates.ChannelBeta,
		P2P: &profile.LocalP2PConfig{
			DefaultPeer: "sibyl",
			Identity:    clientKeyPath,
			OwnerKey:    ownerKeyPath,
			StoreDir:    filepath.Join(dir, "store"),
			Peers: map[string]profile.LocalP2PPeer{
				"sibyl": {
					Tier:    1,
					PeerPub: peerPubPath,
					UDP:     udpPeer.LocalAddr().String(),
					Runtime: "hermes",
					CWD:     "/workspace",
				},
			},
		},
	}
	if err := profile.SaveLocalConfig(cfg); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	peerErrCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ep, err := p2p.AcceptSession(ctx, udpPeer, peerID, []p2pcrypto.PeerPublic{clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
		if err != nil {
			peerErrCh <- err
			return
		}
		err = ep.ServeOneTurn(ctx, []ed25519.PublicKey{ownerPub}, 25*time.Millisecond, false, func(ctx context.Context, p p2pwire.PromptEnvelope, emit func(string)) (string, error) {
			out := "DEFAULT_P2P_OK:" + p.Payload
			emit(out)
			return out, nil
		})
		if err != nil {
			peerErrCh <- err
		}
	}()

	// Invoke `geminus sibyl` with NO `--p2p` flag!
	stdin := strings.NewReader("/proof\n/status\nHELLO_DEFAULT_P2P\n/quit\n")
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"sibyl"}, stdin, &stdout, &stderr)
	wg.Wait()
	close(peerErrCh)
	for perr := range peerErrCh {
		t.Fatalf("peer responder error: %v", perr)
	}
	if code != 0 {
		t.Fatalf("Run(sibyl) exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"geminus p2p connected (tier1",
		"p2p-proof: verified tier1 (P-CERT-Core)",
		"Noise_IK(X25519 + ML-KEM-768)",
		"honcho=bypassed",
		"P2P Security Proof (live session)",
		"DEFAULT_P2P_OK:HELLO_DEFAULT_P2P",
		"p2p session closed",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in default P2P stdout, got:\n%s", want, out)
		}
	}
}

func TestDefaultP2PFailsClosedWithoutSilentHonchoFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(profile.EnvHermesHome, home)

	// Write a broken P2P route (missing identity file) for "sibyl" alongside valid Honcho config.
	cfg := profile.LocalConfig{
		P2P: &profile.LocalP2PConfig{
			Peers: map[string]profile.LocalP2PPeer{
				"sibyl": {
					Tier:     1,
					Identity: filepath.Join(home, "nonexistent.key"),
					PeerPub:  filepath.Join(home, "nonexistent.pub.json"),
					OwnerKey: filepath.Join(home, "nonexistent.owner"),
					UDP:      "127.0.0.1:9",
				},
			},
		},
	}
	if err := profile.SaveLocalConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// Even if honcho.json exists, a configured P2P peer MUST fail closed and NEVER fall back to Honcho.
	_ = os.WriteFile(filepath.Join(home, "honcho.json"), []byte(`{"base_url":"http://127.0.0.1:1","workspace":"sibyl","api_key":"dummy"}`), 0o600)

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"sibyl"}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected fail-closed non-zero exit when configured P2P route fails")
	}
	if !strings.Contains(stderr.String(), "geminus: p2p:") {
		t.Fatalf("expected p2p fail-closed error, got stderr=%q", stderr.String())
	}
}

func TestRouteFileDiscoveryCompatibility(t *testing.T) {
	home := t.TempDir()
	routesDir := filepath.Join(home, "p2p", "routes")
	if err := os.MkdirAll(routesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	route := map[string]any{
		"relay_url":     "wss://sibyl.haunted.fail/geminise/relay",
		"slot_in":       strings.Repeat("aa", 32),
		"slot_out":      strings.Repeat("bb", 32),
		"identity_path": "p2p/client.key",
		"peer_pub_path": "p2p/peers/sibyl.pub.json",
		"owner_key":     "geminus_human.key",
		"runtime":       "hermes",
	}
	raw, _ := json.Marshal(route)
	if err := os.WriteFile(filepath.Join(routesDir, "sibyl.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg profile.LocalConfig
	peer, ok := cfg.ResolveP2PPeerIn("sibyl", home)
	if !ok {
		t.Fatalf("expected route file discovery to find sibyl")
	}
	if peer.Relay != "wss://sibyl.haunted.fail/geminise/relay" || peer.Tier != 1 {
		t.Fatalf("unexpected resolved peer: %+v", peer)
	}
	if peer.Identity != filepath.Join(home, "p2p", "client.key") {
		t.Fatalf("unexpected resolved identity path: %q", peer.Identity)
	}
}

func TestGeminusVerifyCommandPassesOutOfTheBox(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"verify"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("geminus verify exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	for _, want := range []string{
		"PASS  pq-noise-ik-handshake",
		"PASS  double-ratchet-pq-pcs",
		"PASS  a4-non-redirect",
		"PASS  replay-rejection",
		"PASS  udp-silent-drop",
		"PASS  wire-bucket-alignment",
		"VERIFIED: 6/6",
		"Default transport: P2P",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("geminus verify missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestBetaClientBackwardCompatibilityWithLegacyLatestPeer(t *testing.T) {
	running(t, "0.8.0-beta.1")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(profile.EnvHermesHome, home)

	// Start a legacy Honcho server representing a peer still on `latest` (v0.7.0) with valid shared credentials.
	srv := honchotest.New("h1karu", "legacy-peer", "chrome")
	defer srv.Close()
	secretBytes := bytes.Repeat([]byte{0x42}, 32)
	secretHex := strings.Repeat("42", 32)
	honchoCfg, _ := json.Marshal(map[string]any{
		"baseUrl":   srv.URL,
		"workspace": srv.Workspace,
		"apiKey":    "test-key",
		"aiPeer":    "chrome",
		"peerName":  "h1karu",
	})
	geminiseCfg, _ := json.Marshal(map[string]any{
		"from":    "chrome",
		"members": map[string]string{"h1karu": "human", "chrome": "agent", "legacy-peer": "agent"},
		"secret":  secretHex,
	})
	if err := os.WriteFile(filepath.Join(home, "honcho.json"), honchoCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "geminise.json"), geminiseCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	card := wire.NodeCard{
		V:         1,
		TS:        ts,
		Harnesses: []wire.Harness{{ID: "hermes", Name: "Hermes Agent"}},
	}
	card.Sig = wire.Sign(secretBytes, "hermes", wire.NodeLabel("legacy-peer"), ts)
	srv.SetPeerMetadata("legacy-peer", wire.NodeKey, card)

	// Run a background mock v0.7.0 bridge on legacy-peer.
	stopBridge := make(chan struct{})
	defer close(stopBridge)
	go func() {
		for {
			select {
			case <-stopBridge:
				return
			case <-time.After(10 * time.Millisecond):
			}
			for _, s := range srv.Sessions() {
				info := asMap(s.Metadata[wire.Kind])
				if s.Metadata["kind"] != wire.Kind || info["persona"] != "legacy-peer" || info["pending"] != true {
					continue
				}
				info["pending"] = false
				srv.SetMetadata(s.ID, "", map[string]any{"kind": wire.Kind, wire.Kind: info})
				for _, m := range srv.Messages(s.ID) {
					var meta wire.Message
					raw, _ := json.Marshal(m.Metadata[wire.Kind])
					if json.Unmarshal(raw, &meta) != nil || meta.Role != wire.RolePrompt || meta.State != wire.StateQueued {
						continue
					}
					meta.State = wire.StateRunning
					srv.SetMetadata(s.ID, m.ID, map[string]any{wire.Kind: meta})
					piece := "LEGACY_V070_REPLY:" + m.Content
					out := wire.Message{V: 1, Role: wire.RoleOutput, Turn: m.ID, Seq: 1, Final: true, OK: true, TS: time.Now().Unix()}
					out.Sig = wire.Sign(secretBytes, piece, wire.OutputLabel(s.ID, m.ID, out.Seq, out.Final, out.OK, out.Native), out.TS)
					srv.Append(s.ID, "legacy-peer", piece, map[string]any{wire.Kind: out})
					meta.State = wire.StateDone
					srv.SetMetadata(s.ID, m.ID, map[string]any{wire.Kind: meta})
				}
			}
		}
	}()

	t.Run("fail-closed-without-legacy-honcho-opt-in", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"--no-ota", "legacy-peer"}, strings.NewReader("CROSS_CHANNEL_HELLO\n/quit\n"), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected fail-closed exit 1 without --legacy-honcho, got %d (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
		}
		errOut := stderr.String()
		for _, want := range []string{"geminus p2p init", "geminus p2p trust"} {
			if !strings.Contains(errOut, want) {
				t.Fatalf("expected %q in fail-closed stderr, got:\n%s", want, errOut)
			}
		}
		if len(srv.Requests) != 0 {
			t.Fatalf("expected 0 Honcho requests without --legacy-honcho, got %v", srv.Requests)
		}
	})

	t.Run("explicit-legacy-honcho-opt-in", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"--legacy-honcho", "--no-ota", "legacy-peer"}, strings.NewReader("CROSS_CHANNEL_HELLO\n/quit\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("beta->legacy Run(--legacy-honcho) exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
		}
		out := stdout.String()
		for _, want := range []string{
			"[DEPRECATED]",
			"legacy Honcho transport",
			"LEGACY_V070_REPLY:CROSS_CHANNEL_HELLO",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("expected %q in cross-channel output, got:\n%s", want, out)
			}
		}
	})
}
