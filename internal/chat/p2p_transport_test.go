package chat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
)

func TestParseArgsTransportFlag(t *testing.T) {
	r := parseArgs([]string{"peer-a", "--transport", "nostr"})
	if r.badUsage || r.persona != "peer-a" || r.transport != "nostr" || r.legacyHoncho {
		t.Fatalf("unexpected parseArgs: %+v", r)
	}
	r2 := parseArgs([]string{"peer-a", "--transport", "honcho"})
	if r2.badUsage || !r2.legacyHoncho {
		t.Fatalf("expected legacyHoncho=true for --transport honcho: %+v", r2)
	}
}

func TestInteractiveSlashTransportSwitchPreservesSessionID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	relaySrv := p2p.NewBlindRelayServer("/v1/events")
	ts := httptest.NewServer(http.HandlerFunc(relaySrv.ServeHTTP))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/events"

	slotA := hex.EncodeToString(bytes.Repeat([]byte{0x31}, p2p.RelaySlotSize))
	slotB := hex.EncodeToString(bytes.Repeat([]byte{0x42}, p2p.RelaySlotSize))

	dir := t.TempDir()
	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	clientIDPath := filepath.Join(dir, "client.key.json")
	if err := p2pcrypto.SaveIdentity(clientIDPath, clientID); err != nil {
		t.Fatal(err)
	}
	serverPubPath := filepath.Join(dir, "server.pub.json")
	pubBytes, _ := json.Marshal(serverID.Public())
	if err := os.WriteFile(serverPubPath, pubBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	ownerKeyPath := filepath.Join(dir, "owner.key")
	if err := p2pcrypto.WritePrivateFileAtomic(ownerKeyPath, []byte(hex.EncodeToString(ownerPriv.Seed()))); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	seenBySession := map[string][]string{}
	handler := func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string), _ p2p.AskCallback) (string, error) {
		mu.Lock()
		seenBySession[p.SessionID] = append(seenBySession[p.SessionID], p.Payload)
		out := strings.Join(seenBySession[p.SessionID], "+")
		mu.Unlock()
		emit(out)
		return out, nil
	}

	readyCh := make(chan string, 4)
	readyW := &testLineWriter{ch: readyCh}

	nodeErr, stopNode := startMultiListenerForTest(
		ctx,
		[]p2p.TransportSpec{
			{Driver: "relay", URL: wsURL, SlotIn: slotA, SlotOut: slotB},
			{Driver: "tailscale", Mode: "system", Addr: "127.0.0.1:0"},
		},
		serverID,
		[]p2pcrypto.PeerPublic{clientID.Public()},
		ownerPub,
		handler,
		readyW,
	)
	defer stopNode()

	var tsAddr string
	for i := 0; i < 2; i++ {
		select {
		case line := <-readyCh:
			if strings.HasPrefix(line, "READY TAILSCALE-SYSTEM ") {
				tsAddr = strings.TrimSpace(strings.TrimPrefix(line, "READY TAILSCALE-SYSTEM "))
			}
		case err := <-nodeErr:
			t.Fatalf("node exited early: %v", err)
		case <-ctx.Done():
			t.Fatal("timeout waiting for READY")
		}
	}
	if tsAddr == "" {
		t.Fatal("missing tailscale-system ready addr")
	}

	peer := profile.LocalP2PPeer{
		Name:             "peer-a",
		Identity:         clientIDPath,
		PeerPub:          serverPubPath,
		OwnerKey:         ownerKeyPath,
		DefaultTransport: "relay",
		Transports: map[string]profile.TransportRouteConfig{
			"relay": {
				URL:     wsURL,
				SlotIn:  slotB,
				SlotOut: slotA,
			},
			"tailscale": {
				Mode: "system",
				Addr: tsAddr,
			},
		},
	}
	// Normal default resolution (requested == "") must ignore DefaultTransport: "relay"
	// and select system Tailscale.
	defName, defSpec, _, err := resolvePeerTransports(peer, "")
	if err != nil {
		t.Fatalf("resolvePeerTransports default: %v", err)
	}
	if defName != "tailscale" || defSpec == nil || defSpec.Mode != "system" || defSpec.Addr != tsAddr {
		t.Fatalf("expected default resolution to pick system tailscale (%s), got name=%q spec=%+v", tsAddr, defName, defSpec)
	}

	// Explicit --transport relay opt-in selects relay, and /transport tailscale
	// switches mid-session while preserving SessionID.
	activeName, activeSpec, allSpecs, err := resolvePeerTransports(peer, "relay")
	if err != nil {
		t.Fatalf("resolvePeerTransports(relay): %v", err)
	}
	if activeName != "relay" {
		t.Fatalf("activeName = %q, want relay", activeName)
	}

	cfg := p2pConfig{
		enabled:       true,
		peerName:      "peer-a",
		tier:          1,
		identity:      clientIDPath,
		peerPub:       serverPubPath,
		ownerKey:      ownerKeyPath,
		transportName: activeName,
		transportSpec: activeSpec,
		transports:    allSpecs,
		runtime:       "hermes",
		cwd:           ".",
		timeout:       10 * time.Second,
		turnTimeout:   10 * time.Second,
	}

	script := strings.Join([]string{
		"hello-via-relay",
		"/proof",
		"/transport",
		"/transport unknown-proto",
		"/transport tailscale",
		"/proof",
		"hello-via-tailscale",
		"/reconnect",
		"hello-after-reconnect",
		"/status",
		"/help",
		"/quit",
	}, "\n") + "\n"

	var out, errw bytes.Buffer
	code, _ := runP2PWithConfig(ctx, cfg, nil, strings.NewReader(script), &out, &errw)
	if code != 0 {
		t.Fatalf("runP2PWithConfig code=%d stderr=%q stdout=%q", code, errw.String(), out.String())
	}
	gotOut := out.String()
	gotErr := errw.String()
	if !strings.Contains(gotErr, "transport switch failed") {
		t.Fatalf("expected error on unknown transport, stderr=%q", gotErr)
	}
	switchIdx := strings.Index(gotOut, "p2p transport switched: tailscale (tier1 · tailscale-system")
	if switchIdx < 0 {
		t.Fatalf("expected transport switched notice in stdout=%q", gotOut)
	}
	beforeSwitch := gotOut[:switchIdx]
	afterSwitch := gotOut[switchIdx:]
	if strings.Contains(beforeSwitch, "sibyl_relay:   not used") {
		t.Fatalf("explicit relay session /proof must not claim sibyl_relay: not used:\n%s", beforeSwitch)
	}
	if !strings.Contains(afterSwitch, "bearer:        tailscale-system") {
		t.Fatalf("expected /proof after switch to report tailscale-system, stdout=%q", afterSwitch)
	}
	if !strings.Contains(afterSwitch, "sibyl_relay:   not used") || !strings.Contains(afterSwitch, "network_path:") {
		t.Fatalf("expected Tailscale /proof to include network_path and sibyl_relay: not used:\n%s", afterSwitch)
	}
	for _, want := range []string{"transport=tailscale bearer=tailscale-system", "path=unknown(unverified)", "reconnects=1", "/reconnect", "/transport"} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("missing %q in output: %s", want, gotOut)
		}
	}
	if !strings.Contains(gotOut, "hello-via-relay+hello-via-tailscale+hello-after-reconnect") {
		t.Fatalf("expected sessionID continuity across relay -> tailscale switch, stdout=%q", gotOut)
	}
}

func TestResolvePeerTransportsIgnoresLegacyRelayAndTSNetByDefault(t *testing.T) {
	reqDirect := true
	peer := profile.LocalP2PPeer{
		Name:             "mirai",
		TailscaleNode:    "mirai-box",
		RequireDirect:    &reqDirect,
		Relay:            "wss://sibyl.example/geminise/relay",
		SlotIn:           "11",
		SlotOut:          "22",
		DefaultTransport: "relay",
		Transports: map[string]profile.TransportRouteConfig{
			"tailscale": {
				Mode:     "tsnet",
				Addr:     "mirai:8653",
				StateDir: "/tmp/old-tsnet",
			},
		},
	}

	name, spec, all, err := resolvePeerTransports(peer, "")
	if err != nil {
		t.Fatalf("resolvePeerTransports default: %v", err)
	}
	if name != "tailscale" || spec == nil {
		t.Fatalf("expected tailscale default, got name=%q spec=%+v", name, spec)
	}
	if spec.Mode != "system" || spec.Addr != "mirai-box:8653" || spec.StateDir != "" {
		t.Fatalf("expected system mode mirai-box:8653 without state_dir, got %+v", spec)
	}
	if spec.Extra["tailscale_node"] != "mirai-box" || spec.Extra["require_direct"] != "true" {
		t.Fatalf("expected tailscale_node and require_direct in Extra, got %+v", spec.Extra)
	}
	if got := transportSpecSummary(p2p.TransportSpec{Driver: "tailscale", Addr: "mirai:8653"}); got != "tailscale/system (mirai:8653)" {
		t.Fatalf("transportSpecSummary(empty mode) = %q, want tailscale/system (mirai:8653)", got)
	}

	relayName, relaySpec, _, err := resolvePeerTransports(peer, "relay")
	if err != nil || relayName != "relay" || relaySpec == nil || relaySpec.URL != peer.Relay {
		t.Fatalf("explicit --transport relay failed: name=%q spec=%+v err=%v", relayName, relaySpec, err)
	}
	if _, ok := all["tailscale"]; !ok {
		t.Fatalf("expected synthesized tailscale in available transports: %+v", all)
	}
}

func TestP2PNamedRouteCannotOverrideTier2Restriction(t *testing.T) {
	for _, driver := range []string{"udp", " UDP ", "relay", "relay2", "nostr", "tailscale"} {
		t.Run(driver, func(t *testing.T) {
			spec := p2p.TransportSpec{Driver: driver, Tier: 1, Addr: "127.0.0.1:1"}
			_, _, err := resolveP2PConfigSpec(p2pConfig{tier: 2, transportSpec: &spec})
			if err == nil || !strings.Contains(err.Error(), "--p2p-tier 2 forbids direct transports") {
				t.Fatalf("named %s route bypassed tier restriction: %v", driver, err)
			}
		})
	}
}

func TestP2PActiveTier2CannotSwitchToDirectTransport(t *testing.T) {
	for _, driver := range []string{"udp", "relay", "relay2", "nostr", "tailscale"} {
		t.Run(driver, func(t *testing.T) {
			cfg := p2pConfig{tier: 1, transportName: "tor", transports: map[string]p2p.TransportSpec{
				"direct": {Driver: driver, Tier: 1},
			}}
			ep, _, err := switchP2PTransport(context.Background(), p2pwire.ModeP2PPrivacyTier2, &cfg, "direct", nil, p2pcrypto.PeerPublic{}, nil)
			if err == nil || !strings.Contains(err.Error(), "Tier 2 session forbids") || ep != nil {
				t.Fatalf("active Tier 2 switch accepted: ep=%v err=%v", ep, err)
			}
			if cfg.transportName != "tor" || cfg.tier != 1 {
				t.Fatal("rejected switch mutated config")
			}
		})
	}
}

// startChatStreamPeer exercises the actual TCP framing and PQ handshake. Tor
// mode implements a local SOCKS5 endpoint; no external proxy or DNS is used.
func startChatStreamPeer(t *testing.T, parent context.Context, serverID, clientID *p2pcrypto.PeerIdentity,
	ownerPub ed25519.PublicKey, tor bool,
) (p2p.TransportSpec, *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var accepted atomic.Int32
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer raw.Close()
				stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
				defer stop()
				tier := p2pwire.ModeP2PPrivacyTier1
				if tor {
					tier = p2pwire.ModeP2PPrivacyTier2
					var greeting [3]byte
					if _, err := io.ReadFull(raw, greeting[:]); err != nil {
						return
					}
					if greeting != [3]byte{5, 1, 0} {
						t.Error("unexpected SOCKS greeting")
						return
					}
					if _, err := raw.Write([]byte{5, 0}); err != nil {
						return
					}
					var header [5]byte
					if _, err := io.ReadFull(raw, header[:]); err != nil {
						return
					}
					if header[3] != 3 {
						t.Error("Tor must use remote domain resolution")
						return
					}
					addr := make([]byte, int(header[4])+2)
					if _, err := io.ReadFull(raw, addr); err != nil {
						return
					}
					if !strings.HasSuffix(string(addr[:len(addr)-2]), ".onion") {
						t.Error("Tor target was not onion")
						return
					}
					if _, err := raw.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
						return
					}
				}
				fc := p2p.WrapStreamFrameConn(raw)
				ep, err := p2p.AcceptSession(ctx, fc, serverID, []p2pcrypto.PeerPublic{clientID.Public()}, tier, nil)
				if err != nil {
					return
				}
				for ctx.Err() == nil {
					err := ep.ServeOneTurn(ctx, []ed25519.PublicKey{ownerPub}, time.Millisecond, false,
						func(_ context.Context, p p2pwire.PromptEnvelope, _ func(string)) (string, error) {
							return p.SessionID + ":" + p.Payload, nil
						})
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	if tor {
		return p2p.TransportSpec{Driver: "tor", Tier: 2, Proxy: ln.Addr().String(), Addr: strings.Repeat("a", 56) + ".onion:443"}, &accepted
	}
	return p2p.TransportSpec{Driver: "tailscale", Tier: 1, Mode: "system", Addr: ln.Addr().String()}, &accepted
}

type transportOTAProbe struct {
	checks  atomic.Int32
	runs    atomic.Int32
	started chan struct{}
	block   bool
}

func (o *transportOTAProbe) Summary() string { return "enabled" }
func (o *transportOTAProbe) CheckNewer(ctx context.Context) (string, bool) {
	o.checks.Add(1)
	if o.block {
		close(o.started)
		<-ctx.Done()
		// A callback returning an update on cancellation must not trigger install.
		return "cancelled-update", true
	}
	return "", false
}
func (o *transportOTAProbe) RunCommand(context.Context, string) (string, bool, error) {
	o.runs.Add(1)
	return "OTA active", false, nil
}

func TestP2PTransportTier2DisablesOTAAndLocksSession(t *testing.T) {
	_, clientID, serverID, ownerPub, _, _, _ := setupP2PTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tor, _ := startChatStreamPeer(t, ctx, serverID, clientID, ownerPub, true)
	cfg := p2pConfig{tier: 1, timeout: time.Second, transports: map[string]p2p.TransportSpec{
		"tor": tor, "udp": {Driver: "udp", Tier: 1, Addr: "127.0.0.1:1"},
	}}
	conn := newP2PConnector(ctx, cfg, clientID, serverID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, nil)
	defer conn.Close()
	probe := &transportOTAProbe{block: true, started: make(chan struct{})}
	var ota p2pOTA = probe
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	originalTicker := ticker
	var ticks <-chan time.Time = ticker.C
	var checks p2pOTAChecks
	defer checks.Stop()
	checks.Start(ctx, ota, make(chan string, 1))
	select {
	case <-probe.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := switchP2PSessionTransport(ctx, conn, &cfg, "tor", &ota, &ticker, &ticks, &checks); err != nil {
		t.Fatal(err)
	}
	if ota != nil || ticker != nil || ticks != nil || checks.done != nil {
		t.Fatal("Tier 2 retained OTA state or a running worker")
	}
	if cfg.tier != 2 || conn.Config().tier != 2 || conn.Tier() != p2pwire.ModeP2PPrivacyTier2 {
		t.Fatal("Tier 2 was not latched into reconnect config")
	}
	// Restarting the disabled scheduler must not call either OTA method.
	checks.Start(ctx, ota, make(chan string, 1))
	if probe.checks.Load() != 1 || probe.runs.Load() != 0 {
		t.Fatalf("OTA leaked across transition: checks=%d runs=%d", probe.checks.Load(), probe.runs.Load())
	}
	// Allow a tick already queued before Stop, but no future ticks.
	select {
	case <-originalTicker.C:
	default:
	}
	select {
	case <-originalTicker.C:
		t.Fatal("stopped OTA ticker delivered a new tick")
	case <-time.After(30 * time.Millisecond):
	}
	if _, err := conn.SwitchTransport(ctx, cfg, "udp"); err == nil {
		t.Fatal("Tier 2 session switched back to UDP")
	}
}

func TestP2PTransportCommandsDisableOTAInBothFrontends(t *testing.T) {
	for _, tui := range []bool{false, true} {
		name := "line"
		if tui {
			name = "tui"
		}
		t.Run(name, func(t *testing.T) {
			_, clientID, serverID, ownerPub, _, _, ownerPath := setupP2PTestKeys(t)
			ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerPath)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			direct, _ := startChatStreamPeer(t, ctx, serverID, clientID, ownerPub, false)
			tor, accepted := startChatStreamPeer(t, ctx, serverID, clientID, ownerPub, true)
			cfg := p2pConfig{tier: 1, timeout: time.Second, transportName: "direct", transportSpec: &direct,
				transports: map[string]p2p.TransportSpec{"direct": direct, "direct2": direct, "tor": tor}}
			fc, err := dialP2PBearer(ctx, cfg, clientID, serverID.Public())
			if err != nil {
				t.Fatal(err)
			}
			ep, err := p2p.DialSession(ctx, fc, clientID, serverID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
			if err != nil {
				_ = fc.Close()
				t.Fatal(err)
			}
			conn := newP2PConnector(ctx, cfg, clientID, serverID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
			defer conn.Close()
			probe := &transportOTAProbe{}
			script := []string{"/new preserved-session", "/update", "/transport direct2", "/update", "/transport tor", "/update", "/transport direct", "/reconnect", "/status", "/help", "/quit"}
			var out, errw bytes.Buffer
			if tui {
				lines := make(chan string, len(script))
				for _, line := range script {
					lines <- line
				}
				close(lines)
				lv := newLiveWith(&out, 120, 40, palette{}, time.Now, nil, false)
				pr := newPrinter(lv, false)
				code, _, _ := runP2PLiveLoop(ctx, conn, ownerPriv, cfg, conn.Tier(), nil, probe, lv, pr, lines)
				if code != 0 {
					t.Fatalf("TUI exited %d", code)
				}
				out.Reset()
				for _, line := range lv.lines {
					out.WriteString(line.text + "\n")
				}
			} else {
				code, _ := runP2PLoop(ctx, conn, ownerPriv, cfg, conn.Tier(), nil, probe, strings.NewReader(strings.Join(script, "\n")+"\n"), &out, &errw)
				if code != 0 {
					t.Fatalf("line loop exited %d: %s", code, errw.String())
				}
			}
			if conn.Tier() != p2pwire.ModeP2PPrivacyTier2 || accepted.Load() != 2 || conn.ReconnectCount() != 1 {
				t.Fatalf("switch/reconnect did not stay on Tor: tier=%v accepted=%d reconnects=%d", conn.Tier(), accepted.Load(), conn.ReconnectCount())
			}
			if probe.runs.Load() != 2 || probe.checks.Load() > 1 {
				t.Fatalf("OTA after switch: runs=%d checks=%d", probe.runs.Load(), probe.checks.Load())
			}
			text := out.String() + errw.String()
			for _, want := range []string{"transport=tor", "bearer=tor-socks5", "session=preserved-session", "reconnects=1", "ota=disabled", "Tier 2 session forbids", "/reconnect", "/transport"} {
				if !strings.Contains(text, want) {
					t.Errorf("missing %q in %s", want, text)
				}
			}
		})
	}
}

type testLineWriter struct {
	mu sync.Mutex
	ch chan string
}

func (w *testLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if line != "" {
			select {
			case w.ch <- line:
			default:
			}
		}
	}
	return len(p), nil
}

func startMultiListenerForTest(
	ctx context.Context,
	specs []p2p.TransportSpec,
	serverID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	ownerPub ed25519.PublicKey,
	handler p2p.InteractiveTurnHandler,
	readyW io.Writer,
) (<-chan error, func()) {
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	nodeErr := make(chan error, 1)
	go func() {
		defer close(nodeErr)
		nodeErr <- p2p.ServeMultiListeners(
			nodeCtx,
			specs,
			serverID,
			allowedPeers,
			p2pwire.ModeP2PPrivacyTier1,
			nil,
			[]ed25519.PublicKey{ownerPub},
			false,
			10*time.Second,
			handler,
			readyW,
		)
	}()
	return nodeErr, func() {
		nodeCancel()
		<-nodeErr
	}
}

func TestStartMultiListenerForTestEarlyExitCleanupDoesNotDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	ownerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Early-exit path: ServeMultiListeners fails before READY, the caller
	// consumes the single error from nodeErr, and deferred stopNode() must not block.
	nodeErr, stopNode := startMultiListenerForTest(
		ctx,
		[]p2p.TransportSpec{{Driver: "nonexistent-driver"}},
		serverID,
		[]p2pcrypto.PeerPublic{clientID.Public()},
		ownerPub,
		nil,
		nil,
	)

	select {
	case err := <-nodeErr:
		if err == nil {
			t.Fatal("expected error from invalid listener spec")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for early node exit")
	}

	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		stopNode()
	}()
	select {
	case <-cleanupDone:
	case <-time.After(2 * time.Second):
		t.Fatal("deferred cleanup deadlocked after consuming early nodeErr")
	}

	// Normal cancel-and-wait path: start a valid listener, wait for READY, then stop cleanly.
	readyCh := make(chan string, 2)
	readyW := &testLineWriter{ch: readyCh}
	okErr, okStop := startMultiListenerForTest(
		ctx,
		[]p2p.TransportSpec{{Driver: "tailscale", Mode: "system", Addr: "127.0.0.1:0"}},
		serverID,
		[]p2pcrypto.PeerPublic{clientID.Public()},
		ownerPub,
		nil,
		readyW,
	)
	select {
	case line := <-readyCh:
		if !strings.HasPrefix(line, "READY TAILSCALE-SYSTEM ") {
			t.Fatalf("unexpected ready line: %q", line)
		}
	case err := <-okErr:
		t.Fatalf("unexpected early exit: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for READY")
	}

	normalDone := make(chan struct{})
	go func() {
		defer close(normalDone)
		okStop()
	}()
	select {
	case <-normalDone:
	case <-time.After(2 * time.Second):
		t.Fatal("normal cancel-and-wait cleanup timed out")
	}
}
