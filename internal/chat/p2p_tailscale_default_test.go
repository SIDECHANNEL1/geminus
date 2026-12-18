package chat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/honcho/honchotest"
	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
	"github.com/SIDECHANNEL1/geminus/internal/updates"
)

type identityOnlyHome struct {
	home         string
	clientID     *p2pcrypto.PeerIdentity
	clientIDPath string
	ownerPub     ed25519.PublicKey
	ownerPriv    ed25519.PrivateKey
	ownerKeyPath string
}

func setupIdentityOnlyHermesHome(t *testing.T) identityOnlyHome {
	t.Helper()
	running(t, "0.8.0-beta.6")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(profile.EnvHermesHome, home)
	t.Setenv(profile.EnvLocalConfig, filepath.Join(home, "geminus.json"))
	t.Setenv("HONCHO_API_KEY", "")

	if err := os.MkdirAll(filepath.Join(home, "p2p", "peers"), 0o700); err != nil {
		t.Fatal(err)
	}
	clientID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	clientIDPath := filepath.Join(home, "p2p", "identity.key")
	if err := p2pcrypto.SaveIdentity(clientIDPath, clientID); err != nil {
		t.Fatal(err)
	}
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ownerKeyPath := filepath.Join(home, profile.HumanKeyFile)
	if err := p2pcrypto.WritePrivateFileAtomic(ownerKeyPath, []byte(hex.EncodeToString(ownerPriv.Seed()))); err != nil {
		t.Fatal(err)
	}
	return identityOnlyHome{
		home:         home,
		clientID:     clientID,
		clientIDPath: clientIDPath,
		ownerPub:     ownerPub,
		ownerPriv:    ownerPriv,
		ownerKeyPath: ownerKeyPath,
	}
}

func startLoopbackSystemTailscaleResponder(
	t *testing.T,
	ctx context.Context,
	home string,
	ins *routerMockTailscaleInspector,
	peerName, peerIPStr string,
	allowedPeers []p2pcrypto.PeerPublic,
	ownerPub ed25519.PublicKey,
	initialRep p2p.TailscalePathReport,
	replyPrefix string,
) (serverID *p2pcrypto.PeerIdentity, dialAddr string, stopFn func()) {
	t.Helper()
	var err error
	serverID, err = p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := json.Marshal(serverID.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "p2p", "peers", peerName+".pub.json"), pubRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	readyCh := make(chan string, 2)
	readyW := &testLineWriter{ch: readyCh}
	nodeErr, stopNode := startMultiListenerForTest(
		ctx,
		[]p2p.TransportSpec{{Driver: "tailscale", Mode: "system", Addr: "127.0.0.1:0"}},
		serverID,
		allowedPeers,
		ownerPub,
		func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string), _ p2p.AskCallback) (string, error) {
			out := replyPrefix + p.Payload
			emit(out)
			return out, nil
		},
		readyW,
	)
	select {
	case line := <-readyCh:
		dialAddr = strings.TrimSpace(strings.TrimPrefix(line, "READY TAILSCALE-SYSTEM "))
	case nerr := <-nodeErr:
		t.Fatalf("tailscale-system responder %s exited early: %v", peerName, nerr)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s READY", peerName)
	}

	ip := netip.MustParseAddr(peerIPStr)
	initialRep.PeerIP = ip
	initialRep.PeerHostName = peerName
	initialRep.PeerDNSName = peerName + ".tailnet.ts.net"
	ins.setPeer(peerName, p2p.TailscalePeerInfo{
		HostName:     peerName,
		DNSName:      peerName + ".tailnet.ts.net",
		IP:           ip,
		TailscaleIPs: []netip.Addr{ip},
		Online:       true,
		CurAddr:      initialRep.Endpoint,
		Relay:        initialRep.DERPRegionCode,
		DialAddr:     dialAddr,
	}, initialRep)
	return serverID, dialAddr, stopNode
}

func TestZeroFlagIdentityOnlyTailscaleDefaultSession(t *testing.T) {
	env := setupIdentityOnlyHermesHome(t)

	// Explicitly confirm neither geminus.json nor p2p/routes exists on disk.
	if _, err := os.Stat(filepath.Join(env.home, "geminus.json")); !os.IsNotExist(err) {
		t.Fatalf("expected no geminus.json in zero-config home, got err=%v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ins := newRouterMockTailscaleInspector()
	restoreIns := p2p.SetSystemTailscaleInspector(ins)
	defer restoreIns()

	_, _, stopMirai := startLoopbackSystemTailscaleResponder(
		t, ctx, env.home, ins,
		"mirai", "100.101.102.33",
		[]p2pcrypto.PeerPublic{env.clientID.Public()},
		env.ownerPub,
		p2p.TailscalePathReport{
			Kind:     p2p.PathDirect,
			Endpoint: "203.0.113.33:41641",
			Latency:  3800 * time.Microsecond,
		},
		"MIRAI_OK:",
	)
	defer stopMirai()

	input := strings.Join([]string{
		"HELLO_ZERO_FLAG",
		"/status",
		"/proof",
		"SECOND_TURN",
		"/quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"mirai"}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("zero-flag geminus mirai exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"geminus p2p connected (tier1 · tailscale-system",
		"DIRECT P2P (203.0.113.33:41641, 3.8ms)",
		"MIRAI_OK:HELLO_ZERO_FLAG",
		"transport=tailscale bearer=tailscale-system path=direct endpoint=203.0.113.33:41641 rtt=3.8ms derp=none",
		"honcho=disabled ota=disabled",
		"network_path:  DIRECT P2P",
		"sibyl_relay:   not used",
		"MIRAI_OK:SECOND_TURN",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in zero-flag session output, got:\n%s", want, out)
		}
	}
}

func TestTailscaleDefaultZeroHonchoZeroLegacyRelayZeroBackgroundOTA(t *testing.T) {
	env := setupIdentityOnlyHermesHome(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Mock Honcho server behind atomic request counter + valid honcho.json & geminise.json.
	honchoSrv := honchotest.New("h1karu", "mirai", "unknown-peer", "chrome")
	defer honchoSrv.Close()
	backendURL, err := url.Parse(honchoSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var honchoRequests atomic.Int32
	honchoProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		honchoRequests.Add(1)
		httputil.NewSingleHostReverseProxy(backendURL).ServeHTTP(w, r)
	}))
	defer honchoProxy.Close()

	secretHex := strings.Repeat("44", 32)
	honchoCfg, _ := json.Marshal(map[string]any{
		"baseUrl":   honchoProxy.URL,
		"workspace": honchoSrv.Workspace,
		"apiKey":    "test-key",
		"aiPeer":    "chrome",
		"peerName":  "h1karu",
	})
	geminiseCfg, _ := json.Marshal(map[string]any{
		"from":    "chrome",
		"members": map[string]string{"h1karu": "human", "chrome": "agent", "mirai": "agent", "unknown-peer": "agent"},
		"secret":  secretHex,
	})
	if err := os.WriteFile(filepath.Join(env.home, "honcho.json"), honchoCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.home, "geminise.json"), geminiseCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Mock Sibyl WSS blind relay behind atomic request counter.
	relayBackend := p2p.NewBlindRelayServer("/v1/events")
	var relayRequests atomic.Int32
	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayRequests.Add(1)
		relayBackend.ServeHTTP(w, r)
	}))
	defer relaySrv.Close()
	wsURL := "ws" + strings.TrimPrefix(relaySrv.URL, "http") + "/v1/events"
	slotC2SHex, slotC2S := mustRandomRelaySlotHex(t)
	slotS2CHex, slotS2C := mustRandomRelaySlotHex(t)

	// 3. Mock OTA server behind atomic request counter.
	var otaRequests atomic.Int32
	otaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otaRequests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer otaSrv.Close()
	t.Setenv(updates.EnvBase, otaSrv.URL)

	// 4. Write a legacy geminus.json containing default_transport: "relay",
	// flat relay fields, and a stale per-peer tsnet entry.
	legacyCfg := profile.LocalConfig{
		Channel: updates.ChannelBeta,
		P2P: &profile.LocalP2PConfig{
			Peers: map[string]profile.LocalP2PPeer{
				"mirai": {
					DefaultTransport: "relay",
					Relay:            wsURL,
					SlotIn:           slotS2CHex,
					SlotOut:          slotC2SHex,
					Transports: map[string]profile.TransportRouteConfig{
						"relay": {
							URL:     wsURL,
							SlotIn:  slotS2CHex,
							SlotOut: slotC2SHex,
						},
						"tailscale": {
							Mode:     "tsnet",
							StateDir: filepath.Join(env.home, "stale-tsnet"),
							Addr:     "mirai:8653",
						},
					},
				},
			},
		},
	}
	if err := profile.SaveLocalConfig(legacyCfg); err != nil {
		t.Fatal(err)
	}

	ins := newRouterMockTailscaleInspector()
	restoreIns := p2p.SetSystemTailscaleInspector(ins)
	defer restoreIns()

	serverID, _, stopMirai := startLoopbackSystemTailscaleResponder(
		t, ctx, env.home, ins,
		"mirai", "100.101.102.44",
		[]p2pcrypto.PeerPublic{env.clientID.Public()},
		env.ownerPub,
		p2p.TailscalePathReport{
			Kind:     p2p.PathDirect,
			Endpoint: "203.0.113.44:41641",
			Latency:  5100 * time.Microsecond,
		},
		"TS_MIRAI:",
	)
	defer stopMirai()

	// Normal `geminus mirai` must ignore legacy relay + stale tsnet, surface
	// the migration notice, connect over tailscale-system, and make ZERO calls
	// to Honcho, Sibyl WSS relay, or the OTA server.
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"mirai"}, strings.NewReader("NO_LEAKS\n/status\n/quit\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("geminus mirai exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"tailscale-system",
		"TS_MIRAI:NO_LEAKS",
		"ota=on-demand",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got:\n%s", want, out)
		}
	}
	if !strings.Contains(strings.ToLower(out), "legacy") {
		t.Fatalf("expected legacy-transport migration notice in output, got:\n%s", out)
	}

	// `geminus unknown-peer` must fail closed without touching Honcho, relay, or OTA.
	var uOut, uErr bytes.Buffer
	uCode := Run(ctx, []string{"unknown-peer"}, strings.NewReader("HI\n"), &uOut, &uErr)
	if uCode != 1 {
		t.Fatalf("expected fail-closed exit 1 for unknown-peer, got %d", uCode)
	}
	if !strings.Contains(uErr.String(), "geminus p2p trust unknown-peer") {
		t.Fatalf("expected trust guidance for unknown-peer, got stderr=%q", uErr.String())
	}

	if honchoRequests.Load() != 0 {
		t.Fatalf("expected 0 Honcho HTTP/WS requests, got %d", honchoRequests.Load())
	}
	if relayRequests.Load() != 0 {
		t.Fatalf("expected 0 legacy Sibyl WSS relay requests, got %d", relayRequests.Load())
	}
	if otaRequests.Load() != 0 {
		t.Fatalf("expected 0 background OTA HTTP requests, got %d", otaRequests.Load())
	}

	// On-demand `/update versions` works when explicitly invoked by the user.
	stdout.Reset()
	stderr.Reset()
	code = Run(ctx, []string{"mirai"}, strings.NewReader("/update versions\n/quit\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("on-demand /update session exit %d stderr=%q", code, stderr.String())
	}
	if otaRequests.Load() == 0 {
		t.Fatal("expected on-demand /update versions to contact OTA server when explicitly requested")
	}

	// Explicit `p2p.auto_update_check: true` enables startup background OTA checks.
	otaRequests.Store(0)
	autoOn := true
	legacyCfg.P2P.AutoUpdateCheck = &autoOn
	if err := profile.SaveLocalConfig(legacyCfg); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = Run(ctx, []string{"mirai"}, strings.NewReader("/status\n/quit\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("auto_update_check=true session exit %d stderr=%q", code, stderr.String())
	}
	if otaRequests.Load() == 0 {
		t.Fatal("expected startup OTA check when p2p.auto_update_check=true is explicitly set")
	}
	if !strings.Contains(stdout.String(), "ota=enabled") {
		t.Fatalf("expected ota=enabled in /status when auto_update_check=true, got:\n%s", stdout.String())
	}

	// Explicit `--transport relay` still works when explicitly passed on the CLI,
	// and its `/proof` output preserves truthful legacy relay output (must NOT
	// claim `sibyl_relay: not used`).
	relayCtx, relayCancel := context.WithCancel(ctx)
	var relayWG sync.WaitGroup
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		rc, derr := p2p.DialRelay1HopContext(relayCtx, wsURL, nil, slotS2C, slotC2S)
		if derr != nil {
			return
		}
		defer func() { _ = rc.Close() }()
		ep, aerr := p2p.AcceptSession(relayCtx, rc, serverID, []p2pcrypto.PeerPublic{env.clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
		if aerr != nil {
			return
		}
		_ = ep.ServeOneTurn(relayCtx, []ed25519.PublicKey{env.ownerPub}, 15*time.Millisecond, false, func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string)) (string, error) {
			out := "EXPLICIT_RELAY:" + p.Payload
			emit(out)
			return out, nil
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && relayBackend.Metrics().ActiveConns < 1 {
		time.Sleep(15 * time.Millisecond)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(ctx, []string{"mirai", "--transport", "relay", "--no-ota"}, strings.NewReader("VIA_RELAY\n/proof\n/quit\n"), &stdout, &stderr)
	relayCancel()
	relayWG.Wait()
	if code != 0 {
		t.Fatalf("explicit --transport relay exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	if relayRequests.Load() == 0 {
		t.Fatal("expected explicit --transport relay to dial relay server")
	}
	if !strings.Contains(stdout.String(), "EXPLICIT_RELAY:VIA_RELAY") {
		t.Fatalf("expected EXPLICIT_RELAY:VIA_RELAY, got:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "sibyl_relay:   not used") {
		t.Fatalf("truthfulness violation: explicit relay /proof claimed sibyl_relay: not used:\n%s", stdout.String())
	}
}

func TestTailscaleDefaultMissingKeysNegativeAuthAndTier2Preservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("missing-identity-owner-and-peer-pub-fail-closed-with-guidance", func(t *testing.T) {
		env := setupIdentityOnlyHermesHome(t)
		peerID, _ := p2pcrypto.GenerateIdentity()
		pubRaw, _ := json.Marshal(peerID.Public())
		peerPubPath := filepath.Join(env.home, "p2p", "peers", "mirai.pub.json")
		if err := os.WriteFile(peerPubPath, pubRaw, 0o644); err != nil {
			t.Fatal(err)
		}

		// 1. Missing identity.key -> fail-closed + geminus p2p init.
		if err := os.Remove(env.clientIDPath); err != nil {
			t.Fatal(err)
		}
		var out, errw bytes.Buffer
		if code := Run(ctx, []string{"mirai"}, strings.NewReader(""), &out, &errw); code != 1 || !strings.Contains(errw.String(), "geminus p2p init") {
			t.Fatalf("missing identity.key: code=%d stderr=%q", code, errw.String())
		}
		if err := p2pcrypto.SaveIdentity(env.clientIDPath, env.clientID); err != nil {
			t.Fatal(err)
		}

		// 2. Missing geminus_human.key -> fail-closed + geminus p2p init.
		if err := os.Remove(env.ownerKeyPath); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errw.Reset()
		if code := Run(ctx, []string{"mirai"}, strings.NewReader(""), &out, &errw); code != 1 || !strings.Contains(errw.String(), "geminus p2p init") {
			t.Fatalf("missing geminus_human.key: code=%d stderr=%q", code, errw.String())
		}
		if err := p2pcrypto.WritePrivateFileAtomic(env.ownerKeyPath, []byte(hex.EncodeToString(env.ownerPriv.Seed()))); err != nil {
			t.Fatal(err)
		}

		// 3. Missing <peer>.pub.json -> fail-closed + geminus p2p trust.
		out.Reset()
		errw.Reset()
		if code := Run(ctx, []string{"ghost"}, strings.NewReader(""), &out, &errw); code != 1 || !strings.Contains(errw.String(), "geminus p2p trust ghost") {
			t.Fatalf("missing ghost.pub.json: code=%d stderr=%q", code, errw.String())
		}
	})

	t.Run("negative-auth-over-system-tailscale-rejects-unallowlisted-wrong-server-wrong-owner-and-a4-redirection", func(t *testing.T) {
		env := setupIdentityOnlyHermesHome(t)
		ins := newRouterMockTailscaleInspector()
		restoreIns := p2p.SetSystemTailscaleInspector(ins)
		defer restoreIns()

		otherClient, _ := p2pcrypto.GenerateIdentity()

		// 1. Client identity not in server's allowedPeers -> immediate fail-closed exit 1.
		_, _, stopUnallowlisted := startLoopbackSystemTailscaleResponder(
			t, ctx, env.home, ins,
			"locked-peer", "100.101.102.61",
			[]p2pcrypto.PeerPublic{otherClient.Public()},
			env.ownerPub,
			p2p.TailscalePathReport{Kind: p2p.PathDirect, Endpoint: "203.0.113.61:41641"},
			"LOCKED:",
		)
		defer stopUnallowlisted()

		var out, errw bytes.Buffer
		if code := Run(ctx, []string{"locked-peer"}, strings.NewReader("HI\n"), &out, &errw); code == 0 {
			t.Fatal("expected unallowlisted client identity to fail closed")
		}

		// 2. Wrong pinned server PeerPublic in <peer>.pub.json -> Noise_IK static mismatch fail-closed.
		_, _, stopReal := startLoopbackSystemTailscaleResponder(
			t, ctx, env.home, ins,
			"spoofed-peer", "100.101.102.62",
			[]p2pcrypto.PeerPublic{env.clientID.Public()},
			env.ownerPub,
			p2p.TailscalePathReport{Kind: p2p.PathDirect, Endpoint: "203.0.113.62:41641"},
			"SPOOF:",
		)
		defer stopReal()
		impostorID, _ := p2pcrypto.GenerateIdentity()
		wrongPubRaw, _ := json.Marshal(impostorID.Public())
		if err := os.WriteFile(filepath.Join(env.home, "p2p", "peers", "spoofed-peer.pub.json"), wrongPubRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errw.Reset()
		if code := Run(ctx, []string{"spoofed-peer"}, strings.NewReader("HI\n"), &out, &errw); code == 0 {
			t.Fatal("expected wrong pinned server public key to fail closed")
		}

		// 3. Wrong owner Ed25519 key -> Layer 3 prompt signature rejected fail-closed with 0 turns executed.
		trustedOwnerPub, _, _ := ed25519.GenerateKey(rand.Reader)
		_, _, stopWrongOwner := startLoopbackSystemTailscaleResponder(
			t, ctx, env.home, ins,
			"owner-guarded", "100.101.102.63",
			[]p2pcrypto.PeerPublic{env.clientID.Public()},
			trustedOwnerPub,
			p2p.TailscalePathReport{Kind: p2p.PathDirect, Endpoint: "203.0.113.63:41641"},
			"NEVER_RUNS:",
		)
		defer stopWrongOwner()
		out.Reset()
		errw.Reset()
		code := Run(ctx, []string{"owner-guarded"}, strings.NewReader("UNAUTHORIZED_PROMPT\n/quit\n"), &out, &errw)
		if strings.Contains(out.String(), "NEVER_RUNS:") {
			t.Fatalf("unauthorized owner prompt executed on responder:\n%s", out.String())
		}
		if code == 0 && errw.Len() == 0 {
			t.Fatal("expected error from unauthorized owner Ed25519 signature")
		}

		// 4. Cross-peer A4 prompt redirection: prompt signed for peerB sent over
		// an authenticated tailscale-system session with peerA must fail closed.
		peerAID, _ := p2pcrypto.GenerateIdentity()
		peerBID, _ := p2pcrypto.GenerateIdentity()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		var peerAExecuted atomic.Int32
		serverErrCh := make(chan error, 1)
		go func() {
			rawConn, aerr := ln.Accept()
			if aerr != nil {
				serverErrCh <- aerr
				return
			}
			defer func() { _ = rawConn.Close() }()
			fc := p2p.WrapNamedStreamFrameConn(rawConn, "tailscale-system")
			srvEP, serr := p2p.AcceptSession(ctx, fc, peerAID, []p2pcrypto.PeerPublic{env.clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
			if serr != nil {
				serverErrCh <- serr
				return
			}
			serverErrCh <- srvEP.ServeOneTurn(ctx, []ed25519.PublicKey{env.ownerPub}, 15*time.Millisecond, false, func(_ context.Context, _ p2pwire.PromptEnvelope, _ func(string)) (string, error) {
				peerAExecuted.Add(1)
				return "REDIRECTED_EXECUTED", nil
			})
		}()

		rawClient, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rawClient.Close() }()
		clientFC := p2p.WrapNamedStreamFrameConn(rawClient, "tailscale-system")
		clientEP, err := p2p.DialSession(ctx, clientFC, env.clientID, peerAID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
		if err != nil {
			t.Fatal(err)
		}
		redirectedSigned, err := p2pwire.SignPrompt(env.ownerPriv, peerBID.Public().SignPub, p2pwire.PromptEnvelope{
			SessionID: "sess-a4",
			TurnNonce: "nonce-a4",
			Runtime:   "hermes",
			CWD:       ".",
			Payload:   "REDIRECTED_TO_PEER_A",
			Timestamp: time.Now().Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		rawRedirected, err := json.Marshal(redirectedSigned)
		if err != nil {
			t.Fatal(err)
		}
		if err := clientEP.SendEncrypted(ctx, p2pwire.StreamInteractive, p2pcrypto.FrameKindData, rawRedirected); err != nil {
			t.Fatal(err)
		}
		srvErr := <-serverErrCh
		if srvErr == nil || !errors.Is(srvErr, p2pwire.ErrTargetPeerMismatch) {
			t.Fatalf("expected peerA ServeOneTurn to reject cross-peer A4 prompt with ErrTargetPeerMismatch, got %v", srvErr)
		}
		if peerAExecuted.Load() != 0 {
			t.Fatalf("cross-peer redirected prompt executed %d times, want 0", peerAExecuted.Load())
		}
	})

	t.Run("tier2-tor-peer-stays-strictly-on-tor-and-never-downgrades-to-tailscale", func(t *testing.T) {
		env := setupIdentityOnlyHermesHome(t)
		torServerID, _ := p2pcrypto.GenerateIdentity()
		pubRaw, _ := json.Marshal(torServerID.Public())
		if err := os.WriteFile(filepath.Join(env.home, "p2p", "peers", "nyx.pub.json"), pubRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		torSpec, accepted := startChatStreamPeer(t, ctx, torServerID, env.clientID, env.ownerPub, true)
		cfg := profile.LocalConfig{
			P2P: &profile.LocalP2PConfig{
				Peers: map[string]profile.LocalP2PPeer{
					"nyx": {
						Tier:      2,
						TorSOCKS5: torSpec.Proxy,
						Onion:     torSpec.Addr,
					},
				},
			},
		}
		if err := profile.SaveLocalConfig(cfg); err != nil {
			t.Fatal(err)
		}

		var out, errw bytes.Buffer
		code := Run(ctx, []string{"nyx"}, strings.NewReader("TIER2_MSG\n/status\n/quit\n"), &out, &errw)
		if code != 0 {
			t.Fatalf("Tier 2 geminus nyx exit %d stderr=%q stdout=%q", code, errw.String(), out.String())
		}
		if accepted.Load() != 1 {
			t.Fatalf("expected 1 Tor SOCKS5 connection, got %d", accepted.Load())
		}
		for _, want := range []string{
			"mode=tier2",
			"transport=tor",
			"bearer=tor-socks5",
			"path=relayed(tor)",
			"ota=disabled",
			":TIER2_MSG",
		} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("expected %q in Tier 2 output, got:\n%s", want, out.String())
			}
		}
	})
}

func TestTailscalePathTruthDirectDERPUnverifiedAcrossLineTUIAndVerify(t *testing.T) {
	env := setupIdentityOnlyHermesHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ins := newRouterMockTailscaleInspector()
	restoreIns := p2p.SetSystemTailscaleInspector(ins)
	defer restoreIns()

	miraiServerID, miraiDialAddr, stopMirai := startLoopbackSystemTailscaleResponder(
		t, ctx, env.home, ins,
		"mirai", "100.101.102.77",
		[]p2pcrypto.PeerPublic{env.clientID.Public()},
		env.ownerPub,
		p2p.TailscalePathReport{
			Kind:             p2p.PathDERP,
			DERPRegionCode:   "tok",
			DERPRegionID:     7,
			Latency:          28500 * time.Microsecond,
			InfeasibleReason: "symmetric NAT blocked direct UDP",
		},
		"MIRAI:",
	)
	defer stopMirai()

	_, _, stopDirect := startLoopbackSystemTailscaleResponder(
		t, ctx, env.home, ins,
		"hikari", "100.101.102.78",
		[]p2pcrypto.PeerPublic{env.clientID.Public()},
		env.ownerPub,
		p2p.TailscalePathReport{
			Kind:     p2p.PathDirect,
			Endpoint: "198.51.100.78:41641",
			Latency:  2400 * time.Microsecond,
		},
		"HIKARI:",
	)
	defer stopDirect()

	_, _, stopUnknown := startLoopbackSystemTailscaleResponder(
		t, ctx, env.home, ins,
		"kuro", "100.101.102.79",
		[]p2pcrypto.PeerPublic{env.clientID.Public()},
		env.ownerPub,
		p2p.TailscalePathReport{
			Kind:             p2p.PathUnknown,
			InfeasibleReason: "LocalAPI probe unavailable",
		},
		"KURO:",
	)
	defer stopUnknown()

	// 1. `geminus verify` surfaces cryptographic self-tests + per-peer path truth.
	var vOut, vErr bytes.Buffer
	if code := Run(ctx, []string{"verify"}, strings.NewReader(""), &vOut, &vErr); code != 0 {
		t.Fatalf("geminus verify exit %d stderr=%q stdout=%q", code, vErr.String(), vOut.String())
	}
	verifyText := vOut.String()
	for _, want := range []string{
		"VERIFIED: 6/6",
		"Tailscale P2P (mode=system",
		"background_ota=disabled (on-demand only)",
		"hikari",
		"DIRECT P2P (198.51.100.78:41641, 2.4ms)",
		"mirai",
		"⚠ RELAYED via Tailscale DERP (tok#7) — direct UDP P2P infeasible",
		"kuro",
		"UNVERIFIED",
	} {
		if !strings.Contains(verifyText, want) {
			t.Fatalf("expected %q in geminus verify output, got:\n%s", want, verifyText)
		}
	}

	// 2. Line mode on DERP peer `mirai` + UNVERIFIED peer `kuro`: never claims direct P2P.
	var lOut, lErr bytes.Buffer
	if code := Run(ctx, []string{"mirai"}, strings.NewReader("/status\n/proof\n/quit\n"), &lOut, &lErr); code != 0 {
		t.Fatalf("line mode DERP mirai exit %d stderr=%q", code, lErr.String())
	}
	for _, want := range []string{
		"⚠ RELAYED via Tailscale DERP (tok#7) — direct UDP P2P infeasible (rtt=28.5ms)",
		"path=relayed(tailscale-derp:tok#7) endpoint=none rtt=28.5ms",
		`direct_infeasible="symmetric NAT blocked direct UDP"`,
		"RELAYED via Tailscale DERP",
		"sibyl_relay:   not used",
	} {
		if !strings.Contains(lOut.String(), want) {
			t.Fatalf("expected %q in line mode DERP output, got:\n%s", want, lOut.String())
		}
	}
	if strings.Contains(lOut.String(), "network_path:  DIRECT P2P") {
		t.Fatalf("DERP session falsely claimed DIRECT P2P in /proof:\n%s", lOut.String())
	}

	lOut.Reset()
	lErr.Reset()
	if code := Run(ctx, []string{"kuro"}, strings.NewReader("/status\n/proof\n/quit\n"), &lOut, &lErr); code != 0 {
		t.Fatalf("line mode UNVERIFIED kuro exit %d stderr=%q", code, lErr.String())
	}
	for _, want := range []string{
		"UNVERIFIED",
		"path=unknown(unverified)",
	} {
		if !strings.Contains(lOut.String(), want) {
			t.Fatalf("expected %q in line mode UNVERIFIED output, got:\n%s", want, lOut.String())
		}
	}

	// 3. Rich TUI mode (`runP2PRichLoop` with live banner): starts on DERP, verifies
	// banner subtitle + `/status` + `/proof`, upgrades path to DIRECT P2P on `/reconnect`,
	// and verifies both transition notice and live banner subtitle update.
	spec := p2p.TransportSpec{Driver: "tailscale", Mode: "system", Hostname: "mirai", Addr: "mirai:8653"}
	cfg := p2pConfig{
		enabled:       true,
		peerName:      "mirai",
		tier:          1,
		transportName: "tailscale",
		transportSpec: &spec,
		transports:    map[string]p2p.TransportSpec{"tailscale": spec},
		runtime:       "hermes",
		cwd:           ".",
		timeout:       5 * time.Second,
		turnTimeout:   5 * time.Second,
	}
	fc, err := dialP2PBearer(ctx, cfg, env.clientID, miraiServerID.Public())
	if err != nil {
		t.Fatal(err)
	}
	ep, err := p2p.DialSession(ctx, fc, env.clientID, miraiServerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		_ = fc.Close()
		t.Fatal(err)
	}
	conn := newP2PConnector(ctx, cfg, env.clientID, miraiServerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
	defer conn.Close()

	var tuiBuf bytes.Buffer
	_, mascot := opening(os.Getenv, false, time.Now(), 1)
	lv := newLiveWith(&tuiBuf, 120, 40, palette{}, time.Now, nil, false)
	lv.banner = mascot
	pr := newPrinter(lv, false)

	lines := make(chan string, 8)
	doneCh := make(chan int, 1)
	go func() {
		code, _, _ := runP2PRichLoop(ctx, conn, env.ownerPriv, cfg, conn.Tier(), nil, nil, lv, pr, lines)
		doneCh <- code
	}()

	// Wait until /status and /proof have both finished rendering while DERP-relayed.
	lines <- "/status"
	lines <- "/proof"
	deadline := time.Now().Add(3 * time.Second)
	proofRendered := false
	for time.Now().Before(deadline) {
		lv.mu.Lock()
		for _, ln := range lv.lines {
			if strings.Contains(ln.text, "sibyl_relay:   not used") {
				proofRendered = true
				break
			}
		}
		lv.mu.Unlock()
		if proofRendered {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !proofRendered {
		t.Fatal("timed out waiting for rich TUI /proof output before reconnect")
	}
	lv.mu.Lock()
	var initialSubtitle string
	if lv.banner != nil && len(lv.banner.lines) >= 2 {
		initialSubtitle = lv.banner.lines[1]
	}
	lv.mu.Unlock()
	if !strings.Contains(initialSubtitle, "RELAYED via Tailscale DERP (tok#7)") {
		t.Fatalf("expected TUI banner subtitle to warn of DERP relay, got %q", initialSubtitle)
	}

	// Simulate NAT hole-punch succeeding and re-evaluate via /reconnect.
	ip := netip.MustParseAddr("100.101.102.77")
	ins.setPeer("mirai", p2p.TailscalePeerInfo{
		HostName:     "mirai",
		DNSName:      "mirai.tailnet.ts.net",
		IP:           ip,
		TailscaleIPs: []netip.Addr{ip},
		Online:       true,
		CurAddr:      "198.51.100.77:41641",
		DialAddr:     miraiDialAddr,
	}, p2p.TailscalePathReport{
		Kind:         p2p.PathDirect,
		PeerIP:       ip,
		PeerHostName: "mirai",
		PeerDNSName:  "mirai.tailnet.ts.net",
		Endpoint:     "198.51.100.77:41641",
		Latency:      2900 * time.Microsecond,
	})

	lines <- "/reconnect"
	lines <- "/status"
	lines <- "/quit"
	close(lines)

	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("runP2PRichLoop exited %d", code)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for runP2PRichLoop")
	}

	lv.mu.Lock()
	var finalSubtitle string
	if lv.banner != nil && len(lv.banner.lines) >= 2 {
		finalSubtitle = lv.banner.lines[1]
	}
	var transcript strings.Builder
	for _, ln := range lv.lines {
		transcript.WriteString(ln.text)
		transcript.WriteByte('\n')
	}
	lv.mu.Unlock()

	if !strings.Contains(finalSubtitle, "DIRECT P2P (198.51.100.77:41641, 2.9ms)") {
		t.Fatalf("expected TUI banner subtitle to update to DIRECT P2P after /reconnect, got %q", finalSubtitle)
	}
	tuiText := transcript.String()
	for _, want := range []string{
		"path=relayed(tailscale-derp:tok#7)",
		"Tailscale path upgraded: DERP (tok#7) -> DIRECT P2P (198.51.100.77:41641, 2.9ms)",
		"path=direct endpoint=198.51.100.77:41641 rtt=2.9ms derp=none",
	} {
		if !strings.Contains(tuiText, want) {
			t.Fatalf("expected %q in rich TUI transcript, got:\n%s", want, tuiText)
		}
	}
}

func TestTailscaleSystemMidTurnDropNeverReplaysPrompt(t *testing.T) {
	env := setupIdentityOnlyHermesHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, _ := json.Marshal(serverID.Public())
	if err := os.WriteFile(filepath.Join(env.home, "p2p", "peers", "mirai.pub.json"), pubRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ins := newRouterMockTailscaleInspector()
	ip := netip.MustParseAddr("100.101.102.99")
	ins.setPeer("mirai", p2p.TailscalePeerInfo{
		HostName:     "mirai",
		DNSName:      "mirai.tailnet.ts.net",
		IP:           ip,
		TailscaleIPs: []netip.Addr{ip},
		Online:       true,
		CurAddr:      "203.0.113.99:41641",
		DialAddr:     ln.Addr().String(),
	}, p2p.TailscalePathReport{
		Kind:         p2p.PathDirect,
		PeerIP:       ip,
		PeerHostName: "mirai",
		PeerDNSName:  "mirai.tailnet.ts.net",
		Endpoint:     "203.0.113.99:41641",
		Latency:      3100 * time.Microsecond,
	})
	restoreIns := p2p.SetSystemTailscaleInspector(ins)
	defer restoreIns()

	var nonIdempotentExecutions atomic.Int32
	var dropOnce sync.Once
	srvCtx, srvCancel := context.WithCancel(ctx)
	var srvWG sync.WaitGroup
	var connMu sync.Mutex
	var acceptedConns []net.Conn
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for srvCtx.Err() == nil {
			rawConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			connMu.Lock()
			acceptedConns = append(acceptedConns, rawConn)
			connMu.Unlock()
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer func() { _ = c.Close() }()
				fc := p2p.WrapNamedStreamFrameConn(c, "tailscale-system")
				ep, serr := p2p.AcceptSession(srvCtx, fc, serverID, []p2pcrypto.PeerPublic{env.clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
				if serr != nil {
					return
				}
				for srvCtx.Err() == nil {
					terr := ep.ServeOneTurn(srvCtx, []ed25519.PublicKey{env.ownerPub}, 15*time.Millisecond, false, func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string)) (string, error) {
						if p.Payload == "NON_IDEMPOTENT_MUTATION" {
							nonIdempotentExecutions.Add(1)
							dropped := false
							dropOnce.Do(func() {
								dropped = true
								_ = c.Close()
							})
							if dropped {
								time.Sleep(30 * time.Millisecond)
								return "DROPPED_MID_TURN", nil
							}
						}
						out := "RECOVERED_TS:" + p.Payload
						emit(out)
						return out, nil
					})
					if terr != nil {
						return
					}
				}
			}(rawConn)
		}
	}()
	defer func() {
		srvCancel()
		_ = ln.Close()
		connMu.Lock()
		for _, c := range acceptedConns {
			_ = c.Close()
		}
		connMu.Unlock()
		srvWG.Wait()
	}()

	input := strings.Join([]string{
		"NON_IDEMPOTENT_MUTATION",
		"AFTER_DROP_TURN",
		"/status",
		"/quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"mirai"}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("geminus mirai after mid-turn recovery exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	if got := nonIdempotentExecutions.Load(); got != 1 {
		t.Fatalf("non-idempotent prompt executed %d times after mid-turn drop, want strictly 1 (no replay)", got)
	}
	out := stdout.String()
	for _, want := range []string{
		"in-flight turn was not replayed",
		"RECOVERED_TS:AFTER_DROP_TURN",
		"reconnects=1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in mid-turn recovery output, got:\n%s", want, out)
		}
	}
}
