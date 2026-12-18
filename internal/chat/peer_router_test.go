package chat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

type routerMockTailscalePeer struct {
	info   p2p.TailscalePeerInfo
	report p2p.TailscalePathReport
	err    error
}

type routerMockTailscaleInspector struct {
	mu    sync.RWMutex
	peers map[string]routerMockTailscalePeer
	byIP  map[netip.Addr]p2p.TailscalePathReport
}

func newRouterMockTailscaleInspector() *routerMockTailscaleInspector {
	return &routerMockTailscaleInspector{
		peers: make(map[string]routerMockTailscalePeer),
		byIP:  make(map[netip.Addr]p2p.TailscalePathReport),
	}
}

func (m *routerMockTailscaleInspector) setPeer(name string, info p2p.TailscalePeerInfo, rep p2p.TailscalePathReport) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(name))
	m.peers[key] = routerMockTailscalePeer{info: info, report: rep}
	if info.IP.IsValid() {
		m.byIP[info.IP.Unmap().WithZone("")] = rep
	}
}

func (m *routerMockTailscaleInspector) LocalBindIPs(_ context.Context) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("100.100.100.1")}, nil
}

func (m *routerMockTailscaleInspector) ResolvePeer(_ context.Context, peerName, overrideNode string) (p2p.TailscalePeerInfo, error) {
	target := strings.TrimSpace(overrideNode)
	if target == "" {
		target = strings.TrimSpace(peerName)
	}
	key := strings.ToLower(target)
	m.mu.RLock()
	p, ok := m.peers[key]
	m.mu.RUnlock()
	if !ok {
		return p2p.TailscalePeerInfo{}, p2p.ErrTailscalePeerNotFound
	}
	if p.err != nil {
		return p2p.TailscalePeerInfo{}, p.err
	}
	return p.info, nil
}

func (m *routerMockTailscaleInspector) InspectPeerPath(_ context.Context, peerIP netip.Addr) (p2p.TailscalePathReport, error) {
	norm := peerIP.Unmap().WithZone("")
	m.mu.RLock()
	rep, ok := m.byIP[norm]
	m.mu.RUnlock()
	if !ok {
		return p2p.TailscalePathReport{
			Kind:             p2p.PathUnknown,
			PeerIP:           norm,
			InfeasibleReason: "untracked loopback/test IP",
			CheckedAt:        time.Now(),
		}, nil
	}
	if rep.CheckedAt.IsZero() {
		rep.CheckedAt = time.Now()
	}
	return rep, nil
}

func (m *routerMockTailscaleInspector) InspectPeerPathStatusOnly(ctx context.Context, peerIP netip.Addr) (p2p.TailscalePathReport, error) {
	return m.InspectPeerPath(ctx, peerIP)
}

type routerWorld struct {
	home           string
	honchoRequests *atomic.Int32
	otaRequests    *atomic.Int32
	stopAll        func()
}

func setupRouterZeroHonchoWorld(t *testing.T) *routerWorld {
	t.Helper()
	running(t, "0.8.0-beta.6")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(profile.EnvHermesHome, home)
	t.Setenv(profile.EnvLocalConfig, filepath.Join(home, "geminus.json"))
	t.Setenv("HONCHO_API_KEY", "")

	// 1. Mock OTA HTTP server with atomic request counter.
	var otaRequests atomic.Int32
	otaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otaRequests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Setenv(updates.EnvBase, otaSrv.URL)

	// 2. Legacy Honcho workspace behind a request-counting reverse proxy.
	// Remote Honcho peers: sibyl (also trusted in P2P) and meari (Honcho-only, untrusted in P2P).
	srv := honchotest.New("h1karu", "sibyl", "meari", "chrome")
	backendURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var honchoRequests atomic.Int32
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	honchoProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		honchoRequests.Add(1)
		proxy.ServeHTTP(w, r)
	}))

	secretBytes := bytes.Repeat([]byte{0x55}, 32)
	secretHex := strings.Repeat("55", 32)
	honchoCfg, _ := json.Marshal(map[string]any{
		"baseUrl":   honchoProxy.URL,
		"workspace": srv.Workspace,
		"apiKey":    "test-key",
		"aiPeer":    "chrome",
		"peerName":  "h1karu",
	})
	geminiseCfg, _ := json.Marshal(map[string]any{
		"from":    "chrome",
		"members": map[string]string{"h1karu": "human", "chrome": "agent", "sibyl": "agent", "meari": "agent"},
		"secret":  secretHex,
	})
	if err := os.WriteFile(filepath.Join(home, "honcho.json"), honchoCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "geminise.json"), geminiseCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	for _, peerID := range []string{"sibyl", "meari"} {
		card := wire.NodeCard{
			V:         1,
			TS:        ts,
			Harnesses: []wire.Harness{{ID: "hermes", Name: "Hermes Agent"}},
		}
		card.Sig = wire.Sign(secretBytes, "hermes", wire.NodeLabel(peerID), ts)
		srv.SetPeerMetadata(peerID, wire.NodeKey, card)
	}

	stopBridge := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopBridge:
				return
			case <-time.After(10 * time.Millisecond):
			}
			for _, s := range srv.Sessions() {
				info := asMap(s.Metadata[wire.Kind])
				persona, _ := info["persona"].(string)
				if s.Metadata["kind"] != wire.Kind || (persona != "meari" && persona != "sibyl") || info["pending"] != true {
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
					piece := "HONCHO_" + strings.ToUpper(persona) + ":" + m.Content
					out := wire.Message{V: 1, Role: wire.RoleOutput, Turn: m.ID, Seq: 1, Final: true, OK: true, TS: time.Now().Unix()}
					out.Sig = wire.Sign(secretBytes, piece, wire.OutputLabel(s.ID, m.ID, out.Seq, out.Final, out.OK, out.Native), out.TS)
					srv.Append(s.ID, persona, piece, map[string]any{wire.Kind: out})
					meta.State = wire.StateDone
					srv.SetMetadata(s.ID, m.ID, map[string]any{wire.Kind: meta})
				}
			}
		}
	}()

	// 3. Identity-only local P2P keys and two trusted Tailscale peers (mirai + sibyl),
	// with NO geminus.json transport config.
	if err := os.MkdirAll(filepath.Join(home, "p2p", "peers"), 0o700); err != nil {
		t.Fatal(err)
	}
	clientID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := p2pcrypto.SaveIdentity(filepath.Join(home, "p2p", "identity.key"), clientID); err != nil {
		t.Fatal(err)
	}
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := p2pcrypto.WritePrivateFileAtomic(filepath.Join(home, profile.HumanKeyFile), []byte(hex.EncodeToString(ownerPriv.Seed()))); err != nil {
		t.Fatal(err)
	}

	p2pCtx, p2pCancel := context.WithCancel(context.Background())
	ins := newRouterMockTailscaleInspector()
	restoreIns := p2p.SetSystemTailscaleInspector(ins)

	startPeer := func(name, ipStr string, rep p2p.TailscalePathReport) func() {
		serverID, gerr := p2pcrypto.GenerateIdentity()
		if gerr != nil {
			t.Fatal(gerr)
		}
		pubRaw, _ := json.Marshal(serverID.Public())
		if werr := os.WriteFile(filepath.Join(home, "p2p", "peers", name+".pub.json"), pubRaw, 0o644); werr != nil {
			t.Fatal(werr)
		}
		readyCh := make(chan string, 2)
		readyW := &testLineWriter{ch: readyCh}
		prefix := "P2P_" + strings.ToUpper(name) + ":"
		nodeErr, stopNode := startMultiListenerForTest(
			p2pCtx,
			[]p2p.TransportSpec{{Driver: "tailscale", Mode: "system", Addr: "127.0.0.1:0"}},
			serverID,
			[]p2pcrypto.PeerPublic{clientID.Public()},
			ownerPub,
			func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string), _ p2p.AskCallback) (string, error) {
				out := prefix + p.Payload
				emit(out)
				return out, nil
			},
			readyW,
		)
		var dialAddr string
		select {
		case line := <-readyCh:
			dialAddr = strings.TrimSpace(strings.TrimPrefix(line, "READY TAILSCALE-SYSTEM "))
		case nerr := <-nodeErr:
			t.Fatalf("peer %s listener exited early: %v", name, nerr)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s READY", name)
		}
		ip := netip.MustParseAddr(ipStr)
		rep.PeerIP = ip
		rep.PeerHostName = name
		rep.PeerDNSName = name + ".tailnet.ts.net"
		ins.setPeer(name, p2p.TailscalePeerInfo{
			HostName:     name,
			DNSName:      name + ".tailnet.ts.net",
			IP:           ip,
			TailscaleIPs: []netip.Addr{ip},
			Online:       true,
			CurAddr:      rep.Endpoint,
			Relay:        rep.DERPRegionCode,
			DialAddr:     dialAddr,
		}, rep)
		return stopNode
	}

	stopMirai := startPeer("mirai", "100.101.102.10", p2p.TailscalePathReport{
		Kind:     p2p.PathDirect,
		Endpoint: "203.0.113.10:41641",
		Latency:  4200 * time.Microsecond,
	})
	stopSibyl := startPeer("sibyl", "100.101.102.20", p2p.TailscalePathReport{
		Kind:             p2p.PathDERP,
		DERPRegionCode:   "tok",
		DERPRegionID:     7,
		Latency:          28500 * time.Microsecond,
		InfeasibleReason: "symmetric NAT blocked direct UDP",
	})

	stopAll := func() {
		restoreIns()
		p2pCancel()
		stopMirai()
		stopSibyl()
		close(stopBridge)
		honchoProxy.Close()
		srv.Close()
		otaSrv.Close()
	}

	return &routerWorld{
		home:           home,
		honchoRequests: &honchoRequests,
		otaRequests:    &otaRequests,
		stopAll:        stopAll,
	}
}

func TestBareGeminusAndPersonaListZeroHonchoWithTailscaleSummaries(t *testing.T) {
	w := setupRouterZeroHonchoWorld(t)
	defer w.stopAll()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. `geminus persona` must stay 100% zero-Honcho, omit Honcho-only `meari`,
	// and surface local Tailscale direct-vs-DERP path summaries.
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"persona"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("geminus persona exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"Personas (Tailscale P2P)",
		"mirai",
		"DIRECT P2P (203.0.113.10:41641, 4.2ms)",
		"sibyl",
		"RELAYED via Tailscale DERP (tok#7)",
		"[P2P]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in geminus persona output, got:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"meari", "[Honcho]"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("unexpected Honcho leak %q in geminus persona output:\n%s", forbidden, out)
		}
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests on geminus persona, got %d", got)
	}
	if got := w.otaRequests.Load(); got != 0 {
		t.Fatalf("expected 0 background OTA requests on geminus persona, got %d", got)
	}

	// 2. Bare `geminus` (with zero CLI flags, including no --no-ota) must present
	// only trusted Tailscale P2P peers, dial the chosen peer over tailscale-system,
	// and make zero Honcho and zero background OTA HTTP calls.
	stdout.Reset()
	stderr.Reset()
	code = Run(ctx, nil, strings.NewReader("mirai\nPING_MIRAI\n/quit\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("bare geminus -> mirai exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	out = stdout.String()
	for _, want := range []string{
		"Personas (Tailscale P2P)",
		"mirai",
		"sibyl",
		"tailscale-system",
		"DIRECT P2P (203.0.113.10:41641, 4.2ms)",
		"P2P_MIRAI:PING_MIRAI",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in bare geminus output, got:\n%s", want, out)
		}
	}
	if strings.Contains(out, "meari") {
		t.Fatalf("bare geminus picker must not show Honcho-only meari:\n%s", out)
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests on bare geminus, got %d", got)
	}
	if got := w.otaRequests.Load(); got != 0 {
		t.Fatalf("expected 0 background OTA requests on bare geminus, got %d", got)
	}

	// 3. When only a single trusted P2P peer exists locally, bare `geminus`
	// auto-selects it directly without contacting Honcho.
	if err := os.Remove(filepath.Join(w.home, "p2p", "peers", "sibyl.pub.json")); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = Run(ctx, nil, strings.NewReader("SOLE_PEER_TURN\n/quit\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sole-peer bare geminus exit %d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "P2P_MIRAI:SOLE_PEER_TURN") {
		t.Fatalf("expected P2P_MIRAI:SOLE_PEER_TURN in sole-peer output, got:\n%s", stdout.String())
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests on sole-peer bare geminus, got %d", got)
	}
	if got := w.otaRequests.Load(); got != 0 {
		t.Fatalf("expected 0 background OTA requests on sole-peer bare geminus, got %d", got)
	}
}

func TestUnifiedPeerRouterFailsClosedOnUntrustedPeerAndMissingPeersZeroHoncho(t *testing.T) {
	w := setupRouterZeroHonchoWorld(t)
	defer w.stopAll()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Direct `geminus meari` (present in Honcho, absent from <home>/p2p/peers/)
	// must fail closed (exit 1) with actionable init/trust instructions and 0 Honcho calls.
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"meari"}, strings.NewReader("HI\n/quit\n"), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 for untrusted Honcho-only peer meari, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	errText := stderr.String()
	for _, want := range []string{"fail-closed", "geminus p2p init", "geminus p2p trust meari"} {
		if !strings.Contains(errText, want) {
			t.Fatalf("expected %q in fail-closed stderr, got:\n%s", want, errText)
		}
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests when failing closed on untrusted peer, got %d", got)
	}

	// 2. Inside an active P2P session: `/persona` lists only trusted P2P peers,
	// `/persona sibyl` switches between P2P peers, and `/persona meari` fails closed
	// rather than silently switching to Honcho.
	input := strings.Join([]string{
		"FIRST_MIRAI",
		"/persona",
		"/persona sibyl",
		"SECOND_SIBYL",
		"/persona meari",
	}, "\n") + "\n"
	stdout.Reset()
	stderr.Reset()
	code = Run(ctx, []string{"mirai"}, strings.NewReader(input), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 after /persona meari fail-closed, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"P2P_MIRAI:FIRST_MIRAI",
		"mirai",
		"(current)",
		"sibyl",
		"⚠ RELAYED via Tailscale DERP (tok#7) — direct UDP P2P infeasible",
		"P2P_SIBYL:SECOND_SIBYL",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in P2P persona switch output, got:\n%s", want, out)
		}
	}
	if !strings.Contains(stderr.String(), "geminus p2p trust meari") {
		t.Fatalf("expected fail-closed trust guidance on /persona meari, got stderr=%q", stderr.String())
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests across /persona switches, got %d", got)
	}
	if got := w.otaRequests.Load(); got != 0 {
		t.Fatalf("expected 0 background OTA requests across P2P sessions, got %d", got)
	}

	// 3. When no trusted P2P peers exist in <home>/p2p/peers/, bare `geminus` and
	// `geminus persona` both fail closed (exit 1) with actionable guidance and 0 Honcho calls.
	_ = os.Remove(filepath.Join(w.home, "p2p", "peers", "mirai.pub.json"))
	_ = os.Remove(filepath.Join(w.home, "p2p", "peers", "sibyl.pub.json"))

	for _, argv := range [][]string{nil, {"persona"}} {
		stdout.Reset()
		stderr.Reset()
		code = Run(ctx, argv, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("argv=%v expected fail-closed exit 1 when no peers trusted, got %d", argv, code)
		}
		for _, want := range []string{"fail-closed", "geminus p2p init", "geminus p2p trust <PEER> <pub.json>"} {
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("argv=%v expected %q in stderr, got:\n%s", argv, want, stderr.String())
			}
		}
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests with empty P2P peer directory, got %d", got)
	}
}

func TestPersonaExplicitLegacyHonchoOptInRemainsFunctional(t *testing.T) {
	w := setupRouterZeroHonchoWorld(t)
	defer w.stopAll()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 0. Without --legacy-honcho, `geminus persona` must make 0 Honcho requests.
	var stdout, stderr bytes.Buffer
	if code := Run(ctx, []string{"persona"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("default geminus persona exit %d stderr=%q", code, stderr.String())
	}
	if got := w.honchoRequests.Load(); got != 0 {
		t.Fatalf("expected 0 Honcho requests without --legacy-honcho, got %d", got)
	}

	// 1. Both `geminus persona --legacy-honcho` and `geminus --legacy-honcho persona`
	// explicitly query the Honcho workspace and list Honcho peers.
	for _, listArgs := range [][]string{
		{"persona", "--legacy-honcho"},
		{"--legacy-honcho", "persona"},
	} {
		before := w.honchoRequests.Load()
		stdout.Reset()
		stderr.Reset()
		code := Run(ctx, listArgs, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("args=%v exit %d stderr=%q stdout=%q", listArgs, code, stderr.String(), stdout.String())
		}
		for _, want := range []string{"meari", "sibyl"} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("args=%v expected %q in --legacy-honcho persona output, got:\n%s", listArgs, want, stdout.String())
			}
		}
		if w.honchoRequests.Load() <= before {
			t.Fatalf("args=%v expected >0 Honcho requests when --legacy-honcho is explicitly passed", listArgs)
		}
	}

	// 2. `geminus --legacy-honcho --no-ota meari` and `--transport=legacy-honcho` explicitly run Honcho sessions.
	for _, args := range [][]string{
		{"--legacy-honcho", "--no-ota", "meari"},
		{"--transport=legacy-honcho", "--no-ota", "meari"},
	} {
		stdout.Reset()
		stderr.Reset()
		code := Run(ctx, args, strings.NewReader("LEGACY_TURN\n/quit\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("args=%v exit %d stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
		}
		if !strings.Contains(stdout.String(), "HONCHO_MEARI:LEGACY_TURN") {
			t.Fatalf("args=%v expected HONCHO_MEARI:LEGACY_TURN, got:\n%s", args, stdout.String())
		}
	}
}
