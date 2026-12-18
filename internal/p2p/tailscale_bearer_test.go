package p2p

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

func TestTailscaleDefaultModeAndPortResolution(t *testing.T) {
	if DefaultTailscalePort != 8653 {
		t.Fatalf("DefaultTailscalePort = %d, want 8653", DefaultTailscalePort)
	}
	if got := ResolveTailscaleMode(TransportSpec{Driver: "tailscale"}); got != "system" {
		t.Fatalf("ResolveTailscaleMode(empty) = %q, want system", got)
	}
	if got := ResolveTailscaleMode(TransportSpec{Driver: "tailscale", Mode: "  "}); got != "system" {
		t.Fatalf("ResolveTailscaleMode(whitespace) = %q, want system", got)
	}
	if got := ResolveTailscaleMode(TransportSpec{Driver: "tailscale", Mode: "TSNET"}); got != "tsnet" {
		t.Fatalf("ResolveTailscaleMode(TSNET) = %q, want tsnet", got)
	}

	dialCases := []struct {
		name     string
		spec     TransportSpec
		wantPort string
		wantKind systemDialTargetKind
		wantPeer string
	}{
		{
			name:     "peer_name_in_hostname_only",
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantPort: "8653",
			wantKind: systemDialPeerName,
			wantPeer: "mirai",
		},
		{
			name:     "peer_name_in_addr_without_port",
			spec:     TransportSpec{Driver: "tailscale", Addr: "mirai"},
			wantPort: "8653",
			wantKind: systemDialPeerName,
			wantPeer: "mirai",
		},
		{
			name:     "tailscale_ipv4_without_port",
			spec:     TransportSpec{Driver: "tailscale", Addr: "100.101.102.103"},
			wantPort: "8653",
			wantKind: systemDialTailscaleIP,
			wantPeer: "100.101.102.103",
		},
		{
			name:     "tailscale_ipv6_bracketed_without_port",
			spec:     TransportSpec{Driver: "tailscale", Addr: "[fd7a:115c:a1e0::42]"},
			wantPort: "8653",
			wantKind: systemDialTailscaleIP,
			wantPeer: "fd7a:115c:a1e0::42",
		},
		{
			name:     "loopback_without_port",
			spec:     TransportSpec{Driver: "tailscale", Addr: "127.0.0.1"},
			wantPort: "8653",
			wantKind: systemDialLoopbackIP,
		},
	}
	for _, tc := range dialCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parseSystemTailscaleDialSpec(tc.spec)
			if err != nil {
				t.Fatalf("parseSystemTailscaleDialSpec(%+v): %v", tc.spec, err)
			}
			if parsed.port != tc.wantPort || parsed.kind != tc.wantKind {
				t.Fatalf("parsed = %+v, want port=%q kind=%v", parsed, tc.wantPort, tc.wantKind)
			}
			if tc.wantPeer != "" && parsed.peerName != tc.wantPeer {
				t.Fatalf("parsed.peerName = %q, want %q", parsed.peerName, tc.wantPeer)
			}
		})
	}
}

func TestTailscaleDriverRegisteredAndValidation(t *testing.T) {
	if _, ok := LookupTransport("tailscale"); !ok {
		t.Fatal("tailscale driver not registered")
	}
	ctx := context.Background()

	invalidDialSpecs := []struct {
		name string
		spec TransportSpec
	}{
		{
			name: "invalid_mode",
			spec: TransportSpec{Driver: "tailscale", Mode: "bogus", Addr: "127.0.0.1:8653"},
		},
		{
			name: "missing_addr_and_hostname",
			spec: TransportSpec{Driver: "tailscale", Mode: "system"},
		},
		{
			name: "port_only_without_hostname",
			spec: TransportSpec{Driver: "tailscale", Addr: ":8653"},
		},
		{
			name: "empty_port_after_colon",
			spec: TransportSpec{Driver: "tailscale", Addr: "mirai:"},
		},
		{
			name: "non_numeric_port",
			spec: TransportSpec{Driver: "tailscale", Addr: "mirai:notaport"},
		},
		{
			name: "zero_dial_port",
			spec: TransportSpec{Driver: "tailscale", Addr: "127.0.0.1:0"},
		},
		{
			name: "non_tailscale_lan_ip_dial",
			spec: TransportSpec{Driver: "tailscale", Addr: "192.168.1.50:8653"},
		},
		{
			name: "unspecified_ipv4_dial",
			spec: TransportSpec{Driver: "tailscale", Addr: "0.0.0.0:8653"},
		},
		{
			name: "tier2_forbids_tailscale",
			spec: TransportSpec{Driver: "tailscale", Mode: "system", Tier: 2, Addr: "127.0.0.1:8653"},
		},
		{
			name: "invalid_require_direct_bool",
			spec: TransportSpec{Driver: "tailscale", Addr: "127.0.0.1:8653", Extra: map[string]string{"require_direct": "maybe"}},
		},
	}
	for _, tc := range invalidDialSpecs {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := DialTransport(ctx, tc.spec, DialContext{}); !errors.Is(err, ErrInvalidTransport) {
				t.Fatalf("DialTransport(%+v) err = %v, want ErrInvalidTransport", tc.spec, err)
			}
		})
	}

	t.Setenv("TEST_GEMINUS_TS_KEY", "test-auth-key-placeholder")
	if got := resolveTailscaleAuthKey(TransportSpec{AuthKeyEnv: "TEST_GEMINUS_TS_KEY"}); got != "test-auth-key-placeholder" {
		t.Fatalf("resolveTailscaleAuthKey=%q", got)
	}
}

type fakeBoundTCPListener struct {
	net.Listener
	fakeAddr *net.TCPAddr
}

func (f *fakeBoundTCPListener) Addr() net.Addr {
	return f.fakeAddr
}

func TestTailscaleSystemListenBindGuardAndAutoBind(t *testing.T) {
	ctx := context.Background()

	rejectedListenAddrs := []string{
		"0.0.0.0:8653",
		"0.0.0.0",
		"[::]:8653",
		"[::]",
		"192.168.1.25:8653",
		"10.0.0.12:8653",
		"172.16.0.4:8653",
		"203.0.113.9:8653",
		"[fe80::1]:8653",
		"localhost:8653",
		"mirai:8653",
		":",
	}
	for _, bad := range rejectedListenAddrs {
		if _, _, err := ListenTransport(ctx, TransportSpec{Driver: "tailscale", Addr: bad}, ListenContext{}); !errors.Is(err, ErrInvalidTransport) {
			t.Fatalf("ListenTransport(addr=%q) err = %v, want ErrInvalidTransport", bad, err)
		}
	}

	// Inject fake inspector with host Tailscale IPv4 + IPv6 and intercept OS listen calls.
	hostV4 := netip.MustParseAddr("100.101.102.103")
	hostV6 := netip.MustParseAddr("fd7a:115c:a1e0::103")
	src := &fakeTailscaleStatusSource{
		status: &TailscaleStatus{
			BackendState: "Running",
			TailscaleIPs: []netip.Addr{
				hostV4,
				netip.MustParseAddr("192.168.1.99"), // non-Tailscale IP must be filtered out
				hostV6,
			},
			Self: &TailscalePeerStatus{
				HostName:     "mirai",
				DNSName:      "mirai.tail1234.ts.net.",
				TailscaleIPs: []netip.Addr{hostV4, hostV6},
				Online:       true,
			},
		},
	}
	restoreIns := SetSystemTailscaleInspector(NewTailscaleInspector(src))
	defer restoreIns()

	var mu sync.Mutex
	var boundRequests []string
	origListen := tailscaleSystemListenTCP
	tailscaleSystemListenTCP = func(lctx context.Context, network, address string) (net.Listener, error) {
		mu.Lock()
		boundRequests = append(boundRequests, address)
		mu.Unlock()

		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		port := 8653
		if portStr != "8653" {
			port = rawLn.Addr().(*net.TCPAddr).Port
		}
		return &fakeBoundTCPListener{
			Listener: rawLn,
			fakeAddr: &net.TCPAddr{IP: net.ParseIP(host), Port: port},
		}, nil
	}
	defer func() { tailscaleSystemListenTCP = origListen }()

	// Empty Addr with empty Mode defaults to system mode and binds strictly to Tailscale IPv4 + IPv6 on 8653.
	ln, tier, err := ListenTransport(ctx, TransportSpec{Driver: "tailscale"}, ListenContext{})
	if err != nil {
		t.Fatalf("ListenTransport(empty addr): %v", err)
	}
	if tier != p2pwire.ModeP2PPrivacyTier1 || ln.Kind() != "tailscale-system" {
		t.Fatalf("unexpected tier=%v kind=%q", tier, ln.Kind())
	}
	if ln.Addr() != "100.101.102.103:8653" {
		t.Fatalf("primary ln.Addr() = %q, want 100.101.102.103:8653", ln.Addr())
	}
	_ = ln.Close()

	wantBinds := []string{"100.101.102.103:8653", "[fd7a:115c:a1e0::103]:8653"}
	if !reflect.DeepEqual(boundRequests, wantBinds) {
		t.Fatalf("boundRequests = %v, want %v", boundRequests, wantBinds)
	}

	// Port-only ":8653" also binds strictly to the host's verified Tailscale IPs.
	boundRequests = nil
	lnPortOnly, _, err := ListenTransport(ctx, TransportSpec{Driver: "tailscale", Addr: ":8653"}, ListenContext{})
	if err != nil {
		t.Fatalf("ListenTransport(:8653): %v", err)
	}
	_ = lnPortOnly.Close()
	if !reflect.DeepEqual(boundRequests, wantBinds) {
		t.Fatalf("port-only boundRequests = %v, want %v", boundRequests, wantBinds)
	}

	// Unowned Tailscale IP literal on Listen must be rejected fail-closed.
	if _, _, err := ListenTransport(ctx, TransportSpec{Driver: "tailscale", Addr: "100.64.99.99:8653"}, ListenContext{}); !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("expected ErrInvalidTransport for unowned Tailscale IP bind, got %v", err)
	}
}

func TestTailscaleSystemModePQRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Empty Mode defaults to "system"; explicit loopback works without tailscaled.
	ln, tier, err := ListenTransport(ctx, TransportSpec{
		Driver: "tailscale",
		Addr:   "127.0.0.1:0",
	}, ListenContext{LocalID: serverID, AllowedPeers: []p2pcrypto.PeerPublic{clientID.Public()}})
	if err != nil {
		t.Fatalf("listen tailscale default system: %v", err)
	}
	defer ln.Close()
	if ln.IsShared() || ln.Kind() != "tailscale-system" {
		t.Fatalf("unexpected listener kind=%q shared=%v", ln.Kind(), ln.IsShared())
	}

	// Loopback without a fake inspector yields PathUnknown, so require_direct=true must fail closed.
	if _, _, err := DialTransport(ctx, TransportSpec{
		Driver: "tailscale",
		Addr:   ln.Addr(),
		Extra:  map[string]string{"require_direct": "true"},
	}, DialContext{LocalID: clientID, RemotePub: serverID.Public()}); !errors.Is(err, ErrTailscaleDirectRequired) || !errors.Is(err, p2pwire.ErrFailClosed) {
		t.Fatalf("expected ErrTailscaleDirectRequired + ErrFailClosed on unverified loopback with require_direct=true, got %v", err)
	}

	srvErr := make(chan error, 1)
	go func() {
		fc, err := ln.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer fc.Close()
		ep, err := AcceptSession(ctx, fc, serverID, []p2pcrypto.PeerPublic{clientID.Public()}, tier, nil)
		if err != nil {
			srvErr <- err
			return
		}
		srvErr <- ep.ServeOneTurnInteractive(ctx, []ed25519.PublicKey{ownerPub}, p2pcrypto.DefaultCoalesceWindow, false, func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string), _ AskCallback) (string, error) {
			out := "ts:" + p.Payload
			emit(out)
			return out, nil
		})
	}()

	dialFC, dialTier, err := DialTransport(ctx, TransportSpec{
		Driver: "tailscale",
		Addr:   ln.Addr(),
	}, DialContext{LocalID: clientID, RemotePub: serverID.Public()})
	if err != nil {
		t.Fatalf("dial tailscale default system: %v", err)
	}
	defer dialFC.Close()
	if dialFC.Kind() != "tailscale-system" {
		t.Fatalf("unexpected dial kind=%q", dialFC.Kind())
	}
	rep, ok := BearerPathReport(dialFC)
	if !ok || rep.Kind != PathUnknown {
		t.Fatalf("expected PathReporter with PathUnknown on raw loopback, ok=%v rep=%+v", ok, rep)
	}

	ep, err := DialSession(ctx, dialFC, clientID, serverID.Public(), dialTier, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	detailedProof := ep.SecurityProofWithPath(ownerPriv.Public().(ed25519.PublicKey)).FormatDetailed()
	if !strings.Contains(detailedProof, "UNVERIFIED") || strings.Contains(detailedProof, "DIRECT P2P") {
		t.Fatalf("expected UNVERIFIED (never DIRECT P2P) on raw loopback proof, got:\n%s", detailedProof)
	}

	got, err := ep.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "ts-sess-1", TurnNonce: "n1", Runtime: "hermes", CWD: ".", Payload: "ping", Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil || got != "ts:ping" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestTailscaleTSNetBuildTagBehavior(t *testing.T) {
	if tsnetAvailable() {
		return
	}
	_, _, err := DialTransport(context.Background(), TransportSpec{
		Driver: "tailscale",
		Mode:   "tsnet",
		Addr:   "peer-a:8653",
	}, DialContext{})
	if !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("expected ErrInvalidTransport in notsnet build, got %v", err)
	}
}
