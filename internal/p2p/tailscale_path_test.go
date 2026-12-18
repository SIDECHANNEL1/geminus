package p2p

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

type fakeTailscaleStatusSource struct {
	mu          sync.Mutex
	status      *TailscaleStatus
	statusErr   error
	pingResult  *TailscalePingResult
	pingErr     error
	pingHook    func(ctx context.Context, ip netip.Addr) (*TailscalePingResult, error)
	statusCalls atomic.Int32
	pingCalls   atomic.Int32
}

func (f *fakeTailscaleStatusSource) Status(_ context.Context) (*TailscaleStatus, error) {
	f.statusCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	if f.status == nil {
		return nil, nil
	}
	cp := *f.status
	if f.status.Self != nil {
		self := *f.status.Self
		self.TailscaleIPs = append([]netip.Addr(nil), f.status.Self.TailscaleIPs...)
		cp.Self = &self
	}
	cp.TailscaleIPs = append([]netip.Addr(nil), f.status.TailscaleIPs...)
	cp.Peers = make([]TailscalePeerStatus, len(f.status.Peers))
	for i, p := range f.status.Peers {
		cp.Peers[i] = p
		cp.Peers[i].TailscaleIPs = append([]netip.Addr(nil), p.TailscaleIPs...)
	}
	return &cp, nil
}

func (f *fakeTailscaleStatusSource) PingDisco(ctx context.Context, peerIP netip.Addr) (*TailscalePingResult, error) {
	f.pingCalls.Add(1)
	f.mu.Lock()
	hook := f.pingHook
	res := f.pingResult
	err := f.pingErr
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, peerIP)
	}
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, nil
	}
	cp := *res
	return &cp, nil
}

type keepAliveRecordingConn struct {
	net.Conn
	mu        sync.Mutex
	keepAlive bool
	period    time.Duration
}

func (c *keepAliveRecordingConn) SetKeepAlive(v bool) error {
	c.mu.Lock()
	c.keepAlive = v
	c.mu.Unlock()
	return nil
}

func (c *keepAliveRecordingConn) SetKeepAlivePeriod(d time.Duration) error {
	c.mu.Lock()
	c.period = d
	c.mu.Unlock()
	return nil
}

func (c *keepAliveRecordingConn) recordedKeepAlive() (bool, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keepAlive, c.period
}

func TestTailscalePreflightErrorsFailClosedAndRedactSecrets(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	past := now.Add(-1 * time.Hour)
	soon := now.Add(48 * time.Hour)
	miraiIP := netip.MustParseAddr("100.101.102.103")

	var tcpDialAttempts atomic.Int32
	origDial := tailscaleSystemDialContext
	tailscaleSystemDialContext = func(context.Context, string, string) (net.Conn, error) {
		tcpDialAttempts.Add(1)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	defer func() { tailscaleSystemDialContext = origDial }()

	cases := []struct {
		name     string
		src      *fakeTailscaleStatusSource
		spec     TransportSpec
		wantErrs []error
	}{
		{
			name: "daemon_ipc_error_redacts_url_and_tskey",
			src: &fakeTailscaleStatusSource{
				statusErr: errors.New("ipc failed: visit https://login.tailscale.com/a/secretclaim or use tskey-auth-supersecret"),
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscaleUnavailable},
		},
		{
			name: "daemon_stopped",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{BackendState: "Stopped"},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscaleUnavailable},
		},
		{
			name: "needs_login",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{BackendState: "NeedsLogin"},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscaleNotLoggedIn, ErrTailscaleNeedsLogin},
		},
		{
			name: "needs_machine_auth",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{BackendState: "NeedsMachineAuth"},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscaleNotLoggedIn, ErrTailscaleNeedsLogin},
		},
		{
			name: "self_key_expired",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{
					BackendState: "Running",
					Self:         &TailscalePeerStatus{HostName: "chrome", KeyExpiry: &past},
				},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscaleKeyExpired},
		},
		{
			name: "peer_key_expired_flag",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{
					BackendState: "Running",
					Self:         &TailscalePeerStatus{HostName: "chrome", Online: true},
					Peers: []TailscalePeerStatus{
						{
							HostName:     "mirai",
							DNSName:      "mirai.tail1234.ts.net.",
							TailscaleIPs: []netip.Addr{miraiIP},
							Online:       true,
							Expired:      true,
						},
					},
				},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscaleKeyExpired},
		},
		{
			name: "peer_offline",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{
					BackendState: "Running",
					Self:         &TailscalePeerStatus{HostName: "chrome", Online: true},
					Peers: []TailscalePeerStatus{
						{
							HostName:     "mirai",
							DNSName:      "mirai.tail1234.ts.net.",
							TailscaleIPs: []netip.Addr{miraiIP},
							Online:       false,
						},
					},
				},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "mirai"},
			wantErrs: []error{ErrTailscalePeerOffline},
		},
		{
			name: "tailscale_ip_literal_offline_peer",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{
					BackendState: "Running",
					Self:         &TailscalePeerStatus{HostName: "chrome", Online: true},
					Peers: []TailscalePeerStatus{
						{
							HostName:     "mirai",
							DNSName:      "mirai.tail1234.ts.net.",
							TailscaleIPs: []netip.Addr{miraiIP},
							Online:       false,
						},
					},
				},
			},
			spec:     TransportSpec{Driver: "tailscale", Addr: "100.101.102.103:8653"},
			wantErrs: []error{ErrTailscalePeerOffline},
		},
		{
			name: "peer_not_found",
			src: &fakeTailscaleStatusSource{
				status: &TailscaleStatus{
					BackendState: "Running",
					Self:         &TailscalePeerStatus{HostName: "chrome", Online: true},
				},
			},
			spec:     TransportSpec{Driver: "tailscale", Hostname: "nonexistent"},
			wantErrs: []error{ErrTailscalePeerNotFound},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := NewTailscaleInspectorWithOptions(tc.src, TailscaleInspectorOptions{
				Now: func() time.Time { return now },
			})
			restore := SetSystemTailscaleInspector(ins)
			defer restore()

			_, _, err := DialTransport(context.Background(), tc.spec, DialContext{})
			if err == nil {
				t.Fatal("expected fail-closed preflight error, got nil")
			}
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Fatalf("err = %v, want errors.Is(_, %v)", err, want)
				}
			}
			if !IsPermanentTailscaleError(err) && !errors.Is(err, ErrTailscalePeerOffline) {
				t.Fatalf("expected IsPermanentTailscaleError(%v) == true", err)
			}
			if strings.Contains(err.Error(), "login.tailscale.com") || strings.Contains(err.Error(), "tskey-") {
				t.Fatalf("unredacted secret leaked in error string: %q", err.Error())
			}
		})
	}

	if tcpDialAttempts.Load() != 0 {
		t.Fatalf("expected 0 TCP dial attempts on preflight failure, got %d", tcpDialAttempts.Load())
	}

	// Verify near-expiry (<7 days) emits warning without blocking online peer resolution.
	warnSrc := &fakeTailscaleStatusSource{
		status: &TailscaleStatus{
			BackendState: "Running",
			Self:         &TailscalePeerStatus{HostName: "chrome", KeyExpiry: &soon, Online: true},
			Peers: []TailscalePeerStatus{
				{
					HostName:     "mirai",
					DNSName:      "mirai.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{miraiIP},
					Online:       true,
					CurAddr:      "203.0.113.14:41641",
				},
			},
		},
	}
	warnIns := NewTailscaleInspectorWithOptions(warnSrc, TailscaleInspectorOptions{Now: func() time.Time { return now }})
	info, err := warnIns.ResolvePeer(context.Background(), "mirai", "")
	if err != nil {
		t.Fatalf("ResolvePeer with near-expiry self key: %v", err)
	}
	if !strings.Contains(info.KeyExpiryWarning, "local Tailscale key expires in") {
		t.Fatalf("expected near-expiry warning, got %q", info.KeyExpiryWarning)
	}
}

func TestTailscaleDeterministicPeerResolutionZeroDNSAndKeepAlive(t *testing.T) {
	v4Primary := netip.MustParseAddr("100.101.102.103")
	v6Primary := netip.MustParseAddr("fd7a:115c:a1e0::103")
	v4Shadow := netip.MustParseAddr("100.101.102.104")
	v4Override := netip.MustParseAddr("100.101.102.200")
	v6Only := netip.MustParseAddr("fd7a:115c:a1e0::600")

	src := &fakeTailscaleStatusSource{
		status: &TailscaleStatus{
			BackendState: "Running",
			Self: &TailscalePeerStatus{
				HostName: "chrome",
				DNSName:  "chrome.tail1234.ts.net.",
				Online:   true,
			},
			Peers: []TailscalePeerStatus{
				// Both share HostName "mirai", but only the first has MagicDNS first label "mirai".
				{
					ID:           "n1",
					HostName:     "mirai",
					DNSName:      "mirai.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{v6Primary, v4Primary},
					Online:       true,
					CurAddr:      "203.0.113.14:41641",
				},
				{
					ID:           "n2",
					HostName:     "mirai",
					DNSName:      "mirai-1.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{v4Shadow},
					Online:       true,
					CurAddr:      "203.0.113.15:41641",
				},
				// Explicit override target.
				{
					ID:           "n3",
					HostName:     "mirai-custom-box",
					DNSName:      "mirai-lab.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{v4Override},
					Online:       true,
					CurAddr:      "203.0.113.99:41641",
				},
				// Unique HostName without matching MagicDNS short label.
				{
					ID:           "n4",
					HostName:     "sibyl-host",
					DNSName:      "node-04.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{v6Only},
					Online:       true,
					CurAddr:      "[2001:db8::4]:41641",
				},
				// Duplicate HostName "devbox" WITHOUT a unique "devbox" MagicDNS first label -> must fail closed!
				{
					ID:           "n5",
					HostName:     "devbox",
					DNSName:      "devbox-1.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.5.1")},
					Online:       true,
				},
				{
					ID:           "n6",
					HostName:     "devbox",
					DNSName:      "devbox-2.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.5.2")},
					Online:       true,
				},
			},
		},
	}

	ins := NewTailscaleInspector(src)
	restore := SetSystemTailscaleInspector(ins)
	defer restore()

	// 1. Ambiguous HostName fails closed naming both competing DNSNames.
	_, err := ins.ResolvePeer(context.Background(), "devbox", "")
	if !errors.Is(err, ErrTailscaleAmbiguousPeer) {
		t.Fatalf("ResolvePeer(devbox) err = %v, want ErrTailscaleAmbiguousPeer", err)
	}
	if !strings.Contains(err.Error(), "devbox-1.tail1234.ts.net") || !strings.Contains(err.Error(), "devbox-2.tail1234.ts.net") {
		t.Fatalf("ambiguous error should name competing DNSNames, got %q", err.Error())
	}

	// 2. Unique MagicDNS short label wins over duplicate HostName and prefers IPv4 over IPv6.
	info, err := ins.ResolvePeer(context.Background(), "mirai", "")
	if err != nil {
		t.Fatalf("ResolvePeer(mirai): %v", err)
	}
	if info.IP != v4Primary {
		t.Fatalf("ResolvePeer(mirai) IP = %s, want %s (IPv4 preferred)", info.IP, v4Primary)
	}

	// 3. Explicit override wins over peerName.
	overInfo, err := ins.ResolvePeer(context.Background(), "mirai", "mirai-lab")
	if err != nil || overInfo.IP != v4Override {
		t.Fatalf("ResolvePeer(override=mirai-lab) = (%+v, %v), want %s", overInfo, err, v4Override)
	}

	// 4. Unique HostName fallback + IPv6-only Tailscale ULA support.
	v6Info, err := ins.ResolvePeer(context.Background(), "sibyl-host", "")
	if err != nil || v6Info.IP != v6Only {
		t.Fatalf("ResolvePeer(sibyl-host) = (%+v, %v), want %s", v6Info, err, v6Only)
	}

	// 5. Dial intercepts: verify resolved IP literal (zero hostname passed to net.Dialer) and 15s TCP keepalive.
	var dialedAddrs []string
	var lastConn *keepAliveRecordingConn
	origDial := tailscaleSystemDialContext
	tailscaleSystemDialContext = func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" {
			t.Fatalf("unexpected dial network %q", network)
		}
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			t.Fatalf("dial address %q invalid: %v", address, splitErr)
		}
		if _, parseErr := netip.ParseAddr(host); parseErr != nil {
			t.Fatalf("IF-9 violation: non-IP host %q passed to TCP dialer (would emit external DNS query)", host)
		}
		dialedAddrs = append(dialedAddrs, address)
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c2.Close() })
		rec := &keepAliveRecordingConn{Conn: c1}
		lastConn = rec
		return rec, nil
	}
	defer func() { tailscaleSystemDialContext = origDial }()

	fc, _, err := DialTransport(context.Background(), TransportSpec{
		Driver:   "tailscale",
		Hostname: "mirai",
	}, DialContext{})
	if err != nil {
		t.Fatalf("DialTransport(mirai): %v", err)
	}
	defer fc.Close()

	if len(dialedAddrs) != 1 || dialedAddrs[0] != "100.101.102.103:8653" {
		t.Fatalf("dialedAddrs = %v, want [100.101.102.103:8653]", dialedAddrs)
	}
	if lastConn == nil {
		t.Fatal("expected recorded connection")
	}
	kaOn, kaPeriod := lastConn.recordedKeepAlive()
	if !kaOn || kaPeriod != 15*time.Second {
		t.Fatalf("TCP keepalive = (%v, %v), want (true, 15s)", kaOn, kaPeriod)
	}

	// Dial with explicit node override in Extra["tailscale_node"].
	fcOverride, _, err := DialTransport(context.Background(), TransportSpec{
		Driver: "tailscale",
		Addr:   "mirai:8653",
		Extra:  map[string]string{"tailscale_node": "mirai-custom-box"},
	}, DialContext{})
	if err != nil {
		t.Fatalf("DialTransport(override): %v", err)
	}
	defer fcOverride.Close()
	if len(dialedAddrs) != 2 || dialedAddrs[1] != "100.101.102.200:8653" {
		t.Fatalf("dialedAddrs = %v, want second dial to 100.101.102.200:8653", dialedAddrs)
	}
}

func TestTailscaleInspectPeerPathClassificationAndDiscoBound(t *testing.T) {
	peerIP := netip.MustParseAddr("100.101.102.103")
	ctx := context.Background()

	t.Run("direct_from_status_curaddr_skips_disco_ping", func(t *testing.T) {
		src := &fakeTailscaleStatusSource{
			status: &TailscaleStatus{
				BackendState: "Running",
				Self:         &TailscalePeerStatus{HostName: "chrome", DNSName: "chrome.tail.ts.net."},
				Peers: []TailscalePeerStatus{
					{
						HostName:     "mirai",
						DNSName:      "mirai.tail.ts.net.",
						TailscaleIPs: []netip.Addr{peerIP},
						Online:       true,
						CurAddr:      "203.0.113.14:41641",
						Relay:        "tok",
					},
				},
			},
		}
		rep, err := NewTailscaleInspector(src).InspectPeerPath(ctx, peerIP)
		if err != nil {
			t.Fatalf("InspectPeerPath: %v", err)
		}
		if rep.Kind != PathDirect || rep.Endpoint != "203.0.113.14:41641" {
			t.Fatalf("rep = %+v, want PathDirect 203.0.113.14:41641", rep)
		}
		if src.pingCalls.Load() != 0 {
			t.Fatalf("expected 0 PingDisco calls when CurAddr is already present, got %d", src.pingCalls.Load())
		}
	})

	t.Run("derp_to_direct_disco_upgrade_within_1500ms_bound", func(t *testing.T) {
		var sawBoundedDeadline atomic.Bool
		src := &fakeTailscaleStatusSource{
			status: &TailscaleStatus{
				BackendState: "Running",
				Self:         &TailscalePeerStatus{HostName: "chrome", DNSName: "chrome.tail.ts.net."},
				Peers: []TailscalePeerStatus{
					{
						HostName:     "mirai",
						DNSName:      "mirai.tail.ts.net.",
						TailscaleIPs: []netip.Addr{peerIP},
						Online:       true,
						CurAddr:      "",
						Relay:        "tok",
					},
				},
			},
			pingHook: func(pctx context.Context, ip netip.Addr) (*TailscalePingResult, error) {
				dl, ok := pctx.Deadline()
				if ok {
					rem := time.Until(dl)
					if rem > 0 && rem <= 1550*time.Millisecond {
						sawBoundedDeadline.Store(true)
					}
				}
				return &TailscalePingResult{
					IP:       ip.String(),
					Endpoint: "203.0.113.14:41641",
					Latency:  4200 * time.Microsecond,
				}, nil
			},
		}
		rep, err := NewTailscaleInspector(src).InspectPeerPath(ctx, peerIP)
		if err != nil {
			t.Fatalf("InspectPeerPath: %v", err)
		}
		if !sawBoundedDeadline.Load() {
			t.Fatal("PingDisco context was not bounded to <=1.5s")
		}
		if rep.Kind != PathDirect || rep.Endpoint != "203.0.113.14:41641" || rep.Latency != 4200*time.Microsecond {
			t.Fatalf("expected Disco upgrade to PathDirect, got %+v", rep)
		}
	})

	t.Run("derp_relayed_records_region_id_code_latency_and_reason", func(t *testing.T) {
		src := &fakeTailscaleStatusSource{
			status: &TailscaleStatus{
				BackendState: "Running",
				Self:         &TailscalePeerStatus{HostName: "chrome", DNSName: "chrome.tail.ts.net."},
				Peers: []TailscalePeerStatus{
					{
						HostName:     "mirai",
						DNSName:      "mirai.tail.ts.net.",
						TailscaleIPs: []netip.Addr{peerIP},
						Online:       true,
						CurAddr:      "",
						Relay:        "tok",
					},
				},
			},
			pingResult: &TailscalePingResult{
				DERPRegionID:   7,
				DERPRegionCode: "tok",
				Latency:        28500 * time.Microsecond,
			},
		}
		rep, err := NewTailscaleInspector(src).InspectPeerPath(ctx, peerIP)
		if err != nil {
			t.Fatalf("InspectPeerPath: %v", err)
		}
		if rep.Kind != PathDERP || rep.DERPRegionID != 7 || rep.DERPRegionCode != "tok" || rep.Latency != 28500*time.Microsecond {
			t.Fatalf("unexpected DERP report: %+v", rep)
		}
		if strings.TrimSpace(rep.InfeasibleReason) == "" {
			t.Fatal("expected non-empty InfeasibleReason on DERP path")
		}
		if rep.StatusValue() != "relayed(tailscale-derp:tok#7)" {
			t.Fatalf("StatusValue() = %q", rep.StatusValue())
		}
	})

	t.Run("peer_relay_never_classified_as_direct_even_if_curaddr_present", func(t *testing.T) {
		src := &fakeTailscaleStatusSource{
			status: &TailscaleStatus{
				BackendState: "Running",
				Peers: []TailscalePeerStatus{
					{
						HostName:     "mirai",
						DNSName:      "mirai.tail.ts.net.",
						TailscaleIPs: []netip.Addr{peerIP},
						Online:       true,
						CurAddr:      "203.0.113.14:41641",
						PeerRelay:    "198.51.100.9:40000:vni=7",
						Relay:        "tok",
					},
				},
			},
		}
		rep, err := NewTailscaleInspector(src).InspectPeerPath(ctx, peerIP)
		if err != nil {
			t.Fatalf("InspectPeerPath: %v", err)
		}
		if rep.Kind != PathDERP || rep.PeerRelay != "198.51.100.9:40000:vni=7" {
			t.Fatalf("expected PathDERP for PeerRelay, got %+v", rep)
		}
		if rep.IsDirect() || strings.HasPrefix(rep.NetworkPathSummary(), "DIRECT") {
			t.Fatalf("PeerRelay must never be labelled direct: %q", rep.NetworkPathSummary())
		}
	})

	t.Run("unknown_when_localapi_unavailable_or_unverified", func(t *testing.T) {
		unavailableSrc := &fakeTailscaleStatusSource{statusErr: errors.New("socket missing")}
		rep1, err := NewTailscaleInspector(unavailableSrc).InspectPeerPath(ctx, peerIP)
		if err != nil || rep1.Kind != PathUnknown {
			t.Fatalf("expected PathUnknown when LocalAPI unavailable, got (%+v, %v)", rep1, err)
		}

		inconclusiveSrc := &fakeTailscaleStatusSource{
			status: &TailscaleStatus{
				BackendState: "Running",
				Peers: []TailscalePeerStatus{
					{
						HostName:     "mirai",
						TailscaleIPs: []netip.Addr{peerIP},
						Online:       true,
					},
				},
			},
			pingErr: context.DeadlineExceeded,
		}
		rep2, err := NewTailscaleInspector(inconclusiveSrc).InspectPeerPath(ctx, peerIP)
		if err != nil || rep2.Kind != PathUnknown {
			t.Fatalf("expected PathUnknown when neither endpoint nor DERP verified, got (%+v, %v)", rep2, err)
		}
	})
}

func TestTailscaleRequireDirectPolicyAndSessionProofPathTruth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	ownerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Start a local TCP listener acting as the remote Tailscale node's port 8653.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	go func() {
		for {
			c, aerr := rawLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				fc := WrapNamedStreamFrameConn(conn, "tailscale-system")
				_, _ = AcceptSession(ctx, fc, serverID, []p2pcrypto.PeerPublic{clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
				<-ctx.Done()
			}(c)
		}
	}()

	peerIP := netip.MustParseAddr("100.101.102.103")
	src := &fakeTailscaleStatusSource{
		status: &TailscaleStatus{
			BackendState: "Running",
			Self: &TailscalePeerStatus{
				HostName: "chrome",
				DNSName:  "chrome.tailnet.ts.net.",
				Online:   true,
			},
			Peers: []TailscalePeerStatus{
				{
					HostName:     "mirai",
					DNSName:      "mirai.tailnet.ts.net.",
					TailscaleIPs: []netip.Addr{peerIP},
					Online:       true,
					CurAddr:      "",
					Relay:        "tok",
				},
			},
		},
		pingResult: &TailscalePingResult{
			DERPRegionID:   7,
			DERPRegionCode: "tok",
			Latency:        28500 * time.Microsecond,
		},
	}

	restoreIns := SetSystemTailscaleInspector(NewTailscaleInspector(src))
	defer restoreIns()

	origDial := tailscaleSystemDialContext
	tailscaleSystemDialContext = func(dctx context.Context, network, address string) (net.Conn, error) {
		if address != "100.101.102.103:8653" {
			t.Fatalf("unexpected dial address %q, want 100.101.102.103:8653", address)
		}
		var d net.Dialer
		return d.DialContext(dctx, network, rawLn.Addr().String())
	}
	defer func() { tailscaleSystemDialContext = origDial }()

	// 1. require_direct=true MUST reject DERP path fail-closed.
	_, _, err = DialTransport(ctx, TransportSpec{
		Driver:   "tailscale",
		Hostname: "mirai",
		Extra:    map[string]string{"require_direct": "true"},
	}, DialContext{LocalID: clientID, RemotePub: serverID.Public()})
	if !errors.Is(err, ErrTailscaleDirectRequired) || !errors.Is(err, p2pwire.ErrFailClosed) {
		t.Fatalf("require_direct=true on DERP err = %v, want ErrTailscaleDirectRequired + ErrFailClosed", err)
	}

	// 2. Default policy (require_direct=false) allows DERP with prominent RELAYED proof (never DIRECT P2P).
	derpFC, tier, err := DialTransport(ctx, TransportSpec{
		Driver:   "tailscale",
		Hostname: "mirai",
	}, DialContext{LocalID: clientID, RemotePub: serverID.Public()})
	if err != nil {
		t.Fatalf("DialTransport(DERP allowed): %v", err)
	}
	defer derpFC.Close()

	derpEP, err := DialSession(ctx, derpFC, clientID, serverID.Public(), tier, nil)
	if err != nil {
		t.Fatalf("DialSession(DERP): %v", err)
	}
	derpProof := derpEP.SecurityProofWithPath(ownerPub)
	derpDetailed := derpProof.FormatDetailed()
	for _, want := range []string{
		"RELAYED via Tailscale DERP",
		"chrome.tailnet.ts.net -> mirai.tailnet.ts.net (100.101.102.103:8653)",
		"region=tok (id=7) · rtt=28.5ms",
		"infeasible:",
		"sibyl_relay:   not used (honcho=disabled · background_ota=disabled)",
	} {
		if !strings.Contains(derpDetailed, want) {
			t.Fatalf("DERP proof missing %q:\n%s", want, derpDetailed)
		}
	}
	if strings.Contains(derpDetailed, "network_path:  DIRECT P2P") {
		t.Fatalf("DERP session was falsely labelled DIRECT P2P:\n%s", derpDetailed)
	}

	// 3. Simulate mid-session Disco hole-punch convergence to direct UDP and re-evaluate via PathReporter.
	src.mu.Lock()
	src.status.Peers[0].CurAddr = "203.0.113.14:41641"
	src.mu.Unlock()

	updatedRep, ok, err := derpEP.InspectPath(ctx, false)
	if err != nil || !ok || updatedRep.Kind != PathDirect {
		t.Fatalf("InspectPath after upgrade = (%+v, %v, %v), want PathDirect", updatedRep, ok, err)
	}
	directDetailed := derpEP.SecurityProofWithPath(ownerPub).FormatDetailed()
	for _, want := range []string{
		"network_path:  DIRECT P2P (verified via Tailscale LocalAPI + Disco)",
		"ts_endpoint:   203.0.113.14:41641 (direct UDP WireGuard)",
	} {
		if !strings.Contains(directDetailed, want) {
			t.Fatalf("Direct proof missing %q:\n%s", want, directDetailed)
		}
	}

	// 4. With direct UDP verified, require_direct=true succeeds cleanly.
	directFC, _, err := DialTransport(ctx, TransportSpec{
		Driver:   "tailscale",
		Hostname: "mirai",
		Extra:    map[string]string{"require_direct": "true"},
	}, DialContext{LocalID: clientID, RemotePub: serverID.Public()})
	if err != nil {
		t.Fatalf("DialTransport(require_direct=true on PathDirect): %v", err)
	}
	_ = directFC.Close()
}

func TestTailscaleCLIStatusAndPingParsers(t *testing.T) {
	statusJSON := []byte(`{
		"BackendState": "Running",
		"TailscaleIPs": ["100.64.1.10", "fd7a:115c:a1e0::10"],
		"MagicDNSSuffix": "tail1234.ts.net",
		"Self": {
			"ID": "self-1",
			"HostName": "chrome",
			"DNSName": "chrome.tail1234.ts.net.",
			"TailscaleIPs": ["100.64.1.10", "fd7a:115c:a1e0::10"],
			"Online": true
		},
		"Peer": {
			"nodekey:abc": {
				"ID": "peer-1",
				"HostName": "mirai",
				"DNSName": "mirai.tail1234.ts.net.",
				"TailscaleIPs": ["100.101.102.103"],
				"Online": true,
				"CurAddr": "",
				"Relay": "tok"
			}
		}
	}`)
	st, err := parseTailscaleStatusJSON(statusJSON)
	if err != nil {
		t.Fatalf("parseTailscaleStatusJSON: %v", err)
	}
	if st.BackendState != "Running" || len(st.Peers) != 1 || st.Peers[0].HostName != "mirai" {
		t.Fatalf("unexpected parsed status: %+v", st)
	}

	directPing, err := parseTailscalePingOutput("pong from mirai (100.101.102.103) via 203.0.113.14:41641 in 4.2ms\n")
	if err != nil || directPing.Endpoint != "203.0.113.14:41641" || directPing.Latency != 4200*time.Microsecond {
		t.Fatalf("directPing = (%+v, %v)", directPing, err)
	}

	derpPing, err := parseTailscalePingOutput("pong from mirai (100.101.102.103) via DERP(tok) in 28ms\n")
	if err != nil || derpPing.DERPRegionCode != "tok" || derpPing.Endpoint != "" || derpPing.Latency != 28*time.Millisecond {
		t.Fatalf("derpPing = (%+v, %v)", derpPing, err)
	}

	peerRelayPing, err := parseTailscalePingOutput("pong from mirai (100.101.102.103) via peer-relay(198.51.100.9:40000:vni=7) in 11ms\n")
	if err != nil || peerRelayPing.PeerRelay != "198.51.100.9:40000:vni=7" || peerRelayPing.Endpoint != "" {
		t.Fatalf("peerRelayPing = (%+v, %v)", peerRelayPing, err)
	}

	timeoutPing, err := parseTailscalePingOutput("timed out waiting for pong; auth at https://login.tailscale.com/a/secret123 with tskey-auth-123\n")
	if err != nil || timeoutPing.Endpoint != "" || strings.Contains(timeoutPing.Err, "login.tailscale.com") || strings.Contains(timeoutPing.Err, "tskey-") {
		t.Fatalf("timeoutPing = (%+v, %v)", timeoutPing, err)
	}
}
