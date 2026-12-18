//go:build !notsnet

package p2p

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() {
		os.Stderr = orig
		_ = w.Close()
		_ = r.Close()
	}()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("close stderr pipe writer: %v", err)
	}
	os.Stderr = orig
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read captured stderr: %v", err)
	}
	return string(out)
}

func assertZeroTailscaleSecretLeaks(t *testing.T, output string) {
	t.Helper()
	lower := strings.ToLower(output)
	for _, forbidden := range []string{
		"http://",
		"https://",
		"login.tailscale.com",
		"tskey-",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("output leaked forbidden substring %q in:\n%s", forbidden, output)
		}
	}
}

func TestNewTailscaleServerUserLogfRedactsAuthURLsAndTSKeys(t *testing.T) {
	resetTSNetUserLogLimiter()
	t.Cleanup(resetTSNetUserLogLimiter)

	t.Setenv("TS_AUTHKEY", "")
	freshDir := t.TempDir()

	srv := newTailscaleServer(TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Addr:     "peer-a:8653",
		StateDir: freshDir,
	}, "")

	if srv.AuthKey != "" {
		t.Fatalf("expected empty AuthKey on no-auth-key config, got %q", srv.AuthKey)
	}
	if srv.Dir != freshDir {
		t.Fatalf("expected state dir %q, got %q", freshDir, srv.Dir)
	}
	if !strings.HasPrefix(srv.Hostname, "geminus-") {
		t.Fatalf("expected default host-derived node name starting with geminus-, got %q", srv.Hostname)
	}
	if srv.UserLogf == nil {
		t.Fatal("expected non-nil UserLogf")
	}

	got := captureStderr(t, func() {
		srv.UserLogf("To start this tsnet server, restart with TS_AUTHKEY set, or go to: %s", "https://login.tailscale.com/a/claimtok123")
		srv.UserLogf("AuthLoop: state is NeedsLogin\n")
		srv.UserLogf("key %s rejected; reauth via %s or %s", "tskey-auth-secret123", "http://login.tailscale.com/a/reauthtok456", "HTTPS://LOGIN.TAILSCALE.COM/a/uppertok789")
		srv.UserLogf("bare domain login.tailscale.com/a/baretok321 and uppercase TSKEY-EPH-ephtok999")
		if srv.Logf != nil {
			srv.Logf("verbose backend debug %d", 42)
		}
	})

	assertZeroTailscaleSecretLeaks(t, got)
	for _, secretTail := range []string{"claimtok123", "secret123", "reauthtok456", "uppertok789", "baretok321", "ephtok999"} {
		if strings.Contains(strings.ToLower(got), secretTail) {
			t.Fatalf("stderr leaked secret token suffix %q: %q", secretTail, got)
		}
	}
	if !strings.Contains(got, "To start this tsnet server, restart with TS_AUTHKEY set, or go to: [REDACTED-TAILSCALE-AUTH-URL]\n") {
		t.Fatalf("stderr missing redacted auth URL placeholder: %q", got)
	}
	if !strings.Contains(got, "[REDACTED-TSKEY]") {
		t.Fatalf("stderr missing redacted tskey placeholder: %q", got)
	}
	if !strings.Contains(got, "tsnet: AuthLoop: state is NeedsLogin\n") {
		t.Fatalf("stderr missing NeedsLogin message: %q", got)
	}
	if strings.Contains(got, "NeedsLogin\n\n") {
		t.Fatalf("stderr duplicated trailing newline: %q", got)
	}
	if strings.Contains(got, "verbose backend debug") {
		t.Fatalf("verbose backend Logf unexpectedly emitted to stderr: %q", got)
	}
}

func TestNewTailscaleServerWithAuthKeyEnvRedactsUserLogf(t *testing.T) {
	resetTSNetUserLogLimiter()
	t.Cleanup(resetTSNetUserLogLimiter)

	t.Setenv("TEST_GEMINUS_TSNET_KEY", "tskey-auth-example")
	freshDir := t.TempDir()

	srv := newTailscaleServer(TransportSpec{
		Driver:     "tailscale",
		Mode:       "tsnet",
		Addr:       "peer-a:8653",
		StateDir:   freshDir,
		AuthKeyEnv: "TEST_GEMINUS_TSNET_KEY",
	}, "geminised-node")

	if srv.AuthKey != "tskey-auth-example" {
		t.Fatalf("expected AuthKey from env, got %q", srv.AuthKey)
	}

	got := captureStderr(t, func() {
		srv.UserLogf("auth key tskey-auth-example expired; visit %s", "https://login.tailscale.com/a/reauth")
	})

	assertZeroTailscaleSecretLeaks(t, got)
	if !strings.Contains(got, "auth key [REDACTED-TSKEY] expired; visit [REDACTED-TAILSCALE-AUTH-URL]\n") {
		t.Fatalf("unexpected redacted stderr output: %q", got)
	}
}

func TestTSNetUserLogfFloodBoundingAndDeduplication(t *testing.T) {
	origNow := tsnetUserLogNowFn
	t.Cleanup(func() {
		tsnetUserLogNowFn = origNow
		resetTSNetUserLogLimiter()
	})

	t.Run("stderr_10000_line_flood_redacts_all_and_caps_at_5_lines", func(t *testing.T) {
		now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
		tsnetUserLogNowFn = func() time.Time { return now }
		resetTSNetUserLogLimiter()

		got := captureStderr(t, func() {
			for i := 0; i < 10_000; i++ {
				if i%2 == 0 {
					tsnetUserLogf("To authenticate, visit https://login.tailscale.com/a/claim-%d with tskey-auth-token-%d", i, i)
				} else {
					tsnetUserLogf("[iter=%d] NeedsLogin url=https://login.tailscale.com/a/node-%d key=tskey-auth-secret-%d", i, i, i)
				}
			}
		})

		assertZeroTailscaleSecretLeaks(t, got)
		trimmed := strings.TrimSpace(got)
		if trimmed == "" {
			t.Fatal("expected bounded redacted stderr output, got empty string")
		}
		lines := strings.Split(trimmed, "\n")
		if len(lines) > tsnetUserLogMaxLinesPerWindow {
			t.Fatalf("stderr emitted %d lines under 10,000-line flood, want <= %d:\n%s", len(lines), tsnetUserLogMaxLinesPerWindow, got)
		}
		if len(lines) != 5 {
			t.Fatalf("expected exactly 5 bounded distinct lines, got %d:\n%s", len(lines), got)
		}
	})

	t.Run("custom_sink_10000_line_flood_deduplicates_and_resets_next_minute", func(t *testing.T) {
		var clockMu sync.Mutex
		now := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)
		tsnetUserLogNowFn = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		resetTSNetUserLogLimiter()

		var routed []string
		restore := SetTSNetUserLogSink(func(msg string) {
			routed = append(routed, msg)
		})
		defer restore()

		// 50 messages differing only in their login URL redact to the exact same string and deduplicate to 1 line.
		for i := 0; i < 50; i++ {
			tsnetUserLogf("Visit https://login.tailscale.com/a/spin-%d", i)
		}
		if len(routed) != 1 {
			t.Fatalf("expected 50 URL-only variations to deduplicate to 1 line, got %d (%#v)", len(routed), routed)
		}

		// Feed 10,000 distinct messages containing auth URLs and tskey-* secrets.
		for i := 0; i < 10_000; i++ {
			tsnetUserLogf("distinct-%d https://login.tailscale.com/a/%d tskey-auth-flood-%d", i, i, i)
		}
		if len(routed) > 5 {
			t.Fatalf("custom sink received %d lines under 10,000-line flood, want <= 5", len(routed))
		}
		if len(routed) != 5 {
			t.Fatalf("expected 5 bounded distinct lines in window, got %d", len(routed))
		}
		for _, line := range routed {
			assertZeroTailscaleSecretLeaks(t, line)
		}

		// Advancing past the 1-minute window permits bounded logging again.
		clockMu.Lock()
		now = now.Add(61 * time.Second)
		clockMu.Unlock()

		tsnetUserLogf("next-window https://login.tailscale.com/a/next tskey-auth-next")
		if len(routed) != 6 {
			t.Fatalf("expected new minute window to emit line 6, got %d", len(routed))
		}
		assertZeroTailscaleSecretLeaks(t, routed[5])
		if routed[5] != "next-window [REDACTED-TAILSCALE-AUTH-URL] [REDACTED-TSKEY]" {
			t.Fatalf("unexpected next-window message: %q", routed[5])
		}
	})
}

func TestSetTSNetUserLogSinkRoutesAndRestores(t *testing.T) {
	resetTSNetUserLogLimiter()
	t.Cleanup(resetTSNetUserLogLimiter)

	var routed []string
	restore := SetTSNetUserLogSink(func(msg string) {
		routed = append(routed, msg)
	})

	stderrOut := captureStderr(t, func() {
		tsnetUserLogf("Visit https://login.tailscale.com/a/xyz with tskey-auth-abc\n")
	})
	if stderrOut != "" {
		t.Fatalf("expected empty stderr while sink active, got %q", stderrOut)
	}
	if len(routed) != 1 || routed[0] != "Visit [REDACTED-TAILSCALE-AUTH-URL] with [REDACTED-TSKEY]" {
		t.Fatalf("routed = %#v", routed)
	}

	restore()
	stderrRestored := captureStderr(t, func() {
		tsnetUserLogf("Restored stderr message https://login.tailscale.com/a/restored")
	})
	assertZeroTailscaleSecretLeaks(t, stderrRestored)
	if !strings.Contains(stderrRestored, "tsnet: Restored stderr message [REDACTED-TAILSCALE-AUTH-URL]\n") {
		t.Fatalf("expected redacted stderr after restore, got %q", stderrRestored)
	}
}

type fakeTSNetTCPListener struct {
	gotNetwork string
	gotAddr    string
}

func (f *fakeTSNetTCPListener) Listen(network, addr string) (net.Listener, error) {
	f.gotNetwork = network
	f.gotAddr = addr
	return nil, nil
}

func TestResolveTSNetListenAddr(t *testing.T) {
	valid := []struct {
		name string
		in   string
		want string
	}{
		{name: "port_only", in: ":4433", want: ":4433"},
		{name: "port_only_trimmed", in: " :8653 ", want: ":8653"},
		{name: "ipv4_literal", in: "100.64.0.1:4433", want: "100.64.0.1:4433"},
		{name: "ipv6_literal", in: "[fd7a:115c:a1e0::1]:4433", want: "[fd7a:115c:a1e0::1]:4433"},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveTSNetListenAddr(tc.in)
			if err != nil {
				t.Fatalf("resolveTSNetListenAddr(%q) error = %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("resolveTSNetListenAddr(%q) = %q, want %q", tc.in, got, tc.want)
			}
			fake := &fakeTSNetTCPListener{}
			if _, err := listenTSNetOnServer(fake, tc.in); err != nil {
				t.Fatalf("listenTSNetOnServer(%q) error = %v", tc.in, err)
			}
			if fake.gotNetwork != "tcp" || fake.gotAddr != tc.want {
				t.Fatalf("Listen called with (%q, %q), want (\"tcp\", %q)", fake.gotNetwork, fake.gotAddr, tc.want)
			}
		})
	}

	invalid := []struct {
		name string
		in   string
	}{
		{name: "ts_hostname", in: "peer-a.ts.net:4433"},
		{name: "localhost_name", in: "localhost:4433"},
		{name: "missing_port", in: "100.64.0.1"},
		{name: "empty_port_only", in: ":"},
		{name: "empty_port_with_ip", in: "100.64.0.1:"},
		{name: "empty", in: ""},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := resolveTSNetListenAddr(tc.in); !errors.Is(err, ErrInvalidTransport) {
				t.Fatalf("resolveTSNetListenAddr(%q) = (%q, %v), want ErrInvalidTransport", tc.in, got, err)
			}
		})
	}
}

func TestListenTailscaleTSNetRejectsNonIPHostname(t *testing.T) {
	ctx := context.Background()
	_, err := listenTailscaleTSNet(ctx, TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Addr:     "peer-a.ts.net:4433",
		StateDir: t.TempDir(),
	})
	if !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("expected ErrInvalidTransport for non-IP tsnet bind host, got %v", err)
	}
}

type tsnetTestServer struct {
	spec          TransportSpec
	ephemeral     bool
	startErr      error
	statusFn      func(ctx context.Context, call int32) (*TailscaleStatus, error)
	inspector     TailscaleInspector
	dialFn        func(ctx context.Context, network, address string) (net.Conn, error)
	listenFn      func(network, addr string) (net.Listener, error)
	lastDialAddr  atomic.Value
	startCalls    atomic.Int32
	statusCalls   atomic.Int32
	dialCalls     atomic.Int32
	listenCalls   atomic.Int32
	closed        atomic.Bool
}

func (f *tsnetTestServer) Start() error {
	f.startCalls.Add(1)
	return f.startErr
}

func (f *tsnetTestServer) StatusWithoutPeers(ctx context.Context) (*TailscaleStatus, error) {
	n := f.statusCalls.Add(1)
	if f.statusFn != nil {
		return f.statusFn(ctx, n)
	}
	return &TailscaleStatus{BackendState: "Running"}, nil
}

func (f *tsnetTestServer) Inspector() (TailscaleInspector, error) {
	if f.inspector == nil {
		return nil, ErrTailscaleUnavailable
	}
	return f.inspector, nil
}

func (f *tsnetTestServer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.dialCalls.Add(1)
	f.lastDialAddr.Store(address)
	if f.dialFn != nil {
		return f.dialFn(ctx, network, address)
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (f *tsnetTestServer) Listen(network, addr string) (net.Listener, error) {
	f.listenCalls.Add(1)
	if f.listenFn != nil {
		return f.listenFn(network, addr)
	}
	return net.Listen("tcp", "127.0.0.1:0")
}

func (f *tsnetTestServer) Close() error {
	f.closed.Store(true)
	return nil
}

func TestTSNetNeedsLoginFailFastAndLockCleanup(t *testing.T) {
	_ = CloseTSNetClients()
	origFactory := newTSNetServerInstance
	origTimeout := tsnetStartupTimeout
	origPoll := tsnetStartupPollInterval
	origNow := tsnetNowFn
	t.Cleanup(func() {
		_ = CloseTSNetClients()
		newTSNetServerInstance = origFactory
		tsnetStartupTimeout = origTimeout
		tsnetStartupPollInterval = origPoll
		tsnetNowFn = origNow
	})

	fixedNow := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	past := fixedNow.Add(-10 * time.Minute)
	tsnetNowFn = func() time.Time { return fixedNow }
	tsnetStartupTimeout = 45 * time.Millisecond
	tsnetStartupPollInterval = 3 * time.Millisecond

	cases := []struct {
		name         string
		authKey      string
		statusFn     func(ctx context.Context, call int32) (*TailscaleStatus, error)
		wantErrs     []error
		wantGuidance bool
	}{
		{
			name:    "needs_login_without_auth_key",
			authKey: "",
			statusFn: func(context.Context, int32) (*TailscaleStatus, error) {
				return &TailscaleStatus{BackendState: "NeedsLogin"}, nil
			},
			wantErrs:     []error{ErrTailscaleNeedsLogin, ErrTailscaleNotLoggedIn},
			wantGuidance: true,
		},
		{
			name:    "needs_machine_auth_without_auth_key",
			authKey: "",
			statusFn: func(context.Context, int32) (*TailscaleStatus, error) {
				return &TailscaleStatus{BackendState: "NeedsMachineAuth"}, nil
			},
			wantErrs:     []error{ErrTailscaleNeedsLogin, ErrTailscaleNotLoggedIn},
			wantGuidance: true,
		},
		{
			name:    "starting_then_needs_login_without_auth_key",
			authKey: "",
			statusFn: func(_ context.Context, call int32) (*TailscaleStatus, error) {
				if call < 2 {
					return &TailscaleStatus{BackendState: "Starting"}, nil
				}
				return &TailscaleStatus{BackendState: "NeedsLogin"}, nil
			},
			wantErrs:     []error{ErrTailscaleNeedsLogin, ErrTailscaleNotLoggedIn},
			wantGuidance: true,
		},
		{
			name:    "expired_self_key_flag",
			authKey: "",
			statusFn: func(context.Context, int32) (*TailscaleStatus, error) {
				return &TailscaleStatus{
					BackendState: "Running",
					Self:         &TailscalePeerStatus{HostName: "geminus-host", Expired: true},
				}, nil
			},
			wantErrs:     []error{ErrTailscaleNeedsLogin, ErrTailscaleKeyExpired},
			wantGuidance: true,
		},
		{
			name:    "expired_self_key_timestamp_even_with_auth_key",
			authKey: "auth-key-expired-fixture",
			statusFn: func(context.Context, int32) (*TailscaleStatus, error) {
				return &TailscaleStatus{
					BackendState: "NeedsLogin",
					Self:         &TailscalePeerStatus{HostName: "geminus-host", KeyExpiry: &past},
				}, nil
			},
			wantErrs:     []error{ErrTailscaleNeedsLogin, ErrTailscaleKeyExpired},
			wantGuidance: true,
		},
		{
			name:    "needs_login_timeout_when_auth_key_rejected",
			authKey: "auth-key-rejected-fixture",
			statusFn: func(context.Context, int32) (*TailscaleStatus, error) {
				return &TailscaleStatus{BackendState: "NeedsLogin"}, nil
			},
			wantErrs:     []error{ErrTailscaleNeedsLogin, ErrTailscaleNotLoggedIn},
			wantGuidance: true,
		},
		{
			name:    "starting_timeout_bounded",
			authKey: "",
			statusFn: func(context.Context, int32) (*TailscaleStatus, error) {
				return &TailscaleStatus{BackendState: "Starting"}, nil
			},
			wantErrs:     []error{ErrTailscaleUnavailable},
			wantGuidance: true,
		},
	}

	for _, tc := range cases {
		t.Run("dial_"+tc.name, func(t *testing.T) {
			_ = CloseTSNetClients()
			t.Setenv("TEST_TSNET_FAILFAST_KEY", tc.authKey)
			stateDir := filepath.Join(t.TempDir(), "dial-state")

			var created *tsnetTestServer
			newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
				created = &tsnetTestServer{
					spec:      spec,
					ephemeral: ephemeral,
					statusFn:  tc.statusFn,
				}
				return created
			}

			_, err := dialTailscaleTSNet(context.Background(), TransportSpec{
				Driver:     "tailscale",
				Mode:       "tsnet",
				Addr:       "mirai:8653",
				StateDir:   stateDir,
				AuthKeyEnv: "TEST_TSNET_FAILFAST_KEY",
			})
			if err == nil {
				t.Fatal("expected fail-closed error, got nil")
			}
			for _, target := range tc.wantErrs {
				if !errors.Is(err, target) {
					t.Fatalf("err = %v, want errors.Is(..., %v)", err, target)
				}
			}
			if !IsPermanentTailscaleError(err) {
				t.Fatalf("expected IsPermanentTailscaleError(%v) == true", err)
			}
			if tc.wantGuidance {
				msg := err.Error()
				if !strings.Contains(msg, "mode=system") || !strings.Contains(msg, "geminus p2p tsnet-login") {
					t.Fatalf("expected actionable guidance in error, got %q", msg)
				}
			}
			assertZeroTailscaleSecretLeaks(t, err.Error())
			if created == nil || !created.closed.Load() {
				t.Fatal("expected tsnet server to be closed immediately on startup failure")
			}

			// Verify .geminus-tsnet.lock was released cleanly.
			lock, lerr := tryLockTSNetDir(stateDir)
			if lerr != nil {
				t.Fatalf("state_dir lock leaked after failed dial startup: %v", lerr)
			}
			_ = lock.Release()
		})

		t.Run("listen_"+tc.name, func(t *testing.T) {
			t.Setenv("TEST_TSNET_FAILFAST_KEY", tc.authKey)
			stateDir := filepath.Join(t.TempDir(), "listen-state")

			var created *tsnetTestServer
			newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
				created = &tsnetTestServer{
					spec:      spec,
					ephemeral: ephemeral,
					statusFn:  tc.statusFn,
				}
				return created
			}

			_, err := listenTailscaleTSNet(context.Background(), TransportSpec{
				Driver:     "tailscale",
				Mode:       "tsnet",
				Addr:       ":8653",
				StateDir:   stateDir,
				AuthKeyEnv: "TEST_TSNET_FAILFAST_KEY",
			})
			if err == nil {
				t.Fatal("expected fail-closed error, got nil")
			}
			for _, target := range tc.wantErrs {
				if !errors.Is(err, target) {
					t.Fatalf("err = %v, want errors.Is(..., %v)", err, target)
				}
			}
			if tc.wantGuidance {
				msg := err.Error()
				if !strings.Contains(msg, "mode=system") || !strings.Contains(msg, "geminus p2p tsnet-login") {
					t.Fatalf("expected actionable guidance in error, got %q", msg)
				}
			}
			assertZeroTailscaleSecretLeaks(t, err.Error())
			if created == nil || !created.closed.Load() {
				t.Fatal("expected tsnet server to be closed immediately on listen startup failure")
			}

			lock, lerr := tryLockTSNetDir(stateDir)
			if lerr != nil {
				t.Fatalf("state_dir lock leaked after failed listen startup: %v", lerr)
			}
			_ = lock.Release()
		})
	}
}

func TestTSNetDefaultSingleHostStateDirAndHostnameReuse(t *testing.T) {
	_ = CloseTSNetClients()
	origFactory := newTSNetServerInstance
	origHostFn := tsnetOSHostnameFn
	t.Cleanup(func() {
		_ = CloseTSNetClients()
		newTSNetServerInstance = origFactory
		tsnetOSHostnameFn = origHostFn
	})

	hermesHome := t.TempDir()
	t.Setenv("HERMES_HOME", hermesHome)
	tsnetOSHostnameFn = func() (string, error) {
		return "MacBook-Pro.local", nil
	}

	wantStateDir, err := normalizeTSNetStateDir(filepath.Join(hermesHome, "p2p", "tsnet", "host"))
	if err != nil {
		t.Fatalf("normalizeTSNetStateDir: %v", err)
	}
	const wantHostname = "geminus-macbook-pro-local"

	var created []*tsnetTestServer
	newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
		// Simulate tsnet writing a state file inside StateDir so permission tightening is exercised.
		_ = os.WriteFile(filepath.Join(spec.StateDir, "tailscaled.state"), []byte("{}"), 0o644)
		inst := &tsnetTestServer{spec: spec, ephemeral: ephemeral}
		created = append(created, inst)
		return inst
	}

	ctx := context.Background()
	peerSpecs := []TransportSpec{
		{Driver: "tailscale", Mode: "tsnet", Addr: "mirai:8653"},
		{Driver: "tailscale", Mode: "tsnet", Addr: "sibyl:8653"},
		// Route-synthesized specs set Hostname to the remote peer name alongside Addr="<peer>:8653".
		{Driver: "tailscale", Mode: "tsnet", Hostname: "mirai", Addr: "mirai:8653"},
		{Driver: "tailscale", Mode: "tsnet", Hostname: "sibyl", Addr: "sibyl:8653", StateDir: wantStateDir},
	}
	for i, spec := range peerSpecs {
		fc, derr := dialTailscaleTSNet(ctx, spec)
		if derr != nil {
			t.Fatalf("dial peer spec %d (%+v): %v", i, spec, derr)
		}
		_ = fc.Close()
	}

	if len(created) != 1 {
		t.Fatalf("expected 1 shared host tsnet instance across all peers, got %d", len(created))
	}
	if created[0].spec.StateDir != wantStateDir {
		t.Fatalf("StateDir = %q, want %q", created[0].spec.StateDir, wantStateDir)
	}
	if created[0].spec.Hostname != wantHostname {
		t.Fatalf("Hostname = %q, want %q", created[0].spec.Hostname, wantHostname)
	}
	if created[0].dialCalls.Load() != int32(len(peerSpecs)) {
		t.Fatalf("dialCalls = %d, want %d", created[0].dialCalls.Load(), len(peerSpecs))
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(wantStateDir)
		if err != nil {
			t.Fatalf("stat state_dir: %v", err)
		}
		if gotPerm := dirInfo.Mode().Perm(); gotPerm != 0o700 {
			t.Fatalf("state_dir perm = %04o, want 0700", gotPerm)
		}
		for _, name := range []string{".geminus-tsnet.lock", "tailscaled.state"} {
			fi, err := os.Stat(filepath.Join(wantStateDir, name))
			if err != nil {
				t.Fatalf("stat %s: %v", name, err)
			}
			if gotPerm := fi.Mode().Perm(); gotPerm != 0o600 {
				t.Fatalf("%s perm = %04o, want 0600", name, gotPerm)
			}
		}
	}

	if err := CloseTSNetClients(); err != nil {
		t.Fatalf("CloseTSNetClients: %v", err)
	}
	if !created[0].closed.Load() {
		t.Fatal("expected CloseTSNetClients to close pooled host instance")
	}

	lock, err := tryLockTSNetDir(wantStateDir)
	if err != nil {
		t.Fatalf("expected host state_dir lock to be released after CloseTSNetClients: %v", err)
	}
	_ = lock.Release()
}

type tsnetTestAddrConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *tsnetTestAddrConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *tsnetTestAddrConn) RemoteAddr() net.Addr { return c.remoteAddr }

type tsnetTestChanListener struct {
	addr    net.Addr
	conns   chan net.Conn
	closeCh chan struct{}
	once    sync.Once
}

func (l *tsnetTestChanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *tsnetTestChanListener) Close() error {
	l.once.Do(func() { close(l.closeCh) })
	return nil
}

func (l *tsnetTestChanListener) Addr() net.Addr { return l.addr }

func TestTSNetPathReporterWiring(t *testing.T) {
	_ = CloseTSNetClients()
	origFactory := newTSNetServerInstance
	t.Cleanup(func() {
		_ = CloseTSNetClients()
		newTSNetServerInstance = origFactory
	})

	selfIP := netip.MustParseAddr("100.101.102.1")
	miraiIP := netip.MustParseAddr("100.101.102.103")

	src := &fakeTailscaleStatusSource{
		status: &TailscaleStatus{
			BackendState: "Running",
			TailscaleIPs: []netip.Addr{selfIP},
			Self: &TailscalePeerStatus{
				HostName:     "geminus-chrome",
				DNSName:      "geminus-chrome.tail1234.ts.net.",
				TailscaleIPs: []netip.Addr{selfIP},
				Online:       true,
			},
			Peers: []TailscalePeerStatus{
				{
					ID:           "node-mirai",
					HostName:     "mirai",
					DNSName:      "mirai.tail1234.ts.net.",
					TailscaleIPs: []netip.Addr{miraiIP},
					Online:       true,
					CurAddr:      "",
					Relay:        "tok",
				},
			},
		},
		pingResult: &TailscalePingResult{
			DERPRegionID:   7,
			DERPRegionCode: "tok",
			Latency:        24 * time.Millisecond,
		},
	}
	ins := NewTailscaleInspector(src)

	var srv *tsnetTestServer
	newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
		srv = &tsnetTestServer{
			spec:      spec,
			ephemeral: ephemeral,
			inspector: ins,
		}
		return srv
	}

	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), "tsnet-path")

	// require_direct=true must fail closed when tsnet path is DERP-relayed.
	_, err := dialTailscaleTSNet(ctx, TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Addr:     "mirai:8653",
		StateDir: stateDir,
		Extra:    map[string]string{"require_direct": "true"},
	})
	if !errors.Is(err, ErrTailscaleDirectRequired) || !errors.Is(err, p2pwire.ErrFailClosed) {
		t.Fatalf("require_direct=true on DERP tsnet path err = %v, want ErrTailscaleDirectRequired + ErrFailClosed", err)
	}

	// Default require_direct=false connects and reports authoritative PathDERP truth.
	fc, err := dialTailscaleTSNet(ctx, TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Addr:     "mirai:8653",
		StateDir: stateDir,
	})
	if err != nil {
		t.Fatalf("dialTailscaleTSNet on DERP path: %v", err)
	}
	defer fc.Close()

	if srv == nil || srv.lastDialAddr.Load() != "100.101.102.103:8653" {
		t.Fatalf("expected peer name to dial resolved Tailscale IP literal 100.101.102.103:8653, got %v", srv.lastDialAddr.Load())
	}

	rep, ok := BearerPathReport(fc)
	if !ok {
		t.Fatal("expected tsnetFrameConn to implement PathReporter")
	}
	if rep.Kind != PathDERP || rep.DERPLabel() != "tok#7" {
		t.Fatalf("initial tsnet PathReport = %+v, want PathDERP tok#7", rep)
	}

	// Simulate Disco hole-punching converging to direct UDP and re-evaluate live path truth.
	src.mu.Lock()
	src.status.Peers[0].CurAddr = "203.0.113.14:41641"
	src.mu.Unlock()

	updated, ok, err := InspectBearerPath(ctx, fc, false)
	if err != nil || !ok {
		t.Fatalf("InspectBearerPath: ok=%v err=%v", ok, err)
	}
	if updated.Kind != PathDirect || updated.Endpoint != "203.0.113.14:41641" {
		t.Fatalf("updated tsnet PathReport = %+v, want PathDirect 203.0.113.14:41641", updated)
	}

	// Verify server-side listenTailscaleTSNet also wraps accepted connections with PathReporter.
	chanLn := &tsnetTestChanListener{
		addr:    &net.TCPAddr{IP: net.ParseIP("100.101.102.1"), Port: 8653},
		conns:   make(chan net.Conn, 1),
		closeCh: make(chan struct{}),
	}
	newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
		return &tsnetTestServer{
			spec:      spec,
			ephemeral: ephemeral,
			inspector: ins,
			listenFn: func(string, string) (net.Listener, error) {
				return chanLn, nil
			},
		}
	}
	ln, err := listenTailscaleTSNet(ctx, TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Addr:     ":8653",
		StateDir: filepath.Join(t.TempDir(), "tsnet-listen-path"),
	})
	if err != nil {
		t.Fatalf("listenTailscaleTSNet: %v", err)
	}
	defer ln.Close()

	sConn, cConn := net.Pipe()
	defer cConn.Close()
	chanLn.conns <- &tsnetTestAddrConn{
		Conn:       sConn,
		localAddr:  &net.TCPAddr{IP: net.ParseIP("100.101.102.1"), Port: 8653},
		remoteAddr: &net.TCPAddr{IP: net.ParseIP("100.101.102.103"), Port: 54321},
	}

	acceptedFC, err := ln.Accept(ctx)
	if err != nil {
		t.Fatalf("ln.Accept: %v", err)
	}
	defer acceptedFC.Close()

	accRep, ok := BearerPathReport(acceptedFC)
	if !ok || accRep.Kind != PathDirect || accRep.Endpoint != "203.0.113.14:41641" {
		t.Fatalf("accepted tsnet PathReport: ok=%v rep=%+v, want PathDirect 203.0.113.14:41641", ok, accRep)
	}
}

func TestTSNetClientPoolReusesServerAcrossReconnectsAndClosesOnCleanup(t *testing.T) {
	_ = CloseTSNetClients()
	origFactory := newTSNetServerInstance
	t.Cleanup(func() {
		_ = CloseTSNetClients()
		newTSNetServerInstance = origFactory
	})

	var created []*tsnetTestServer
	newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
		inst := &tsnetTestServer{spec: spec, ephemeral: ephemeral}
		created = append(created, inst)
		return inst
	}

	stateDir := filepath.Join(t.TempDir(), "client-state")
	spec := TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Hostname: "chrome-client",
		StateDir: stateDir,
		Addr:     "peer-a:8653",
	}

	ctx := context.Background()
	fc1, err := dialTailscaleTSNet(ctx, spec)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	if fc1.Kind() != "tailscale-tsnet" {
		t.Fatalf("fc1.Kind() = %q, want tailscale-tsnet", fc1.Kind())
	}
	_ = fc1.Close()

	if len(created) != 1 || created[0].closed.Load() {
		t.Fatalf("expected pooled tsnet instance to remain open after FrameConn.Close(), created=%d", len(created))
	}

	fc2, err := dialTailscaleTSNet(ctx, spec)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	_ = fc2.Close()

	if len(created) != 1 {
		t.Fatalf("expected 1 pooled tsnet instance across reconnects, got %d", len(created))
	}
	if created[0].startCalls.Load() != 1 {
		t.Fatalf("Start() called %d times, want 1", created[0].startCalls.Load())
	}
	if created[0].dialCalls.Load() != 2 {
		t.Fatalf("Dial() called %d times, want 2", created[0].dialCalls.Load())
	}

	if err := CloseTSNetClients(); err != nil {
		t.Fatalf("CloseTSNetClients: %v", err)
	}
	if !created[0].closed.Load() {
		t.Fatal("expected CloseTSNetClients to close pooled tsnet instance")
	}

	// Lock was released so another instance can acquire the same state_dir.
	fc3, err := dialTailscaleTSNet(ctx, spec)
	if err != nil {
		t.Fatalf("dial after CloseTSNetClients: %v", err)
	}
	_ = fc3.Close()
	if len(created) != 2 {
		t.Fatalf("expected fresh instance after CloseTSNetClients, got %d", len(created))
	}
}

func TestTSNetClientPoolEvictsEntryOnUpFailure(t *testing.T) {
	_ = CloseTSNetClients()
	origFactory := newTSNetServerInstance
	t.Cleanup(func() {
		_ = CloseTSNetClients()
		newTSNetServerInstance = origFactory
	})

	errBoom := errors.New("tsnet start failed")
	var attempt atomic.Int32
	var first, second *tsnetTestServer
	newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
		inst := &tsnetTestServer{spec: spec, ephemeral: ephemeral}
		if attempt.Add(1) == 1 {
			inst.startErr = errBoom
			first = inst
		} else {
			second = inst
		}
		return inst
	}

	spec := TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Hostname: "retry-client",
		StateDir: filepath.Join(t.TempDir(), "state"),
		Addr:     "peer-a:8653",
	}

	ctx := context.Background()
	if _, err := dialTailscaleTSNet(ctx, spec); !errors.Is(err, ErrTailscaleUnavailable) {
		t.Fatalf("first dial err = %v, want ErrTailscaleUnavailable", err)
	}
	if first == nil || !first.closed.Load() {
		t.Fatal("expected failed startup instance to be closed and evicted")
	}

	fc, err := dialTailscaleTSNet(ctx, spec)
	if err != nil {
		t.Fatalf("second dial after evicted startup failure: %v", err)
	}
	_ = fc.Close()
	if second == nil || second.startCalls.Load() != 1 {
		t.Fatal("expected second dial to create and start a fresh instance")
	}
}

func TestTSNetStateDirLockConflictBehavior(t *testing.T) {
	_ = CloseTSNetClients()
	origFactory := newTSNetServerInstance
	t.Cleanup(func() {
		_ = CloseTSNetClients()
		newTSNetServerInstance = origFactory
	})

	stateDir := filepath.Join(t.TempDir(), "shared-state")
	lock, err := tryLockTSNetDir(stateDir)
	if err != nil {
		t.Fatalf("tryLockTSNetDir: %v", err)
	}
	defer func() { _ = lock.Release() }()

	// Listener must fail closed when state_dir is already locked.
	_, err = listenTailscaleTSNet(context.Background(), TransportSpec{
		Driver:   "tailscale",
		Mode:     "tsnet",
		Addr:     ":8653",
		StateDir: stateDir,
	})
	if !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("listener on locked state_dir err = %v, want ErrInvalidTransport", err)
	}

	// Client without auth key must fail closed with clear ErrInvalidTransport.
	t.Setenv("TEST_TSNET_CONFLICT_KEY", "")
	clientSpec := TransportSpec{
		Driver:     "tailscale",
		Mode:       "tsnet",
		Hostname:   "chrome",
		StateDir:   stateDir,
		AuthKeyEnv: "TEST_TSNET_CONFLICT_KEY",
		Addr:       "peer-a:8653",
	}
	if _, err := dialTailscaleTSNet(context.Background(), clientSpec); !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("client without auth key on locked state_dir err = %v, want ErrInvalidTransport", err)
	}

	// Client WITH auth key falls back to an isolated ephemeral temp dir and suffixed hostname.
	t.Setenv("TEST_TSNET_CONFLICT_KEY", "tskey-auth-ephemeral")
	var captured *tsnetTestServer
	newTSNetServerInstance = func(spec TransportSpec, _ string, ephemeral bool) tsnetServerInstance {
		inst := &tsnetTestServer{spec: spec, ephemeral: ephemeral}
		captured = inst
		return inst
	}

	fc, err := dialTailscaleTSNet(context.Background(), clientSpec)
	if err != nil {
		t.Fatalf("client with auth key on locked state_dir: %v", err)
	}
	_ = fc.Close()

	if captured == nil || !captured.ephemeral {
		t.Fatal("expected ephemeral fallback when state_dir is locked and auth key is set")
	}
	if captured.spec.StateDir == stateDir || captured.spec.StateDir == "" {
		t.Fatalf("expected isolated temp state_dir, got %q", captured.spec.StateDir)
	}
	if !strings.HasPrefix(captured.spec.Hostname, "chrome-") || captured.spec.Hostname == "chrome" {
		t.Fatalf("expected suffixed hostname starting with chrome-, got %q", captured.spec.Hostname)
	}
	if _, statErr := os.Stat(captured.spec.StateDir); statErr != nil {
		t.Fatalf("expected ephemeral dir %q to exist while pooled: %v", captured.spec.StateDir, statErr)
	}

	if err := CloseTSNetClients(); err != nil {
		t.Fatalf("CloseTSNetClients: %v", err)
	}
	if _, statErr := os.Stat(captured.spec.StateDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected ephemeral dir %q to be removed on cleanup, statErr=%v", captured.spec.StateDir, statErr)
	}
}
