package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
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

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

func TestParseListenSpecShorthandAndJSON(t *testing.T) {
	s1, err := ParseListenSpec("nostr:relays=wss://r1.example|wss://r2.example,slot_in=aa,slot_out=bb")
	if err != nil {
		t.Fatalf("ParseListenSpec shorthand: %v", err)
	}
	if s1.Driver != "nostr" || len(s1.Relays) != 2 || s1.SlotIn != "aa" || s1.SlotOut != "bb" {
		t.Fatalf("unexpected spec: %+v", s1)
	}
	s2, err := ParseListenSpec(`{"driver":"tailscale","mode":"system","addr":"127.0.0.1:8653"}`)
	if err != nil {
		t.Fatalf("ParseListenSpec json: %v", err)
	}
	if s2.Driver != "tailscale" || s2.Mode != "system" || s2.Addr != "127.0.0.1:8653" {
		t.Fatalf("unexpected json spec: %+v", s2)
	}
	if _, err := ParseListenSpec("badformat"); !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("expected ErrInvalidTransport, got %v", err)
	}
}

func TestServeMultiListenersSharedSessionContinuity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	relaySrv := NewBlindRelayServer("/v1/events")
	ts := httptest.NewServer(http.HandlerFunc(relaySrv.ServeHTTP))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/events"

	slotA := hex.EncodeToString(bytes.Repeat([]byte{0x11}, RelaySlotSize))
	slotB := hex.EncodeToString(bytes.Repeat([]byte{0x22}, RelaySlotSize))

	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	history := map[string][]string{}
	handler := func(_ context.Context, p p2pwire.PromptEnvelope, emit func(string), _ AskCallback) (string, error) {
		mu.Lock()
		history[p.SessionID] = append(history[p.SessionID], p.Payload)
		out := strings.Join(history[p.SessionID], "|")
		mu.Unlock()
		emit(out)
		return out, nil
	}

	var readyBuf bytes.Buffer
	readyCh := make(chan string, 2)
	readyWriter := &lineNotifyWriter{buf: &readyBuf, ch: readyCh}

	specs := []TransportSpec{
		{Driver: "udp", Addr: "127.0.0.1:0"},
		{Driver: "relay", URL: wsURL, SlotIn: slotA, SlotOut: slotB},
	}
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	nodeErr := make(chan error, 1)
	go func() {
		nodeErr <- ServeMultiListeners(
			nodeCtx, specs, serverID, []p2pcrypto.PeerPublic{clientID.Public()},
			p2pwire.ModeP2PPrivacyTier1, nil, []ed25519.PublicKey{ownerPub},
			false, 10*time.Second, handler, readyWriter,
		)
	}()

	var udpAddr string
	for i := 0; i < 2; i++ {
		select {
		case line := <-readyCh:
			if strings.HasPrefix(line, "READY UDP-DIRECT ") {
				udpAddr = strings.TrimSpace(strings.TrimPrefix(line, "READY UDP-DIRECT "))
			}
		case err := <-nodeErr:
			t.Fatalf("node exited early: %v", err)
		case <-ctx.Done():
			t.Fatal("timed out waiting for READY lines")
		}
	}
	if udpAddr == "" {
		t.Fatalf("missing UDP ready addr in %q", readyBuf.String())
	}

	sharedSessionID := "sess-continuity-1"

	// Turn 1 over UDP
	fc1, tier1, err := DialTransport(ctx, TransportSpec{Driver: "udp", Addr: udpAddr}, DialContext{
		LocalID: clientID, RemotePub: serverID.Public(),
	})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	ep1, err := DialSession(ctx, fc1, clientID, serverID.Public(), tier1, nil)
	if err != nil {
		t.Fatalf("DialSession udp: %v", err)
	}
	r1, err := ep1.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: sharedSessionID, TurnNonce: "n1", Runtime: "hermes", CWD: ".", Payload: "turn1-udp", Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil || r1 != "turn1-udp" {
		t.Fatalf("turn1 got %q err=%v", r1, err)
	}
	_ = fc1.Close()

	// Turn 2 over Relay reusing the exact same sessionID
	fc2, tier2, err := DialTransport(ctx, TransportSpec{
		Driver: "relay", URL: wsURL, SlotIn: slotB, SlotOut: slotA,
	}, DialContext{LocalID: clientID, RemotePub: serverID.Public()})
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer fc2.Close()
	ep2, err := DialSession(ctx, fc2, clientID, serverID.Public(), tier2, nil)
	if err != nil {
		t.Fatalf("DialSession relay: %v", err)
	}
	r2, err := ep2.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: sharedSessionID, TurnNonce: "n2", Runtime: "hermes", CWD: ".", Payload: "turn2-relay", Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil || r2 != "turn1-udp|turn2-relay" {
		t.Fatalf("turn2 got %q err=%v (want turn1-udp|turn2-relay)", r2, err)
	}

	nodeCancel()
	if err := <-nodeErr; err != nil {
		t.Fatalf("node shutdown error: %v", err)
	}
}

func TestServeMultiListenersTier2RejectsClearnet(t *testing.T) {
	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	err := ServeMultiListeners(
		context.Background(),
		[]TransportSpec{{Driver: "udp", Addr: "127.0.0.1:0"}},
		serverID, []p2pcrypto.PeerPublic{clientID.Public()},
		p2pwire.ModeP2PPrivacyTier2, nil, nil, false, 5*time.Second, nil, nil,
	)
	if !errors.Is(err, ErrInvalidTransport) {
		t.Fatalf("expected tier 2 rejection, got %v", err)
	}
}

// A msg1 accepted on the relay must not replace a live UDP session.
func TestServeMultiListenersRejectsCrossListenerReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relay := NewBlindRelayServer("/v1/events")
	srv := httptest.NewServer(http.HandlerFunc(relay.ServeHTTP))
	defer srv.Close()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/events"
	a, b := makeTestSlotPair(0x31, 0x32)
	server, _ := p2pcrypto.GenerateIdentity()
	client, _ := p2pcrypto.GenerateIdentity()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	interrupted := make(chan struct{}, 1)
	handler := func(turnCtx context.Context, p p2pwire.PromptEnvelope, _ func(string), _ AskCallback) (string, error) {
		if p.Payload == "active" {
			started <- struct{}{}
			select {
			case <-release:
			case <-turnCtx.Done():
				interrupted <- struct{}{}
				return "", turnCtx.Err()
			}
		}
		return p.Payload, nil
	}
	ready := make(chan string, 2)
	out := &lineNotifyWriter{buf: &bytes.Buffer{}, ch: ready}
	done := make(chan error, 1)
	go func() {
		done <- ServeMultiListeners(ctx, []TransportSpec{
			{Driver: "udp", Addr: "127.0.0.1:0"},
			{Driver: "relay", URL: u, SlotIn: hex.EncodeToString(a[:]), SlotOut: hex.EncodeToString(b[:])},
		}, server, []p2pcrypto.PeerPublic{client.Public()}, p2pwire.ModeP2PPrivacyTier1,
			nil, []ed25519.PublicKey{ownerPub}, false, time.Second, handler, out)
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("serve did not stop")
		}
	}()
	var addr string
	for range 2 {
		select {
		case line := <-ready:
			if strings.HasPrefix(line, "READY UDP-DIRECT ") {
				addr = strings.TrimPrefix(line, "READY UDP-DIRECT ")
			}
		case <-ctx.Done():
			t.Fatal("listeners did not become ready")
		}
	}
	rc, err := DialRelay1HopContext(ctx, u, nil, a, b)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	hs, msg1, err := p2pcrypto.NewInitiatorHandshake(client, server.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	if err := rc.SendFrame(ctx, msg1); err != nil {
		t.Fatal(err)
	}
	msg2, err := rc.RecvFrame(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hs.Complete(msg2); err != nil {
		t.Fatal(err)
	}
	dc := DialContext{LocalID: client, RemotePub: server.Public()}
	fc, tier, err := DialTransport(ctx, TransportSpec{Driver: "udp", Addr: addr}, dc)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	ep, err := DialSession(ctx, fc, client, server.Public(), tier, nil)
	if err != nil {
		t.Fatal(err)
	}
	turnDone := make(chan error, 1)
	go func() {
		result, err := ep.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
			SessionID: "cross-listener-replay", TurnNonce: "active", Runtime: "hermes", CWD: ".", Payload: "active", Timestamp: time.Now().Unix(),
		}, nil)
		if err == nil && result != "active" {
			err = errors.New("wrong active turn result")
		}
		turnDone <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("active turn did not start")
	}
	attacker, _, err := DialTransport(ctx, TransportSpec{Driver: "udp", Addr: addr}, dc)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	if err := attacker.SendFrame(ctx, msg1); err != nil {
		t.Fatal(err)
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer probeCancel()
	if _, err := attacker.RecvFrame(probeCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cross-listener replay received msg2 or unexpected error: %v", err)
	}
	select {
	case <-interrupted:
		t.Fatal("replay interrupted active session")
	default:
	}
	close(release)
	select {
	case err := <-turnDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("active turn did not complete")
	}
	result, err := ep.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "cross-listener-replay", TurnNonce: "next", Runtime: "hermes", CWD: ".", Payload: "next", Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil || result != "next" {
		t.Fatalf("session disrupted after replay: %q %v", result, err)
	}
}

func TestMsg1ReplayGuardAtomicAdmission(t *testing.T) {
	guard := newMsg1ReplayGuard(16)
	var wg sync.WaitGroup
	accepted := make(chan bool, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			guard.Seen([]byte("same-authenticated-msg1"))
			accepted <- guard.RecordIfNew([]byte("same-authenticated-msg1"))
		}()
	}
	wg.Wait()
	close(accepted)
	n := 0
	for ok := range accepted {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("admitted %d copies, want 1", n)
	}
}

type lineNotifyWriter struct {
	mu  sync.Mutex
	buf *bytes.Buffer
	ch  chan string
}

func (w *lineNotifyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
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

type stubDriver struct {
	name     string
	tier     p2pwire.TransportMode
	listenFn func(ctx context.Context, spec TransportSpec, lc ListenContext) (Listener, error)
}

func (d stubDriver) Name() string                       { return d.name }
func (d stubDriver) Tier() p2pwire.TransportMode        { return d.tier }
func (d stubDriver) Validate(TransportSpec, bool) error { return nil }
func (d stubDriver) Dial(context.Context, TransportSpec, DialContext) (FrameConn, error) {
	return nil, errors.New("dial not implemented")
}
func (d stubDriver) Listen(ctx context.Context, spec TransportSpec, lc ListenContext) (Listener, error) {
	return d.listenFn(ctx, spec, lc)
}

type stubListener struct {
	kind     string
	addr     string
	shared   bool
	acceptFn func(ctx context.Context) (FrameConn, error)
	closed   atomic.Bool
	closeCh  chan struct{}
	once     sync.Once
}

func newStubListener(kind, addr string, shared bool, acceptFn func(ctx context.Context) (FrameConn, error)) *stubListener {
	return &stubListener{
		kind:     kind,
		addr:     addr,
		shared:   shared,
		acceptFn: acceptFn,
		closeCh:  make(chan struct{}),
	}
}

func (l *stubListener) Kind() string   { return l.kind }
func (l *stubListener) Addr() string   { return l.addr }
func (l *stubListener) IsShared() bool { return l.shared }
func (l *stubListener) Accept(ctx context.Context) (FrameConn, error) {
	if l.acceptFn != nil {
		return l.acceptFn(ctx)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closeCh:
		return nil, ErrClosed
	}
}
func (l *stubListener) Close() error {
	l.once.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
	})
	return nil
}

func registerTestDriver(t *testing.T, d stubDriver) {
	t.Helper()
	if err := RegisterTransport(d); err != nil {
		t.Fatalf("RegisterTransport(%q): %v", d.name, err)
	}
	t.Cleanup(func() {
		DefaultRegistry().Unregister(d.name)
	})
}

func TestServeMultiListenersReadyAfterAllOpenAndNeverOnPartialFailure(t *testing.T) {
	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()

	t.Run("partial_failure_emits_no_ready_and_closes_earlier_listener", func(t *testing.T) {
		okName := "test-ready-ok-" + strings.ToLower(t.Name())
		failName := "test-ready-fail-" + strings.ToLower(t.Name())
		var firstLn *stubListener
		errSecond := errors.New("second listener failed to bind")

		registerTestDriver(t, stubDriver{
			name: okName,
			tier: p2pwire.ModeP2PPrivacyTier1,
			listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
				firstLn = newStubListener("stub-ok", "127.0.0.1:1001", false, nil)
				return firstLn, nil
			},
		})
		registerTestDriver(t, stubDriver{
			name: failName,
			tier: p2pwire.ModeP2PPrivacyTier1,
			listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
				return nil, errSecond
			},
		})

		var out bytes.Buffer
		err := ServeMultiListeners(
			context.Background(),
			[]TransportSpec{{Driver: okName}, {Driver: failName}},
			serverID, []p2pcrypto.PeerPublic{clientID.Public()},
			p2pwire.ModeP2PPrivacyTier1, nil, nil, false, time.Second, nil, &out,
		)
		if !errors.Is(err, errSecond) {
			t.Fatalf("got err=%v, want %v", err, errSecond)
		}
		if out.Len() != 0 {
			t.Fatalf("expected zero READY output on partial setup failure, got %q", out.String())
		}
		if firstLn == nil || !firstLn.closed.Load() {
			t.Fatal("expected first listener to be closed when second listener fails")
		}
	})

	t.Run("ready_emitted_only_after_all_listeners_open", func(t *testing.T) {
		d1 := "test-ready-order-1-" + strings.ToLower(t.Name())
		d2 := "test-ready-order-2-" + strings.ToLower(t.Name())

		var outMu sync.Mutex
		var outBuf bytes.Buffer
		readyCh := make(chan string, 4)
		readyWriter := &lineNotifyWriter{buf: &outBuf, ch: readyCh}

		var sawReadyBeforeSecondOpen atomic.Bool
		acceptStarted := make(chan struct{}, 2)

		registerTestDriver(t, stubDriver{
			name: d1,
			tier: p2pwire.ModeP2PPrivacyTier1,
			listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
				var ln *stubListener
				ln = newStubListener("stub-one", "127.0.0.1:1001", false, func(ctx context.Context) (FrameConn, error) {
					select {
					case acceptStarted <- struct{}{}:
					default:
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-ln.closeCh:
						return nil, ErrClosed
					}
				})
				return ln, nil
			},
		})
		registerTestDriver(t, stubDriver{
			name: d2,
			tier: p2pwire.ModeP2PPrivacyTier1,
			listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
				outMu.Lock()
				readyWriter.mu.Lock()
				if outBuf.Len() != 0 {
					sawReadyBeforeSecondOpen.Store(true)
				}
				readyWriter.mu.Unlock()
				outMu.Unlock()
				var ln *stubListener
				ln = newStubListener("stub-two", "127.0.0.1:1002", false, func(ctx context.Context) (FrameConn, error) {
					select {
					case acceptStarted <- struct{}{}:
					default:
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-ln.closeCh:
						return nil, ErrClosed
					}
				})
				return ln, nil
			},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srvDone := make(chan error, 1)
		go func() {
			srvDone <- ServeMultiListeners(
				ctx,
				[]TransportSpec{{Driver: d1}, {Driver: d2}},
				serverID, []p2pcrypto.PeerPublic{clientID.Public()},
				p2pwire.ModeP2PPrivacyTier1, nil, nil, false, time.Second, nil, readyWriter,
			)
		}()

		for range 2 {
			select {
			case <-readyCh:
			case err := <-srvDone:
				t.Fatalf("ServeMultiListeners exited early: %v", err)
			case <-ctx.Done():
				t.Fatal("timed out waiting for READY lines")
			}
		}
		if sawReadyBeforeSecondOpen.Load() {
			t.Fatal("READY was emitted before second listener opened")
		}
		for range 2 {
			select {
			case <-acceptStarted:
			case <-ctx.Done():
				t.Fatal("serving goroutines did not enter Accept")
			}
		}
		cancel()
		if err := <-srvDone; err != nil {
			t.Fatalf("clean shutdown returned error: %v", err)
		}
	})
}

func TestServeMultiListenersNeverDropsQueuedListenerError(t *testing.T) {
	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()

	errBoom := errors.New("immediate accept failure")
	failDriver := "test-queued-err-" + strings.ToLower(t.Name())
	registerTestDriver(t, stubDriver{
		name: failDriver,
		tier: p2pwire.ModeP2PPrivacyTier1,
		listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
			return newStubListener("stub-fail", "127.0.0.1:1003", false, func(context.Context) (FrameConn, error) {
				return nil, errBoom
			}), nil
		},
	})

	// Repeat across many iterations so a random select between errCh and done
	// would reliably expose any masked listener error.
	for i := range 50 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := ServeMultiListeners(
			ctx,
			[]TransportSpec{{Driver: failDriver}},
			serverID, []p2pcrypto.PeerPublic{clientID.Public()},
			p2pwire.ModeP2PPrivacyTier1, nil, nil, false, time.Second, nil, nil,
		)
		cancel()
		if !errors.Is(err, errBoom) {
			t.Fatalf("iteration %d: got err=%v, want %v", i, err, errBoom)
		}
	}

	// Clean listener close (ErrClosed) with no queued error must still return nil.
	closedDriver := "test-clean-close-" + strings.ToLower(t.Name())
	registerTestDriver(t, stubDriver{
		name: closedDriver,
		tier: p2pwire.ModeP2PPrivacyTier1,
		listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
			return newStubListener("stub-closed", "127.0.0.1:1004", false, func(context.Context) (FrameConn, error) {
				return nil, ErrClosed
			}), nil
		},
	})
	if err := ServeMultiListeners(
		context.Background(),
		[]TransportSpec{{Driver: closedDriver}},
		serverID, []p2pcrypto.PeerPublic{clientID.Public()},
		p2pwire.ModeP2PPrivacyTier1, nil, nil, false, time.Second, nil, nil,
	); err != nil {
		t.Fatalf("clean closed listener returned unexpected error: %v", err)
	}
}

func TestServeStreamListenerLoopCancelsActiveStreamOnAcceptFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	turnStarted := make(chan struct{}, 1)
	turnCanceled := make(chan struct{}, 1)
	triggerFail := make(chan struct{})
	errAcceptFail := errors.New("listener accept broke")

	var accepts atomic.Int32
	ln := newStubListener("stub-stream", "pipe", false, func(acceptCtx context.Context) (FrameConn, error) {
		if accepts.Add(1) == 1 {
			return WrapStreamFrameConn(serverConn), nil
		}
		select {
		case <-triggerFail:
			return nil, errAcceptFail
		case <-acceptCtx.Done():
			return nil, acceptCtx.Err()
		}
	})

	handler := func(turnCtx context.Context, _ p2pwire.PromptEnvelope, _ func(string), _ AskCallback) (string, error) {
		turnStarted <- struct{}{}
		<-turnCtx.Done()
		turnCanceled <- struct{}{}
		return "", turnCtx.Err()
	}

	loopErr := make(chan error, 1)
	go func() {
		loopErr <- serveStreamListenerLoop(
			ctx, ln, serverID, []p2pcrypto.PeerPublic{clientID.Public()},
			p2pwire.ModeP2PPrivacyTier1, nil, []ed25519.PublicKey{ownerPub},
			false, 3*time.Second, newMsg1ReplayGuard(16), handler,
		)
	}()

	ep, err := DialSession(ctx, WrapStreamFrameConn(clientConn), clientID, serverID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	go func() {
		_, _ = ep.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
			SessionID: "active-stream-cancel", TurnNonce: "t1", Runtime: "hermes", CWD: ".", Payload: "hold", Timestamp: time.Now().Unix(),
		}, nil)
	}()

	select {
	case <-turnStarted:
	case <-ctx.Done():
		t.Fatal("active turn did not start")
	}

	close(triggerFail)

	select {
	case <-turnCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("active stream turn context was not canceled on Accept failure")
	}

	select {
	case err := <-loopErr:
		if !errors.Is(err, errAcceptFail) {
			t.Fatalf("got loop err=%v, want %v", err, errAcceptFail)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serveStreamListenerLoop blocked waiting for active stream after Accept failure")
	}
}

type blockingFrameConn struct {
	recvCalled chan struct{}
	closedCh   chan struct{}
	closed     atomic.Bool
	recvSeen   atomic.Bool
	once       sync.Once
}

func newBlockingFrameConn() *blockingFrameConn {
	return &blockingFrameConn{
		recvCalled: make(chan struct{}, 1),
		closedCh:   make(chan struct{}),
	}
}

func (c *blockingFrameConn) Kind() string { return "stub-conn" }
func (c *blockingFrameConn) SendFrame(context.Context, []byte) error {
	return nil
}
func (c *blockingFrameConn) RecvFrame(ctx context.Context) ([]byte, error) {
	if c.recvSeen.CompareAndSwap(false, true) {
		c.recvCalled <- struct{}{}
	}
	select {
	case <-c.closedCh:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (c *blockingFrameConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
	})
	return nil
}

func TestServeStreamListenerLoopBoundsConcurrentConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()

	incoming := make(chan FrameConn, maxConcurrentStreamConns+16)
	ln := newStubListener("stub-bound", "pipe", false, func(acceptCtx context.Context) (FrameConn, error) {
		select {
		case fc := <-incoming:
			return fc, nil
		case <-acceptCtx.Done():
			return nil, acceptCtx.Err()
		}
	})

	loopDone := make(chan error, 1)
	go func() {
		loopDone <- serveStreamListenerLoop(
			ctx, ln, serverID, []p2pcrypto.PeerPublic{clientID.Public()},
			p2pwire.ModeP2PPrivacyTier1, nil, nil, false, 3*time.Second, newMsg1ReplayGuard(16), nil,
		)
	}()

	// Fill all 32 semaphore slots and verify each enters RecvFrame.
	active := make([]*blockingFrameConn, maxConcurrentStreamConns)
	for i := range active {
		fc := newBlockingFrameConn()
		active[i] = fc
		incoming <- fc
	}
	for i, fc := range active {
		select {
		case <-fc.recvCalled:
		case <-time.After(2 * time.Second):
			t.Fatalf("active connection %d did not start", i)
		}
	}

	// Excess connections must be closed immediately without spawning a goroutine.
	excess := make([]*blockingFrameConn, 8)
	for i := range excess {
		fc := newBlockingFrameConn()
		excess[i] = fc
		incoming <- fc
	}
	for i, fc := range excess {
		select {
		case <-fc.closedCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("excess connection %d was not closed immediately", i)
		}
		if fc.recvSeen.Load() {
			t.Fatalf("excess connection %d unexpectedly started RecvFrame goroutine", i)
		}
	}

	// Releasing one active connection frees a slot for a subsequent connection.
	_ = active[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	var admitted *blockingFrameConn
	for time.Now().Before(deadline) {
		cand := newBlockingFrameConn()
		incoming <- cand
		select {
		case <-cand.recvCalled:
			admitted = cand
		case <-cand.closedCh:
			// active[0]'s goroutine has not yet released its slot; retry shortly.
			time.Sleep(5 * time.Millisecond)
		case <-time.After(200 * time.Millisecond):
			t.Fatal("candidate connection neither admitted nor closed")
		}
		if admitted != nil {
			break
		}
	}
	if admitted == nil {
		t.Fatal("replacement connection did not acquire freed semaphore slot")
	}

	cancel()
	select {
	case err := <-loopDone:
		if err != nil {
			t.Fatalf("serveStreamListenerLoop shutdown err=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serveStreamListenerLoop did not stop on cancel")
	}
}

func TestServeMultiListenersValidatesTSNetStateDirs(t *testing.T) {
	serverID, _ := p2pcrypto.GenerateIdentity()
	clientID, _ := p2pcrypto.GenerateIdentity()

	baseDir := t.TempDir()
	dirA := filepath.Join(baseDir, "node-a")
	dirB := filepath.Join(baseDir, "node-b")

	// Relative path pointing to dirA to verify path normalization catches collisions.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relDirA, err := filepath.Rel(cwd, dirA)
	if err != nil {
		relDirA = dirA + string(os.PathSeparator) + "."
	}

	rejectCases := []struct {
		name  string
		specs []TransportSpec
	}{
		{
			name: "two_tsnet_both_empty_state_dir",
			specs: []TransportSpec{
				{Driver: "tailscale", Mode: "tsnet", Hostname: "a", Addr: ":4431"},
				{Driver: "tailscale", Mode: "tsnet", Hostname: "b", Addr: ":4432"},
			},
		},
		{
			name: "two_tsnet_mixed_case_mode_and_one_empty_state_dir",
			specs: []TransportSpec{
				{Driver: "tailscale", Mode: "tsnet", Addr: ":4431", StateDir: dirA},
				{Driver: "tailscale", Mode: "TSNET", Addr: ":4432", StateDir: "   "},
			},
		},
		{
			name: "two_tsnet_exact_duplicate_state_dir",
			specs: []TransportSpec{
				{Driver: "tailscale", Mode: "tsnet", Addr: ":4431", StateDir: dirA},
				{Driver: "tailscale", Mode: "tsnet", Addr: ":4432", StateDir: dirA},
			},
		},
		{
			name: "two_tsnet_normalized_duplicate_state_dir",
			specs: []TransportSpec{
				{Driver: "tailscale", Mode: "tsnet", Addr: ":4431", StateDir: dirA + "/sub/.."},
				{Driver: "tailscale", Mode: "tsnet", Addr: ":4432", StateDir: relDirA},
			},
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			probeName := "test-tsnet-precheck-" + strings.ToLower(t.Name())
			var opened atomic.Bool
			registerTestDriver(t, stubDriver{
				name: probeName,
				tier: p2pwire.ModeP2PPrivacyTier1,
				listenFn: func(context.Context, TransportSpec, ListenContext) (Listener, error) {
					opened.Store(true)
					return newStubListener("probe", "127.0.0.1:0", false, nil), nil
				},
			})

			specs := append([]TransportSpec{{Driver: probeName}}, tc.specs...)
			var out bytes.Buffer
			err := ServeMultiListeners(
				context.Background(), specs,
				serverID, []p2pcrypto.PeerPublic{clientID.Public()},
				p2pwire.ModeP2PPrivacyTier1, nil, nil, false, time.Second, nil, &out,
			)
			if !errors.Is(err, ErrInvalidTransport) {
				t.Fatalf("got err=%v, want ErrInvalidTransport", err)
			}
			if opened.Load() {
				t.Fatal("earlier listener was opened despite invalid multi-tsnet StateDir configuration")
			}
			if out.Len() != 0 {
				t.Fatalf("expected no READY output on validation error, got %q", out.String())
			}
		})
	}

	// Single tsnet listener with omitted StateDir remains allowed alongside system mode (explicit or default).
	if err := validateMultiListenerSpecs([]TransportSpec{
		{Driver: "tailscale", Mode: "tsnet", Addr: ":4431"},
		{Driver: "tailscale", Mode: "system", Addr: "127.0.0.1:0"},
		{Driver: "tailscale", Addr: "127.0.0.1:0"},
	}); err != nil {
		t.Fatalf("single tsnet listener with empty StateDir alongside system listeners should be allowed, got %v", err)
	}

	// Multiple tsnet listeners with distinct StateDir paths pass validation.
	if err := validateMultiListenerSpecs([]TransportSpec{
		{Driver: "tailscale", Mode: "tsnet", Addr: ":4431", StateDir: dirA},
		{Driver: "tailscale", Mode: "tsnet", Addr: ":4432", StateDir: dirB},
	}); err != nil {
		t.Fatalf("distinct tsnet StateDir paths should pass validation, got %v", err)
	}
}

func TestDefaultTSNetStateDirAndHostname(t *testing.T) {
	origHermesFn := tsnetHermesHomeFn
	origCfgFn := tsnetUserConfigDirFn
	origHostFn := tsnetOSHostnameFn
	t.Cleanup(func() {
		tsnetHermesHomeFn = origHermesFn
		tsnetUserConfigDirFn = origCfgFn
		tsnetOSHostnameFn = origHostFn
	})

	hermesHome := t.TempDir()
	t.Setenv("HERMES_HOME", hermesHome)
	tsnetOSHostnameFn = func() (string, error) {
		return "Chrome_Workstation.local", nil
	}

	gotDir, err := DefaultTSNetStateDir()
	if err != nil {
		t.Fatalf("DefaultTSNetStateDir: %v", err)
	}
	wantDir, err := normalizeTSNetStateDir(filepath.Join(hermesHome, "p2p", "tsnet", "host"))
	if err != nil {
		t.Fatalf("normalizeTSNetStateDir: %v", err)
	}
	if gotDir != wantDir {
		t.Fatalf("DefaultTSNetStateDir() = %q, want %q", gotDir, wantDir)
	}
	if gotHost := DefaultTSNetHostname(); gotHost != "geminus-chrome-workstation-local" {
		t.Fatalf("DefaultTSNetHostname() = %q, want geminus-chrome-workstation-local", gotHost)
	}

	// Fallback to os.UserConfigDir()/geminus/tsnet/host only when HERMES_HOME cannot be resolved.
	fallbackBase := t.TempDir()
	tsnetHermesHomeFn = func() (string, error) {
		return "", errors.New("hermes home unavailable")
	}
	tsnetUserConfigDirFn = func() (string, error) {
		return fallbackBase, nil
	}
	gotFallback, err := DefaultTSNetStateDir()
	if err != nil {
		t.Fatalf("DefaultTSNetStateDir fallback: %v", err)
	}
	wantFallback, err := normalizeTSNetStateDir(filepath.Join(fallbackBase, "geminus", "tsnet", "host"))
	if err != nil {
		t.Fatalf("normalizeTSNetStateDir fallback: %v", err)
	}
	if gotFallback != wantFallback {
		t.Fatalf("DefaultTSNetStateDir() fallback = %q, want %q", gotFallback, wantFallback)
	}
}
