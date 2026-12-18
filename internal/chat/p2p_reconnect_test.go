package chat

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"net"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

func mustRandomRelaySlotHex(t *testing.T) (string, [p2p.RelaySlotSize]byte) {
	t.Helper()
	var s [p2p.RelaySlotSize]byte
	if _, err := rand.Read(s[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(s[:]), s
}

func startRelayAndNodeForChatTest(
	t *testing.T,
	ctx context.Context,
	peerID *p2pcrypto.PeerIdentity,
	clientPub p2pcrypto.PeerPublic,
	ownerPub ed25519.PublicKey,
	handler p2p.TurnHandler,
) (relay *p2p.BlindRelayServer, wsURL, slotC2SHex, slotS2CHex string) {
	t.Helper()
	relay = p2p.NewBlindRelayServer("/geminise/relay")
	srv := httptest.NewServer(relay)
	t.Cleanup(srv.Close)
	wsURL = "ws" + strings.TrimPrefix(srv.URL, "http") + "/geminise/relay"

	slotC2SHex, slotC2S := mustRandomRelaySlotHex(t)
	slotS2CHex, slotS2C := mustRandomRelaySlotHex(t)

	// Start a persistent serve loop that reconnects when relay.CloseAll() fires.
	go func() {
		for ctx.Err() == nil {
			rc, err := p2p.DialRelay1HopContext(ctx, wsURL, nil, slotS2C, slotC2S)
			if err != nil {
				time.Sleep(30 * time.Millisecond)
				continue
			}
			ep, err := p2p.AcceptSession(ctx, rc, peerID, []p2pcrypto.PeerPublic{clientPub}, p2pwire.ModeP2PPrivacyTier1, nil)
			if err != nil {
				_ = rc.Close()
				time.Sleep(30 * time.Millisecond)
				continue
			}
			for ctx.Err() == nil {
				if err := ep.ServeOneTurn(ctx, []ed25519.PublicKey{ownerPub}, 15*time.Millisecond, false, handler); err != nil {
					break
				}
			}
			_ = rc.Close()
			time.Sleep(20 * time.Millisecond)
		}
	}()
	// Allow initial subscription to register.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if relay.Metrics().ActiveConns >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	return relay, wsURL, slotC2SHex, slotS2CHex
}

func TestP2PConnectorAutoReconnectsAfterIdleRelayDrop(t *testing.T) {
	dir, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	_ = dir
	ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	relay, wsURL, slotC2SHex, slotS2CHex := startRelayAndNodeForChatTest(
		t, ctx, peerID, clientID.Public(), ownerPub,
		func(tctx context.Context, p p2pwire.PromptEnvelope, emit func(string)) (string, error) {
			out := "OK:" + p.SessionID + ":" + p.Payload
			emit(out)
			return out, nil
		},
	)

	cfg := p2pConfig{
		enabled:     true,
		tier:        1,
		identity:    clientKeyPath,
		peerPub:     peerPubPath,
		ownerKey:    ownerKeyPath,
		relayURL:    wsURL,
		slotIn:      slotS2CHex,
		slotOut:     slotC2SHex,
		runtime:     "hermes",
		cwd:         ".",
		timeout:     5 * time.Second,
		turnTimeout: 5 * time.Second,
	}
	bearer, err := dialP2PBearer(ctx, cfg, clientID, peerID.Public())
	if err != nil {
		t.Fatalf("initial dial: %v", err)
	}
	ep, err := p2p.DialSession(ctx, bearer, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatalf("initial DialSession: %v", err)
	}
	conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
	defer conn.Close()

	// Turn 1 succeeds over initial connection.
	got1, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "sess-resil",
		TurnNonce: "n1",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "FIRST",
		Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if err != nil || got1 != "OK:sess-resil:FIRST" {
		t.Fatalf("turn 1 = (%q, %v), want OK:sess-resil:FIRST", got1, err)
	}

	// Simulate relay restart / Cloudflare idle drop by closing every active WS.
	relay.CloseAll()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !conn.IsClosed() {
		time.Sleep(15 * time.Millisecond)
	}
	if !conn.IsClosed() {
		t.Fatalf("expected client bearer to detect idle close promptly")
	}

	// Turn 2 must automatically reconnect (same sessionID) and succeed cleanly!
	var statuses []string
	got2, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "sess-resil",
		TurnNonce: "n2",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "SECOND_AFTER_DROP",
		Timestamp: time.Now().Unix(),
	}, nil, nil, func(s string) { statuses = append(statuses, s) })
	if err != nil || got2 != "OK:sess-resil:SECOND_AFTER_DROP" {
		t.Fatalf("turn 2 after idle drop = (%q, %v), want OK:sess-resil:SECOND_AFTER_DROP", got2, err)
	}
	if conn.ReconnectCount() < 1 {
		t.Fatalf("expected ReconnectCount >= 1, got %d", conn.ReconnectCount())
	}
	if len(statuses) == 0 {
		t.Fatalf("expected user-visible reconnect status message")
	}
}

func TestP2PConnectorMidTurnDropDoesNotReplayButRecoversNextTurn(t *testing.T) {
	_, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var relayRef *p2p.BlindRelayServer
	var dropOnce sync.Once
	var turn1Executions atomic.Int32
	relay, wsURL, slotC2SHex, slotS2CHex := startRelayAndNodeForChatTest(
		t, ctx, peerID, clientID.Public(), ownerPub,
		func(tctx context.Context, p p2pwire.PromptEnvelope, emit func(string)) (string, error) {
			if p.Payload == "MID_TURN_DROP" {
				turn1Executions.Add(1)
				// Kill the relay connection mid-turn after the prompt is already executing.
				dropOnce.Do(func() {
					relayRef.CloseAll()
				})
				time.Sleep(50 * time.Millisecond)
				return "SHOULD_NOT_ARRIVE", nil
			}
			out := "RECOVERED:" + p.Payload
			emit(out)
			return out, nil
		},
	)
	relayRef = relay

	cfg := p2pConfig{
		enabled:     true,
		tier:        1,
		identity:    clientKeyPath,
		peerPub:     peerPubPath,
		ownerKey:    ownerKeyPath,
		relayURL:    wsURL,
		slotIn:      slotS2CHex,
		slotOut:     slotC2SHex,
		runtime:     "hermes",
		cwd:         ".",
		timeout:     5 * time.Second,
		turnTimeout: 5 * time.Second,
	}
	bearer, err := dialP2PBearer(ctx, cfg, clientID, peerID.Public())
	if err != nil {
		t.Fatal(err)
	}
	ep, err := p2p.DialSession(ctx, bearer, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
	defer conn.Close()

	// Turn 1 drops mid-turn: must fail (no duplicate replay) AND reconnect for next turn.
	_, err = conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "sess-mid",
		TurnNonce: "mid-1",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "MID_TURN_DROP",
		Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if err == nil {
		t.Fatalf("expected error on mid-turn drop")
	}
	if turn1Executions.Load() != 1 {
		t.Fatalf("non-idempotent mid-turn prompt executed %d times, want exactly 1", turn1Executions.Load())
	}

	// Turn 2 must succeed without reopening the client!
	got2, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "sess-mid",
		TurnNonce: "mid-2",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "NEXT_TURN",
		Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if err != nil || got2 != "RECOVERED:NEXT_TURN" {
		t.Fatalf("turn 2 after mid-turn drop = (%q, %v), want RECOVERED:NEXT_TURN", got2, err)
	}
}

func TestP2PConnectorTurnTimeoutKeepsConnectionAlive(t *testing.T) {
	_, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, wsURL, slotC2SHex, slotS2CHex := startRelayAndNodeForChatTest(
		t, ctx, peerID, clientID.Public(), ownerPub,
		func(tctx context.Context, p p2pwire.PromptEnvelope, emit func(string)) (string, error) {
			if p.Payload == "SLOW_TURN" {
				time.Sleep(250 * time.Millisecond)
				return "LATE", nil
			}
			return "FAST:" + p.Payload, nil
		},
	)

	cfg := p2pConfig{
		enabled:     true,
		tier:        1,
		identity:    clientKeyPath,
		peerPub:     peerPubPath,
		ownerKey:    ownerKeyPath,
		relayURL:    wsURL,
		slotIn:      slotS2CHex,
		slotOut:     slotC2SHex,
		runtime:     "hermes",
		cwd:         ".",
		timeout:     5 * time.Second,
		turnTimeout: 5 * time.Second,
	}
	bearer, err := dialP2PBearer(ctx, cfg, clientID, peerID.Public())
	if err != nil {
		t.Fatal(err)
	}
	ep, err := p2p.DialSession(ctx, bearer, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
	defer conn.Close()

	// Turn 1 times out cleanly without tearing down the WebSocket.
	tctx, tcancel := context.WithTimeout(ctx, 80*time.Millisecond)
	_, err = conn.SendTurn(tctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "sess-to",
		TurnNonce: "to-1",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "SLOW_TURN",
		Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	tcancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on slow turn, got %v", err)
	}
	if conn.IsClosed() {
		t.Fatalf("connection should stay open after a turn timeout")
	}
	// Turn 2 must succeed directly on the SAME surviving socket while discarding
	// Turn 1's late "LATE" output record via turn_nonce matching.
	got, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "sess-to",
		TurnNonce: "to-2",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "AFTER_TIMEOUT",
		Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if err != nil || got != "FAST:AFTER_TIMEOUT" {
		t.Fatalf("turn after timeout = (%q, %v), want FAST:AFTER_TIMEOUT", got, err)
	}
	if conn.ReconnectCount() != 0 {
		t.Fatalf("expected 0 reconnects when surviving socket handles post-timeout turn, got %d", conn.ReconnectCount())
	}
}

func TestP2PConnectorSwitchReconnectUsesNewRouteAndSession(t *testing.T) {
	for _, tor := range []bool{false, true} {
		name := "tier1"
		if tor {
			name = "tier2"
		}
		t.Run(name, func(t *testing.T) {
			_, clientID, peerID, ownerPub, _, _, ownerKeyPath := setupP2PTestKeys(t)
			ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			old, oldAccepts := startChatStreamPeer(t, ctx, peerID, clientID, ownerPub, false)
			next, newAccepts := startChatStreamPeer(t, ctx, peerID, clientID, ownerPub, tor)
			cfg := p2pConfig{tier: 1, timeout: time.Second, cover: true, transportName: "old", transportSpec: &old,
				transports: map[string]p2p.TransportSpec{"old": old, "next": next}}
			fc, err := dialP2PBearer(ctx, cfg, clientID, peerID.Public())
			if err != nil {
				t.Fatal(err)
			}
			ep, err := p2p.DialSession(ctx, fc, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
			if err != nil {
				_ = fc.Close()
				t.Fatal(err)
			}
			conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
			defer conn.Close()
			send := func(nonce string) {
				t.Helper()
				got, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
					SessionID: "preserved", TurnNonce: nonce, Payload: nonce, Runtime: "hermes", CWD: ".", Timestamp: time.Now().Unix(),
				}, nil, nil, nil)
				if err != nil || got != "preserved:"+nonce {
					t.Fatalf("turn %s = %q, %v", nonce, got, err)
				}
			}
			send("before-switch")
			if _, err := conn.SwitchTransport(ctx, cfg, "missing"); err == nil {
				t.Fatal("missing route accepted")
			}
			if conn.Endpoint() != ep || conn.Config().transportName != "old" || p2p.IsBearerClosed(fc) {
				t.Fatal("failed switch replaced or closed old endpoint")
			}
			// Read accessors concurrently with switch/reconnect under the race detector.
			readCtx, stopReads := context.WithCancel(ctx)
			var readers sync.WaitGroup
			readers.Add(1)
			go func() {
				defer readers.Done()
				for readCtx.Err() == nil {
					_ = conn.Config()
					_ = conn.Tier()
					_ = conn.Endpoint()
					_ = conn.ReconnectCount()
				}
			}()
			defer func() { stopReads(); readers.Wait() }()
			newEP, err := conn.SwitchTransport(ctx, cfg, "next")
			if err != nil {
				t.Fatal(err)
			}
			if !p2p.IsBearerClosed(fc) || newEP == ep || conn.Endpoint() != newEP {
				t.Fatal("old endpoint not closed or new endpoint not published")
			}
			send("after-switch")
			// Force the idle-drop path, then explicitly reconnect too.
			_ = newEP.Bearer.Close()
			send("after-auto-reconnect")
			if _, err := conn.Reconnect(ctx); err != nil {
				t.Fatal(err)
			}
			send("after-manual-reconnect")
			if oldAccepts.Load() != 1 || newAccepts.Load() != 3 || conn.ReconnectCount() != 2 {
				t.Fatalf("wrong route dialed: old=%d new=%d reconnects=%d", oldAccepts.Load(), newAccepts.Load(), conn.ReconnectCount())
			}
			wantTier := p2pwire.ModeP2PPrivacyTier1
			if tor {
				wantTier = p2pwire.ModeP2PPrivacyTier2
			}
			if conn.Tier() != wantTier || conn.Config().transportName != "next" || conn.Config().transportSpec.Addr != next.Addr {
				t.Fatal("connector retained stale config or tier")
			}
			conn.mu.Lock()
			coverActive := conn.coverCancel != nil
			conn.mu.Unlock()
			if !coverActive {
				t.Fatal("cover loop not restarted")
			}
		})
	}
}

func TestP2PReconnectZeroHonchoOrOTAImports(t *testing.T) {
	for _, file := range []string{"p2p_reconnect.go", "p2p_session.go", "p2p_transport.go", "p2p_rich.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		forbidden := []string{"internal/honcho", "internal/updates", "net/http"}
		if file != "p2p_transport.go" {
			forbidden = append(forbidden, "internal/profile")
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbidden {
				if strings.Contains(path, bad) {
					t.Fatalf("IF-5/IF-9 violation: %s imports forbidden package %q", file, path)
				}
			}
		}
	}
}

func TestP2PConnectorStreamIdleDropReconnectsTransparently(t *testing.T) {
	_, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	acceptedConns := make(chan net.Conn, 4)
	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			acceptedConns <- raw
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				fc := p2p.WrapNamedStreamFrameConn(c, "tailscale-system")
				ep, aerr := p2p.AcceptSession(ctx, fc, peerID, []p2pcrypto.PeerPublic{clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
				if aerr != nil {
					return
				}
				for ctx.Err() == nil {
					if serr := ep.ServeOneTurn(ctx, []ed25519.PublicKey{ownerPub}, time.Millisecond, false,
						func(_ context.Context, p p2pwire.PromptEnvelope, _ func(string)) (string, error) {
							return "STREAM_OK:" + p.Payload, nil
						}); serr != nil {
						return
					}
				}
			}(raw)
		}
	}()

	spec := p2p.TransportSpec{Driver: "tailscale", Tier: 1, Mode: "system", Addr: ln.Addr().String()}
	cfg := p2pConfig{
		enabled:       true,
		tier:          1,
		identity:      clientKeyPath,
		peerPub:       peerPubPath,
		ownerKey:      ownerKeyPath,
		transportName: "tailscale",
		transportSpec: &spec,
		transports:    map[string]p2p.TransportSpec{"tailscale": spec},
		runtime:       "hermes",
		cwd:           ".",
		timeout:       5 * time.Second,
		turnTimeout:   5 * time.Second,
	}

	bearer, err := dialP2PBearer(ctx, cfg, clientID, peerID.Public())
	if err != nil {
		t.Fatal(err)
	}
	ep, err := p2p.DialSession(ctx, bearer, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, ep)
	defer conn.Close()

	srvConn1 := <-acceptedConns

	got1, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "stream-idle", TurnNonce: "n1", Runtime: "hermes", CWD: ".", Payload: "first", Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if err != nil || got1 != "STREAM_OK:first" {
		t.Fatalf("turn 1 = (%q, %v), want STREAM_OK:first", got1, err)
	}

	// Simulate server-side idle close; client must detect it immediately while idle.
	_ = srvConn1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !conn.IsClosed() {
		time.Sleep(10 * time.Millisecond)
	}
	if !conn.IsClosed() {
		t.Fatal("expected stream bearer to report closed promptly on idle server EOF")
	}

	got2, err := conn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "stream-idle", TurnNonce: "n2", Runtime: "hermes", CWD: ".", Payload: "second", Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if err != nil || got2 != "STREAM_OK:second" {
		t.Fatalf("turn 2 after idle stream drop = (%q, %v), want STREAM_OK:second", got2, err)
	}
	if conn.ReconnectCount() != 1 {
		t.Fatalf("ReconnectCount() = %d, want 1", conn.ReconnectCount())
	}
}

type countingStreamFrameConn struct {
	p2p.FrameConn
	kind string
	sent *atomic.Int32
}

func (c *countingStreamFrameConn) Kind() string   { return c.kind }
func (c *countingStreamFrameConn) IsClosed() bool { return p2p.IsBearerClosed(c.FrameConn) }
func (c *countingStreamFrameConn) SendFrame(ctx context.Context, frame []byte) error {
	c.sent.Add(1)
	return c.FrameConn.SendFrame(ctx, frame)
}

func TestP2PConnectorStreamKeepaliveKeepsAliveAndDetectsDeadSocket(t *testing.T) {
	origInterval := p2pStreamKeepaliveInterval
	origWriteTimeout := p2pStreamKeepaliveWriteTimeout
	p2pStreamKeepaliveInterval = 25 * time.Millisecond
	p2pStreamKeepaliveWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		p2pStreamKeepaliveInterval = origInterval
		p2pStreamKeepaliveWriteTimeout = origWriteTimeout
	})

	_, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	_ = ownerPub
	_, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cClient, cPeer := net.Pipe()
	defer func() {
		_ = cClient.Close()
		_ = cPeer.Close()
	}()

	var sentCount atomic.Int32
	clientFC := &countingStreamFrameConn{
		FrameConn: p2p.WrapNamedStreamFrameConn(cClient, "tailscale-tsnet"),
		kind:      "tailscale-tsnet",
		sent:      &sentCount,
	}
	peerFC := p2p.WrapNamedStreamFrameConn(cPeer, "tailscale-tsnet")

	peerEPCh := make(chan *p2p.Endpoint, 1)
	go func() {
		ep, aerr := p2p.AcceptSession(ctx, peerFC, peerID, []p2pcrypto.PeerPublic{clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
		if aerr == nil {
			peerEPCh <- ep
		}
	}()

	clientEP, err := p2p.DialSession(ctx, clientFC, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatal(err)
	}
	peerEP := <-peerEPCh

	// Drain cover frames on peer side until we deliberately close the peer socket.
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			if _, rerr := peerEP.RecvEncrypted(ctx); rerr != nil {
				return
			}
		}
	}()

	tsSpec := p2p.TransportSpec{Driver: "tailscale", Mode: "tsnet", Addr: "peer-a:8653"}
	cfg := p2pConfig{
		enabled:       true,
		tier:          1,
		identity:      clientKeyPath,
		peerPub:       peerPubPath,
		ownerKey:      ownerKeyPath,
		transportName: "tailscale",
		transportSpec: &tsSpec,
		cover:         false,
		timeout:       2 * time.Second,
	}
	conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, clientEP)
	defer conn.Close()

	conn.mu.Lock()
	hasCoverLoop := conn.coverCancel != nil
	conn.mu.Unlock()
	if !hasCoverLoop {
		t.Fatal("expected stream keepalive loop to start for tailscale-tsnet even when cover=false")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sentCount.Load() < 3 {
		time.Sleep(15 * time.Millisecond)
	}
	if sentCount.Load() < 3 {
		t.Fatalf("expected >= 3 stream keepalive frames, got %d", sentCount.Load())
	}

	// Closing peer socket should cause keepalive/readLoop to close bearer promptly.
	_ = peerFC.Close()
	<-drainDone
	closeDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(closeDeadline) && !conn.IsClosed() {
		time.Sleep(10 * time.Millisecond)
	}
	if !conn.IsClosed() {
		t.Fatal("expected stream keepalive failure / EOF to mark bearer closed")
	}
}

func TestReconnectDialTimeoutForTSNet(t *testing.T) {
	systemDefault := p2p.TransportSpec{Driver: "tailscale", Addr: "peer:8653"}
	tsnetExplicit := p2p.TransportSpec{Driver: "tailscale", Mode: "TSNET", Addr: "peer:8653"}
	tsSystem := p2p.TransportSpec{Driver: "tailscale", Mode: "system", Addr: "127.0.0.1:8653"}
	relaySpec := p2p.TransportSpec{Driver: "relay", URL: "wss://example/relay"}

	cases := []struct {
		name        string
		cfg         p2pConfig
		wantDial    time.Duration
		wantMidTurn time.Duration
	}{
		{
			name:        "empty_mode_defaults_to_system_15s_and_10s",
			cfg:         p2pConfig{timeout: 60 * time.Second, transportSpec: &systemDefault},
			wantDial:    15 * time.Second,
			wantMidTurn: 10 * time.Second,
		},
		{
			name:        "tsnet_explicit_mode_60s_caps_at_45s_and_30s",
			cfg:         p2pConfig{timeout: 60 * time.Second, transportSpec: &tsnetExplicit},
			wantDial:    45 * time.Second,
			wantMidTurn: 30 * time.Second,
		},
		{
			name:        "tsnet_explicit_mode_0_uses_45s_and_30s",
			cfg:         p2pConfig{timeout: 0, transportSpec: &tsnetExplicit},
			wantDial:    45 * time.Second,
			wantMidTurn: 30 * time.Second,
		},
		{
			name:        "tsnet_smaller_timeout_respected",
			cfg:         p2pConfig{timeout: 5 * time.Second, transportSpec: &tsnetExplicit},
			wantDial:    5 * time.Second,
			wantMidTurn: 5 * time.Second,
		},
		{
			name:        "tailscale_system_caps_at_15s_and_10s",
			cfg:         p2pConfig{timeout: 60 * time.Second, transportSpec: &tsSystem},
			wantDial:    15 * time.Second,
			wantMidTurn: 10 * time.Second,
		},
		{
			name:        "relay_caps_at_15s_and_10s",
			cfg:         p2pConfig{timeout: 60 * time.Second, transportSpec: &relaySpec},
			wantDial:    15 * time.Second,
			wantMidTurn: 10 * time.Second,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reconnectDialTimeout(tc.cfg); got != tc.wantDial {
				t.Fatalf("reconnectDialTimeout = %v, want %v", got, tc.wantDial)
			}
			if got := midTurnRecoverTimeout(tc.cfg); got != tc.wantMidTurn {
				t.Fatalf("midTurnRecoverTimeout = %v, want %v", got, tc.wantMidTurn)
			}
		})
	}
}

func TestP2PReconnectFiveAttemptBackoffAndPermanentErrorZeroRetry(t *testing.T) {
	_, clientID, peerID, _, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var recordedSleeps []time.Duration
	origSleep := p2pReconnectSleep
	p2pReconnectSleep = func(_ context.Context, d time.Duration) bool {
		recordedSleeps = append(recordedSleeps, d)
		return true
	}
	t.Cleanup(func() { p2pReconnectSleep = origSleep })

	spec := p2p.TransportSpec{Driver: "tailscale", Addr: "mirai:8653"}
	baseCfg := p2pConfig{
		enabled:       true,
		tier:          1,
		identity:      clientKeyPath,
		peerPub:       peerPubPath,
		ownerKey:      ownerKeyPath,
		transportName: "tailscale",
		transportSpec: &spec,
		timeout:       2 * time.Second,
	}

	// 1. Transient errors retry across all 5 attempts with exponential backoff [250ms, 500ms, 1s, 2s] (max cap 4s).
	for _, transientErr := range []error{p2p.ErrTailscalePeerOffline, p2p.ErrBearerFailed} {
		recordedSleeps = nil
		var attempts atomic.Int32
		conn := newP2PConnector(ctx, baseCfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, nil)
		conn.dialFn = func(context.Context, p2pConfig, *p2pcrypto.PeerIdentity, p2pcrypto.PeerPublic) (p2p.FrameConn, error) {
			attempts.Add(1)
			return nil, transientErr
		}
		_, err := conn.Reconnect(ctx)
		conn.Close()
		if err == nil || !errors.Is(err, p2pwire.ErrFailClosed) || !errors.Is(err, transientErr) {
			t.Fatalf("transient %v: err = %v, want ErrFailClosed+%v", transientErr, err, transientErr)
		}
		if attempts.Load() != 5 {
			t.Fatalf("transient %v: attempts = %d, want 5", transientErr, attempts.Load())
		}
		wantSleeps := []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1 * time.Second,
			2 * time.Second,
		}
		if !reflect.DeepEqual(recordedSleeps, wantSleeps) {
			t.Fatalf("transient %v: sleeps = %v, want %v", transientErr, recordedSleeps, wantSleeps)
		}
		if p2pClientReconnectMaxDelay != 4*time.Second {
			t.Fatalf("p2pClientReconnectMaxDelay = %v, want 4s", p2pClientReconnectMaxDelay)
		}
	}

	// 2. Permanent errors abort immediately on attempt 1 with zero retries and zero sleeps.
	permanentErrs := []error{
		p2p.ErrTailscaleUnavailable,
		p2p.ErrTailscaleNotLoggedIn,
		p2p.ErrTailscaleNeedsLogin,
		p2p.ErrTailscaleKeyExpired,
		p2p.ErrTailscaleAmbiguousPeer,
		p2p.ErrTailscalePeerNotFound,
		p2p.ErrTailscaleDirectRequired,
		p2pcrypto.ErrPeerUnauthorized,
	}
	for _, permErr := range permanentErrs {
		recordedSleeps = nil
		var attempts atomic.Int32
		conn := newP2PConnector(ctx, baseCfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, nil)
		conn.dialFn = func(context.Context, p2pConfig, *p2pcrypto.PeerIdentity, p2pcrypto.PeerPublic) (p2p.FrameConn, error) {
			attempts.Add(1)
			return nil, permErr
		}
		_, err := conn.Reconnect(ctx)
		conn.Close()
		if err == nil || !errors.Is(err, p2pwire.ErrFailClosed) || !errors.Is(err, permErr) {
			t.Fatalf("permanent %v: err = %v, want ErrFailClosed+%v", permErr, err, permErr)
		}
		if attempts.Load() != 1 || len(recordedSleeps) != 0 {
			t.Fatalf("permanent %v: attempts=%d sleeps=%v, want 1 attempt and 0 retries", permErr, attempts.Load(), recordedSleeps)
		}
	}
}

type fakePathReporterFrameConn struct {
	p2p.FrameConn
	state *fakePathState
	disco *atomic.Int32
	pass  *atomic.Int32
}

type fakePathState struct {
	mu  sync.Mutex
	rep p2p.TailscalePathReport
}

func (s *fakePathState) get() p2p.TailscalePathReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rep
}

func (s *fakePathState) set(rep p2p.TailscalePathReport) {
	s.mu.Lock()
	s.rep = rep
	s.mu.Unlock()
}

func (f *fakePathReporterFrameConn) PathReport() p2p.TailscalePathReport {
	return f.state.get()
}

func (f *fakePathReporterFrameConn) InspectPath(_ context.Context, allowDiscoProbe bool) (p2p.TailscalePathReport, error) {
	if allowDiscoProbe {
		f.disco.Add(1)
	} else {
		f.pass.Add(1)
	}
	return f.state.get(), nil
}

func TestP2PConnectorPathReevaluationTransitionsAndRequireDirectViolation(t *testing.T) {
	origInterval := p2pStreamKeepaliveInterval
	origWriteTimeout := p2pStreamKeepaliveWriteTimeout
	p2pStreamKeepaliveInterval = 25 * time.Millisecond
	p2pStreamKeepaliveWriteTimeout = 500 * time.Millisecond
	t.Cleanup(func() {
		p2pStreamKeepaliveInterval = origInterval
		p2pStreamKeepaliveWriteTimeout = origWriteTimeout
	})

	_, clientID, peerID, ownerPub, clientKeyPath, peerPubPath, ownerKeyPath := setupP2PTestKeys(t)
	ownerPriv, err := p2p.LoadOwnerPrivateKey(ownerKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				fc := p2p.WrapNamedStreamFrameConn(c, "tailscale-system")
				ep, aerr := p2p.AcceptSession(ctx, fc, peerID, []p2pcrypto.PeerPublic{clientID.Public()}, p2pwire.ModeP2PPrivacyTier1, nil)
				if aerr != nil {
					return
				}
				for ctx.Err() == nil {
					if serr := ep.ServeOneTurn(ctx, []ed25519.PublicKey{ownerPub}, time.Millisecond, false,
						func(_ context.Context, p p2pwire.PromptEnvelope, _ func(string)) (string, error) {
							return "OK:" + p.Payload, nil
						}); serr != nil {
						return
					}
				}
			}(raw)
		}
	}()

	peerIP := netip.MustParseAddr("100.101.102.103")
	directRep := p2p.TailscalePathReport{
		Kind:        p2p.PathDirect,
		PeerDNSName: "mirai.tailnet.ts.net",
		PeerIP:      peerIP,
		TargetAddr:  "100.101.102.103:8653",
		Endpoint:    "203.0.113.14:41641",
		Latency:     4200 * time.Microsecond,
		CheckedAt:   time.Now(),
	}
	derpRep := p2p.TailscalePathReport{
		Kind:             p2p.PathDERP,
		PeerDNSName:      "mirai.tailnet.ts.net",
		PeerIP:           peerIP,
		TargetAddr:       "100.101.102.103:8653",
		DERPRegionID:     7,
		DERPRegionCode:   "tok",
		Latency:          28500 * time.Microsecond,
		InfeasibleReason: "direct UDP hole-punching did not converge (UDP blocked or symmetric NAT)",
		CheckedAt:        time.Now(),
	}

	state := &fakePathState{rep: directRep}
	var discoChecks, passiveChecks atomic.Int32
	dialFake := func(dctx context.Context, _ p2pConfig, _ *p2pcrypto.PeerIdentity, _ p2pcrypto.PeerPublic) (p2p.FrameConn, error) {
		var d net.Dialer
		raw, derr := d.DialContext(dctx, "tcp", ln.Addr().String())
		if derr != nil {
			return nil, derr
		}
		return &fakePathReporterFrameConn{
			FrameConn: p2p.WrapNamedStreamFrameConn(raw, "tailscale-system"),
			state:     state,
			disco:     &discoChecks,
			pass:      &passiveChecks,
		}, nil
	}

	spec := p2p.TransportSpec{Driver: "tailscale", Mode: "system", Addr: "mirai:8653"}
	cfg := p2pConfig{
		enabled:       true,
		tier:          1,
		identity:      clientKeyPath,
		peerPub:       peerPubPath,
		ownerKey:      ownerKeyPath,
		transportName: "tailscale",
		transportSpec: &spec,
		timeout:       3 * time.Second,
		turnTimeout:   3 * time.Second,
	}

	initFC, err := dialFake(ctx, cfg, clientID, peerID.Public())
	if err != nil {
		t.Fatal(err)
	}
	initEP, err := p2p.DialSession(ctx, initFC, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatal(err)
	}

	conn := newP2PConnector(ctx, cfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, initEP)
	conn.dialFn = dialFake
	defer conn.Close()

	events := make(chan p2pPathEvent, 16)
	conn.SetPathObserver(func(ev p2pPathEvent) {
		if ev.Notice != "" || ev.FatalErr != nil {
			events <- ev
		}
	})

	// 1. Degrade direct -> DERP across Reconnect(): active Disco probe runs and emits degraded warning.
	state.set(derpRep)
	if _, err := conn.Reconnect(ctx); err != nil {
		t.Fatalf("Reconnect on DERP (require_direct=false): %v", err)
	}
	if discoChecks.Load() < 1 {
		t.Fatal("expected active InspectPath(allowDiscoProbe=true) on Reconnect")
	}
	select {
	case ev := <-events:
		if !strings.Contains(ev.Notice, "Tailscale path degraded: direct -> RELAYED via Tailscale DERP (tok#7)") {
			t.Fatalf("unexpected downgrade notice: %q", ev.Notice)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for direct -> DERP transition notice")
	}

	// 2. Upgrade DERP -> direct passively on stream keepalive tick.
	state.set(directRep)
	select {
	case ev := <-events:
		if !strings.Contains(ev.Notice, "Tailscale path upgraded: DERP (tok#7) -> DIRECT P2P (203.0.113.14:41641, 4.2ms)") {
			t.Fatalf("unexpected upgrade notice: %q", ev.Notice)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for passive keepalive DERP -> direct upgrade notice")
	}
	if passiveChecks.Load() < 1 {
		t.Fatal("expected passive InspectPath(allowDiscoProbe=false) on keepalive tick")
	}

	// 3. Enforce require_direct=true fail-closed when path degrades to DERP mid-session.
	strictSpec := p2p.TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   "mirai:8653",
		Extra:  map[string]string{"require_direct": "true"},
	}
	strictCfg := cfg
	strictCfg.transportSpec = &strictSpec

	strictFC, err := dialFake(ctx, strictCfg, clientID, peerID.Public())
	if err != nil {
		t.Fatal(err)
	}
	strictEP, err := p2p.DialSession(ctx, strictFC, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil)
	if err != nil {
		t.Fatal(err)
	}
	strictConn := newP2PConnector(ctx, strictCfg, clientID, peerID.Public(), p2pwire.ModeP2PPrivacyTier1, nil, strictEP)
	strictConn.dialFn = dialFake
	defer strictConn.Close()

	strictEvents := make(chan p2pPathEvent, 8)
	strictConn.SetPathObserver(func(ev p2pPathEvent) {
		if ev.Notice != "" || ev.FatalErr != nil {
			strictEvents <- ev
		}
	})

	state.set(derpRep)
	select {
	case ev := <-strictEvents:
		if ev.FatalErr == nil || !errors.Is(ev.FatalErr, p2p.ErrTailscaleDirectRequired) || !errors.Is(ev.FatalErr, p2pwire.ErrFailClosed) {
			t.Fatalf("expected ErrTailscaleDirectRequired+ErrFailClosed, got %v", ev.FatalErr)
		}
		if !strings.Contains(ev.Notice, "require_direct violated") {
			t.Fatalf("expected require_direct violated notice, got %q", ev.Notice)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for require_direct violation on keepalive tick")
	}
	if !strictConn.IsClosed() {
		t.Fatal("expected strictConn to close fail-closed after require_direct violation")
	}
	_, err = strictConn.SendTurn(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "strict", TurnNonce: "n1", Runtime: "hermes", CWD: ".", Payload: "blocked", Timestamp: time.Now().Unix(),
	}, nil, nil, nil)
	if !errors.Is(err, p2p.ErrTailscaleDirectRequired) || !errors.Is(err, p2pwire.ErrFailClosed) {
		t.Fatalf("SendTurn after require_direct violation = %v, want ErrTailscaleDirectRequired", err)
	}
}
