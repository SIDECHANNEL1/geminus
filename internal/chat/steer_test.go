package chat

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/honcho/honchotest"
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

func waitSignal(t *testing.T, term *vt, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s; terminal:\n%s", what, term.text())
	}
}

func waitExit(t *testing.T, term *vt, done <-chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for exit; terminal:\n%s", term.text())
		return -1
	}
}

func waitStoredMessages(t *testing.T, w *world, wantCount int) (string, []honchotest.Stored) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sessions := w.srv.Sessions()
		if len(sessions) > 0 {
			sid := sessions[0].ID
			msgs := w.srv.Messages(sid)
			if len(msgs) >= wantCount {
				return sid, msgs
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	sessions := w.srv.Sessions()
	if len(sessions) == 0 {
		t.Fatalf("timed out waiting for %d stored messages: no session created", wantCount)
	}
	sid := sessions[0].ID
	t.Fatalf("timed out waiting for %d stored messages in %s, got %d", wantCount, sid, len(w.srv.Messages(sid)))
	return "", nil
}

type steerBridgeOpts struct {
	canSteer  bool
	holdTurn1 <-chan struct{}
	holdSteer <-chan struct{}
	onTurn1   func()
	onSteered func(text string)
}

func publishSteerCard(w *world, peer string, steerable bool) {
	w.t.Helper()
	card := wire.NodeCard{
		V:             1,
		TS:            now.Unix(),
		Proto:         wire.ProtocolVersion,
		BridgeVersion: "0.12.2",
		Harnesses:     []wire.Harness{{ID: "hermes", Name: "Hermes Agent", Options: []string{"model", "effort"}, Steer: steerable}},
	}
	caps := []string{wire.CapEd25519, wire.CapSteer}
	if steerable {
		caps = append(caps, wire.CapSteerPrefix+"hermes")
	}
	card.Capabilities = caps
	card.Sig = wire.Sign(w.prof.Secret, "hermes", wire.NodeLabel(peer), card.TS)
	card.OptionsSig = wire.Sign(w.prof.Secret, wire.CardText(card.Harnesses), wire.OptionsLabel(peer), card.TS)
	card.CapsSig = wire.Sign(w.prof.Secret, wire.CapsText(card.Proto, card.BridgeVersion, card.Capabilities), wire.CapsLabel(peer), card.TS)
	w.srv.SetPeerMetadata(peer, wire.NodeKey, card)
}

func startSteerBridge(w *world, peer string, opts steerBridgeOpts) (turnsRun func() []string, steersGot func() []string) {
	var (
		mu      sync.Mutex
		turns   []string
		steers  []string
		seen    = map[string]bool{}
		running string
		runID   string
	)

	setMeta := func(sid, mid string, meta wire.Message) {
		w.srv.SetMetadata(sid, mid, map[string]any{wire.Kind: meta})
	}

	appendOutput := func(sid, turnID, text string) {
		out := wire.Message{
			V: 1, Role: wire.RoleOutput, Turn: turnID, Seq: 1,
			Final: true, OK: true, Native: "native-1", TS: now.Unix(),
		}
		out.Sig = wire.Sign(w.prof.Secret, text, wire.OutputLabel(sid, turnID, out.Seq, out.Final, out.OK, out.Native), out.TS)
		w.srv.Append(sid, peer, text, map[string]any{wire.Kind: out})
	}

	adjudicateInFlight := func(sid string, info map[string]any) {
		prog, _ := info["harness"].(string)
		cwd, _ := info["cwd"].(string)
		for _, m := range w.srv.Messages(sid) {
			var meta wire.Message
			raw, _ := json.Marshal(m.Metadata[wire.Kind])
			if json.Unmarshal(raw, &meta) != nil || meta.Role != wire.RolePrompt || meta.State != wire.StateQueued {
				continue
			}
			mu.Lock()
			already := seen[meta.Nonce]
			activeID := runID
			mu.Unlock()
			if already || m.ID == activeID || meta.Delivery != "" {
				continue
			}
			tuning := wire.Tuning{Model: meta.Model, Effort: meta.Effort, Mode: meta.Mode}
			label := wire.PromptLabel(sid, peer, prog, m.PeerID, meta.Nonce, cwd, tuning)
			if meta.Steer != "" {
				label = wire.SteerLabel(sid, peer, prog, m.PeerID, meta.Nonce, meta.Steer, cwd, tuning)
			}
			if m.PeerID != "h1karu" || !wire.Verify(w.prof.Secret, m.Content, label, meta.TS, meta.Sig) {
				meta.State, meta.Detail = wire.StateRefused, "the signature does not verify"
				setMeta(sid, m.ID, meta)
				continue
			}
			if meta.Steer == "" {
				continue
			}
			if opts.holdSteer != nil {
				select {
				case <-opts.holdSteer:
				case <-w.stop:
					return
				}
			}
			mu.Lock()
			if seen[meta.Nonce] {
				mu.Unlock()
				continue
			}
			stillRunning := running != "" && running == meta.Steer
			if stillRunning && opts.canSteer {
				seen[meta.Nonce] = true
				steers = append(steers, m.Content)
				meta.State = wire.StateSteered
				meta.Delivery = wire.DeliverySteered
				setMeta(sid, m.ID, meta)
				mu.Unlock()
				if opts.onSteered != nil {
					opts.onSteered(m.Content)
				}
				continue
			}
			meta.Delivery = wire.DeliveryQueued
			if !stillRunning {
				meta.Detail = "turn already ended"
			} else {
				meta.Detail = "one-shot mode; cannot steer"
			}
			setMeta(sid, m.ID, meta)
			mu.Unlock()
		}
	}

	// Intake loop simulates the bridge's concurrent steer intake while a turn is active.
	go func() {
		for {
			select {
			case <-w.stop:
				return
			case <-time.After(3 * time.Millisecond):
			}
			mu.Lock()
			isActive := running != ""
			mu.Unlock()
			if !isActive {
				continue
			}
			for _, s := range w.srv.Sessions() {
				info := asMap(s.Metadata[wire.Kind])
				if s.Metadata["kind"] != wire.Kind || info["persona"] != peer || info["pending"] != true {
					continue
				}
				info["pending"] = false
				w.srv.SetMetadata(s.ID, "", map[string]any{"kind": wire.Kind, wire.Kind: info})
				adjudicateInFlight(s.ID, info)
			}
		}
	}()

	// Sequential turn loop simulates Bridge._serve_once.
	go func() {
		for {
			select {
			case <-w.stop:
				return
			case <-time.After(3 * time.Millisecond):
			}
			for _, s := range w.srv.Sessions() {
				info := asMap(s.Metadata[wire.Kind])
				if s.Metadata["kind"] != wire.Kind || info["persona"] != peer {
					continue
				}
				prog, _ := info["harness"].(string)
				cwd, _ := info["cwd"].(string)
				msgs := w.srv.Messages(s.ID)
				hasQueued := false
				for _, m := range msgs {
					var meta wire.Message
					raw, _ := json.Marshal(m.Metadata[wire.Kind])
					if json.Unmarshal(raw, &meta) == nil && meta.Role == wire.RolePrompt && meta.State == wire.StateQueued {
						hasQueued = true
						break
					}
				}
				if info["pending"] != true && !hasQueued {
					continue
				}
				info["pending"] = false
				w.srv.SetMetadata(s.ID, "", map[string]any{"kind": wire.Kind, wire.Kind: info})
				for _, m := range w.srv.Messages(s.ID) {
					var meta wire.Message
					raw, _ := json.Marshal(m.Metadata[wire.Kind])
					if json.Unmarshal(raw, &meta) != nil || meta.Role != wire.RolePrompt || meta.State != wire.StateQueued {
						continue
					}
					mu.Lock()
					if seen[meta.Nonce] {
						mu.Unlock()
						continue
					}
					mu.Unlock()
					tuning := wire.Tuning{Model: meta.Model, Effort: meta.Effort, Mode: meta.Mode}
					label := wire.PromptLabel(s.ID, peer, prog, m.PeerID, meta.Nonce, cwd, tuning)
					if meta.Steer != "" {
						label = wire.SteerLabel(s.ID, peer, prog, m.PeerID, meta.Nonce, meta.Steer, cwd, tuning)
					}
					if m.PeerID != "h1karu" || !wire.Verify(w.prof.Secret, m.Content, label, meta.TS, meta.Sig) {
						meta.State, meta.Detail = wire.StateRefused, "the signature does not verify"
						setMeta(s.ID, m.ID, meta)
						continue
					}
					mu.Lock()
					if seen[meta.Nonce] {
						mu.Unlock()
						continue
					}
					seen[meta.Nonce] = true
					turnIndex := len(turns)
					turns = append(turns, m.Content)
					running = meta.Nonce
					runID = m.ID
					if meta.Steer != "" {
						meta.Delivery = wire.DeliveryQueued
					}
					meta.State = wire.StateRunning
					setMeta(s.ID, m.ID, meta)
					mu.Unlock()

					if turnIndex == 0 {
						if opts.onTurn1 != nil {
							opts.onTurn1()
						}
						if opts.holdTurn1 != nil {
							select {
							case <-opts.holdTurn1:
							case <-w.stop:
								mu.Lock()
								running = ""
								runID = ""
								mu.Unlock()
								return
							}
						}
					}

					mu.Lock()
					gotSteers := append([]string(nil), steers...)
					running = ""
					runID = ""
					mu.Unlock()

					reply := "echo: " + m.Content
					if turnIndex == 0 && len(gotSteers) > 0 {
						reply += " [steered: " + strings.Join(gotSteers, "; ") + "]"
					}
					appendOutput(s.ID, m.ID, reply)
					meta.State = wire.StateDone
					setMeta(s.ID, m.ID, meta)
				}
			}
		}
	}()

	return func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), turns...)
		}, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), steers...)
		}
}

func TestLiveTypingDuringRunningTurnSendsSignedSteerAndDeliversIntoActiveTurn(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", true)
	w.newApp()

	turn1Running := make(chan struct{})
	finishTurn1 := make(chan struct{})
	holdSteer := make(chan struct{})
	var once sync.Once
	turnsRun, steersGot := startSteerBridge(w, "sibyl", steerBridgeOpts{
		canSteer:  true,
		holdTurn1: finishTurn1,
		holdSteer: holdSteer,
		onTurn1:   func() { once.Do(func() { close(turn1Running) }) },
	})

	term, typed, done := w.onTerminal(t, "persona", "sibyl", "--no-clawd")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("investigate bug\r")
	waitSignal(t, term, turn1Running, "turn 1 to start")
	term.waitFor(t, "is working…")

	// Typing while turn 1 is running must emit a signed steer bound to turn 1's nonce.
	typed("check parser.go too\r")
	term.waitFor(t, "── you · steering turn 1 ─", "❯ check parser.go too", "is working… 0s · steering turn 1")

	sid, msgs := waitStoredMessages(t, w, 2)
	var turn1Meta, steerMeta wire.Message
	raw0, _ := json.Marshal(msgs[0].Metadata[wire.Kind])
	raw1, _ := json.Marshal(msgs[1].Metadata[wire.Kind])
	_ = json.Unmarshal(raw0, &turn1Meta)
	_ = json.Unmarshal(raw1, &steerMeta)

	if steerMeta.Steer != turn1Meta.Nonce || steerMeta.Steer == "" {
		t.Fatalf("steer target = %q, want turn 1 nonce %q", steerMeta.Steer, turn1Meta.Nonce)
	}
	steerLabel := wire.SteerLabel(sid, "sibyl", "hermes", "h1karu", steerMeta.Nonce, turn1Meta.Nonce, "", wire.Tuning{})
	if !wire.Verify(w.prof.Secret, "check parser.go too", steerLabel, steerMeta.TS, steerMeta.Sig) {
		t.Fatal("steer message did not verify under SteerLabel")
	}
	plainLabel := wire.PromptLabel(sid, "sibyl", "hermes", "h1karu", steerMeta.Nonce, "", wire.Tuning{})
	if wire.Verify(w.prof.Secret, "check parser.go too", plainLabel, steerMeta.TS, steerMeta.Sig) {
		t.Fatal("steer signature unexpectedly verified as an unbound PromptLabel")
	}

	// Esc opens/closes local UI overlays without interrupting turn 1 or dropping the steer.
	typed("?")
	term.waitFor(t, "Shortcuts")
	typed("\x1b")
	term.waitGone(t, "Shortcuts")

	// Release steer delivery while turn 1 stays active.
	close(holdSteer)
	term.waitFor(t, "↳ steered into turn 1")
	term.waitGone(t, "· steering turn 1")

	// Finish turn 1 and confirm only one turn ever ran.
	close(finishTurn1)
	term.waitFor(t, "echo: investigate bug [steered: check parser.go too]")

	typed("\x03", "\x03")
	if code := waitExit(t, term, done); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := turnsRun(); len(got) != 1 || got[0] != "investigate bug" {
		t.Fatalf("turns executed = %v, want [investigate bug]", got)
	}
	if got := steersGot(); len(got) != 1 || got[0] != "check parser.go too" {
		t.Fatalf("steers delivered = %v, want [check parser.go too]", got)
	}
}

func TestLiveSteerFallbackPromotesToQueuedNextTurnVisibly(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", false)
	w.newApp()

	turn1Running := make(chan struct{})
	finishTurn1 := make(chan struct{})
	holdSteer := make(chan struct{})
	var once sync.Once
	turnsRun, steersGot := startSteerBridge(w, "sibyl", steerBridgeOpts{
		canSteer:  false,
		holdTurn1: finishTurn1,
		holdSteer: holdSteer,
		onTurn1:   func() { once.Do(func() { close(turn1Running) }) },
	})

	term, typed, done := w.onTerminal(t, "persona", "sibyl", "--no-clawd")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("audit auth\r")
	waitSignal(t, term, turn1Running, "turn 1 to start")
	term.waitFor(t, "is working…")

	typed("summarize findings\r")
	term.waitFor(t, "── you · steering turn 1 ─", "❯ summarize findings", "is working… 0s · steering turn 1")

	// Bridge cannot steer one-shot adapter: fallback must fit on one line without mid-word wrapping,
	// header must flip from steering turn 1 to queued after turn 1, and activity line must say queued after this turn.
	close(holdSteer)
	term.waitFor(t,
		"── you · queued after turn 1 ─",
		"! queued after turn 1 (one-shot mode; cannot steer)",
		"1 queued after this turn",
	)
	term.waitGone(t, "· steering turn 1")

	close(finishTurn1)
	term.waitFor(t, "echo: audit auth", "echo: summarize findings")

	typed("\x03", "\x03")
	if code := waitExit(t, term, done); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := steersGot(); len(got) != 0 {
		t.Fatalf("steers delivered = %v, want none", got)
	}
	if got := turnsRun(); strings.Join(got, "|") != "audit auth|summarize findings" {
		t.Fatalf("turns executed = %v, want [audit auth summarize findings] exactly once", got)
	}
	if n := strings.Count(term.text(), "echo: summarize findings"); n != 1 {
		t.Fatalf("promoted steer ran %d times, want 1", n)
	}
}

func TestTwoQuickLinesDuringRunningTurnStayOrderedAndBoundToRunningTurn(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", true)
	w.newApp()

	turn1Running := make(chan struct{})
	finishTurn1 := make(chan struct{})
	holdSteer := make(chan struct{})
	var once sync.Once
	turnsRun, steersGot := startSteerBridge(w, "sibyl", steerBridgeOpts{
		canSteer:  true,
		holdTurn1: finishTurn1,
		holdSteer: holdSteer,
		onTurn1:   func() { once.Do(func() { close(turn1Running) }) },
	})

	term, typed, done := w.onTerminal(t, "persona", "sibyl", "--no-clawd")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("implement parser\r")
	waitSignal(t, term, turn1Running, "turn 1 to start")
	term.waitFor(t, "is working…")

	typed("handle EOF\r")
	typed("preserve line numbers\r")
	term.waitFor(t, "❯ handle EOF", "❯ preserve line numbers", "steering turn 1 (2)")

	_, msgs := waitStoredMessages(t, w, 3)
	var m0, m1, m2 wire.Message
	for i, dst := range []*wire.Message{&m0, &m1, &m2} {
		raw, _ := json.Marshal(msgs[i].Metadata[wire.Kind])
		_ = json.Unmarshal(raw, dst)
	}
	if m1.Steer != m0.Nonce || m2.Steer != m0.Nonce || m1.Nonce == m2.Nonce {
		t.Fatalf("quick steers not distinctly bound to turn 1: m0=%+v m1=%+v m2=%+v", m0, m1, m2)
	}

	close(holdSteer)
	deadline := time.Now().Add(5 * time.Second)
	for len(steersGot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := steersGot(); len(got) < 2 {
		t.Fatalf("timed out waiting for 2 live steers before turn end; got %v\n%s", got, term.text())
	}
	close(finishTurn1)
	term.waitFor(t, "echo: implement parser [steered: handle EOF; preserve line numbers]")

	typed("\x03", "\x03")
	if code := waitExit(t, term, done); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := turnsRun(); len(got) != 1 {
		t.Fatalf("turns executed = %v, want 1", got)
	}
	if got := strings.Join(steersGot(), "|"); got != "handle EOF|preserve line numbers" {
		t.Fatalf("steers order = %q, want handle EOF|preserve line numbers", got)
	}
}

func TestNewClientAgainstOldBridgeRefusesSteerVisiblyWithUpgradeHint(t *testing.T) {
	// Uses newWorld's unmodified legacy bridge (which verifies only PromptLabel).
	w := newWorld(t)
	turn1Running := make(chan struct{})
	finishTurn1 := make(chan struct{})
	var once sync.Once
	w.answer = func(_, _, prompt string) ([]string, bool) {
		if prompt == "long turn" {
			once.Do(func() { close(turn1Running) })
			select {
			case <-finishTurn1:
			case <-w.stop:
				return nil, true
			}
		}
		return []string{"echo: " + prompt}, true
	}

	term, typed, done := w.onTerminal(t, "persona", "sibyl", "--no-clawd")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("long turn\r")
	waitSignal(t, term, turn1Running, "turn 1 to start")
	term.waitFor(t, "is working…")

	typed("mid-turn note\r")
	term.waitFor(t, "── you · steering turn 1 ─", "❯ mid-turn note")

	// Wait until the steer prompt is persisted in Honcho before letting turn 1 finish.
	waitStoredMessages(t, w, 2)
	close(finishTurn1)

	term.waitFor(t,
		"echo: long turn",
		"✗ sibyl refused the steer: the signature does not verify",
		"older geminish",
	)
	typed("\x03", "\x03")
	if code := waitExit(t, term, done); code != 0 {
		t.Fatalf("exit %d", code)
	}

	w.mu.Lock()
	ran := append([]string(nil), w.ran...)
	w.mu.Unlock()
	if strings.Join(ran, "|") != "sibyl/hermes: long turn" {
		t.Fatalf("old bridge ran unexpected turns: %v", ran)
	}
}

func TestResumeReconstructsSteeredAndQueuedFallbackHistoryWithoutUnsignedWarnings(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", true)
	w.newApp()

	// Seed a signed conversation with turn 1, a live-steered prompt, and a fallback-queued prompt.
	sid := "geminus-sibyl-20261214-steer1"
	sess := wire.SealSession(w.prof.Secret, sid, wire.Session{
		V: 1, Human: "h1karu", Persona: "sibyl", Harness: "hermes",
		Title: "first turn", Updated: now.Unix(),
	})
	if err := w.app.Honcho.CreateSession(w.app.ctx, sid, wire.SessionMetadata(sess), "h1karu", "sibyl"); err != nil {
		t.Fatal(err)
	}

	ts := now.Unix()
	n1 := "nonce-turn-1"
	p1 := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: n1, TS: ts, State: wire.StateDone,
		Sig: wire.Sign(w.prof.Secret, "first turn", wire.PromptLabel(sid, "sibyl", "hermes", "h1karu", n1, "", wire.Tuning{}), ts),
	}
	t1ID := w.srv.Append(sid, "h1karu", "first turn", map[string]any{wire.Kind: p1})

	n2 := "nonce-steer-1"
	p2 := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: n2, Steer: n1, Delivery: wire.DeliverySteered,
		TS: ts + 1, State: wire.StateSteered,
		Sig: wire.Sign(w.prof.Secret, "add benchmarks", wire.SteerLabel(sid, "sibyl", "hermes", "h1karu", n2, n1, "", wire.Tuning{}), ts+1),
	}
	w.srv.Append(sid, "h1karu", "add benchmarks", map[string]any{wire.Kind: p2})

	out1 := "done with benchmarks"
	o1 := wire.Message{
		V: 1, Role: wire.RoleOutput, Turn: t1ID, Seq: 1, Final: true, OK: true, Native: "s1", TS: ts + 2,
		Sig: wire.Sign(w.prof.Secret, out1, wire.OutputLabel(sid, t1ID, 1, true, true, "s1"), ts+2),
	}
	w.srv.Append(sid, "sibyl", out1, map[string]any{wire.Kind: o1})

	n3 := "nonce-steer-2"
	p3 := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: n3, Steer: n1, Delivery: wire.DeliveryQueued,
		TS: ts + 3, State: wire.StateDone,
		Sig: wire.Sign(w.prof.Secret, "write changelog", wire.SteerLabel(sid, "sibyl", "hermes", "h1karu", n3, n1, "", wire.Tuning{}), ts+3),
	}
	t2ID := w.srv.Append(sid, "h1karu", "write changelog", map[string]any{wire.Kind: p3})

	out2 := "changelog written"
	o2 := wire.Message{
		V: 1, Role: wire.RoleOutput, Turn: t2ID, Seq: 1, Final: true, OK: true, Native: "s1", TS: ts + 4,
		Sig: wire.Sign(w.prof.Secret, out2, wire.OutputLabel(sid, t2ID, 1, true, true, "s1"), ts+4),
	}
	w.srv.Append(sid, "sibyl", out2, map[string]any{wire.Kind: o2})

	w.talk([]string{"persona", "sibyl", "--continue", "--no-clawd"})
	w.expect(
		"you: first turn",
		"you (steered turn 1): add benchmarks",
		"done with benchmarks",
		"you (queued after turn 1): write changelog",
		"changelog written",
	)
	w.expectNot("not signed", "not answered yet")
}

func TestPreSendRefreshInstallingNewAskDoesNotConsumeSubmittedLine(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", true)
	w.newApp()
	// Disable background Watch ticks so pre-send refreshWaitingForInput is guaranteed
	// to be the exact call that discovers the newly posted RoleAsk when "y" is submitted.
	w.app.Watch = time.Hour

	turn1Running := make(chan struct{})
	finishTurn1 := make(chan struct{})
	var once sync.Once
	startSteerBridge(w, "sibyl", steerBridgeOpts{
		canSteer:  true,
		holdTurn1: finishTurn1,
		onTurn1:   func() { once.Do(func() { close(turn1Running) }) },
	})

	term, typed, done := w.onTerminal(t, "persona", "sibyl", "--no-clawd")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("run deploy\r")
	waitSignal(t, term, turn1Running, "turn 1 to start")

	sid, msgs := waitStoredMessages(t, w, 1)
	turnID := msgs[0].ID
	var turn1Meta wire.Message
	raw0, _ := json.Marshal(msgs[0].Metadata[wire.Kind])
	_ = json.Unmarshal(raw0, &turn1Meta)

	askChoicesList := []string{"allow", "deny"}
	askMeta := wire.Message{
		V:       1,
		Role:    wire.RoleAsk,
		Turn:    turnID,
		Request: "req-1",
		Tool:    "Bash",
		Choices: askChoicesList,
		TS:      now.Unix(),
	}
	askQ := "Allow rm -rf /tmp/staging?"
	askMeta.Sig = wire.Sign(
		w.prof.Secret,
		askQ,
		wire.AskLabel(sid, turnID, askMeta.Request, askQ, strings.Join(askChoicesList, ",")),
		askMeta.TS,
	)
	w.srv.Append(sid, "sibyl", askQ, map[string]any{wire.Kind: askMeta})

	// Submit "y": refreshWaitingForInput discovers the unshown ask, must NOT consume "y" as "allow",
	// sends "y" as a steer bound to turn 1, and then opens the permission picker for the new ask.
	typed("y\r")
	_, afterMsgs := waitStoredMessages(t, w, 3)
	foundSteerY := false
	for _, m := range afterMsgs {
		var meta wire.Message
		raw, _ := json.Marshal(m.Metadata[wire.Kind])
		_ = json.Unmarshal(raw, &meta)
		if meta.Role == wire.RoleAnswer {
			t.Fatalf("submitted line %q was consumed as a permission answer: %+v", m.Content, meta)
		}
		if meta.Role == wire.RolePrompt && m.Content == "y" && meta.Steer == turn1Meta.Nonce {
			foundSteerY = true
		}
	}
	if !foundSteerY {
		t.Fatalf("expected submitted \"y\" to be stored as a steer bound to %q; messages=%+v", turn1Meta.Nonce, afterMsgs)
	}
	term.waitFor(t, "Permission · sibyl [Bash]")

	// Dismiss the open permission menu, release turn 1, and exit cleanly.
	typed("\x1b")
	term.waitGone(t, "Permission · sibyl [Bash]")
	close(finishTurn1)
	typed("\x03", "\x03")
	if code := waitExit(t, term, done); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestClawdPreStorageSendFailureClearsSteeringSubtitle(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", true)
	w.newApp()

	var clockMu sync.Mutex
	curNow := now
	w.app.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	turn1Running := make(chan struct{})
	finishTurn1 := make(chan struct{})
	var once sync.Once
	startSteerBridge(w, "sibyl", steerBridgeOpts{
		canSteer:  true,
		holdTurn1: finishTurn1,
		onTurn1:   func() { once.Do(func() { close(turn1Running) }) },
	})

	term, typed, done := w.onTerminal(t, "persona", "sibyl", "--clawd")
	term.waitFor(t, "Claude Code")

	typed("start task\r")
	waitSignal(t, term, turn1Running, "turn 1 to start")
	waitStoredMessages(t, w, 1)
	clockMu.Lock()
	curNow = now.Add(4 * time.Second)
	clockMu.Unlock()
	// "Cogitating…" only renders once the client has polled StateRunning for turn 1.
	term.waitFor(t, "Cogitating…")

	// Break Honcho before submitting a steer so Honcho.Post fails pre-storage.
	w.srv.Close()
	typed("steer while offline\r")
	term.waitFor(t, "✗ nothing was sent")
	term.waitGone(t, "steering turn 1")

	close(finishTurn1)
	typed("\x03", "\x03")
	_ = waitExit(t, term, done)
}

func TestSteerTurnOrderOutOfWindowReceiptsResumedTagAndLineModeLetGo(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.offline["sibyl"] = true
	w.mu.Unlock()
	publishSteerCard(w, "sibyl", true)
	w.newApp()

	a := w.app
	if err := a.loadDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := a.start("sibyl", "hermes"); err != nil {
		t.Fatal(err)
	}

	sid := "geminus-sibyl-20261214-edge"
	sess := wire.SealSession(w.prof.Secret, sid, wire.Session{
		V: 1, Human: "h1karu", Persona: "sibyl", Harness: "hermes",
		Title: "edge cases", Updated: now.Unix(),
	})
	if err := a.Honcho.CreateSession(a.ctx, sid, wire.SessionMetadata(sess), "h1karu", "sibyl"); err != nil {
		t.Fatal(err)
	}
	a.session = sid
	ts := now.Unix()

	// 1. Storage-order fallback turn numbering: steer S stored BEFORE remote plain prompt B.
	n1 := "nonce-e1"
	m1 := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: n1, TS: ts, State: wire.StateRunning,
		Sig: wire.Sign(w.prof.Secret, "turn 1", wire.PromptLabel(sid, "sibyl", "hermes", "h1karu", n1, "", wire.Tuning{}), ts),
	}
	id1 := w.srv.Append(sid, "h1karu", "turn 1", map[string]any{wire.Kind: m1})

	ns := "nonce-es"
	ms := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: ns, Steer: n1, TS: ts + 1, State: wire.StateQueued,
		Sig: wire.Sign(w.prof.Secret, "steer S", wire.SteerLabel(sid, "sibyl", "hermes", "h1karu", ns, n1, "", wire.Tuning{}), ts+1),
	}
	idS := w.srv.Append(sid, "h1karu", "steer S", map[string]any{wire.Kind: ms})

	nb := "nonce-eb"
	mb := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: nb, TS: ts + 2, State: wire.StateQueued,
		Sig: wire.Sign(w.prof.Secret, "prompt B", wire.PromptLabel(sid, "sibyl", "hermes", "h1karu", nb, "", wire.Tuning{}), ts+2),
	}
	idB := w.srv.Append(sid, "h1karu", "prompt B", map[string]any{wire.Kind: mb})

	// First poll sees S unadjudicated and B as a plain prompt.
	if _, _, err := a.poll(""); err != nil {
		t.Fatal(err)
	}
	// Now bridge confirms S fell back to queued after turn 1.
	ms.Delivery = wire.DeliveryQueued
	ms.Detail = "one-shot mode; cannot steer"
	w.srv.SetMetadata(sid, idS, map[string]any{wire.Kind: ms})
	if _, _, err := a.poll(""); err != nil {
		t.Fatal(err)
	}
	if a.turnNum[id1] != 1 || a.turnNum[idS] != 2 || a.turnNum[idB] != 3 {
		t.Fatalf("turn numbers out of storage order: m1=%d S=%d B=%d (order=%v)",
			a.turnNum[id1], a.turnNum[idS], a.turnNum[idB], a.turnOrder)
	}

	// 2. Resumed unadjudicated steer registers steerHeaderTag so subsequent adjudication updates header.
	sid2 := "geminus-sibyl-20261214-resumetag"
	sess2 := wire.SealSession(w.prof.Secret, sid2, wire.Session{
		V: 1, Human: "h1karu", Persona: "sibyl", Harness: "hermes",
		Title: "resume tag", Updated: now.Unix() + 10,
	})
	if err := a.Honcho.CreateSession(a.ctx, sid2, wire.SessionMetadata(sess2), "h1karu", "sibyl"); err != nil {
		t.Fatal(err)
	}
	r1 := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: "nonce-rt1", TS: ts, State: wire.StateRunning,
		Sig: wire.Sign(w.prof.Secret, "active turn", wire.PromptLabel(sid2, "sibyl", "hermes", "h1karu", "nonce-rt1", "", wire.Tuning{}), ts),
	}
	rt1ID := w.srv.Append(sid2, "h1karu", "active turn", map[string]any{wire.Kind: r1})
	rs := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: "nonce-rts", Steer: "nonce-rt1", TS: ts + 1, State: wire.StateQueued,
		Sig: wire.Sign(w.prof.Secret, "pending steer", wire.SteerLabel(sid2, "sibyl", "hermes", "h1karu", "nonce-rts", "nonce-rt1", "", wire.Tuning{}), ts+1),
	}
	rtsID := w.srv.Append(sid2, "h1karu", "pending steer", map[string]any{wire.Kind: rs})

	vtTerm := newVT(80, 24)
	lv := newLiveWith(vtTerm, 80, 24, palette{On: false}, func() time.Time { return now }, nil, false)
	a.attach(lv, make(chan string))
	if err := a.resume(sid2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(vtTerm.text(), "── you · steering turn 1") {
		t.Fatalf("expected resumed steering header:\n%s", vtTerm.text())
	}

	// Now push rtsID outside Latest(..., 50) by appending 55 output chunks while marking rtsID steered!
	rs.State = wire.StateSteered
	rs.Delivery = wire.DeliverySteered
	w.srv.SetMetadata(sid2, rtsID, map[string]any{wire.Kind: rs})
	for seq := 1; seq <= 55; seq++ {
		final := seq == 55
		chunk := fmt.Sprintf("chunk %d\n", seq)
		om := wire.Message{
			V: 1, Role: wire.RoleOutput, Turn: rt1ID, Seq: seq, Final: final, OK: true, Native: "s2", TS: ts + 2 + int64(seq),
			Sig: wire.Sign(w.prof.Secret, chunk, wire.OutputLabel(sid2, rt1ID, seq, final, true, "s2"), ts+2+int64(seq)),
		}
		w.srv.Append(sid2, "sibyl", chunk, map[string]any{wire.Kind: om})
	}
	r1.State = wire.StateDone
	w.srv.SetMetadata(sid2, rt1ID, map[string]any{wire.Kind: r1})

	if _, _, err := a.poll(""); err != nil {
		t.Fatal(err)
	}
	if len(a.waiting) != 0 {
		t.Fatalf("expected waiting map cleared via backward paging, still waiting: %v", a.waiting)
	}
	if a.steerHeaderTag[rtsID] == "" {
		t.Fatal("expected steerHeaderTag registered for resumed pending steer")
	}
	// Scroll up or inspect live transcript lines to confirm header tag updated from steering to steered.
	lv.mu.Lock()
	var headerTexts []string
	for _, entry := range lv.lines {
		if entry.tag == a.steerHeaderTag[rtsID] {
			headerTexts = append(headerTexts, entry.text)
		}
	}
	lv.mu.Unlock()
	if len(headerTexts) != 1 || !strings.Contains(headerTexts[0], "steered turn 1") {
		t.Fatalf("resumed steer header did not update to steered turn 1: %v", headerTexts)
	}

	// 3. Line-mode pre-send refresh seeing DetailNoDirectory calls letGo() and stops before empty-session Post.
	w.newApp()
	a2 := w.app
	if err := a2.loadDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := a2.start("sibyl", "hermes"); err != nil {
		t.Fatal(err)
	}
	sid3 := "geminus-sibyl-20261214-nodir"
	a2.cwd = "does-not-exist"
	sess3 := wire.SealSession(w.prof.Secret, sid3, wire.Session{
		V: 1, Human: "h1karu", Persona: "sibyl", Harness: "hermes",
		CWD: "does-not-exist", Title: "no dir", Updated: now.Unix() + 20,
	})
	if err := a2.Honcho.CreateSession(a2.ctx, sid3, wire.SessionMetadata(sess3), "h1karu", "sibyl"); err != nil {
		t.Fatal(err)
	}
	a2.session = sid3
	ndPrompt := wire.Message{
		V: 1, Role: wire.RolePrompt, Nonce: "nonce-nd1", TS: ts, State: wire.StateFailed, Detail: wire.DetailNoDirectory,
		Sig: wire.Sign(w.prof.Secret, "first", wire.PromptLabel(sid3, "sibyl", "hermes", "h1karu", "nonce-nd1", "does-not-exist", wire.Tuning{}), ts),
	}
	ndID := w.srv.Append(sid3, "h1karu", "first", map[string]any{wire.Kind: ndPrompt})
	ndOutText := "The working directory does-not-exist does not exist on sibyl."
	ndOut := wire.Message{
		V: 1, Role: wire.RoleOutput, Turn: ndID, Seq: 1, Final: true, OK: false, TS: ts + 1,
		Sig: wire.Sign(w.prof.Secret, ndOutText, wire.OutputLabel(sid3, ndID, 1, true, false, ""), ts+1),
	}
	w.srv.Append(sid3, "sibyl", ndOutText, map[string]any{wire.Kind: ndOut})
	a2.shown = map[string]bool{ndID: true}
	a2.waiting = map[string]bool{ndID: true}
	a2.state = map[string]string{ndID: wire.StateQueued}

	sessionsBefore := len(w.srv.Sessions())
	if err := a2.say("follow-up after ctrl-c"); err != nil {
		t.Fatalf("say after no-directory letGo returned unexpected error: %v", err)
	}
	if a2.session != "" || a2.cwd != "" {
		t.Fatalf("expected letGo to clear session and cwd; got session=%q cwd=%q", a2.session, a2.cwd)
	}
	if got := len(w.srv.Sessions()); got != sessionsBefore {
		t.Fatalf("say created %d extra sessions after letGo", got-sessionsBefore)
	}
}
