package chat

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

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
				<-opts.holdSteer
			}
			mu.Lock()
			stillRunning := running != "" && running == meta.Steer
			if stillRunning && opts.canSteer {
				seen[meta.Nonce] = true
				steers = append(steers, m.Content)
				mu.Unlock()
				meta.State = wire.StateSteered
				meta.Delivery = wire.DeliverySteered
				setMeta(sid, m.ID, meta)
				if opts.onSteered != nil {
					opts.onSteered(m.Content)
				}
				continue
			}
			mu.Unlock()
			meta.Delivery = wire.DeliveryQueued
			if !stillRunning {
				meta.Detail = "turn already ended"
			} else {
				meta.Detail = "one-shot mode; cannot steer"
			}
			setMeta(sid, m.ID, meta)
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
					seen[meta.Nonce] = true
					turnIndex := len(turns)
					turns = append(turns, m.Content)
					running = meta.Nonce
					runID = m.ID
					mu.Unlock()

					if meta.Steer != "" {
						meta.Delivery = wire.DeliveryQueued
					}
					meta.State = wire.StateRunning
					setMeta(s.ID, m.ID, meta)

					if turnIndex == 0 {
						if opts.onTurn1 != nil {
							opts.onTurn1()
						}
						if opts.holdTurn1 != nil {
							<-opts.holdTurn1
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

	term, typed, done := w.onTerminal(t, "persona", "sibyl")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("investigate bug\r")
	<-turn1Running
	term.waitFor(t, "is working…")

	// Typing while turn 1 is running must emit a signed steer bound to turn 1's nonce.
	typed("check parser.go too\r")
	term.waitFor(t, "── you · steering turn 1 ─", "❯ check parser.go too", "steering turn 1")

	sid := w.srv.Sessions()[0].ID
	msgs := w.srv.Messages(sid)
	if len(msgs) < 2 {
		t.Fatalf("expected at least 2 messages in session, got %d", len(msgs))
	}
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
	if code := <-done; code != 0 {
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

	term, typed, done := w.onTerminal(t, "persona", "sibyl")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("audit auth\r")
	<-turn1Running
	term.waitFor(t, "is working…")

	typed("summarize findings\r")
	term.waitFor(t, "── you · steering turn 1 ─", "❯ summarize findings", "steering turn 1")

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
	if code := <-done; code != 0 {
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

	term, typed, done := w.onTerminal(t, "persona", "sibyl")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("implement parser\r")
	<-turn1Running
	term.waitFor(t, "is working…")

	typed("handle EOF\r")
	typed("preserve line numbers\r")
	term.waitFor(t, "❯ handle EOF", "❯ preserve line numbers", "steering turn 1 (2)")

	sid := w.srv.Sessions()[0].ID
	msgs := w.srv.Messages(sid)
	if len(msgs) < 3 {
		t.Fatalf("expected 3 messages, got %d", len(msgs))
	}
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
	close(finishTurn1)
	term.waitFor(t, "echo: implement parser [steered: handle EOF; preserve line numbers]")

	typed("\x03", "\x03")
	<-done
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
			<-finishTurn1
		}
		return []string{"echo: " + prompt}, true
	}

	term, typed, done := w.onTerminal(t, "persona", "sibyl")
	term.waitFor(t, "◆ geminus", "sibyl ─╮")

	typed("long turn\r")
	<-turn1Running
	term.waitFor(t, "is working…")

	typed("mid-turn note\r")
	term.waitFor(t, "── you · steering turn 1 ─", "❯ mid-turn note")

	// Wait until the steer prompt is persisted in Honcho before letting turn 1 finish.
	sid := w.srv.Sessions()[0].ID
	deadline := time.Now().Add(5 * time.Second)
	for len(w.srv.Messages(sid)) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(finishTurn1)

	term.waitFor(t,
		"echo: long turn",
		"✗ sibyl refused the steer: the signature does not verify",
		"older geminish",
	)
	typed("\x03", "\x03")
	<-done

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

	w.talk([]string{"persona", "sibyl", "--continue"})
	w.expect(
		"you: first turn",
		"you (steered turn 1): add benchmarks",
		"done with benchmarks",
		"you (queued after turn 1): write changelog",
		"changelog written",
	)
	w.expectNot("not signed", "not answered yet")
}
