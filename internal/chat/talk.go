package chat

// Conversations: writing prompts into Honcho and showing what comes back.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/honcho"
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

// latestCount is how many of the newest messages are read while watching.
const latestCount = 50

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("no random bytes: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// humanAuth builds the signer/verifier for human-authored records.
func (a *App) humanAuth() wire.HumanAuth {
	return wire.HumanAuth{
		Secret:         a.Profile.Secret,
		Priv:           a.Profile.HumanKey,
		Pub:            a.Profile.HumanPubKey,
		Pubs:           a.Profile.HumanPubKeys,
		RequireEd25519: a.Profile.RequireEd25519,
	}
}

// meta is the signed description of the conversation with the given ID.
func (a *App) meta(id, title string, pending bool) wire.Session {
	return wire.SealSessionWith(a.humanAuth(), id, wire.Session{V: 1, Human: a.Profile.Human, Persona: a.cur.Name,
		Harness: a.harness.ID, CWD: a.cwd, Model: a.tuning.Model, Effort: a.tuning.Effort, Mode: a.tuning.Mode, Title: title,
		Pending: pending, Updated: a.Now().Unix()})
}

func parseMeta(m honcho.Message) (wire.Message, bool) {
	var meta wire.Message
	raw := m.Metadata[wire.Kind]
	if len(raw) == 0 || json.Unmarshal(raw, &meta) != nil || meta.Role == "" {
		return wire.Message{}, false
	}
	return meta, true
}

func sessionInfo(s honcho.Session) (wire.Session, bool) {
	var info wire.Session
	if len(s.Metadata[wire.Kind]) == 0 || json.Unmarshal(s.Metadata[wire.Kind], &info) != nil {
		return wire.Session{}, false
	}
	return info, true
}

func (a *App) resetTurnTracking() {
	a.promptOrder = nil
	a.inPromptOrder = map[string]bool{}
	a.isTurn = map[string]bool{}
	a.turnOrder = nil
	a.turnNum = map[string]int{}
	a.turnNonce = map[string]string{}
	a.turnByNonce = map[string]string{}
	a.steerOf = map[string]string{}
	a.delivery = map[string]string{}
	a.announcedFallback = map[string]bool{}
	a.pendingHeaderTag = ""
	a.steerHeaderTag = map[string]string{}
	a.remoteSteer = map[string]bool{}
}

func (a *App) ensureTurnTracking() {
	if a.inPromptOrder == nil {
		a.inPromptOrder = map[string]bool{}
	}
	if a.isTurn == nil {
		a.isTurn = map[string]bool{}
	}
	if a.turnNum == nil {
		a.turnNum = map[string]int{}
	}
	if a.turnNonce == nil {
		a.turnNonce = map[string]string{}
	}
	if a.turnByNonce == nil {
		a.turnByNonce = map[string]string{}
	}
	if a.steerOf == nil {
		a.steerOf = map[string]string{}
	}
	if a.delivery == nil {
		a.delivery = map[string]string{}
	}
	if a.announcedFallback == nil {
		a.announcedFallback = map[string]bool{}
	}
	if a.steerHeaderTag == nil {
		a.steerHeaderTag = map[string]string{}
	}
	if a.remoteSteer == nil {
		a.remoteSteer = map[string]bool{}
	}
	if a.turnPrompt == nil {
		a.turnPrompt = map[string]string{}
	}
}

func (a *App) recomputeTurnNums() {
	a.ensureTurnTracking()
	a.turnOrder = a.turnOrder[:0]
	for k := range a.turnNum {
		delete(a.turnNum, k)
	}
	for _, id := range a.promptOrder {
		if a.isTurn[id] {
			a.turnOrder = append(a.turnOrder, id)
			a.turnNum[id] = len(a.turnOrder)
		}
	}
}

func (a *App) recordPromptOrder(id string) {
	a.ensureTurnTracking()
	if id == "" || a.inPromptOrder[id] {
		return
	}
	a.inPromptOrder[id] = true
	a.promptOrder = append(a.promptOrder, id)
}

func (a *App) syncPromptOrderFromWindow(messages []honcho.Message) {
	a.ensureTurnTracking()
	var window []string
	inWindow := map[string]bool{}
	for _, m := range messages {
		meta, ok := parseMeta(m)
		if !ok || meta.Role != wire.RolePrompt || m.ID == "" {
			continue
		}
		if !a.shown[m.ID] && !a.own(m, meta) {
			continue
		}
		if !inWindow[m.ID] {
			inWindow[m.ID] = true
			window = append(window, m.ID)
		}
	}
	if len(window) == 0 {
		return
	}
	firstIdx := -1
	for i, id := range a.promptOrder {
		if inWindow[id] {
			firstIdx = i
			break
		}
	}
	if firstIdx < 0 {
		for _, id := range window {
			a.recordPromptOrder(id)
		}
		a.recomputeTurnNums()
		return
	}
	merged := make([]string, 0, len(a.promptOrder)+len(window))
	seen := map[string]bool{}
	for _, id := range a.promptOrder[:firstIdx] {
		if !seen[id] {
			seen[id] = true
			merged = append(merged, id)
		}
	}
	for _, id := range window {
		if !seen[id] {
			seen[id] = true
			merged = append(merged, id)
		}
	}
	for _, id := range a.promptOrder[firstIdx:] {
		if !inWindow[id] && !seen[id] {
			seen[id] = true
			merged = append(merged, id)
		}
	}
	a.promptOrder = merged
	a.inPromptOrder = seen
	a.recomputeTurnNums()
}

func (a *App) assignTurnNum(id string) int {
	a.ensureTurnTracking()
	if id == "" {
		return 0
	}
	a.recordPromptOrder(id)
	if !a.isTurn[id] {
		a.isTurn[id] = true
		a.recomputeTurnNums()
	}
	return a.turnNum[id]
}

func (a *App) recordPromptRecord(id, nonce, steerTarget, text string) {
	a.ensureTurnTracking()
	if id == "" {
		return
	}
	a.recordPromptOrder(id)
	if text != "" {
		a.turnPrompt[id] = text
	}
	if nonce != "" {
		a.turnNonce[id] = nonce
		a.turnByNonce[nonce] = id
	}
	if steerTarget != "" {
		a.steerOf[id] = steerTarget
	} else {
		a.assignTurnNum(id)
	}
}

func (a *App) targetTurnNum(steerTarget string) int {
	if steerTarget == "" || a.turnByNonce == nil || a.turnNum == nil {
		return 0
	}
	if id := a.turnByNonce[steerTarget]; id != "" {
		return a.turnNum[id]
	}
	return 0
}

// runningTurn returns the oldest waiting turn currently in StateRunning, if any.
func (a *App) runningTurn() (id, nonce string, num int) {
	if len(a.waiting) == 0 || a.state == nil {
		return "", "", 0
	}
	for _, candidate := range a.turnOrder {
		if a.waiting[candidate] && a.state[candidate] == wire.StateRunning {
			if n := a.turnNonce[candidate]; n != "" {
				return candidate, n, a.turnNum[candidate]
			}
		}
	}
	var bestID string
	var bestAt time.Time
	for candidate := range a.waiting {
		if a.state[candidate] != wire.StateRunning {
			continue
		}
		if a.turnNonce == nil || a.turnNonce[candidate] == "" {
			continue
		}
		at := a.sentAt[candidate]
		if bestID == "" || (!at.IsZero() && (bestAt.IsZero() || at.Before(bestAt))) || (at.Equal(bestAt) && candidate < bestID) {
			bestID, bestAt = candidate, at
		}
	}
	if bestID == "" {
		return "", "", 0
	}
	return bestID, a.turnNonce[bestID], a.turnNum[bestID]
}

func (a *App) refreshWaitingForInput() {
	if a.Honcho == nil || a.session == "" || len(a.waiting) == 0 {
		return
	}
	_, _, err := a.poll("")
	a.linked(err)
}

func (a *App) formatPromptBanner(label string) string {
	fill := max(31-textWidth(label), 2)
	return a.Out.dim("── ") + a.Out.accent(label) + a.Out.dim(" "+strings.Repeat("─", fill))
}

func (a *App) updateSteerHeader(msgID, steerTarget, outcome string) {
	if a.live == nil || a.steerHeaderTag == nil {
		return
	}
	tag := a.steerHeaderTag[msgID]
	if tag == "" {
		return
	}
	target := "running turn"
	if n := a.targetTurnNum(steerTarget); n > 0 {
		target = fmt.Sprintf("turn %d", n)
	}
	var status string
	switch outcome {
	case wire.StateSteered:
		status = "steered " + target
	case wire.DeliveryQueued:
		status = "queued after " + target
	case wire.StateRefused:
		status = "refused steer for " + target
	case wire.StateFailed:
		status = "failed steer for " + target
	default:
		return
	}
	remote := a.remoteSteer != nil && a.remoteSteer[msgID]
	if a.clawdEnabled() {
		if remote {
			a.live.replaceTaggedLine(tag, a.Out.dim("  ⎿  another client · "+status))
		} else {
			a.live.replaceTaggedLine(tag, a.Out.dim("  ⎿  "+status))
		}
		return
	}
	label := "you · " + status
	if remote {
		label = "you (another geminus · " + status + ")"
	}
	a.live.replaceTaggedLine(tag, a.formatPromptBanner(label))
}

func (a *App) restoreRunningTurnPrompt(steerTarget string) {
	if a.live == nil || steerTarget == "" || a.turnByNonce == nil || a.turnPrompt == nil {
		return
	}
	targetID := a.turnByNonce[steerTarget]
	if targetID != "" && a.waiting[targetID] {
		if p := a.turnPrompt[targetID]; p != "" {
			a.live.setPrompt(p)
		}
	}
}

func (a *App) announceSteerDelivered(steerTarget string) {
	target := "running turn"
	if n := a.targetTurnNum(steerTarget); n > 0 {
		target = fmt.Sprintf("turn %d", n)
	}
	if a.clawdEnabled() {
		a.Out.line(a.Out.dim("  ⎿  steered into " + target))
		return
	}
	a.Out.line(a.Out.dim("↳ steered into " + target))
}

func (a *App) announceSteerFallback(steerTarget, detail string) {
	prefix := "queued as next turn"
	if n := a.targetTurnNum(steerTarget); n > 0 {
		prefix = fmt.Sprintf("queued after turn %d", n)
	}
	reason := oneLine(detail)
	for _, tail := range []string{"; queued as next turn", "; running as next turn"} {
		if strings.HasSuffix(strings.ToLower(reason), tail) {
			reason = strings.TrimSpace(reason[:len(reason)-len(tail)])
		}
	}
	leadWidth := 2 // "! "
	if a.clawdEnabled() {
		leadWidth = 5 // "  ⎿  "
	}
	if a.live != nil && reason != "" {
		room := a.live.viewportWidth() - leadWidth - textWidth(prefix) - 3 // " ()"
		if room < 10 {
			reason = ""
		} else if textWidth(reason) > room {
			reason = clipWidth(reason, room)
		}
	}
	msg := prefix
	if reason != "" {
		msg = fmt.Sprintf("%s (%s)", prefix, reason)
	}
	if a.clawdEnabled() {
		a.Out.line(a.Out.warn("  ⎿  " + msg))
		return
	}
	a.Out.line(a.Out.warn("! " + msg))
}

// say sends one prompt, word for word, and shows the answer as it arrives.
func (a *App) say(text string) error {
	hdrTag := a.pendingHeaderTag
	if a.cur == nil || a.harness == nil {
		return errors.New("nothing was sent: pick a persona first (/persona)")
	}
	if a.tuning.Mode != "" && (!wire.ValidSetting("mode", a.tuning.Mode) || !a.harness.Takes("mode")) {
		return errors.New("nothing was sent: host harness does not advertise this permission mode; /mode default resets it")
	}
	if !a.skipPreSendPoll && a.session != "" && len(a.waiting) > 0 {
		a.refreshWaitingForInput()
		if a.session == "" {
			return nil
		}
	}
	ctx, cancel := a.call()
	defer cancel()
	if a.session == "" {
		suffix, err := randomHex(3)
		if err != nil {
			return err
		}
		id := fmt.Sprintf("geminus-%s-%s-%s", a.cur.Name, a.Now().Format("20060102"), suffix)
		a.title = clip(oneLine(text), 60)
		if err := a.Honcho.CreateSession(ctx, id, wire.SessionMetadata(a.meta(id, a.title, false)), a.Profile.Human, a.cur.Name); err != nil {
			return fmt.Errorf("nothing was sent: the conversation could not be created: %w", err)
		}
		a.session = id
	}
	// Ensure live GE2E stream subscription is open before posting so early tokens
	// arrive immediately without waiting for the first Honcho poll.
	a.ensureStream()
	// Publish presence before posting the prompt so a resident bridge sees us
	// attached immediately if the turn asks a permission question.
	a.publishPresence(a.presenceSession != a.session)
	_, runningNonce, runningNum := a.runningTurn()
	nonce, err := randomHex(16)
	if err != nil {
		return err
	}
	ts := a.Now().Unix()
	label := wire.PromptLabel(a.session, a.cur.Name, a.harness.ID, a.Profile.Human, nonce, a.cwd, a.tuning)
	if runningNonce != "" {
		label = wire.SteerLabel(a.session, a.cur.Name, a.harness.ID, a.Profile.Human, nonce, runningNonce, a.cwd, a.tuning)
	}
	sig, sigAlg := a.humanAuth().Sign(text, label, ts)
	prompt := wire.Message{V: 1, Role: wire.RolePrompt, TS: ts, Nonce: nonce, Steer: runningNonce, State: wire.StateQueued,
		Model: a.tuning.Model, Effort: a.tuning.Effort, Mode: a.tuning.Mode, Sig: sig, SigAlg: sigAlg}
	stored, err := a.Honcho.Post(ctx, a.session, a.Profile.Human, text, map[string]any{wire.Kind: prompt})
	if err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	a.pendingHeaderTag = ""
	if a.shown == nil {
		a.shown = map[string]bool{}
	}
	if a.waiting == nil {
		a.waiting = map[string]bool{}
	}
	if a.state == nil {
		a.state = map[string]string{}
	}
	a.shown[stored.ID], a.waiting[stored.ID] = true, true
	a.recordPromptRecord(stored.ID, nonce, runningNonce, text)
	if runningNonce != "" && hdrTag != "" {
		a.steerHeaderTag[stored.ID] = hdrTag
	}
	// The mark is what the bridge looks for. Without it the prompt is
	// stored but nobody picks it up, so say exactly that.
	if err := a.Honcho.SetSessionMetadata(ctx, a.session, wire.SessionMetadata(a.meta(a.session, a.title, true))); err != nil {
		return fmt.Errorf("the prompt is stored but could not be marked for %s to pick up (%w); send it again", a.cur.Name, err)
	}
	a.state[stored.ID] = wire.StateQueued
	note := "recorded in Honcho for " + a.cur.Name
	if runningNonce != "" {
		if runningNum > 0 {
			note = fmt.Sprintf("steering turn %d on %s", runningNum, a.cur.Name)
		} else {
			note = "steering running turn on " + a.cur.Name
		}
	}
	rang := a.cur.endpoint != "" && wire.Ring(a.ctx, a.Honcho.HTTP(), a.cur.endpoint) == nil
	if rang {
		note += " · doorbell rung"
	}
	if a.live != nil {
		// The line above the box says how far the prompt got, and the box
		// takes the next one meanwhile: the answer shows when it arrives.
		if a.sentAt == nil {
			a.sentAt = map[string]time.Time{}
		}
		a.sentAt[stored.ID], a.rang = a.Now(), rang
		a.notifyWorking(stored.ID, "", "")
		return nil
	}
	a.Out.line(a.Out.dim(note))
	return a.watch(stored.ID)
}

// watch shows the answer to one prompt until it ends or the person stops
// watching. Stopping does not stop the agent.
func (a *App) watch(turn string) error {
	a.ensureStream()
	defer a.stopStream()
	started := a.Now()
	hinted := false
	ticker := time.NewTicker(a.Watch)
	defer ticker.Stop()
	shouldPoll := true
	for {
		if shouldPoll {
			done, _, err := a.poll(turn)
			if err != nil {
				return fmt.Errorf("the prompt was sent, but its answer cannot be read right now: %w", err)
			}
			if done {
				return nil
			}
			if !hinted && a.state[turn] == wire.StateQueued && a.Now().Sub(started) > a.SlowAfter {
				hinted = true
				a.Out.line(a.Out.dim(fmt.Sprintf("%s has not picked it up yet (bridge seen %s). It stays in Honcho and runs when the bridge reads it.",
					a.cur.Name, a.ago(a.cur.Seen))))
			}
			shouldPoll = false
		}
		var lines <-chan string
		if a.pendingAsk != nil {
			lines = a.lines
		}
		select {
		case ev := <-a.streamEvents():
			if a.handleStreamEvent(ev) {
				shouldPoll = true
			}
		case line, ok := <-lines:
			if !ok {
				return nil
			}
			a.entered(line)
			if strings.TrimSpace(line) == "/ask" {
				_ = a.handle("/ask")
			} else if choice, matched := parseAskAnswerFor(line, askChoices(a.pendingAsk)); matched {
				if err := a.sendAnswer(choice); err != nil {
					a.Out.line(a.Out.fail("✗ " + err.Error()))
				}
			} else if strings.TrimSpace(line) != "" {
				a.Out.line(a.Out.warn("! permission question pending: type an offered choice, its number, or /ask"))
			}
			shouldPoll = true
		case <-ticker.C:
			a.publishPresence(false)
			shouldPoll = true
		case <-a.interrupt:
			a.Out.line(a.Out.dim("(not watching any more; the agent keeps working and the answer appears when it arrives)"))
			return nil
		case <-a.ctx.Done():
			return a.ctx.Err()
		}
	}
}

// arrivals shows what arrived for the open conversation while idle. It
// reports whether anything was printed.
func (a *App) arrivals() bool {
	_, printed, _ := a.poll("")
	return printed
}

func (a *App) hasMissingWaitingSteer(messages []honcho.Message) bool {
	if len(a.waiting) == 0 || len(a.steerOf) == 0 {
		return false
	}
	present := make(map[string]bool, len(messages))
	for _, m := range messages {
		present[m.ID] = true
	}
	for id := range a.waiting {
		if a.steerOf[id] != "" && !present[id] {
			return true
		}
	}
	return false
}

func (a *App) pageBackForWaitingSteers(ctx context.Context, newest []honcho.Message) ([]honcho.Message, error) {
	present := make(map[string]bool, len(newest))
	for _, m := range newest {
		present[m.ID] = true
	}
	missing := map[string]bool{}
	for id := range a.waiting {
		if a.steerOf[id] != "" && !present[id] {
			missing[id] = true
		}
	}
	if len(missing) == 0 {
		return newest, nil
	}
	var olderPages [][]honcho.Message
	const maxBackPages = 40
	for p := 2; p <= maxBackPages && len(missing) > 0; p++ {
		chunk, totalPages, err := a.Honcho.LatestPage(ctx, a.session, p, latestCount)
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 {
			break
		}
		olderPages = append(olderPages, chunk)
		for _, m := range chunk {
			delete(missing, m.ID)
		}
		if len(chunk) < latestCount || (totalPages > 0 && p >= totalPages) {
			break
		}
	}
	if len(olderPages) == 0 {
		return newest, nil
	}
	combined := make([]honcho.Message, 0, (len(olderPages)+1)*latestCount)
	seen := make(map[string]bool, (len(olderPages)+1)*latestCount)
	for i := len(olderPages) - 1; i >= 0; i-- {
		for _, m := range olderPages[i] {
			if !seen[m.ID] {
				seen[m.ID] = true
				combined = append(combined, m)
			}
		}
	}
	for _, m := range newest {
		if !seen[m.ID] {
			seen[m.ID] = true
			combined = append(combined, m)
		}
	}
	return combined, nil
}

// poll reads the newest messages of the open conversation and prints what is
// new. done reports that the answer to turn has ended.
func (a *App) poll(turn string) (done, printed bool, err error) {
	a.expirePendingAsk()
	ctx, cancel := a.call()
	defer cancel()
	messages, err := a.Honcho.Latest(ctx, a.session, latestCount)
	if err != nil {
		return false, false, err
	}
	if len(messages) >= latestCount && a.hasMissingWaitingSteer(messages) {
		if expanded, pageErr := a.pageBackForWaitingSteers(ctx, messages); pageErr == nil {
			messages = expanded
		}
	}
	a.syncPromptOrderFromWindow(messages)
	// noDir holds the prompts the bridge did not run for want of the
	// directory; lost says the answer to one of them has just been shown.
	noDir, lost := map[string]bool{}, false
	// terminalPrompts records prompts whose metadata already reached a terminal
	// state (failed/done), so waiting is cleared even if no final output message
	// was written or retained in the latest window.
	failedDetail := map[string]string{}
	donePrompts := map[string]bool{}
	finishedTurns := map[string]bool{}
	for _, m := range messages {
		meta, ok := parseMeta(m)
		if !ok {
			continue
		}
		switch meta.Role {
		case wire.RolePrompt:
			if meta.State == wire.StateDone || meta.State == wire.StateFailed || meta.State == wire.StateRefused || meta.State == wire.StateSteered {
				finishedTurns[m.ID] = true
			}
		case wire.RoleAnswer:
			if a.offeredAnswer(m, meta, messages) {
				a.markAskAnswered(meta.Request)
			}
		case wire.RoleOutput:
			if meta.Final && a.genuine(m, meta) {
				finishedTurns[meta.Turn] = true
			}
		}
	}
	for _, m := range messages {
		meta, ok := parseMeta(m)
		if !ok {
			continue
		}
		switch meta.Role {
		case wire.RolePrompt:
			if meta.State == wire.StateFailed && meta.Detail == wire.DetailNoDirectory {
				noDir[m.ID] = true
			}
			if !a.shown[m.ID] {
				a.shown[m.ID] = true
				printed = true
				if !a.own(m, meta) {
					// Written under the owner's name without the owner's signature.
					a.Out.line(a.Out.warn("! ignored a message in this conversation that claims to be yours but is not signed"))
					continue
				}
				// Typed in geminus on another computer.
				a.waiting[m.ID] = true
				a.recordPromptRecord(m.ID, meta.Nonce, meta.Steer, m.Content)
				if a.live != nil {
					a.live.setPrompt(m.Content)
					a.Out.line("")
					if a.clawdEnabled() {
						a.Out.line(a.Out.bold("❯") + " " + sanitize(m.Content))
						if meta.Steer != "" {
							target := "running turn"
							if n := a.targetTurnNum(meta.Steer); n > 0 {
								target = fmt.Sprintf("turn %d", n)
							}
							hdr := a.Out.dim("  ⎿  another client · steering " + target)
							a.Out.line(hdr)
							tag := "remote-steer-hdr-" + m.ID
							a.live.tagLine(tag, hdr)
							a.steerHeaderTag[m.ID] = tag
							a.remoteSteer[m.ID] = true
						}
					} else {
						whoLabel := "you (another geminus)"
						if meta.Steer != "" {
							target := "running turn"
							if n := a.targetTurnNum(meta.Steer); n > 0 {
								target = fmt.Sprintf("turn %d", n)
							}
							whoLabel = "you (another geminus · steering " + target + ")"
						}
						hdr := a.formatPromptBanner(whoLabel)
						a.Out.line(hdr)
						if meta.Steer != "" {
							tag := "remote-steer-hdr-" + m.ID
							a.live.tagLine(tag, hdr)
							a.steerHeaderTag[m.ID] = tag
							a.remoteSteer[m.ID] = true
						}
						a.Out.line(a.Out.accent("❯ ") + a.Out.bold(sanitize(m.Content)))
					}
					a.notifyWorking(m.ID, "", "")
				} else {
					if meta.Steer != "" {
						target := "running turn"
						if n := a.targetTurnNum(meta.Steer); n > 0 {
							target = fmt.Sprintf("turn %d", n)
						}
						a.Out.line(a.Out.dim("you, from another geminus (steering "+target+"): ") + sanitize(m.Content))
					} else {
						a.Out.line(a.Out.dim("you, from another geminus: ") + sanitize(m.Content))
					}
				}
			} else if (a.turnNonce == nil || a.turnNonce[m.ID] == "") && meta.Nonce != "" && a.own(m, meta) {
				a.recordPromptRecord(m.ID, meta.Nonce, meta.Steer, m.Content)
			}
			if a.waiting[m.ID] && meta.Steer != "" && meta.State != wire.StateRefused && meta.State != wire.StateSteered &&
				(meta.Delivery == wire.DeliveryQueued || meta.State == wire.StateRunning || meta.State == wire.StateDone) {
				a.ensureTurnTracking()
				if !a.announcedFallback[m.ID] {
					a.announcedFallback[m.ID] = true
					a.delivery[m.ID] = wire.DeliveryQueued
					a.assignTurnNum(m.ID)
					a.updateSteerHeader(m.ID, meta.Steer, wire.DeliveryQueued)
					a.restoreRunningTurnPrompt(meta.Steer)
					a.announceSteerFallback(meta.Steer, meta.Detail)
					printed = true
				}
			}
			if !a.waiting[m.ID] || a.state[m.ID] == meta.State {
				continue
			}
			a.state[m.ID] = meta.State
			switch meta.State {
			case wire.StateRunning:
				if a.live == nil { // with the box, the line above it says so
					a.Out.line(a.Out.dim(fmt.Sprintf("%s · %s is working…", a.cur.Name, a.harness.Name)))
					printed = true
				} else {
					a.notifyWorking(m.ID, "", "")
				}
			case wire.StateSteered:
				a.ensureTurnTracking()
				a.delivery[m.ID] = wire.DeliverySteered
				a.updateSteerHeader(m.ID, meta.Steer, wire.StateSteered)
				a.restoreRunningTurnPrompt(meta.Steer)
				a.announceSteerDelivered(meta.Steer)
				delete(a.waiting, m.ID)
				printed = true
				done = done || m.ID == turn
			case wire.StateRefused:
				if meta.Steer != "" {
					a.ensureTurnTracking()
					a.updateSteerHeader(m.ID, meta.Steer, wire.StateRefused)
					a.restoreRunningTurnPrompt(meta.Steer)
					a.Out.line(a.Out.fail(fmt.Sprintf("✗ %s refused the steer: %s", a.cur.Name, oneLine(meta.Detail))))
					if hint := wire.SteerRefusalHint(a.cur.Name, a.cur.Card, meta.Detail, len(a.humanAuth().Priv) > 0); hint != "" {
						a.Out.line(a.Out.warn("! " + hint))
					}
				} else {
					a.Out.line(a.Out.fail(fmt.Sprintf("✗ %s refused the prompt: %s", a.cur.Name, oneLine(meta.Detail))))
					if hint := wire.RefusalHint(a.cur.Name, a.cur.Card, meta.Detail, len(a.humanAuth().Priv) > 0); hint != "" {
						a.Out.line(a.Out.warn("! " + hint))
					}
				}
				delete(a.waiting, m.ID)
				a.notifyError(m.ID, "refused: "+oneLine(meta.Detail))
				printed = true
				done = done || m.ID == turn
			case wire.StateFailed:
				if meta.Steer != "" && a.delivery[m.ID] != wire.DeliveryQueued {
					a.ensureTurnTracking()
					a.updateSteerHeader(m.ID, meta.Steer, wire.StateFailed)
					a.restoreRunningTurnPrompt(meta.Steer)
				}
				failedDetail[m.ID] = meta.Detail
			case wire.StateDone:
				donePrompts[m.ID] = true
			}
		case wire.RoleOutput:
			if a.shown[m.ID] {
				continue
			}
			a.shown[m.ID] = true
			if !a.genuine(m, meta) {
				a.Out.line(a.Out.warn(fmt.Sprintf("! ignored a message in this conversation that is not signed by %s's computer", a.cur.Name)))
				printed = true
				continue
			}
			printed = true
			a.recordTurnOutput(meta.Turn, m.Content)
			if !a.reconcileHonchoOutput(m.Content, meta) {
				a.show(m.Content, meta)
			}
			if meta.OK && meta.Final {
				a.ranIn = a.session
			}
			if meta.Final {
				delete(a.waiting, meta.Turn)
				if a.pendingAsk != nil && a.pendingAsk.Turn == meta.Turn {
					a.clearPendingAsk()
				}
				if meta.OK {
					a.notifyDone(meta.Turn, "")
				} else {
					a.notifyError(meta.Turn, m.Content)
				}
				done = done || meta.Turn == turn
				lost = lost || !meta.OK && noDir[meta.Turn]
			}
		case wire.RoleState:
			if a.shown[m.ID] {
				continue
			}
			a.shown[m.ID] = true
			if a.genuineState(m, meta) {
				a.showBridgeState(m.Content, meta)
				if (meta.Phase == "answered" || meta.Phase == "timeout") && a.pendingAsk != nil && a.pendingAsk.Turn == meta.Turn {
					a.clearPendingAsk()
				}
				switch meta.Phase {
				case "waiting":
					if a.pendingAsk == nil {
						a.notifyWaiting(meta.Turn, m.Content)
					}
				case "timeout":
					a.notifyError(meta.Turn, m.Content)
				case "answered":
					if len(a.waiting) > 0 {
						a.notifyWorking(meta.Turn, "", "")
					}
				}
				printed = true
			}
		case wire.RoleAsk:
			if a.shown[m.ID] {
				continue
			}
			a.shown[m.ID] = true
			if a.genuineAsk(m, meta) {
				a.showBridgeAsk(m.Content, meta)
				if !a.answeredAsk[meta.Request] && !finishedTurns[meta.Turn] &&
					(meta.Deadline == 0 || a.Now().Unix() < meta.Deadline) {
					ask := &pendingAsk{
						Turn:          meta.Turn,
						Request:       meta.Request,
						AskKind:       meta.AskKind,
						Tool:          meta.Tool,
						Question:      m.Content,
						Detail:        meta.Detail,
						Choices:       meta.Choices,
						Questions:     meta.Questions,
						AllowFreeText: meta.AllowFreeText,
						Deadline:      meta.Deadline,
					}
					a.setPendingAsk(ask)
					a.notifyBlocked(ask)
				}
				printed = true
			}
		case wire.RoleAnswer:
			if a.shown[m.ID] {
				continue
			}
			a.shown[m.ID] = true
			if a.offeredAnswer(m, meta, messages) {
				a.markAskAnswered(meta.Request)
			}
		}
	}
	for id, detail := range failedDetail {
		if !a.waiting[id] {
			continue
		}
		msg := oneLine(detail)
		if msg == "" {
			msg = "the prompt failed"
		}
		a.Out.line(a.Out.fail(fmt.Sprintf("✗ %s: %s", a.cur.Name, msg)))
		delete(a.waiting, id)
		a.notifyError(id, msg)
		printed = true
		done = done || id == turn
		lost = lost || noDir[id]
	}
	for id := range donePrompts {
		if !a.waiting[id] {
			continue
		}
		delete(a.waiting, id)
		a.notifyDone(id, "")
		done = done || id == turn
	}
	if lost && a.ranIn != a.session {
		a.letGo()
	}
	return done, printed, nil
}

// letGo leaves a conversation in which nothing ran because its directory is
// not on the persona's computer. Staying would send every later prompt to
// the same missing place, with no way to name another. As after a failed cd,
// the directory is the one from before: the bridge's own, which exists.
func (a *App) letGo() {
	name := oneLine(a.cur.Name)
	a.session, a.title = "", ""
	a.shown, a.waiting, a.state = map[string]bool{}, map[string]bool{}, map[string]string{}
	a.shownTurn, a.turnPrompt = map[string]bool{}, map[string]string{}
	a.resetTurnTracking()
	a.resetAskState()
	a.resetStreamTurns()
	a.notifyResetTurnState()
	a.notifyBoundary()
	a.lastCwd, a.wasElsewhere = a.cwd, true
	a.cwd = ""
	a.Out.line(a.Out.warn("! nothing ran on " + name + ", and no conversation was started. Back in " + a.where() +
		": !cd DIR to move, then send the prompt again"))
}

// genuine reports whether an output message was written by the persona's
// bridge: Honcho itself does not prove who wrote a message.
func (a *App) genuine(m honcho.Message, meta wire.Message) bool {
	label := wire.OutputLabel(a.session, meta.Turn, meta.Seq, meta.Final, meta.OK, meta.Native)
	return m.PeerID == a.cur.Name && wire.Verify(a.Profile.Secret, m.Content, label, meta.TS, meta.Sig)
}

// own reports whether a prompt message was signed by the owner for this
// conversation, harness and directory, with the settings and optional steer
// target it carries.
func (a *App) own(m honcho.Message, meta wire.Message) bool {
	tuning := wire.Tuning{Model: meta.Model, Effort: meta.Effort, Mode: meta.Mode}
	label := wire.PromptLabel(a.session, a.cur.Name, a.harness.ID, a.Profile.Human, meta.Nonce, a.cwd, tuning)
	if meta.Steer != "" {
		if !wire.ValidSteerTarget(meta.Steer) {
			return false
		}
		label = wire.SteerLabel(a.session, a.cur.Name, a.harness.ID, a.Profile.Human, meta.Nonce, meta.Steer, a.cwd, tuning)
	}
	return m.PeerID == a.Profile.Human && a.humanAuth().Verify(m.Content, label, meta.TS, meta.Sig, meta.SigAlg)
}

// showBridgeState displays a bridge-emitted state message (e.g. waiting on a
// permission prompt or timing out) so a diverged or interactive bridge never
// appears as a silent hang.
func (a *App) showBridgeState(content string, meta wire.Message) {
	text := oneLine(content)
	if text == "" {
		text = oneLine(meta.Detail)
	}
	if text == "" {
		text = oneLine(meta.Phase)
	}
	if text == "" {
		return
	}
	if a.clawdEnabled() {
		if meta.Phase == "waiting" || meta.Phase == "timeout" {
			a.Out.line(a.Out.warn("  ⎿  " + text))
			return
		}
		a.Out.line(a.Out.dim("  ⎿  " + text))
		return
	}
	who := "bridge"
	if a.cur != nil {
		who = oneLine(a.cur.Name)
	}
	if meta.Phase == "waiting" || meta.Phase == "timeout" {
		a.Out.line(a.Out.warn(fmt.Sprintf("! %s: %s", who, text)))
		return
	}
	a.Out.line(a.Out.dim(fmt.Sprintf("· %s: %s", who, text)))
}

// showBridgeAsk surfaces a bridge-emitted interactive question in full
// (preserving newlines and complete tool inputs) so the owner has complete
// context before answering.
func (a *App) showBridgeAsk(content string, meta wire.Message) {
	text := strings.TrimSpace(sanitize(content))
	detail := strings.TrimSpace(sanitize(meta.Detail))
	if text == "" {
		text = detail
		detail = ""
	}
	tool := oneLine(meta.Tool)
	if a.clawdEnabled() {
		head := "Permission required"
		if tool != "" {
			head = tool
		}
		a.Out.line("")
		a.Out.line(a.Out.bold("● " + head))
		if text == "" {
			a.Out.line(a.Out.dim("  ⎿  Waiting for confirmation"))
		} else {
			for i, ln := range strings.Split(text, "\n") {
				prefix := "     "
				if i == 0 {
					prefix = "  ⎿  "
				}
				a.Out.line(a.Out.dim(prefix) + ln)
			}
		}
		if detail != "" && detail != text && !strings.Contains(text, detail) {
			for _, ln := range strings.Split(detail, "\n") {
				a.Out.line(a.Out.dim("     " + ln))
			}
		}
		if a.live == nil {
			choices := meta.Choices
			if len(choices) == 0 {
				choices = []string{"allow", "deny"}
			}
			a.Out.line(a.Out.dim("  choices: " + strings.Join(choices, " / ") + " (or 1-" + strconv.Itoa(len(choices)) + ")"))
		}
		return
	}
	who := "bridge"
	if a.cur != nil {
		who = oneLine(a.cur.Name)
	}
	head := fmt.Sprintf("! %s asks", who)
	if tool != "" {
		head += fmt.Sprintf(" [%s]", tool)
	}
	if text == "" {
		a.Out.line(a.Out.warn(head + ": waiting for an interactive answer"))
	} else {
		lines := strings.Split(text, "\n")
		a.Out.line(a.Out.warn(head + ": " + lines[0]))
		for _, ln := range lines[1:] {
			a.Out.line(a.Out.warn("  " + ln))
		}
	}
	if detail != "" && detail != text && !strings.Contains(text, detail) {
		for _, ln := range strings.Split(detail, "\n") {
			a.Out.line(a.Out.dim("  " + ln))
		}
	}
	if a.live == nil {
		choices := meta.Choices
		if len(choices) == 0 {
			choices = []string{"allow", "deny"}
		}
		a.Out.line(a.Out.dim("  choices: " + strings.Join(choices, " / ") + " (or 1-" + strconv.Itoa(len(choices)) + ")"))
	}
}

// show prints one piece of an agent's output.
func (a *App) show(content string, meta wire.Message) {
	if a.live != nil {
		if p := a.turnPrompt[meta.Turn]; p != "" {
			a.live.setPrompt(p)
		}
		if a.shownTurn == nil {
			a.shownTurn = map[string]bool{}
		}
		if !a.clawdEnabled() && !a.shownTurn[meta.Turn] {
			a.shownTurn[meta.Turn] = true
			speaker := "agent"
			if a.cur != nil {
				speaker = oneLine(a.cur.Name)
				if a.harness != nil {
					speaker += " · " + a.harnessDisplay(*a.harness)
				}
			}
			a.Out.line("")
			a.Out.line(a.Out.dim("── ") + a.Out.bold(speaker) + a.Out.dim(" ────────────────────────"))
		}
	}
	text := a.takeMarkdown(meta.Turn, sanitize(content), meta.Final, !meta.OK)
	if !meta.OK {
		a.Out.line(a.Out.fail("✗ " + strings.TrimRight(text, "\n")))
		return
	}
	if a.clawdEnabled() {
		if a.shownTurn == nil {
			a.shownTurn = map[string]bool{}
		}
		a.writeClawdReply(meta.Turn, text, meta.Final)
		return
	}
	a.Out.write(text)
	if meta.Final && a.live != nil {
		a.Out.endLine() // the box keeps its own distance
	} else if meta.Final {
		a.Out.line("")
	}
}

// conversations lists the person's conversations with the current persona,
// most recently used first, and how many sessions in Honcho claim to be such
// a conversation without the group's signature.
//
// An unsigned description is not a conversation: anyone holding the Honcho
// token can create a session that names a harness and a directory, and
// reopening it would send the owner's next prompt there.
func (a *App) conversations() (signed []honcho.Session, unsigned int, err error) {
	ctx, cancel := a.call()
	defer cancel()
	sessions, err := a.Honcho.Sessions(ctx, map[string]any{"kind": wire.Kind,
		wire.Kind: map[string]any{"persona": a.cur.Name, "human": a.Profile.Human}})
	if err != nil {
		return nil, 0, err
	}
	updated := map[string]int64{}
	for _, s := range sessions {
		info, ok := sessionInfo(s)
		if !ok || info.Persona != a.cur.Name || info.Human != a.Profile.Human || !wire.VerifySessionWith(a.humanAuth(), s.ID, info) {
			unsigned++
			continue
		}
		updated[s.ID] = info.Updated
		signed = append(signed, s)
	}
	// Honcho lists by creation; the latest conversation is the one last
	// written to.
	sort.SliceStable(signed, func(i, j int) bool { return updated[signed[i].ID] > updated[signed[j].ID] })
	return signed, unsigned, nil
}

// unsignedNote says that sessions were left out, when any were.
func (a *App) unsignedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d session(s) in Honcho claim to be your conversations with %s but are not signed; they are ignored", n, a.cur.Name)
}

func (a *App) showSessions() error {
	if a.cur == nil {
		return errors.New("pick a persona first (/persona)")
	}
	sessions, unsigned, err := a.conversations()
	if err != nil {
		return err
	}
	if note := a.unsignedNote(unsigned); note != "" {
		a.Out.line(a.Out.warn("! " + note))
	}
	if len(sessions) == 0 {
		a.Out.line("  no conversations with " + a.cur.Name + " yet")
	}
	for i, s := range sessions {
		info, _ := sessionInfo(s)
		mark := " "
		if s.ID == a.session {
			mark = "●"
		}
		title := oneLine(info.Title)
		if title == "" {
			title = "(untitled)"
		}
		a.Out.line(fmt.Sprintf("%s %2d  %s  %-8s  %s", mark, i+1, oneLine(s.ID), oneLine(info.Harness), title))
	}
	return nil
}

// resume reopens a conversation: the latest, a number from /sessions, an ID,
// or the unique end of one.
func (a *App) resume(want string) error {
	if a.cur == nil {
		return errors.New("pick a persona first (/persona)")
	}
	sessions, unsigned, err := a.conversations()
	if err != nil {
		return err
	}
	if note := a.unsignedNote(unsigned); note != "" {
		a.Out.line(a.Out.warn("! " + note))
	}
	if len(sessions) == 0 {
		return fmt.Errorf("there are no conversations with %s yet", a.cur.Name)
	}
	var picked *honcho.Session
	var matches []int
	for i, s := range sessions {
		if s.ID == want {
			matches = []int{i}
			break
		}
		if want != "" && (strings.HasSuffix(s.ID, want) || strings.HasPrefix(s.ID, want)) {
			matches = append(matches, i)
		}
	}
	// A number means a line of /sessions; it wins over an ID that happens
	// to start or end with the same digits.
	n, numErr := strconv.Atoi(want)
	exact := len(matches) == 1 && sessions[matches[0]].ID == want
	switch {
	case want == "":
		picked = &sessions[0]
	case exact:
		picked = &sessions[matches[0]]
	case numErr == nil && n >= 1 && n <= len(sessions):
		picked = &sessions[n-1]
	case len(matches) == 1:
		picked = &sessions[matches[0]]
	case len(matches) > 1:
		return fmt.Errorf("%q matches %d conversations; type more of the ID", want, len(matches))
	default:
		return fmt.Errorf("no conversation %q with %s (see /sessions)", want, a.cur.Name)
	}
	info, ok := sessionInfo(*picked)
	if !ok {
		return fmt.Errorf("conversation %s has no readable description", picked.ID)
	}
	ctx, cancel := a.call()
	defer cancel()
	messages, err := a.Honcho.Messages(ctx, picked.ID)
	if err != nil {
		return err
	}

	// A conversation belongs to the harness and directory it was started with.
	harness := wire.Harness{ID: info.Harness, Name: info.Harness}
	for _, h := range a.cur.Harnesses {
		if h.ID == info.Harness {
			harness = h
		}
	}
	a.harness, a.session, a.cwd, a.title = &harness, picked.ID, info.CWD, info.Title
	a.tuning = wire.Tuning{Model: info.Model, Effort: info.Effort, Mode: info.Mode}
	a.shown, a.waiting, a.state = map[string]bool{}, map[string]bool{}, map[string]string{}
	a.shownTurn, a.turnPrompt = map[string]bool{}, map[string]string{}
	a.resetTurnTracking()
	a.resetAskState()
	a.resetStreamTurns()
	a.notifyResetTurnState()

	// The description was verified when the conversations were listed. As a
	// second check, the prompts were signed for the same harness and
	// directory: if there are prompts and none verifies, something is wrong
	// and the next prompt must not go there.
	prompts, verified := 0, 0
	for _, m := range messages {
		if meta, ok := parseMeta(m); ok && meta.Role == wire.RolePrompt {
			prompts++
			if a.own(m, meta) {
				verified++
			}
		}
	}
	if prompts > 0 && verified == 0 {
		a.harness, a.session, a.cwd, a.title, a.tuning = nil, "", "", "", wire.Tuning{}
		return fmt.Errorf("conversation %s is not reopened: its harness or directory in Honcho does not match what its prompts were signed for", picked.ID)
	}

	a.Out.line(a.Out.dim("── conversation so far ──"))
	finishedTurns := map[string]bool{}
	for _, m := range messages {
		meta, ok := parseMeta(m)
		if !ok {
			continue
		}
		switch meta.Role {
		case wire.RolePrompt:
			if meta.State == wire.StateDone || meta.State == wire.StateFailed || meta.State == wire.StateRefused || meta.State == wire.StateSteered {
				finishedTurns[m.ID] = true
			}
		case wire.RoleAnswer:
			if a.offeredAnswer(m, meta, messages) {
				a.markAskAnswered(meta.Request)
			}
		case wire.RoleOutput:
			if meta.Final && a.genuine(m, meta) {
				finishedTurns[meta.Turn] = true
			}
		}
	}
	unsigned = 0
	for _, m := range messages {
		meta, ok := parseMeta(m)
		if !ok {
			continue
		}
		a.shown[m.ID] = true
		switch {
		case meta.Role == wire.RolePrompt && a.own(m, meta):
			a.recordPromptRecord(m.ID, meta.Nonce, meta.Steer, m.Content)
			if meta.Delivery != "" {
				a.delivery[m.ID] = meta.Delivery
			}
			steerNote := ""
			pendingSteer := false
			if meta.Steer != "" {
				target := "turn"
				if n := a.targetTurnNum(meta.Steer); n > 0 {
					target = fmt.Sprintf("turn %d", n)
				}
				switch {
				case meta.State == wire.StateSteered || meta.Delivery == wire.DeliverySteered:
					steerNote = "steered " + target
				case meta.Delivery == wire.DeliveryQueued || meta.State == wire.StateRunning || meta.State == wire.StateDone:
					a.announcedFallback[m.ID] = true
					a.assignTurnNum(m.ID)
					steerNote = "queued after " + target
				case meta.State == wire.StateRefused:
					steerNote = "refused steer for " + target
				case meta.State == wire.StateFailed:
					steerNote = "failed steer for " + target
				default:
					steerNote = "steering " + target
					pendingSteer = true
				}
			}
			if a.live != nil {
				a.live.setPrompt(m.Content)
				a.Out.line("")
				if a.clawdEnabled() {
					for i, line := range strings.Split(m.Content, "\n") {
						mark := "  "
						if i == 0 {
							mark = a.Out.bold("❯") + " "
						}
						a.Out.line(mark + sanitize(line))
					}
					if steerNote != "" {
						hdr := a.Out.dim("  ⎿  " + steerNote)
						a.Out.line(hdr)
						if pendingSteer {
							tag := "resumed-steer-hdr-" + m.ID
							a.live.tagLine(tag, hdr)
							a.steerHeaderTag[m.ID] = tag
						}
					}
				} else {
					header := "you"
					if steerNote != "" {
						header = "you · " + steerNote
					}
					hdr := a.formatPromptBanner(header)
					a.Out.line(hdr)
					if pendingSteer {
						tag := "resumed-steer-hdr-" + m.ID
						a.live.tagLine(tag, hdr)
						a.steerHeaderTag[m.ID] = tag
					}
					for i, line := range strings.Split(m.Content, "\n") {
						mark := a.Out.dim("│ ")
						if i == 0 {
							mark = a.Out.accent("❯ ")
						}
						a.Out.line(mark + a.Out.bold(sanitize(line)))
					}
				}
			} else if steerNote != "" {
				a.Out.line(a.Out.dim("you ("+steerNote+"): ") + sanitize(m.Content))
			} else {
				a.Out.line(a.Out.dim("you: ") + sanitize(m.Content))
			}
			a.state[m.ID] = meta.State
			if meta.State == wire.StateQueued || meta.State == wire.StateRunning {
				a.waiting[m.ID] = true
			}
		case meta.Role == wire.RoleOutput && a.genuine(m, meta):
			a.show(m.Content, meta)
			if meta.OK && meta.Final {
				a.ranIn = a.session
			}
			if meta.Final {
				delete(a.waiting, meta.Turn)
			}
		case meta.Role == wire.RoleState && a.genuineState(m, meta):
			a.showBridgeState(m.Content, meta)
			if (meta.Phase == "answered" || meta.Phase == "timeout") && a.pendingAsk != nil && a.pendingAsk.Turn == meta.Turn {
				a.clearPendingAsk()
			}
		case meta.Role == wire.RoleAsk && a.genuineAsk(m, meta):
			a.showBridgeAsk(m.Content, meta)
			if !a.answeredAsk[meta.Request] && !finishedTurns[meta.Turn] &&
				(meta.Deadline == 0 || a.Now().Unix() < meta.Deadline) {
				a.setPendingAsk(&pendingAsk{
					Turn:          meta.Turn,
					Request:       meta.Request,
					AskKind:       meta.AskKind,
					Tool:          meta.Tool,
					Question:      m.Content,
					Detail:        meta.Detail,
					Choices:       meta.Choices,
					Questions:     meta.Questions,
					AllowFreeText: meta.AllowFreeText,
					Deadline:      meta.Deadline,
				})
			}
		case meta.Role == wire.RoleAnswer && a.offeredAnswer(m, meta, messages):
			a.Out.line(a.Out.dim("you answered: " + sanitize(m.Content)))
		default:
			unsigned++
		}
	}
	if unsigned > 0 {
		a.Out.line(a.Out.warn(fmt.Sprintf("! %d message(s) in this conversation are not signed and are not shown", unsigned)))
	}
	a.Out.line(a.Out.dim("── end of history ──"))
	if len(a.waiting) > 0 {
		a.Out.line(a.Out.dim(fmt.Sprintf("%d prompt(s) not answered yet; the answer appears when it arrives", len(a.waiting))))
	}
	a.publishPresence(true)
	return nil
}
