package chat

// The interface on a terminal: the prompt box stays at the bottom with the
// status around it, and answers scroll above it as they arrive. Sending does
// not wait for the answer, so the next prompt can be typed at once.
//
// Without a terminal on both ends (piped input, a test, TERM=dumb) geminus
// stays line by line; see loop.

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/version"
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

const (
	// frameEvery is how often the box is checked for something to redraw.
	frameEvery = 100 * time.Millisecond
	// directoryEvery is how often what the persona's computer reported is
	// read again while the box is open, so "bridge seen" stays true.
	directoryEvery = time.Minute
)

// startLive takes over the terminal. It reports false, changing nothing,
// when geminus is not on a terminal that can do it.
// withSplash says whether the opening screen may be shown over it.
func (a *App) startLive(in io.Reader, withSplash bool) (stop func(), ok bool) {
	inFile, isIn := in.(*os.File)
	a.Out.mu.Lock()
	outFile, isOut := a.Out.w.(*os.File)
	a.Out.mu.Unlock()
	if !isIn || !isOut || !isTerminal(inFile) || !isTerminal(outFile) || os.Getenv("TERM") == "dumb" {
		return nil, false
	}
	cols, rows := termSize(outFile)
	if cols < 30 || rows < 8 {
		return nil, false
	}
	restore, err := rawMode(inFile, outFile)
	if err != nil {
		return nil, false
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.ctx = ctx
	screen, mascot := opening(os.Getenv, a.Out.color, a.Now(), rand.Uint32())
	if !withSplash || a.clawdEnabled() {
		screen = nil
	}
	lv := newLiveWith(outFile, cols, rows, palette{On: a.Out.color}, a.Now, screen, a.clawdEnabled())
	lv.banner = mascot
	lv.size = func() (int, int) { return termSize(outFile) }
	lines := make(chan string, 256)
	a.attach(lv, lines)

	done := make(chan struct{})
	// After /update another program may take over this terminal, and what
	// is typed from then on is for it. So the reader stops after that line
	// until the main loop says the conversation goes on here (resume), or
	// for good when the box is closed. Where the old process has to stay
	// behind (Windows), it would otherwise take keys from the new one.
	resume := make(chan struct{}, 1)
	a.readOn = resume
	lv.park = func(line string) (goOn bool) {
		if !isUpdateLine(line) {
			return true
		}
		select {
		case <-resume:
			return true
		case <-done:
			return false
		}
	}
	go func() {
		ticker := time.NewTicker(frameEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				lv.tick()
			case <-done:
				return
			}
		}
	}()
	if screen != nil {
		go func() {
			ticker := time.NewTicker(splashEvery)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if !lv.splashTick() {
						return
					}
				case <-done:
					return
				}
			}
		}()
	}
	ir := newInputReader(inFile)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(lines)
		var parser keyParser
		buf := make([]byte, 4096)
		for {
			select {
			case <-done:
				return
			default:
			}
			n, err := ir.Read(buf)
			select {
			case <-done:
				return
			default:
			}
			if n > 0 && lv.feed(parser.Feed(buf[:n]), lines) {
				cancel() // do not wait for a request that is under way
				return
			}
			if err != nil {
				return
			}
		}
	}()
	stopped := false
	return func() {
		if stopped {
			return
		}
		stopped = true
		close(done)
		ir.Close()
		select {
		case <-readerDone:
		case <-time.After(250 * time.Millisecond):
		}
		lv.close()
		restore()
		cancel()
	}, true
}

// feed applies keys and passes entered lines on. It reports that no more
// input is to be read: the person asked to leave, or the terminal now
// belongs to another program (park).
func (l *live) feed(keys []key, lines chan<- string) (stop bool) {
	for _, k := range keys {
		line, entered, quit := l.key(k)
		if entered {
			lines <- line
			if l.park != nil && !l.park(line) {
				return true
			}
		}
		if quit {
			return true
		}
	}
	return false
}

// attach makes lv the screen: everything printed goes above its box, and
// lines come from it.
func (a *App) attach(lv *live, lines <-chan string) {
	a.live, a.lines = lv, lines
	lv.onClose = a.notifyResetSequence
	a.Out.mu.Lock()
	a.Out.w = lv
	a.Out.mu.Unlock()
	a.sentAt = map[string]time.Time{}
	a.shownTurn = map[string]bool{}
	a.turnPrompt = map[string]string{}
	a.resetTurnTracking()
	a.notifyResetTurnState()
	who, where := oneLine(a.Profile.Human), "Honcho workspace "+oneLine(a.Profile.Workspace)
	if lv.banner != nil {
		// The mascot stands for the mark; the same facts beside it.
		lv.mu.Lock()
		lv.banner.lines = []string{a.Out.bold("geminus") + a.Out.dim(" "+version.Version), a.Out.dim(who + " · " + where)}
		lv.draw()
		lv.mu.Unlock()
		return
	}
	if a.clawdEnabled() {
		hdr := a.Out.bold(clawdAppName) + a.Out.dim(" "+clawdDisplayVersion)
		a.Out.line(hdr)
		lv.tagLine("init-greeting", hdr)
		return
	}
	hdr := a.Out.accent("◆ geminus") + a.Out.dim(" "+version.Version+" · "+who+" · "+where)
	a.Out.line(hdr)
	lv.tagLine("init-greeting", hdr)
}

func (a *App) syncGreeting() {
	if a.live == nil || a.live.banner != nil {
		return
	}
	if a.clawdEnabled() {
		a.live.replaceTaggedLine("init-greeting", a.Out.bold(clawdAppName)+a.Out.dim(" "+clawdDisplayVersion))
		return
	}
	who, where := oneLine(a.Profile.Human), "Honcho workspace "+oneLine(a.Profile.Workspace)
	a.live.replaceTaggedLine("init-greeting", a.Out.accent("◆ geminus")+a.Out.dim(" "+version.Version+" · "+who+" · "+where))
}

// sync shows the current state around the box.
func (a *App) sync() {
	if a.live == nil {
		return
	}
	v := view{ask: a.asking, link: a.link, cwd: oneLine(a.cwd), session: oneLine(a.session),
		model: oneLine(a.tuning.Model), effort: oneLine(a.tuning.Effort), mode: oneLine(a.tuning.Mode),
		slow: a.SlowAfter, rang: a.rang,
		update:     a.newerRelease(),
		postHuman:  a.defaults.PostHumanEnabled(),
		clawd:      a.clawdEnabled(),
		uiSet:      true,
		showNode:   a.defaults.UI.NodeVisible(),
		showModel:  a.defaults.UI.ModelVisible(),
		showEffort: a.defaults.UI.EffortVisible(),
		showMode:   a.defaults.UI.ModeVisible()}
	if a.cur != nil {
		v.persona, v.local, v.reported, v.seen = oneLine(a.cur.Name), a.cur.Local, a.cur.Reported, a.cur.Seen
		v.home = oneLine(a.cur.Home)
	}
	if a.harness != nil {
		v.harness = a.harnessDisplay(*a.harness)
		v.defaultModel = oneLine(a.harness.DefaultFor("model"))
		v.defaultEffort = oneLine(a.harness.DefaultFor("effort"))
		v.defaultMode = oneLine(a.harness.DefaultFor("mode"))
	}
	runningID, _, runningNum := a.runningTurn()
	v.runningTurn = runningNum
	// The line above the box follows the prompt that has waited longest.
	for id := range a.sentAt {
		if !a.waiting[id] {
			delete(a.sentAt, id)
		}
	}
	for id := range a.waiting {
		at, known := a.sentAt[id]
		if !known {
			at = a.Now() // found waiting when the conversation was reopened
			a.sentAt[id] = at
		}
		if v.waiting == 0 || at.Before(v.since) {
			v.since, v.running = at, a.state[id] == wire.StateRunning
		}
		v.waiting++
		if runningID != "" && id != runningID {
			if a.steerOf[id] != "" && a.delivery[id] == "" {
				v.steering++
			} else {
				v.queuedAfter++
			}
		}
	}
	if runningID != "" {
		v.running = true
		if at, ok := a.sentAt[runningID]; ok {
			v.since = at
		}
	}
	v.toolActivity = a.streamActivity()
	a.live.set(v)
}

// ask puts a question in the box, or ends it with "".
func (a *App) ask(question string) {
	a.asking = question
	a.sync()
}

// loopLive is the main loop on a terminal: lines from the box, and Honcho
// read on a timer for the answers that are awaited.
func (a *App) loopLive() {
	defer a.stopStream()
	a.ensureStream()
	ticker := time.NewTicker(a.Watch)
	defer ticker.Stop()
	refreshed := a.Now()
	a.sync()
	a.maybeAutoUpdate()
	if a.restarting {
		return
	}
	for {
		select {
		case line, ok := <-a.lines:
			if !ok {
				return
			}
			line = strings.TrimSpace(line)
			if line == "/quit" || line == "/exit" {
				return
			}
			if line == "" || line == cancelled {
				continue
			}
			hadPendingAsk := a.pendingAsk != nil
			prevSession := a.session
			if a.session != "" && len(a.waiting) > 0 && !isGeminusCommand(line) && !hadPendingAsk {
				a.refreshWaitingForInput()
				if prevSession != "" && a.session == "" {
					a.servicePendingAsk()
					a.sync()
					continue
				}
			}
			newAskDuringRefresh := !hadPendingAsk && a.pendingAsk != nil
			a.ignoreAskForLine = newAskDuringRefresh
			a.echoPrompt(line)
			a.skipPreSendPoll = true
			err := a.handle(line)
			a.skipPreSendPoll = false
			a.ignoreAskForLine = false
			orphanTag := a.pendingHeaderTag
			a.pendingHeaderTag = ""
			if err != nil {
				if orphanTag != "" && a.live != nil {
					if a.clawdEnabled() {
						a.live.removeTaggedLine(orphanTag)
					} else {
						a.live.replaceTaggedLine(orphanTag, a.formatPromptBanner("you"))
					}
				}
				a.Out.line(a.Out.fail("✗ " + err.Error()))
			}
			if newAskDuringRefresh {
				a.servicePendingAsk()
			}
			if a.restarting || a.switchToPeer != "" {
				return
			}
			a.ensureStream()
			a.goOnReading(line)
			a.maybeAutoUpdate()
			if a.restarting {
				return
			}
		case ev := <-a.streamEvents():
			if a.handleStreamEvent(ev) && a.session != "" {
				_, _, err := a.poll("")
				a.linked(err)
			}
		case v := <-a.newerFound:
			a.newer = v
			a.maybeAutoUpdate()
			if a.restarting {
				return
			}
		case <-ticker.C:
			a.maybeAutoUpdate()
			if a.restarting {
				return
			}
			if a.session != "" {
				a.publishPresence(false)
			}
			if len(a.waiting) > 0 && a.session != "" {
				_, _, err := a.poll("")
				a.linked(err)
			}
			a.servicePendingAsk()
			if a.Now().Sub(refreshed) >= directoryEvery {
				refreshed = a.Now()
				a.linked(a.refresh())
			}
		case <-a.interrupt:
			return
		case <-a.ctx.Done():
			return
		}
		a.sync()
	}
}

// linked records whether Honcho could be read just now, for the status line.
func (a *App) linked(err error) {
	if err == nil {
		a.link = ""
		return
	}
	if a.ctx.Err() == nil {
		a.link = oneLine(err.Error())
	}
}

// isGeminusCommand reports whether line is handled locally by geminus rather
// than sent to the remote agent as a prompt.
func isGeminusCommand(line string) bool {
	if _, _, ok := shellLine(line); ok {
		return true
	}
	if !strings.HasPrefix(line, "/") || strings.HasPrefix(line, "//") {
		return false
	}
	cmd, _, _ := strings.Cut(line, " ")
	switch cmd {
	case "/help", "/status", "/proof", "/persona", "/personas", "/harness", "/runtime", "/new", "/cwd",
		"/sessions", "/resume", "/default", "/config", "/post-human", "/posthuman", "/helix",
		"/clawd", "/notify", "/ui", "/update", "/model", "/effort", "/mode", "/ask", "/quit", "/exit":
		return true
	}
	return false
}

// echoPrompt puts what was entered into the transcript with a clear user
// utterance boundary, and updates the sticky prompt header when it is a prompt.
func (a *App) echoPrompt(text string) {
	activeAsk := a.pendingAsk
	if a.ignoreAskForLine {
		activeAsk = nil
	}
	if activeAsk != nil {
		if _, ok := parseAskAnswerFor(text, activeAsk.Choices); ok {
			return
		}
	}
	isPrompt := !isGeminusCommand(text)
	steerTurn := 0
	if isPrompt && activeAsk == nil {
		_, _, steerTurn = a.runningTurn()
	}
	if a.live != nil && isPrompt {
		prompt := text
		if strings.HasPrefix(prompt, "//") {
			prompt = prompt[1:]
		}
		a.live.setPrompt(prompt)
	}
	a.Out.line("")
	a.pendingHeaderTag = ""
	if a.clawdEnabled() {
		for i, line := range strings.Split(text, "\n") {
			mark := "  "
			if i == 0 {
				mark = a.Out.bold("❯") + " "
			}
			a.Out.line(mark + sanitize(line))
		}
		if isPrompt && steerTurn > 0 {
			hdr := a.Out.dim(fmt.Sprintf("  ⎿  steering turn %d", steerTurn))
			a.Out.line(hdr)
			if a.live != nil {
				a.nextHeaderSeq++
				tag := fmt.Sprintf("steer-hdr-%d", a.nextHeaderSeq)
				a.live.tagLine(tag, hdr)
				a.pendingHeaderTag = tag
			}
		}
		return
	}
	if isPrompt {
		if steerTurn > 0 {
			hdr := a.formatPromptBanner(fmt.Sprintf("you · steering turn %d", steerTurn))
			a.Out.line(hdr)
			if a.live != nil {
				a.nextHeaderSeq++
				tag := fmt.Sprintf("steer-hdr-%d", a.nextHeaderSeq)
				a.live.tagLine(tag, hdr)
				a.pendingHeaderTag = tag
			}
		} else {
			a.Out.line(a.Out.dim("── ") + a.Out.accent("you") + a.Out.dim(" ────────────────────────────"))
		}
	}
	for i, line := range strings.Split(text, "\n") {
		mark := a.Out.dim("│ ")
		if i == 0 {
			mark = a.Out.accent("❯ ")
		}
		a.Out.line(mark + a.Out.bold(sanitize(line)))
	}
}
