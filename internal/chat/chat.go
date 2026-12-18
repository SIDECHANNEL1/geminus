// Package chat is geminus's terminal interface. It is a proxy screen: the
// person picks a persona (who) and a harness (which agent program on that
// persona's computer) and types. geminus writes each prompt into Honcho word
// for word; the bridge on the persona's computer runs it there, and whatever
// that agent prints appears here when it arrives.
//
// geminus keeps nothing of its own. Personas, what each computer offers,
// conversations, and the person's defaults all live in Honcho.
package chat

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/honcho"
	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
	"github.com/SIDECHANNEL1/geminus/internal/tui"
	"github.com/SIDECHANNEL1/geminus/internal/updates"
	"github.com/SIDECHANNEL1/geminus/internal/version"
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

const usage = `geminus talks to agents on your other computers — Post-Quantum Tailscale P2P by default.
Silent fallback to Honcho or legacy Sibyl relays is disabled (fail-closed).

Usage:
  geminus                     pick a trusted P2P peer (or connect to your default/sole peer)
  geminus NAME [HARNESS]      talk to NAME over Tailscale P2P (fail-closed; no silent fallback)
  geminus verify              run out-of-the-box P2P cryptographic & wire-privacy verification
  geminus channel [CMD]       show/switch OTA channel (latest|beta), pin/unpin version, or list versions
  geminus update [FLAGS]      install OTA update (--channel latest|beta, --pin VER, --unpin, --versions, --status)
  geminus persona             list trusted P2P peers (with Tailscale reachability) and exit
  geminus persona NAME        talk to NAME over Tailscale P2P (fail-closed)
  geminus p2p <SUBCMD>        standalone P2P CLI (init|trust|migrate-config|tsnet-login|keygen|owner-keygen|relay|node|dial|verify)
  geminus keygen              generate an Ed25519 human signing key on this computer
  geminus version | help

Options:
  --harness ID                use this agent program instead of the default
  --cwd DIR                   directory on that computer for a new conversation
  --transport NAME            explicitly select a named P2P transport (or legacy-honcho)
  --legacy-honcho             [DEPRECATED] opt into legacy Honcho transport (EOL in v1.0.0)
  --no-ota                    disable on-demand /update in this session (background OTA is off by default)
  --continue, -c              reopen the latest legacy Honcho conversation (requires --legacy-honcho)
  --resume ID                 reopen a legacy Honcho conversation by ID (requires --legacy-honcho)
  --clawd, --no-clawd         enable or disable Clawd mode (Claude Code look)
  --notify MODE               terminal notifications (auto, ghostty, orca, osc9, osc99, bell, all, off)
  --no-notify                 disable terminal notifications
  --p2p                       strict fail-closed P2P Privacy mode (explicit flags; zero Honcho, zero OTA)

Type /help inside a session for interactive commands (/proof, /status, /update, /config).
`

const commandHelp = `geminus commands
  /persona [NAME]        pick who to talk to
  /harness [ID]          pick the agent program on that persona's computer
  /cwd [DIR]             directory on that computer for the conversation the
                         next prompt starts (/cwd default: the bridge's own);
                         a conversation stays in the directory it started in
  !cd [DIR]              move from the directory chosen so far, as a shell
                         there would: !cd projekt, !cd .., !cd ~/src, !cd -
                         (the one before), !cd alone (the bridge's own);
                         !pwd shows it. Until the conversation starts
  /new [DIR]             start a new conversation (optionally in DIR there)
  /sessions              list your conversations with this persona
  /resume [ID|N]         reopen a conversation (default: the latest)
  /model [NAME]          model for this conversation (/model alone opens a
                         selector on a terminal; /model default resets)
  /effort [LEVEL]        effort for this conversation (/effort default)
  /mode [MODE]           permission mode for this conversation only; the host
                         must advertise support and retains its native rules
  /ask                   reopen the pending permission picker; Esc dismisses
                         without answering. In line mode type an offered
                         choice, its number, or y/s/a/n when offered
  /cwd save              pin this directory for the selected persona
  /status                show persona, harness, bridge and conversation
  /update [CMD]          install OTA update, or run: status, channel latest|beta,
                         pin VERSION, unpin, versions, auto on|off
  /config                open interactive settings menu (auto-update, Post-Human, Clawd, UI, defaults)
  /post-human [on|off]   toggle Post-Human (Helix) modal editing in the prompt box
  /clawd [on|off|status] toggle Clawd mode (Claude Code visual interface)
  /notify [MODE|status]  terminal notifications (auto, ghostty, orca, osc9, osc99, bell, all, off)
  /default               show your defaults; /default save keeps the current
                         persona, harness, directory, model, effort and permission mode;
                         /default persona|harness|cwd|model|effort|mode|auto_update VALUE (or none)
  /ui                    show or customize prompt box display
                         (/ui model|effort|node on|off, /ui label ID NAME, /ui reset)
  /quit                  leave geminus
  /anything else         goes to the agent as typed, for the agent program's
                         own slash commands; //help sends /help
  !anything else         goes to the agent as typed
  On a terminal the box takes the next prompt while an answer is still
  arriving. Enter sends; the wheel, the up and down arrows and
  PageUp/PageDown scroll the transcript while keeping focus in the box;
  Alt+Enter (or a backslash before Enter) starts a new line, Tab completes a
  geminus command, Ctrl-P brings back earlier prompts. Text is selected and
  copied with the mouse as anywhere else in the terminal.
  Ctrl-C clears the box and pressed twice quits. Quitting never stops an
  agent: the answer stays in Honcho.`

const (
	// watchEvery is how often Honcho is read while an answer is expected.
	watchEvery = time.Second
	// idleEvery is how often it is read at the prompt.
	idleEvery = 4 * time.Second
	// slowAfter is when geminus says that nothing has picked the prompt up.
	slowAfter = 20 * time.Second
	// presenceEvery is how often geminus refreshes geminus_presence in Honcho
	// while a conversation is open (bridge freshness window is 60s).
	presenceEvery = 20 * time.Second
)

// App is one run of the interface. The zero value is not usable; see Run.
type App struct {
	Out     *Printer
	Profile profile.Profile
	Honcho  *honcho.Client
	// Now and the intervals are replaceable for tests.
	Now           func() time.Time
	Watch         time.Duration
	Idle          time.Duration
	SlowAfter     time.Duration
	UpdateCheck   time.Duration
	PresenceEvery time.Duration

	ctx   context.Context
	lines <-chan string
	// echo repeats each input line on the screen. A terminal already shows
	// what is typed; piped input would otherwise be invisible.
	echo bool
	// interrupt delivers Ctrl-C.
	interrupt <-chan os.Signal

	personas []Persona
	defaults wire.Defaults
	// defaultsSaved is when the defaults in Honcho were signed; 0 if none.
	defaultsSaved int64
	cur           *Persona
	harness       *wire.Harness
	// cwd is the directory for the next new conversation; session is the
	// open conversation, or "" before the first prompt creates one.
	cwd, session string
	// lastCwd is the directory chosen before the current one, for "!cd -";
	// wasElsewhere says there was one.
	lastCwd      string
	wasElsewhere bool
	// ranIn is the conversation an agent is known to have answered in. Until
	// one has, the conversation holds nothing that ties it to its directory.
	ranIn string
	// title is the open conversation's title.
	title string
	// tuning is the model and effort set for the open conversation (or for
	// the one the next prompt starts). It is never a default: a new
	// conversation starts with the agent program's own settings.
	tuning wire.Tuning
	// recentModels remembers models chosen during this run, keyed by harness ID.
	recentModels map[string][]string
	// shown holds the messages of the open conversation already on screen.
	shown map[string]bool
	// waiting holds the prompts whose answer has not ended yet, and state
	// the last state seen for each.
	waiting map[string]bool
	state   map[string]string
	// Turn-order and steer tracking for the open conversation.
	promptOrder       []string
	inPromptOrder     map[string]bool
	isTurn            map[string]bool
	turnOrder         []string
	turnNum           map[string]int
	turnNonce         map[string]string
	turnByNonce       map[string]string
	steerOf           map[string]string
	delivery          map[string]string
	announcedFallback map[string]bool
	skipPreSendPoll   bool
	ignoreAskForLine  bool
	nextHeaderSeq     int
	pendingHeaderTag  string
	steerHeaderTag    map[string]string
	remoteSteer       map[string]bool
	// presenceSession and presenceSent track the last presence heartbeat sent.
	presenceSession string
	presenceSent    time.Time
	// pendingAsk holds an unanswered permission question from the bridge, and
	// answeredAsk remembers request IDs already answered or resolved.
	pendingAsk  *pendingAsk
	answeredAsk map[string]bool
	askMenu     *selectMenu
	askResult   <-chan menuResult

	// live is the prompt box at the bottom of a terminal; nil when geminus
	// runs line by line. The rest is only used with it: the question the box
	// is asking, when each waiting prompt was sent, whether the doorbell
	// rang for the last one, and why Honcho could not be read, if so.
	live       *live
	asking     string
	sentAt     map[string]time.Time
	shownTurn  map[string]bool
	turnPrompt map[string]string
	// md buffers an agent's reply while its markdown is still split across
	// the pieces the bridge posts; stream holds optional GE2E live streaming.
	md     map[string]*mdState
	stream *streamRunner
	rang   bool
	link   string

	// Updates is the server geminus releases come from; Exe is this program's
	// own file; Restart replaces it in-process. Without Updates nothing runs.
	Updates        *updates.Client
	Exe            string
	Restart        func(exe string, args []string) (int, error)
	localCfg       profile.LocalConfig
	localCfgLoaded bool
	legacyNotice   string
	allowP2PSwitch bool
	switchToPeer   string
	sharedLines    <-chan string
	// newer is the version of a release newer than this program, once
	// newerFound has delivered it. restarting is set by /update when the
	// new program is to take over, with restartWith as its arguments and
	// restartNotice printed on the primary screen after leaving alt-screen.
	newer            string
	newerFound       <-chan string
	autoUpdateFailed string
	restarting       bool
	restartWith      []string
	restartNotice    string
	// readOn tells the keyboard reader, which stops after an /update line,
	// to read on.
	readOn chan<- struct{}
	// Per-run Clawd mode override (from CLI flag or GEMINUS_CLAWD).
	clawdOverride *bool
	clawdFlag     string
	clawdEnvSet   bool
	// Terminal notification / agent-status relay state.
	notifyOverride *tui.NotifyMode
	notifyFlag     string
	notifyEnvSet   bool
	notifyEnvFn    func(string) string
	notifiedTurn   map[string]bool
	notifiedAsk    map[string]bool
	turnLastOut    map[string]string
	lastNotifySig  string
}

// Run is the geminus command. It returns the process exit code.
func Run(ctx context.Context, args []string, in io.Reader, out, errw io.Writer) int {
	defer func() { _ = p2p.CloseTSNetClients() }()
	if hasP2PFlag(args) {
		return runP2PChat(ctx, args, in, out, errw)
	}
	req := parseArgs(args)
	if req.verify {
		return runVerifyCommand(ctx, out, errw)
	}
	if req.badUsage || req.version || req.help || req.keygen || req.update || req.channel || req.release != "" {
		code, _ := runHonchoSession(ctx, req, false, in, nil, out, errw)
		return code
	}
	if req.list {
		return runPersonaListCommand(ctx, req, out, errw)
	}
	return runUnifiedSession(ctx, req, in, out, errw)
}

func runHonchoSession(
	ctx context.Context,
	req request,
	allowP2PSwitch bool,
	in io.Reader,
	sharedLines <-chan string,
	out, errw io.Writer,
) (int, string) {
	interrupt := make(chan os.Signal, 1)
	// SIGTERM too: the terminal has to be put back before leaving.
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupt)

	app := &App{
		Out:            newPrinter(out, isTerminal(out) && os.Getenv("NO_COLOR") == ""),
		ctx:            ctx,
		interrupt:      interrupt,
		allowP2PSwitch: allowP2PSwitch,
		sharedLines:    sharedLines,
	}
	if req.update || req.channel {
		if req.updateReq.status {
			return app.main(req, in, errw), ""
		}
		client, err := newStandaloneUpdateClient(os.Getenv)
		if err != nil {
			fmt.Fprintln(errw, "geminus:", sanitize(err.Error()))
			return 1, ""
		}
		app.Updates = client
		if exe, err := updates.Executable(); err == nil {
			app.Exe = exe
			updates.Sweep(exe)
		}
		return app.main(req, in, errw), ""
	}
	if !req.badUsage && !req.version && !req.help && !req.keygen {
		prof, err := profile.Load()
		if err != nil {
			fmt.Fprintln(errw, "geminus:", sanitize(err.Error()))
			return 1, ""
		}
		client, err := honcho.New(prof.BaseURL, prof.Workspace, prof.APIKey)
		if err == nil && prof.E2EEURL != "" {
			client, err = client.WithE2EE(prof.E2EEURL, prof.Secret)
		}
		if err != nil {
			fmt.Fprintln(errw, "geminus:", sanitize(err.Error()))
			return 1, ""
		}
		app.Profile, app.Honcho = prof, client
		if !req.noOTA {
			app.Updates = &updates.Client{Base: updates.Base(os.Getenv), Secret: prof.Secret, Key: updates.ReleaseKey(), Now: time.Now,
				Agent: "geminus/" + version.Version,
				// A signed request is for one address: it does not follow a
				// redirect to another.
				HTTP: &http.Client{Timeout: updateLimit, CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				}}}
		}
		app.Restart = restart
		if exe, err := updates.Executable(); err == nil {
			app.Exe = exe
			updates.Sweep(exe)
		}
		if !req.list && req.release == "" {
			if req.legacyHoncho {
				app.legacyNotice = legacyHonchoDeprecationNotice
			} else if req.persona != "" {
				app.legacyNotice = fmt.Sprintf("⚠ [DEPRECATED] peer %q has no local P2P route; using legacy Honcho transport for backward compatibility (EOL in v1.0.0).", req.persona)
			} else {
				app.legacyNotice = legacyHonchoDeprecationNotice
			}
		}
	}
	code := app.main(req, in, errw)
	return code, app.switchToPeer
}

// Main runs a command line against the input in, for tests.
func (a *App) Main(args []string, in io.Reader, errw io.Writer) int {
	return a.main(parseArgs(args), in, errw)
}

func (a *App) main(req request, in io.Reader, errw io.Writer) int {
	switch {
	case req.badUsage:
		fmt.Fprint(errw, usage)
		return 2
	case req.version:
		a.Out.line(version.String())
		return 0
	case req.help:
		a.Out.write(usage)
		return 0
	case req.verify:
		return runVerifyCommand(a.ctx, a.Out.w, errw)
	case req.update || req.channel:
		return a.updateCommandReq(req.updateReq, errw)
	case req.keygen:
		keyPath, pubHex, err := profile.GenerateHumanKey()
		if err != nil {
			fmt.Fprintln(errw, "geminus: keygen:", sanitize(err.Error()))
			return 1
		}
		a.Out.line("wrote Ed25519 human key: " + keyPath + " (0600)")
		a.Out.line("public key: " + pubHex)
		a.Out.line("add to geminise.json on every bridge host:")
		a.Out.line(`  "human_pubkeys": {"<your-human-peer>": "` + pubHex + `"}`)
		return 0
	case req.release != "":
		return a.releaseCommand(req.release, req.releaseOut, errw)
	}
	if err := validDir(req.cwd); err != nil {
		fmt.Fprintln(errw, "geminus: --cwd:", err)
		return 1
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	if a.Watch == 0 {
		a.Watch, a.Idle, a.SlowAfter = watchEvery, idleEvery, slowAfter
	}
	if err := a.loadDirectory(); err != nil {
		fmt.Fprintln(errw, "geminus:", sanitize(err.Error()))
		return 1
	}
	if req.list {
		a.showPersonas()
		return 0
	}
	updatedFrom := consumeUpdatedFrom()
	a.initClawd(req)
	a.syncGreeting()
	a.initNotify(req)
	// On a terminal: the prompt box. Otherwise line by line.
	stop := func() {}
	if a.live == nil {
		// A program that took over from an older one after /update goes
		// straight on with the conversation.
		if stopLive, ok := a.startLive(in, updatedFrom == ""); ok {
			stop = stopLive
			defer stop()
		} else {
			if a.sharedLines != nil {
				a.lines = a.sharedLines
			} else {
				a.lines = readLines(in)
			}
			a.echo = !isTerminal(in)
		}
	}

	a.lookForRelease()

	if a.legacyNotice != "" {
		a.Out.line(a.Out.warn(a.legacyNotice))
	}

	name := req.persona
	explicit := name != ""
	if name == "" {
		name = a.defaults.Persona
	}
	if name == "" {
		// A persona must be chosen before anything else can happen.
		picked, ok := a.pickPersona()
		if !ok {
			return 0
		}
		name = picked
	}
	var err error
	if req.resume != "" || req.latest {
		// A reopened conversation keeps the harness and directory it was
		// started with, so neither is asked for.
		if err = a.selectPersona(name); err == nil {
			err = a.resume(req.resume)
		}
	} else {
		err = a.start(name, req.harness, req.cwd)
	}
	if err != nil {
		if explicit {
			// Asked for one persona on the command line: either that
			// conversation opens or the command fails.
			stop()
			fmt.Fprintln(errw, "geminus:", sanitize(err.Error()))
			return 1
		}
		a.Out.line(a.Out.fail("✗ " + err.Error()))
	}
	if updatedFrom != "" && updatedFrom != version.Version {
		if a.clawdEnabled() {
			a.Out.line(a.Out.dim("Updated"))
		} else {
			a.Out.line(a.Out.accent("◆ ") + fmt.Sprintf("geminus %s → %s", updatedFrom, version.Version))
		}
	}
	if a.live != nil {
		// The box and the line under it say where things stand.
		a.notifySyncState()
		a.loopLive()
		if a.restarting {
			// The new program draws its own box. Print the notice after leaving
			// alt-screen and before stop() so VT output stays active on Windows.
			a.live.close()
			if a.restartNotice != "" {
				fmt.Fprintln(a.live.out, a.restartNotice)
			}
			stop()
			return a.relaunch(errw)
		}
		return 0
	}
	a.Out.line(a.status())
	a.loop()
	return 0
}

func readLines(in io.Reader) <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	return lines
}

// readLine reads one line of input outside the main loop.
func (a *App) readLine() (string, bool) {
	select {
	case line, ok := <-a.lines:
		if !ok {
			a.Out.line("")
			return "", false
		}
		if line == cancelled {
			return "", false
		}
		// The line answered a question; it was not the command.
		a.goOnReading(line)
		a.entered(line)
		return strings.TrimSpace(line), true
	case <-a.interrupt:
		a.Out.line("")
		return "", false
	}
}

// entered accounts for a line of input on the screen.
func (a *App) entered(line string) {
	if a.live != nil {
		// The box was cleared when the line was entered: say what was
		// answered.
		a.Out.line(a.Out.dim(a.asking+" ❯ ") + sanitize(line))
		return
	}
	if a.echo {
		a.Out.write(line + "\n")
		return
	}
	a.Out.typed()
}

func (a *App) prompt() string {
	if a.clawdEnabled() {
		return "❯ "
	}
	switch {
	case a.cur == nil:
		return a.Out.dim("geminus") + " ❯ "
	case a.harness == nil:
		return a.Out.bold(who(*a.cur)) + " ❯ "
	}
	return a.Out.bold(who(*a.cur)) + a.Out.dim(" · "+a.harness.ID) + " ❯ "
}

// loop reads lines until the input ends, /quit, or Ctrl-C at the prompt.
// While it waits it shows answers that arrive for the open conversation.
func (a *App) loop() {
	idle := time.NewTicker(a.Idle)
	defer idle.Stop()
	for {
		a.Out.write(a.prompt())
	wait:
		for {
			select {
			case line, ok := <-a.lines:
				if !ok {
					a.Out.line("")
					return
				}
				a.entered(line)
				line = strings.TrimSpace(line)
				if line == "/quit" || line == "/exit" {
					return
				}
				if line != "" {
					if err := a.handle(line); err != nil {
						a.Out.line(a.Out.fail("✗ " + err.Error()))
					}
					if a.switchToPeer != "" {
						return
					}
				}
				break wait
			case v := <-a.newerFound:
				a.newer = v
				if a.autoUpdateEnabled() && v != a.autoUpdateFailed {
					a.Out.line("")
					a.maybeAutoUpdate()
					break wait
				}
			case <-idle.C:
				// Results are asynchronous: show what arrived while idle.
				if a.autoUpdateEnabled() && a.newerRelease() != "" && a.newerRelease() != a.autoUpdateFailed {
					a.Out.line("")
					a.maybeAutoUpdate()
					break wait
				}
				if a.session != "" {
					a.publishPresence(false)
				}
				if len(a.waiting) > 0 && a.session != "" && a.arrivals() {
					break wait
				}
			case <-a.interrupt:
				a.Out.line("")
				return
			}
		}
	}
}
