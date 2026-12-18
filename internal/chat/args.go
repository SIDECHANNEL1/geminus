package chat

import (
	"strings"

	"github.com/SIDECHANNEL1/geminus/internal/tui"
)

// request is what the command line asked for.
type request struct {
	list                    bool
	persona, harness, cwd   string
	resume                  string
	latest                  bool
	version, help, badUsage bool
	// update is `geminus update [...]`; channel is `geminus channel [...]`;
	// verify is `geminus verify`; release is `geminus release VERSION [--download DIR]`;
	// keygen is `geminus keygen`.
	update       bool
	channel      bool
	updateReq    updateRequest
	verify       bool
	keygen       bool
	release      string
	releaseOut   string
	legacyHoncho bool
	transport    string
	noOTA        bool
	clawd        bool
	noClawd      bool
	notify       string
	noNotify     bool
}

func parseArgs(args []string) request {
	var r request
	usedPersonaCmd := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func() string {
			i++
			if i >= len(args) || strings.HasPrefix(args[i], "-") {
				r.badUsage = true
				return ""
			}
			return args[i]
		}
		switch {
		case i == 0 && (arg == "version" || arg == "--version" || arg == "-v"):
			if len(args) != 1 {
				r.badUsage = true
			} else {
				r.version = true
			}
		case i == 0 && (arg == "help" || arg == "--help" || arg == "-h"):
			if len(args) != 1 {
				r.badUsage = true
			} else {
				r.help = true
			}
		case i == 0 && arg == "verify":
			if len(args) != 1 {
				r.badUsage = true
			} else {
				r.verify = true
			}
		case i == 0 && arg == "update":
			ur, ok := parseUpdateArgs(args[1:])
			if !ok {
				r.badUsage = true
			} else {
				r.update = true
				r.updateReq = ur
			}
			i = len(args) - 1
		case i == 0 && arg == "channel":
			ur, ok := parseChannelArgs(args[1:])
			if !ok {
				r.badUsage = true
			} else {
				r.channel = true
				r.updateReq = ur
			}
			i = len(args) - 1
		case i == 0 && arg == "keygen":
			if len(args) != 1 {
				r.badUsage = true
			} else {
				r.keygen = true
			}
		case i == 0 && arg == "release":
			switch {
			case len(args) == 2 && args[1] != "" && !strings.HasPrefix(args[1], "-"):
				r.release = args[1]
			case len(args) == 4 && args[1] != "" && !strings.HasPrefix(args[1], "-") &&
				args[2] == "--download" && args[3] != "" && !strings.HasPrefix(args[3], "-"):
				r.release = args[1]
				r.releaseOut = args[3]
			default:
				r.badUsage = true
			}
			i = len(args) - 1
		case !usedPersonaCmd && !r.list && r.persona == "" && arg == "persona":
			usedPersonaCmd = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				r.persona = args[i]
			} else {
				r.list = true
			}
		case arg == "--legacy-honcho" || arg == "--honcho":
			r.legacyHoncho = true
		case arg == "--transport" || arg == "-T":
			v := strings.ToLower(strings.TrimSpace(value()))
			if v == "honcho" || v == "legacy-honcho" {
				r.legacyHoncho = true
			} else if v != "" {
				r.transport = v
			}
		case strings.HasPrefix(arg, "--transport="):
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "--transport=")))
			if v == "" {
				r.badUsage = true
			} else if v == "honcho" || v == "legacy-honcho" {
				r.legacyHoncho = true
			} else {
				r.transport = v
			}
		case arg == "--no-ota":
			r.noOTA = true
		case arg == "--harness" || arg == "-H":
			if r.harness != "" {
				r.badUsage = true
			} else {
				r.harness = value()
			}
		case arg == "--cwd":
			r.cwd = value()
		case arg == "--resume":
			r.resume = value()
		case arg == "--continue" || arg == "-c":
			r.latest = true
		case arg == "--clawd":
			r.clawd = true
		case arg == "--no-clawd":
			r.noClawd = true
		case arg == "--notify":
			if r.notify != "" {
				r.badUsage = true
			} else {
				v := value()
				if _, ok := tui.ParseNotifyMode(v); !ok {
					r.badUsage = true
				} else {
					r.notify = v
				}
			}
		case arg == "--no-notify":
			r.noNotify = true
		case arg != "" && !strings.HasPrefix(arg, "-") && !r.list && r.persona == "":
			r.persona = arg
		case arg != "" && !strings.HasPrefix(arg, "-") && !r.list && !usedPersonaCmd && r.harness == "":
			r.harness = arg
		default:
			r.badUsage = true
		}
	}
	reopen := r.resume != "" || r.latest
	if r.list && (r.harness != "" || reopen || r.cwd != "") || r.resume != "" && r.latest ||
		reopen && (r.harness != "" || r.cwd != "") || r.clawd && r.noClawd || r.notify != "" && r.noNotify {
		r.badUsage = true
	}
	return r
}
