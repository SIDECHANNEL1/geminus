package chat

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

func handleP2PLiveCommand(
	ctx context.Context,
	lv *live,
	pr *Printer,
	conn *p2pConnector,
	ownerPub ed25519.PublicKey,
	cfg *p2pConfig,
	tierLabel, peerShort string,
	sessionID *string,
	store *p2pwire.LocalStore,
	ota p2pOTA,
	turnTimeout time.Duration,
	turns int,
	line string,
) (switchPeer string, switchTransport string, handled bool) {
	if scmd, sarg, ok := shellLine(line); ok {
		switch scmd {
		case "pwd":
			pr.line(pr.dim("cwd: ") + cfg.cwd)
		case "cd":
			if sarg == "" {
				pr.line(pr.dim("cwd: ") + cfg.cwd)
			} else {
				cfg.cwd = sarg
				pr.line(pr.accent("◆ ") + "cwd: " + cfg.cwd)
			}
		}
		return "", "", true
	}
	if !strings.HasPrefix(line, "/") || strings.HasPrefix(line, "//") {
		return "", "", false
	}
	cmd, arg, _ := strings.Cut(line, " ")
	arg = strings.TrimSpace(arg)

	switch cmd {
	case "/proof":
		if detailed := formatP2PProofOutput(ctx, conn, ownerPub); detailed != "" {
			updateP2PLiveBanner(lv, pr, conn, tierLabel, ownerPub)
			pr.line(detailed)
		}
		return "", "", true
	case "/reconnect":
		pr.line(pr.accent("◆ ") + "reconnecting P2P session…")
		newEP, err := conn.Reconnect(ctx)
		updateP2PLiveBanner(lv, pr, conn, tierLabel, ownerPub)
		if err != nil {
			pr.line(pr.fail("✗ reconnect failed: " + sanitize(err.Error())))
		} else {
			pr.line(pr.accent("◆ ") + "P2P reconnected (fresh Noise_IK session)")
			printP2PLivePathHeadline(pr, newEP, ownerPub)
		}
		return "", "", true
	case "/status":
		statusLine := formatP2PStatusLine(ctx, conn, *cfg, tierLabel, peerShort, *sessionID, store, ota, turnTimeout, turns)
		updateP2PLiveBanner(lv, pr, conn, tierLabel, ownerPub)
		pr.line(statusLine)
		return "", "", true
	case "/help":
		pr.line("p2p commands: /persona [NAME], /transport [NAME], /reconnect, /harness [ID], /model [NAME|reset], /effort [LEVEL|reset], /mode [MODE], /cwd [DIR], !cd [DIR], !pwd, /new [ID], /proof, /status, /update [...], /post-human [on|off], /clawd [on|off], /quit")
		return "", "", true
	case "/transport", "/transports":
		if arg != "" {
			if strings.EqualFold(arg, cfg.transportName) {
				pr.line(pr.dim("already using transport " + cfg.transportName + " (" + conn.Endpoint().Bearer.Kind() + ")"))
				return "", "", true
			}
			return "", strings.ToLower(arg), true
		}
		names := sortedTransportNames(cfg.transports)
		if len(names) == 0 {
			pr.line(pr.dim("active transport: " + conn.Endpoint().Bearer.Kind() + " (no alternate transports configured)"))
			return "", "", true
		}
		items := make([]menuItem, 0, len(names))
		for _, n := range names {
			spec := cfg.transports[n]
			items = append(items, menuItem{
				value:   n,
				label:   n,
				desc:    transportSpecSummary(spec),
				current: n == cfg.transportName,
			})
		}
		if picked, ok := lv.selectOption(ctx, menuConfig{
			title:    "Session Transport",
			subtitle: "Switch bearer without losing session " + *sessionID,
			items:    items,
			noSearch: true,
		}); ok && picked != "" && picked != cfg.transportName {
			return "", picked, true
		}
		return "", "", true
	case "/new":
		if arg == "" {
			*sessionID = "p2p-" + randomP2PHex(8)
		} else if strings.ContainsAny(arg, `/\.. `) {
			pr.line(pr.fail("✗ invalid session id"))
			return "", "", true
		} else {
			*sessionID = arg
		}
		lv.setPrompt("")
		pr.line(pr.accent("◆ ") + "new p2p session: " + *sessionID)
		return "", "", true
	case "/persona", "/personas":
		if arg != "" {
			if arg == cfg.peerName {
				pr.line(pr.dim("already connected to " + arg))
				return "", "", true
			}
			return arg, "", true
		}
		var items []menuItem
		subtitle := "Trusted Tailscale P2P peers · honcho=disabled"
		if cfg.listPeers != nil {
			peers := cfg.listPeers(ctx)
			items = peerMenuItems(peers, cfg.peerName, time.Now())
		} else {
			items = make([]menuItem, 0, len(cfg.knownPeers))
			for _, p := range cfg.knownPeers {
				items = append(items, menuItem{value: p, label: p, desc: "P2P peer", current: p == cfg.peerName})
			}
			subtitle = "Select peer to connect over P2P"
		}
		if len(items) == 0 {
			pr.line(pr.dim("current peer: " + cfg.peerName + " (no other peers configured)"))
			return "", "", true
		}
		if picked, ok := lv.selectOption(ctx, menuConfig{title: "Select peer", subtitle: subtitle, searchPlaceholder: "Type to filter peers…", items: items}); ok && picked != "" && picked != cfg.peerName {
			return picked, "", true
		}
		return "", "", true
	case "/harness", "/runtime":
		if arg == "" {
			items := []menuItem{
				{value: "hermes", label: "hermes", desc: "Hermes Agent", current: cfg.runtime == "hermes"},
				{value: "claude", label: "claude", desc: "Claude Code", current: cfg.runtime == "claude"},
				{value: "codex", label: "codex", desc: "Codex", current: cfg.runtime == "codex"},
				{value: "grok", label: "grok", desc: "Grok", current: cfg.runtime == "grok"},
				{value: "pi", label: "pi", desc: "pi", current: cfg.runtime == "pi"},
				{value: "opencode", label: "opencode", desc: "OpenCode", current: cfg.runtime == "opencode"},
				{label: "Custom…", desc: "Enter runtime ID", custom: true},
			}
			if picked, ok := lv.selectOption(ctx, menuConfig{
				title: "Agent runtime on " + cfg.peerName, subtitle: "Used on subsequent P2P turns",
				items: items, customTitle: "Custom runtime", customPlaceholder: "hermes",
			}); ok && picked != "" {
				cfg.runtime = strings.ToLower(strings.TrimSpace(picked))
				pr.line(pr.accent("◆ ") + "runtime: " + cfg.runtime)
			}
			return "", "", true
		}
	case "/mode":
		if arg == "" {
			cur := cfg.mode
			if cur == "" {
				cur = "auto"
			}
			items := []menuItem{
				{value: "auto", label: "auto", desc: "Runtime default permissions", current: cur == "auto"},
				{value: "accept-edits", label: "accept-edits", desc: "Auto-approve file edits", current: cur == "accept-edits"},
				{value: "read-only", label: "read-only", desc: "Plan / read-only mode", current: cur == "read-only"},
				{value: "bypass", label: "bypass", desc: "Bypass permission prompts", current: cur == "bypass"},
				{value: "manual", label: "manual", desc: "Default interactive permission mode", current: cur == "manual"},
			}
			if picked, ok := lv.selectOption(ctx, menuConfig{title: "Permission mode", subtitle: "Applies to P2P prompts", items: items, noSearch: true}); ok && picked != "" {
				if picked == "auto" {
					cfg.mode = ""
				} else {
					cfg.mode = picked
				}
				pr.line(pr.accent("◆ ") + "mode: " + picked)
			}
			return "", "", true
		}
	case "/effort":
		if arg == "" {
			cur := cfg.effort
			if cur == "" {
				cur = "default"
			}
			items := []menuItem{
				{value: "default", label: "default", desc: "Runtime default effort", current: cur == "default"},
				{value: "low", label: "low", desc: "Fast / lighter reasoning", current: cur == "low"},
				{value: "medium", label: "medium", desc: "Balanced reasoning", current: cur == "medium"},
				{value: "high", label: "high", desc: "Deep reasoning", current: cur == "high"},
				{value: "max", label: "max", desc: "Maximum reasoning effort", current: cur == "max"},
			}
			if picked, ok := lv.selectOption(ctx, menuConfig{title: "Reasoning effort", items: items, noSearch: true}); ok && picked != "" {
				if picked == "default" {
					cfg.effort = ""
				} else {
					cfg.effort = picked
				}
				pr.line(pr.accent("◆ ") + "effort: " + picked)
			}
			return "", "", true
		}
	case "/model":
		if arg == "" {
			cur := cfg.model
			if cur == "" {
				cur = "default"
			}
			items := []menuItem{
				{value: "default", label: "default", desc: "Reset to runtime default", current: cur == "default"},
				{label: "Enter model name…", desc: "Set explicit model ID", custom: true},
			}
			if cur != "default" {
				items = append([]menuItem{{value: cur, label: cur, desc: "Current override", current: true}}, items...)
			}
			if picked, ok := lv.selectOption(ctx, menuConfig{
				title: "Model override", subtitle: "Current: " + cur,
				items: items, customTitle: "Model ID", customPlaceholder: "claude-sonnet-4-6",
			}); ok && picked != "" {
				if picked == "default" {
					cfg.model = ""
				} else {
					cfg.model = picked
				}
				pr.line(pr.accent("◆ ") + "model: " + picked)
			}
			return "", "", true
		}
	case "/post-human", "/posthuman", "/helix":
		next := !cfg.postHuman
		if arg != "" {
			b, err := parseBoolToggle(arg)
			if err != nil {
				pr.line(pr.fail("✗ usage: /post-human [on|off]"))
				return "", "", true
			}
			next = b
		}
		cfg.postHuman = next
		if cfg.saveUI != nil {
			_ = cfg.saveUI(&next, nil)
		}
		pr.line(pr.accent("◆ ") + fmt.Sprintf("Post-Human (Helix): %t", next))
		return "", "", true
	case "/clawd":
		next := !cfg.clawd
		if arg != "" {
			b, err := parseBoolToggle(arg)
			if err != nil {
				pr.line(pr.fail("✗ usage: /clawd [on|off]"))
				return "", "", true
			}
			next = b
		}
		cfg.clawd = next
		if cfg.saveUI != nil {
			_ = cfg.saveUI(nil, &next)
		}
		pr.line(pr.accent("◆ ") + fmt.Sprintf("Clawd mode: %t", next))
		return "", "", true
	case "/update":
		if ota == nil || conn.Tier() == p2pwire.ModeP2PPrivacyTier2 {
			pr.line(pr.dim("p2p ota: disabled in strict privacy mode (use `geminus update` outside --p2p)"))
			return "", "", true
		}
		said, installed, err := ota.RunCommand(ctx, arg)
		if err != nil {
			pr.line(pr.fail("✗ update: " + sanitize(err.Error())))
			return "", "", true
		}
		pr.line(pr.accent("◆ ") + said)
		if installed {
			pr.line(pr.dim("The new program runs the next time geminus starts."))
		}
		return "", "", true
	}

	if handleP2PSessionTuningCommand(line, cfg, lv, lv) {
		return "", "", true
	}
	return "", "", false
}
