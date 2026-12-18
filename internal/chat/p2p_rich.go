package chat

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/version"
)

type p2pOTAAutoChecker interface {
	AutoCheckEnabled() bool
}

func otaAutoCheckEnabled(ota p2pOTA) bool {
	if ota == nil {
		return false
	}
	if ac, ok := ota.(p2pOTAAutoChecker); ok {
		return ac.AutoCheckEnabled()
	}
	return true
}

func isTailscaleEndpoint(ep *p2p.Endpoint) bool {
	if ep == nil || ep.Bearer == nil {
		return false
	}
	if _, ok := p2p.BearerPathReport(ep.Bearer); ok {
		return true
	}
	return strings.HasPrefix(ep.Bearer.Kind(), "tailscale")
}

func formatP2PPathCompact(rep p2p.TailscalePathReport) string {
	switch rep.Kind {
	case p2p.PathDirect:
		if rtt := formatReconnectRTT(rep.Latency); rtt != "" {
			return fmt.Sprintf("DIRECT P2P (%s, %s)", rep.Endpoint, rtt)
		}
		return fmt.Sprintf("DIRECT P2P (%s)", rep.Endpoint)
	case p2p.PathDERP:
		if rtt := formatReconnectRTT(rep.Latency); rtt != "" {
			return fmt.Sprintf("⚠ RELAYED via Tailscale DERP (%s) — direct UDP P2P infeasible (rtt=%s)", rep.DERPLabel(), rtt)
		}
		return fmt.Sprintf("⚠ RELAYED via Tailscale DERP (%s) — direct UDP P2P infeasible", rep.DERPLabel())
	default:
		return "UNVERIFIED — Tailscale LocalAPI unavailable for target; direct P2P not claimed"
	}
}

func formatP2PPathHeadline(rep p2p.TailscalePathReport) string {
	switch rep.Kind {
	case p2p.PathDirect:
		return "◆ " + formatP2PPathCompact(rep)
	case p2p.PathDERP:
		return formatP2PPathCompact(rep)
	default:
		return "⚠ " + formatP2PPathCompact(rep)
	}
}

func formatP2PConnectBanner(ep *p2p.Endpoint, ownerPub ed25519.PublicKey) string {
	if ep == nil {
		return ""
	}
	if !isTailscaleEndpoint(ep) {
		return ep.SecurityProof(ownerPub).FormatBanner()
	}
	sp := ep.SecurityProofWithPath(ownerPub)
	var b strings.Builder
	b.WriteString(sp.FormatBanner())
	b.WriteByte('\n')
	b.WriteString(formatP2PPathHeadline(sp.Path))
	if warn := strings.TrimSpace(sp.Path.KeyExpiryWarning); warn != "" {
		b.WriteString("\n⚠ ")
		b.WriteString(warn)
	}
	return b.String()
}

func formatP2PProofOutput(ctx context.Context, conn *p2pConnector, ownerPub ed25519.PublicKey) string {
	if conn == nil {
		return ""
	}
	cur := conn.Endpoint()
	if cur == nil {
		return ""
	}
	rep, hasPath := conn.RefreshPath(ctx, false)
	if hasPath || isTailscaleEndpoint(cur) {
		return cur.SecurityProof(ownerPub).FormatDetailedWithPath(rep)
	}
	return cur.SecurityProof(ownerPub).FormatDetailed()
}

func formatStatusTailscalePeer(rep p2p.TailscalePathReport) string {
	peerName := strings.TrimSpace(rep.PeerDNSName)
	if peerName == "" {
		peerName = strings.TrimSpace(rep.PeerHostName)
	}
	ipStr := ""
	if rep.PeerIP.IsValid() {
		ipStr = rep.PeerIP.String()
	}
	switch {
	case peerName != "" && ipStr != "":
		return fmt.Sprintf("%s(%s)", peerName, ipStr)
	case peerName != "":
		return peerName
	case ipStr != "":
		return ipStr
	default:
		return ""
	}
}

func formatP2PStatusPathFields(cur *p2p.Endpoint, rep p2p.TailscalePathReport, hasPath bool) string {
	if hasPath || isTailscaleEndpoint(cur) {
		var parts []string
		parts = append(parts, "path="+rep.StatusValue())
		switch rep.Kind {
		case p2p.PathDirect:
			ep := strings.TrimSpace(rep.Endpoint)
			if ep == "" {
				ep = "none"
			}
			rtt := formatReconnectRTT(rep.Latency)
			if rtt == "" {
				rtt = "n/a"
			}
			parts = append(parts, "endpoint="+ep, "rtt="+rtt, "derp=none")
			if tsPeer := formatStatusTailscalePeer(rep); tsPeer != "" {
				parts = append(parts, "tailscale_peer="+tsPeer)
			}
		case p2p.PathDERP:
			rtt := formatReconnectRTT(rep.Latency)
			if rtt == "" {
				rtt = "n/a"
			}
			parts = append(parts, "endpoint=none", "rtt="+rtt)
			if tsPeer := formatStatusTailscalePeer(rep); tsPeer != "" {
				parts = append(parts, "tailscale_peer="+tsPeer)
			}
			if reason := strings.TrimSpace(rep.InfeasibleReason); reason != "" {
				parts = append(parts, fmt.Sprintf("direct_infeasible=%q", reason))
			}
		default:
			parts = append(parts, "endpoint=none")
			if reason := strings.TrimSpace(rep.InfeasibleReason); reason != "" {
				parts = append(parts, fmt.Sprintf("direct_infeasible=%q", reason))
			}
		}
		return strings.Join(parts, " ")
	}

	if cur == nil || cur.Bearer == nil {
		return "path=closed"
	}
	kind := cur.Bearer.Kind()
	switch {
	case kind == "tor-socks5":
		return "path=relayed(tor)"
	case strings.Contains(kind, "relay") || strings.HasPrefix(kind, "nostr"):
		return fmt.Sprintf("path=relayed(%s)", kind)
	default:
		return "path=unverified"
	}
}

func formatP2PStatusLine(
	ctx context.Context,
	conn *p2pConnector,
	cfg p2pConfig,
	tierLabel, peerShort, sessionID string,
	store *p2pwire.LocalStore,
	ota p2pOTA,
	turnTimeout time.Duration,
	turns int,
) string {
	storeState := "off"
	if store != nil {
		storeState = "encrypted (" + cfg.storeDir + ")"
	}
	otaState := "disabled"
	if ota != nil {
		otaState = ota.Summary()
	}
	var cur *p2p.Endpoint
	bearerKind := "closed"
	var rep p2p.TailscalePathReport
	var hasPath bool
	reconnects := 0
	if conn != nil {
		cur = conn.Endpoint()
		if cur != nil && cur.Bearer != nil {
			bearerKind = cur.Bearer.Kind()
		}
		rep, hasPath = conn.RefreshPath(ctx, false)
		reconnects = conn.ReconnectCount()
	}
	pathFields := formatP2PStatusPathFields(cur, rep, hasPath)
	return fmt.Sprintf(
		"p2p status: mode=%s transport=%s bearer=%s %s peer=%s session=%s runtime=%s %s cwd=%s turn_timeout=%s turns=%d reconnects=%d cover=%t store=%s honcho=disabled ota=%s",
		tierLabel,
		p2pTransportName(cfg),
		bearerKind,
		pathFields,
		peerShort,
		sessionID,
		cfg.runtime,
		formatP2PTuningSummary(cfg),
		cfg.cwd,
		turnTimeout,
		turns,
		reconnects,
		cfg.cover,
		storeState,
		otaState,
	)
}

func formatP2PTUISubtitle(pr *Printer, ep *p2p.Endpoint, tierLabel string, ownerPub ed25519.PublicKey) string {
	if ep == nil || ep.Bearer == nil {
		return pr.dim("P2P " + tierLabel + " · disconnected · honcho=disabled")
	}
	if !isTailscaleEndpoint(ep) {
		return pr.dim("P2P " + tierLabel + " · " + ep.Bearer.Kind() + " · honcho=disabled")
	}
	sp := ep.SecurityProofWithPath(ownerPub)
	switch sp.Path.Kind {
	case p2p.PathDirect:
		return pr.accent("P2P "+tierLabel+" · "+ep.Bearer.Kind()+" · "+formatP2PPathCompact(sp.Path)) + pr.dim(" · honcho=disabled")
	case p2p.PathDERP:
		return pr.warn(formatP2PPathCompact(sp.Path)) + pr.dim(" · "+ep.Bearer.Kind())
	default:
		return pr.warn("P2P "+tierLabel+" · "+ep.Bearer.Kind()+" · "+formatP2PPathCompact(sp.Path))
	}
}

func updateP2PLiveBanner(lv *live, pr *Printer, conn *p2pConnector, tierLabel string, ownerPub ed25519.PublicKey) {
	if lv == nil || pr == nil || lv.banner == nil || conn == nil {
		return
	}
	ep := conn.Endpoint()
	subtitle := formatP2PTUISubtitle(pr, ep, tierLabel, ownerPub)
	lv.mu.Lock()
	lv.banner.lines = []string{
		pr.bold("geminus") + pr.dim(" "+version.Version),
		subtitle,
	}
	lv.draw()
	lv.mu.Unlock()
}

func printP2PLivePathHeadline(pr *Printer, ep *p2p.Endpoint, ownerPub ed25519.PublicKey) {
	if pr == nil || ep == nil || !isTailscaleEndpoint(ep) {
		return
	}
	sp := ep.SecurityProofWithPath(ownerPub)
	switch sp.Path.Kind {
	case p2p.PathDirect:
		pr.line(pr.accent("◆ ") + sanitize(formatP2PPathCompact(sp.Path)))
	case p2p.PathDERP:
		pr.line(pr.warn(sanitize(formatP2PPathCompact(sp.Path))))
	default:
		pr.line(pr.warn("⚠ " + sanitize(formatP2PPathCompact(sp.Path))))
	}
	if warn := strings.TrimSpace(sp.Path.KeyExpiryWarning); warn != "" {
		pr.line(pr.warn("⚠ " + sanitize(warn)))
	}
}

// runP2PRich opens geminus's full-screen alternate-screen console with live
// Tailscale direct-vs-DERP path truth in the banner subtitle, connect lines,
// and real-time reconnect/keepalive path transition stream.
func runP2PRich(
	ctx context.Context,
	conn *p2pConnector,
	ownerPriv ed25519.PrivateKey,
	cfg p2pConfig,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ota p2pOTA,
	in io.Reader,
	out, _ io.Writer,
) (int, string, bool) {
	lv, pr, lines, runCtx, stop, ok := startP2PLive(ctx, in, out, cfg.clawd)
	if !ok {
		return 0, "", false
	}
	defer stop()
	restoreTSLog := p2p.SetTSNetUserLogSink(func(msg string) {
		pr.line(pr.dim("tsnet: " + sanitize(msg)))
	})
	defer restoreTSLog()
	return runP2PRichLoop(runCtx, conn, ownerPriv, cfg, tier, store, ota, lv, pr, lines)
}

func runP2PRichLoop(
	runCtx context.Context,
	conn *p2pConnector,
	ownerPriv ed25519.PrivateKey,
	cfg p2pConfig,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ota p2pOTA,
	lv *live,
	pr *Printer,
	lines <-chan string,
) (int, string, bool) {
	ep := conn.Endpoint()
	fp := ep.RemotePub.Fingerprint()
	peerShort := hex.EncodeToString(fp[:8])
	tierLabel := p2pTierLabel(tier)
	sessionID := "p2p-" + randomP2PHex(8)
	ownerPub := ownerPriv.Public().(ed25519.PublicKey)
	proof := ep.SecurityProof(ownerPub)
	turnTimeout := cfg.turnTimeout
	if turnTimeout <= 0 {
		turnTimeout = p2pDefaultTurnTimeout
	}

	peerLabel := cfg.peerName
	if peerLabel == "" {
		peerLabel = peerShort
	}

	if lv.banner != nil {
		updateP2PLiveBanner(lv, pr, conn, tierLabel, ownerPub)
	} else if cfg.clawd {
		pr.line(pr.bold(clawdAppName) + pr.dim(" "+clawdDisplayVersion))
	} else {
		pr.line(formatP2PTUISubtitle(pr, ep, tierLabel, ownerPub))
	}
	if !cfg.clawd {
		if cfg.legacyNotice != "" {
			pr.line(pr.warn(sanitize(cfg.legacyNotice)))
		}
		pr.line(pr.dim(fmt.Sprintf("◆ P2P verified (%s) · %s · peer %s · honcho=disabled · fail-closed",
			tierLabel, proof.CipherSuite, peerShort)))
		printP2PLivePathHeadline(pr, ep, ownerPub)
	}

	pathEvents := make(chan p2pPathEvent, 16)
	conn.SetPathObserver(func(ev p2pPathEvent) {
		select {
		case pathEvents <- ev:
		default:
		}
	})
	defer conn.SetPathObserver(nil)

	handlePathEvent := func(ev p2pPathEvent) error {
		updateP2PLiveBanner(lv, pr, conn, tierLabel, ownerPub)
		if ev.Notice != "" && !cfg.clawd {
			for _, ln := range strings.Split(ev.Notice, "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				switch {
				case strings.HasPrefix(ln, "✗"):
					pr.line(pr.fail(sanitize(ln)))
				case strings.HasPrefix(ln, "⚠"):
					pr.line(pr.warn(sanitize(ln)))
				default:
					pr.line(pr.accent(sanitize(ln)))
				}
			}
		}
		return ev.FatalErr
	}
	drainPathEvents := func() error {
		for {
			select {
			case ev := <-pathEvents:
				if err := handlePathEvent(ev); err != nil {
					return err
				}
			default:
				return conn.FatalError()
			}
		}
	}

	turns := 0
	var activeTurn uint64
	var activeStart time.Time
	var activeCancel context.CancelFunc
	var activeMD *mdState
	var activeStreamed strings.Builder
	var queued []string
	lastSeen := time.Now()
	newerVer := ""
	lastNotified := ""
	turnEvents := make(chan p2pLiveTurnEvent, 64)

	syncView := func() {
		waiting := 0
		running := false
		if activeTurn != 0 {
			waiting = 1 + len(queued)
			running = true
		}
		lv.set(view{
			persona:    peerLabel,
			local:      false,
			harness:    cfg.runtime,
			reported:   true,
			seen:       lastSeen,
			cwd:        oneLine(cfg.cwd),
			session:    oneLine(sessionID),
			model:      oneLine(cfg.model),
			effort:     oneLine(cfg.effort),
			mode:       oneLine(cfg.mode),
			waiting:    waiting,
			running:    running,
			since:      activeStart,
			slow:       slowAfter,
			update:     newerVer,
			postHuman:  cfg.postHuman,
			clawd:      cfg.clawd,
			uiSet:      true,
			showNode:   true,
			showModel:  true,
			showEffort: true,
			showMode:   true,
		})
	}

	echoUserLine := func(text string) {
		isCmd := isGeminusCommand(text) || text == "/reconnect" || text == "/transport" || text == "/transports" || strings.HasPrefix(text, "/transport ") || strings.HasPrefix(text, "/transports ")
		if !isCmd {
			prompt := text
			if strings.HasPrefix(prompt, "//") {
				prompt = prompt[1:]
			}
			lv.setPrompt(prompt)
		}
		pr.line("")
		if cfg.clawd {
			for i, ln := range strings.Split(text, "\n") {
				mark := "  "
				if i == 0 {
					mark = pr.bold("❯") + " "
				}
				pr.line(mark + sanitize(ln))
			}
			return
		}
		if !isCmd {
			pr.line(pr.dim("── ") + pr.accent("you") + pr.dim(" ────────────────────────────"))
		}
		for i, ln := range strings.Split(text, "\n") {
			mark := pr.dim("│ ")
			if i == 0 {
				mark = pr.accent("❯ ")
			}
			pr.line(mark + pr.bold(sanitize(ln)))
		}
	}

	startTurn := func(promptText string) {
		activeTurn++
		tid := activeTurn
		activeStart = time.Now()
		activeMD = &mdState{}
		activeStreamed.Reset()
		turnNonce := randomP2PHex(16)
		prompt := buildP2PPromptEnvelope(cfg, sessionID, turnNonce, promptText, time.Now().Unix())
		tctx, tcancel := context.WithTimeout(runCtx, turnTimeout)
		activeCancel = tcancel
		syncView()

		go func(id uint64, c context.Context, cancel context.CancelFunc, env p2pwire.PromptEnvelope) {
			defer cancel()
			reply, err := conn.SendTurn(c, ownerPriv, env, func(delta string) {
				if delta == "" {
					return
				}
				select {
				case turnEvents <- p2pLiveTurnEvent{turnID: id, delta: delta}:
				case <-runCtx.Done():
				}
			}, func(askCtx context.Context, ask p2pwire.AskPayload) (string, error) {
				askCopy := ask
				replyCh := make(chan p2pLiveAskReply, 1)
				select {
				case turnEvents <- p2pLiveTurnEvent{turnID: id, ask: &askCopy, askReply: replyCh}:
				case <-askCtx.Done():
					return "deny", askCtx.Err()
				case <-runCtx.Done():
					return "deny", runCtx.Err()
				}
				select {
				case ans := <-replyCh:
					return ans.decision, ans.err
				case <-askCtx.Done():
					return "deny", askCtx.Err()
				case <-runCtx.Done():
					return "deny", runCtx.Err()
				}
			}, func(status string) {
				if status == "" {
					return
				}
				select {
				case turnEvents <- p2pLiveTurnEvent{turnID: id, status: status}:
				case <-runCtx.Done():
				}
			})
			select {
			case turnEvents <- p2pLiveTurnEvent{turnID: id, done: true, output: reply, err: err}:
			case <-runCtx.Done():
			}
		}(tid, tctx, tcancel, prompt)
	}

	renderChunk := func(chunk string, final bool) string {
		if activeMD == nil {
			activeMD = &mdState{}
		}
		activeMD.buf += chunk
		cut := len(activeMD.buf)
		if !final {
			if idx := strings.LastIndex(activeMD.buf, "\n"); idx >= 0 {
				cut = idx + 1
			} else {
				return ""
			}
		}
		ready := activeMD.buf[:cut]
		activeMD.buf = activeMD.buf[cut:]
		return renderAgentMarkdown(ready, &activeMD.fence, pr.bold, pr.dim)
	}

	var otaTicker *time.Ticker
	var otaTick <-chan time.Time
	disableP2POTA(tier, &ota, &otaTicker, &otaTick)
	otaCh := make(chan string, 1)
	var otaChecks p2pOTAChecks
	defer otaChecks.Stop()
	if otaAutoCheckEnabled(ota) {
		otaChecks.Start(runCtx, ota, otaCh)
		otaTicker = time.NewTicker(updateCheckEvery)
		defer otaTicker.Stop()
		otaTick = otaTicker.C
	}

	syncView()

	for {
		select {
		case <-runCtx.Done():
			if activeCancel != nil {
				activeCancel()
			}
			return 0, "", true

		case pev := <-pathEvents:
			if fatal := handlePathEvent(pev); fatal != nil {
				if activeCancel != nil {
					activeCancel()
				}
				return 1, "", true
			}
			syncView()

		case v := <-otaCh:
			if !otaAutoCheckEnabled(ota) {
				continue
			}
			if strings.HasPrefix(v, "auto:") {
				ver := strings.TrimPrefix(v, "auto:")
				newerVer = ver
				lastNotified = ver
				pr.line(pr.accent("◆ ") + fmt.Sprintf("auto-updated to %s (takes effect on next restart)", ver))
			} else if v != "" && v != lastNotified {
				newerVer = v
				lastNotified = v
			}
			syncView()

		case <-otaTick:
			if otaAutoCheckEnabled(ota) {
				otaChecks.Start(runCtx, ota, otaCh)
			}

		case ev := <-turnEvents:
			if ev.turnID != activeTurn {
				continue
			}
			lastSeen = time.Now()
			if ev.ask != nil {
				if tail := renderChunk("", true); tail != "" {
					pr.write(tail)
					if !strings.HasSuffix(tail, "\n") {
						pr.line("")
					}
				}
				decision, _ := promptAskInLive(runCtx, lv, pr, peerLabel, *ev.ask)
				if ev.askReply != nil {
					select {
					case ev.askReply <- p2pLiveAskReply{decision: decision}:
					default:
					}
				}
				syncView()
				continue
			}
			if ev.status != "" {
				pr.line(pr.accent("◆ ") + sanitize(ev.status))
				if fatal := drainPathEvents(); fatal != nil {
					if activeCancel != nil {
						activeCancel()
					}
					return 1, "", true
				}
				syncView()
				continue
			}
			if !ev.done {
				activeStreamed.WriteString(ev.delta)
				if rendered := renderChunk(ev.delta, false); rendered != "" {
					pr.write(rendered)
				}
				continue
			}
			if ev.err != nil {
				if tail := renderChunk("", true); tail != "" {
					pr.write(tail)
					if !strings.HasSuffix(tail, "\n") {
						pr.line("")
					}
				}
				if errors.Is(ev.err, context.DeadlineExceeded) {
					pr.line(pr.fail(fmt.Sprintf("✗ p2p turn timed out after %s: %v", turnTimeout, ev.err)))
				} else {
					pr.line(pr.fail("✗ p2p: " + sanitize(ev.err.Error())))
				}
			} else {
				remaining := ""
				if activeStreamed.Len() == 0 && ev.output != "" {
					remaining = ev.output
				}
				if rendered := renderChunk(remaining, true); rendered != "" {
					pr.write(rendered)
					if !strings.HasSuffix(rendered, "\n") {
						pr.line("")
					}
				}
				turns++
			}
			activeTurn = 0
			activeCancel = nil
			activeMD = nil
			if fatal := drainPathEvents(); fatal != nil {
				return 1, "", true
			}
			if ev.err != nil && errors.Is(ev.err, p2pwire.ErrFailClosed) && conn.IsClosed() {
				return 1, "", true
			}
			if len(queued) > 0 {
				next := queued[0]
				queued = queued[1:]
				startTurn(next)
			}
			syncView()

		case rawLine, ok := <-lines:
			if !ok {
				_ = drainPathEvents()
				if activeCancel != nil {
					activeCancel()
				}
				return 0, "", true
			}
			line := strings.TrimSpace(rawLine)
			if line == "" || line == cancelled {
				continue
			}
			if line == "/quit" || line == "/exit" {
				_ = drainPathEvents()
				if activeCancel != nil {
					activeCancel()
				}
				return 0, "", true
			}
			echoUserLine(line)

			if activeTurn != 0 && (line == "/reconnect" || strings.HasPrefix(line, "/reconnect ")) {
				pr.line(pr.fail("✗ finish or cancel the active turn before reconnecting"))
				continue
			}
			switchPeer, switchTransport, handled := handleP2PLiveCommand(
				runCtx, lv, pr, conn, ownerPub, &cfg, tierLabel, peerShort,
				&sessionID, store, ota, turnTimeout, turns, line,
			)
			if fatal := drainPathEvents(); fatal != nil {
				if activeCancel != nil {
					activeCancel()
				}
				return 1, "", true
			}
			if switchPeer != "" {
				if activeCancel != nil {
					activeCancel()
				}
				return 0, switchPeer, true
			}
			if switchTransport != "" {
				if activeTurn != 0 {
					pr.line(pr.fail("✗ finish or cancel the active turn before switching transport"))
					syncView()
					continue
				}
				newEP, serr := switchP2PSessionTransport(runCtx, conn, &cfg, switchTransport, &ota, &otaTicker, &otaTick, &otaChecks)
				if serr != nil {
					pr.line(pr.fail("✗ transport switch failed: " + sanitize(serr.Error())))
					if fatal := drainPathEvents(); fatal != nil {
						return 1, "", true
					}
					syncView()
					continue
				}
				ep = newEP
				tier = conn.Tier()
				if ota == nil {
					newerVer = ""
				}
				tierLabel = p2pTierLabel(tier)
				updateP2PLiveBanner(lv, pr, conn, tierLabel, ownerPub)
				pr.line(pr.accent("◆ ") + fmt.Sprintf("transport switched -> %s (%s · %s · session %s preserved)", cfg.transportName, tierLabel, ep.Bearer.Kind(), sessionID))
				pr.line(formatP2PConnectBanner(ep, ownerPub))
				if fatal := drainPathEvents(); fatal != nil {
					return 1, "", true
				}
				syncView()
				continue
			}
			if handled {
				syncView()
				continue
			}

			promptText := line
			if strings.HasPrefix(promptText, "//") {
				promptText = promptText[1:]
			}
			if activeTurn != 0 {
				queued = append(queued, promptText)
				pr.line(pr.dim("queued (waiting for current turn to finish)"))
				syncView()
			} else {
				startTurn(promptText)
			}
		}
	}
}
