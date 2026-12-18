package chat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/honcho"
	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
	"github.com/SIDECHANNEL1/geminus/internal/version"
	"github.com/SIDECHANNEL1/geminus/internal/wire"
)

const (
	unifiedDiscoveryTimeout   = 5 * time.Second
	tailscaleDiscoveryTimeout = 1500 * time.Millisecond
)

// peerEntry describes a peer discovered across local P2P trust files/routes
// and (only when legacy Honcho mode is explicitly opted into) Honcho.
type peerEntry struct {
	Name             string
	HasP2P           bool
	IsTier2          bool
	TailscaleSummary string
	InHoncho         bool
	Local            bool
	Reported         bool
	Harnesses        []wire.Harness
	Seen             time.Time
	Home             string
}

func isLegacyTransport(transport string) bool {
	t := strings.ToLower(strings.TrimSpace(transport))
	return t == "legacy-honcho" || t == "honcho"
}

func formatTailscaleDiscoveryRTT(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
}

func summarizeLocalTailscalePeer(
	ctx context.Context,
	ins p2p.TailscaleInspector,
	peerName, overrideNode string,
) (summary string, daemonUnavailable bool) {
	if ins == nil {
		return "", true
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, tailscaleDiscoveryTimeout)
	defer cancel()

	info, err := ins.ResolvePeer(tctx, peerName, overrideNode)
	if err != nil {
		switch {
		case errors.Is(err, p2p.ErrTailscaleNeedsLogin), errors.Is(err, p2p.ErrTailscaleNotLoggedIn):
			return "tailscale not logged in", true
		case errors.Is(err, p2p.ErrTailscaleUnavailable):
			return "", true
		case errors.Is(err, p2p.ErrTailscaleKeyExpired):
			return "tailscale key expired", false
		case errors.Is(err, p2p.ErrTailscalePeerOffline):
			return "tailscale offline", false
		case errors.Is(err, p2p.ErrTailscalePeerNotFound):
			return "not found in tailnet", false
		case errors.Is(err, p2p.ErrTailscaleAmbiguousPeer):
			return "ambiguous tailnet hostname", false
		default:
			return "", false
		}
	}

	rep, ierr := ins.InspectPeerPathStatusOnly(tctx, info.IP)
	if ierr == nil {
		switch rep.Kind {
		case p2p.PathDirect:
			if rtt := formatTailscaleDiscoveryRTT(rep.Latency); rtt != "" {
				return fmt.Sprintf("tailscale online (%s) · DIRECT P2P (%s, %s)", info.IP, rep.Endpoint, rtt), false
			}
			return fmt.Sprintf("tailscale online (%s) · DIRECT P2P (%s)", info.IP, rep.Endpoint), false
		case p2p.PathDERP:
			return fmt.Sprintf("tailscale online (%s) · RELAYED via Tailscale DERP (%s)", info.IP, rep.DERPLabel()), false
		}
	}
	if info.CurAddr != "" && info.PeerRelay == "" {
		return fmt.Sprintf("tailscale online (%s) · DIRECT P2P (%s)", info.IP, info.CurAddr), false
	}
	if info.Relay != "" {
		return fmt.Sprintf("tailscale online (%s · DERP %s)", info.IP, info.Relay), false
	}
	return fmt.Sprintf("tailscale online (%s)", info.IP), false
}

// discoverUnifiedPeers returns the sorted list of trusted local P2P peers
// (enriched with local Tailscale reachability/path summaries when available)
// and, strictly when includeHoncho is true, peers from the legacy Honcho
// workspace directory.
func discoverUnifiedPeers(
	ctx context.Context,
	cfg profile.LocalConfig,
	home string,
	includeHoncho bool,
) (peers []peerEntry, honchoDefault string, workspace string) {
	byName := map[string]*peerEntry{}
	ins := p2p.SystemTailscaleInspector()
	daemonDown := ins == nil
	for _, name := range cfg.ListP2PPeers(home) {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		entry := &peerEntry{Name: name, HasP2P: true}
		if peerCfg, ok := cfg.ResolveP2PPeerIn(name, home); ok {
			if peerCfg.IsTier2() {
				entry.IsTier2 = true
			} else if !daemonDown {
				summary, unavail := summarizeLocalTailscalePeer(ctx, ins, name, peerCfg.TailscaleNode)
				entry.TailscaleSummary = summary
				if unavail && summary == "" {
					daemonDown = true
				}
			}
		}
		byName[name] = entry
	}

	if includeHoncho {
		if prof, err := profile.Load(); err == nil {
			workspace = prof.Workspace
			client, cerr := honcho.New(prof.BaseURL, prof.Workspace, prof.APIKey)
			if cerr == nil && prof.E2EEURL != "" {
				client, cerr = client.WithE2EE(prof.E2EEURL, prof.Secret)
			}
			if cerr == nil {
				dctx, cancel := context.WithTimeout(ctx, unifiedDiscoveryTimeout)
				hPeers, perr := client.Peers(dctx)
				cancel()
				if perr == nil {
					hAuth := wire.HumanAuth{
						Secret:         prof.Secret,
						Priv:           prof.HumanKey,
						Pub:            prof.HumanPubKey,
						Pubs:           prof.HumanPubKeys,
						RequireEd25519: prof.RequireEd25519,
					}
					for _, peer := range hPeers {
						if peer.ID == prof.Human {
							defs, _, _ := wire.OpenDefaultsWith(hAuth, prof.Human, peer.Metadata[wire.DefaultsKey])
							honchoDefault = strings.TrimSpace(defs.Persona)
							continue
						}
						if !prof.IsAgent(peer.ID) {
							continue
						}
						entry := byName[peer.ID]
						if entry == nil {
							entry = &peerEntry{Name: peer.ID}
							byName[peer.ID] = entry
						}
						entry.InHoncho = true
						entry.Local = peer.ID == prof.Local
						if card, ok := wire.ParseNodeCard(prof.Secret, peer.ID, peer.Metadata[wire.NodeKey]); ok {
							entry.Reported = true
							entry.Harnesses = card.Harnesses
							entry.Seen = time.Unix(card.TS, 0)
							entry.Home = card.CWD
						}
					}
				}
			}
		}
	}

	peers = make([]peerEntry, 0, len(byName))
	for _, e := range byName {
		peers = append(peers, *e)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
	return peers, honchoDefault, workspace
}

func peerEntryDesc(e peerEntry, now time.Time) string {
	badge := "[Honcho]"
	if e.HasP2P {
		badge = "[P2P]"
	}
	if !e.InHoncho {
		switch {
		case e.IsTier2:
			return fmt.Sprintf("%-13s  P2P peer · tor (.onion, tier2)  %s", "REMOTE", badge)
		case e.TailscaleSummary != "":
			return fmt.Sprintf("%-13s  P2P peer · %s  %s", "REMOTE", e.TailscaleSummary, badge)
		default:
			return fmt.Sprintf("%-13s  P2P peer  %s", "REMOTE", badge)
		}
	}
	loc := "REMOTE"
	if e.Local {
		loc = "THIS COMPUTER"
	}
	if !e.Reported {
		return fmt.Sprintf("%-13s  no bridge has reported from this computer  %s", loc, badge)
	}
	ids := make([]string, len(e.Harnesses))
	for i, h := range e.Harnesses {
		ids[i] = h.ID
	}
	hList := strings.Join(ids, " ")
	if hList == "" {
		hList = "no agent program found"
	}
	if e.TailscaleSummary != "" {
		return fmt.Sprintf("%-13s  %s  (bridge seen %s · %s)  %s", loc, hList, since(now.Sub(e.Seen)), e.TailscaleSummary, badge)
	}
	return fmt.Sprintf("%-13s  %s  (bridge seen %s)  %s", loc, hList, since(now.Sub(e.Seen)), badge)
}

func peerMenuItems(peers []peerEntry, current string, now time.Time) []menuItem {
	items := make([]menuItem, 0, len(peers))
	for _, e := range peers {
		items = append(items, menuItem{
			value:   e.Name,
			label:   e.Name,
			desc:    peerEntryDesc(e, now),
			current: e.Name == current,
		})
	}
	return items
}

func peerOptions(peers []peerEntry, now time.Time) []option {
	opts := make([]option, 0, len(peers))
	for _, e := range peers {
		opts = append(opts, option{key: e.Name, text: peerEntryDesc(e, now)})
	}
	return opts
}

func formatMissingPeersGuidance(home string) string {
	peersDir := "<HERMES_HOME>/p2p/peers"
	if strings.TrimSpace(home) != "" {
		peersDir = filepath.Join(home, "p2p", "peers")
	}
	return fmt.Sprintf(
		"geminus: p2p: fail-closed: no trusted P2P peers found in %s (run 'geminus p2p init' to generate local keys, then 'geminus p2p trust <PEER> <pub.json>' to trust a peer)",
		peersDir,
	)
}

func formatUntrustedPeerGuidance(peerName, home string) string {
	safe := sanitize(strings.TrimSpace(peerName))
	if safe == "" {
		safe = "<PEER>"
	}
	pubPath := filepath.Join("<HERMES_HOME>", "p2p", "peers", safe+".pub.json")
	if strings.TrimSpace(home) != "" {
		pubPath = filepath.Join(home, "p2p", "peers", safe+".pub.json")
	}
	return fmt.Sprintf(
		"geminus: p2p: fail-closed: peer %q has no trusted public key at %s (run 'geminus p2p init' if local keys are not yet initialized, then 'geminus p2p trust %s <pub.json>'; silent fallback to Honcho or legacy relays is disabled)",
		safe, pubPath, safe,
	)
}

func runPersonaListCommand(ctx context.Context, req request, out, errw io.Writer) int {
	cfg, _ := profile.LoadLocalConfig()
	if req.legacyHoncho || isLegacyTransport(cfg.Transport) {
		code, _ := runHonchoSession(ctx, req, false, strings.NewReader(""), nil, out, errw)
		return code
	}
	return runUnifiedPersonaList(ctx, out, errw)
}

func runUnifiedPersonaList(ctx context.Context, out, errw io.Writer) int {
	cfg, _ := profile.LoadLocalConfig()
	home, _ := profile.HermesHome()
	peers, _, _ := discoverUnifiedPeers(ctx, cfg, home, false)
	pr := newPrinter(out, isTerminal(out) && os.Getenv("NO_COLOR") == "")
	if len(peers) == 0 {
		fmt.Fprintln(errw, formatMissingPeersGuidance(home))
		return 1
	}
	pr.line(pr.bold("Personas (Tailscale P2P)"))
	pr.showOptions(peerOptions(peers, time.Now()))
	return 0
}

// pickUnifiedPeer prompts the user to select a peer from the unified P2P +
// Honcho peer list. On a terminal it opens geminus's full-screen select menu
// and cleanly releases the terminal (including its cancellable input reader)
// before returning. In line/piped mode it reads from sharedLines so subsequent
// lines stay intact for the chosen session.
func pickUnifiedPeer(
	ctx context.Context,
	peers []peerEntry,
	workspace string,
	cfg profile.LocalConfig,
	req request,
	in io.Reader,
	sharedLines <-chan string,
	out io.Writer,
) (string, bool) {
	if len(peers) == 0 {
		return "", false
	}
	now := time.Now()
	clawdOn := cfg.Clawd != nil && *cfg.Clawd
	if req.clawd {
		clawdOn = true
	} else if req.noClawd {
		clawdOn = false
	} else if raw := strings.TrimSpace(os.Getenv(clawdEnv)); raw != "" {
		if b, err := parseBoolToggle(raw); err == nil {
			clawdOn = b
		}
	}

	if lv, pr, _, runCtx, stop, ok := startP2PLive(ctx, in, out, clawdOn); ok {
		defer stop()
		subtitle := "Trusted Tailscale P2P peers · honcho=disabled"
		if workspace != "" {
			subtitle = "P2P + Honcho workspace " + oneLine(workspace)
		}
		if lv.banner != nil {
			lv.mu.Lock()
			lv.banner.lines = []string{
				pr.bold("geminus") + pr.dim(" "+version.Version),
				pr.dim(subtitle),
			}
			lv.draw()
			lv.mu.Unlock()
		}
		picked, chosen := lv.selectOption(runCtx, menuConfig{
			title:             "Select peer",
			subtitle:          subtitle,
			searchPlaceholder: "Type to filter peers…",
			items:             peerMenuItems(peers, "", now),
		})
		if !chosen || strings.TrimSpace(picked) == "" {
			return "", false
		}
		return strings.TrimSpace(picked), true
	}

	// Non-TTY / piped line mode.
	pr := newPrinter(out, isTerminal(out) && os.Getenv("NO_COLOR") == "")
	title := "Personas (Tailscale P2P)"
	if workspace != "" {
		title = "Personas (P2P + Honcho workspace " + oneLine(workspace) + ")"
	}
	opts := peerOptions(peers, now)
	pr.line(pr.bold(title))
	pr.showOptions(opts)
	lines := sharedLines
	if lines == nil {
		lines = readLines(in)
	}
	echo := !isTerminal(in)
	for {
		pr.write("persona ❯ ")
		select {
		case <-ctx.Done():
			pr.line("")
			return "", false
		case raw, ok := <-lines:
			if !ok {
				pr.line("")
				return "", false
			}
			if echo {
				pr.write(raw + "\n")
			}
			typed := strings.TrimSpace(raw)
			if typed == "/quit" || typed == "/exit" {
				return "", false
			}
			if picked := match(opts, typed); picked != "" {
				return picked, true
			}
			if typed != "" {
				pr.line(pr.fail(fmt.Sprintf("✗ no persona %q here; type a number or a name from the list", typed)))
			}
		}
	}
}

func handleP2PLinePersona(ctx context.Context, line string, cfg p2pConfig, out io.Writer) (nextPeer string, handled bool) {
	_, arg, _ := strings.Cut(line, " ")
	arg = strings.TrimSpace(arg)
	if arg != "" {
		if arg == cfg.peerName {
			fmt.Fprintf(out, "already connected to %s\n", arg)
			return "", true
		}
		return arg, true
	}
	if cfg.listPeers != nil {
		peers := cfg.listPeers(ctx)
		now := time.Now()
		for i, p := range peers {
			mark := ""
			if p.Name == cfg.peerName {
				mark = " (current)"
			}
			fmt.Fprintf(out, "  %d  %-10s  %s%s\n", i+1, p.Name, peerEntryDesc(p, now), mark)
		}
		return "", true
	}
	if len(cfg.knownPeers) > 0 {
		for i, p := range cfg.knownPeers {
			mark := ""
			if p == cfg.peerName {
				mark = " (current)"
			}
			fmt.Fprintf(out, "  %d  %s%s\n", i+1, p, mark)
		}
		return "", true
	}
	fmt.Fprintf(out, "current peer: %s\n", cfg.peerName)
	return "", true
}

// runUnifiedSession routes normal geminus invocations fail-closed over
// Tailscale-default P2P with zero silent fallback to Honcho, Sibyl relays,
// Nostr, or push. Legacy Honcho is used strictly when --legacy-honcho (or
// geminus.json transport: "legacy-honcho") is explicitly requested.
func runUnifiedSession(ctx context.Context, req request, in io.Reader, out, errw io.Writer) int {
	var sharedLines <-chan string
	if !isTerminal(in) {
		sharedLines = readLines(in)
	}

	targetName := strings.TrimSpace(req.persona)
	harnessOverride := req.harness
	cwdOverride := req.cwd
	resumeID := req.resume
	resumeLatest := req.latest

	for {
		cfg, lerr := profile.LoadLocalConfig()
		if lerr != nil {
			fmt.Fprintf(errw, "geminus: %s\n", sanitize(lerr.Error()))
			return 1
		}
		home, _ := profile.HermesHome()
		useLegacyOnly := req.legacyHoncho || isLegacyTransport(cfg.Transport)

		if useLegacyOnly {
			honchoReq := req
			honchoReq.persona = targetName
			honchoReq.harness = harnessOverride
			honchoReq.cwd = cwdOverride
			honchoReq.resume = resumeID
			honchoReq.latest = resumeLatest
			code, nextPeer := runHonchoSession(ctx, honchoReq, false, in, sharedLines, out, errw)
			if nextPeer == "" {
				return code
			}
			targetName = nextPeer
			harnessOverride = ""
			cwdOverride = ""
			resumeID = ""
			resumeLatest = false
			continue
		}

		if resumeID != "" || resumeLatest {
			fmt.Fprintln(errw, "geminus: p2p: fail-closed: --continue and --resume apply only to deprecated Honcho sessions (pass --legacy-honcho explicitly, or use /new <session-id> in P2P)")
			return 1
		}

		if targetName == "" {
			if explicit := cfg.ExplicitDefaultP2PPeer(); explicit != "" {
				targetName = explicit
			}
		}

		if targetName == "" {
			peers, _, _ := discoverUnifiedPeers(ctx, cfg, home, false)
			switch {
			case len(peers) == 0:
				fmt.Fprintln(errw, formatMissingPeersGuidance(home))
				return 1
			case len(peers) == 1:
				targetName = peers[0].Name
			default:
				picked, ok := pickUnifiedPeer(ctx, peers, "", cfg, req, in, sharedLines, out)
				if !ok {
					return 0
				}
				targetName = picked
			}
		}

		if _, ok := cfg.ResolveP2PPeerIn(targetName, home); !ok {
			fmt.Fprintln(errw, formatUntrustedPeerGuidance(targetName, home))
			return 1
		}

		code, nextPeer := runDefaultP2PSession(
			ctx, req, cfg, home, targetName, harnessOverride, cwdOverride,
			in, sharedLines, out, errw,
		)
		if nextPeer == "" {
			return code
		}
		targetName = nextPeer
		harnessOverride = ""
		cwdOverride = ""
		resumeID = ""
		resumeLatest = false
	}
}

func (a *App) hasP2PRoute(name string) bool {
	if !a.allowP2PSwitch {
		return false
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	cfg := a.localConfig()
	if isLegacyTransport(cfg.Transport) {
		return false
	}
	home, _ := profile.HermesHome()
	_, ok := cfg.ResolveP2PPeerIn(name, home)
	return ok
}

func (a *App) p2pPeerSet() map[string]bool {
	if !a.allowP2PSwitch {
		return nil
	}
	cfg := a.localConfig()
	if isLegacyTransport(cfg.Transport) {
		return nil
	}
	home, _ := profile.HermesHome()
	names := cfg.ListP2PPeers(home)
	if len(names) == 0 {
		return nil
	}
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out
}

