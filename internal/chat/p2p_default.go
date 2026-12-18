package chat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
	"github.com/SIDECHANNEL1/geminus/internal/updates"
	"github.com/SIDECHANNEL1/geminus/internal/version"
)

const legacyHonchoDeprecationNotice = "⚠ [DEPRECATED] legacy Honcho transport is deprecated in v0.8.0-beta and scheduled for EOL in the next major release (v1.0.0). Default transport is P2P."

// defaultP2POTA implements p2pOTA for default P2P sessions (Tier 1) while
// keeping p2p_session.go free of internal/updates and net/http imports.
// Background startup and ticker polling are disabled by default unless
// explicitly enabled via cfg.P2P.AutoUpdateCheck; manual /update remains
// available on demand when --no-ota is not set.
type defaultP2POTA struct {
	client    *updates.Client
	exe       string
	autoCheck bool
}

func newDefaultP2POTA(autoCheck bool) p2pOTA {
	client, err := newStandaloneUpdateClient(os.Getenv)
	if err != nil {
		return nil
	}
	exe, _ := updates.Executable()
	if exe != "" {
		updates.Sweep(exe)
	}
	return &defaultP2POTA{client: client, exe: exe, autoCheck: autoCheck}
}

func (o *defaultP2POTA) AutoCheckEnabled() bool {
	return o != nil && o.autoCheck
}

func (o *defaultP2POTA) app(ctx context.Context) *App {
	return &App{
		ctx:     ctx,
		Updates: o.client,
		Exe:     o.exe,
	}
}

func (o *defaultP2POTA) Summary() string {
	if !o.autoCheck {
		return "on-demand"
	}
	a := o.app(context.Background())
	pin := a.pinnedVersion()
	if pin == "" {
		pin = "none"
	}
	auto := "off"
	if a.autoUpdateEnabled() {
		auto = "on"
	}
	return fmt.Sprintf("enabled (channel=%s pin=%s auto=%s)", a.activeChannel(), pin, auto)
}

func (o *defaultP2POTA) CheckNewer(ctx context.Context) (string, bool) {
	if !o.autoCheck {
		return "", false
	}
	a := o.app(ctx)
	if a.pinnedVersion() != "" {
		return "", false
	}
	checkCtx, cancel := context.WithTimeout(ctx, noticeLimit)
	defer cancel()
	m, err := o.client.LatestForChannel(checkCtx, a.activeChannel())
	if err != nil || !updates.Newer(version.Version, m.Version) {
		return "", false
	}
	return m.Version, a.autoUpdateEnabled()
}

func (o *defaultP2POTA) RunCommand(ctx context.Context, arg string) (string, bool, error) {
	a := o.app(ctx)
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return a.updateWithPolicy(false)
	}
	sub, rest, _ := strings.Cut(arg, " ")
	sub, rest = strings.ToLower(strings.TrimSpace(sub)), strings.TrimSpace(rest)
	switch sub {
	case "status":
		return a.updateStatusLine(), false, nil
	case "versions", "list":
		return a.formatVersionsCatalog()
	case "channel":
		if rest == "" {
			return fmt.Sprintf("channel=%s (switch with: /update channel latest|beta)", a.activeChannel()), false, nil
		}
		return a.runUpdateRequest(updateRequest{channel: rest})
	case "pin":
		if rest == "" {
			return fmt.Sprintf("pin=%s (set with: /update pin X.Y.Z[-beta.N])", emptyAsNone(a.pinnedVersion())), false, nil
		}
		return a.runUpdateRequest(updateRequest{pin: rest})
	case "unpin":
		return a.runUpdateRequest(updateRequest{unpin: true})
	case "auto", "auto_update":
		if rest == "" {
			state := "off"
			if a.autoUpdateEnabled() {
				state = "on"
			}
			return fmt.Sprintf("auto_update: %s (%s)", state, a.autoUpdateSource()), false, nil
		}
		cfg := a.localConfig()
		if strings.EqualFold(rest, "default") || strings.EqualFold(rest, "none") {
			cfg.AutoUpdate = nil
		} else {
			on, err := parseBoolToggle(rest)
			if err != nil {
				return "", false, errors.New("usage: /update auto on|off")
			}
			cfg.AutoUpdate = &on
		}
		if err := a.setLocalConfig(cfg); err != nil {
			return "", false, err
		}
		state := "off"
		if a.autoUpdateEnabled() {
			state = "on"
		}
		return fmt.Sprintf("auto_update: %s (saved locally)", state), false, nil
	default:
		return "", false, errors.New("usage: /update [status|channel latest|beta|pin VERSION|unpin|versions|auto on|off]")
	}
}

func validateDefaultP2PKeyPaths(peer profile.LocalP2PPeer, targetName, home string) error {
	checkFile := func(p string) bool {
		p = strings.TrimSpace(p)
		if p == "" {
			return false
		}
		info, err := os.Stat(p)
		return err == nil && !info.IsDir()
	}

	if !checkFile(peer.PeerPub) {
		expected := peer.PeerPub
		if strings.TrimSpace(expected) == "" {
			if strings.TrimSpace(home) != "" {
				expected = filepath.Join(home, "p2p", "peers", sanitize(targetName)+".pub.json")
			} else {
				expected = filepath.Join("<HERMES_HOME>", "p2p", "peers", sanitize(targetName)+".pub.json")
			}
		}
		return fmt.Errorf("fail-closed: missing trusted public key for peer %q (%s); run 'geminus p2p trust %s <pub.json>'", sanitize(targetName), expected, sanitize(targetName))
	}

	var missingLocal []string
	if !checkFile(peer.Identity) {
		expected := peer.Identity
		if strings.TrimSpace(expected) == "" {
			if strings.TrimSpace(home) != "" {
				expected = filepath.Join(home, "p2p", "identity.key")
			} else {
				expected = filepath.Join("<HERMES_HOME>", "p2p", "identity.key")
			}
		}
		missingLocal = append(missingLocal, fmt.Sprintf("identity key (%s)", expected))
	}
	if !checkFile(peer.OwnerKey) {
		expected := peer.OwnerKey
		if strings.TrimSpace(expected) == "" {
			if strings.TrimSpace(home) != "" {
				expected = filepath.Join(home, profile.HumanKeyFile)
			} else {
				expected = filepath.Join("<HERMES_HOME>", profile.HumanKeyFile)
			}
		}
		missingLocal = append(missingLocal, fmt.Sprintf("owner signing key (%s)", expected))
	}
	if len(missingLocal) > 0 {
		return fmt.Errorf("fail-closed: missing local %s; run 'geminus p2p init' first", strings.Join(missingLocal, " and "))
	}
	return nil
}

// runDefaultP2PSession executes a single Tailscale-default P2P session for
// targetName (failing closed if peer keys or local keys are missing). When the
// user switches peers via /persona, nextPeer is returned non-empty so the
// caller's fail-closed router can connect to the new trusted P2P peer.
func runDefaultP2PSession(
	ctx context.Context,
	req request,
	cfg profile.LocalConfig,
	home string,
	targetName string,
	harnessOverride string,
	cwdOverride string,
	in io.Reader,
	sharedLines <-chan string,
	out, errw io.Writer,
) (code int, nextPeer string) {
	peer, ok := cfg.ResolveP2PPeerIn(targetName, home)
	if !ok {
		fmt.Fprintln(errw, formatUntrustedPeerGuidance(targetName, home))
		return 1, ""
	}
	if kerr := validateDefaultP2PKeyPaths(peer, targetName, home); kerr != nil {
		fmt.Fprintf(errw, "geminus: p2p: %v\n", kerr)
		return 1, ""
	}
	knownPeers := cfg.ListP2PPeers(home)
	sort.Strings(knownPeers)

	saveUI := func(postHuman, clawd *bool) error {
		cur, lerr := profile.LoadLocalConfig()
		if lerr != nil {
			return lerr
		}
		if postHuman != nil {
			v := *postHuman
			cur.PostHuman = &v
		}
		if clawd != nil {
			v := *clawd
			cur.Clawd = &v
		}
		return profile.SaveLocalConfig(cur)
	}

	postHuman := cfg.PostHuman != nil && *cfg.PostHuman
	clawdOn := cfg.Clawd != nil && *cfg.Clawd
	if req.clawd {
		clawdOn = true
	} else if req.noClawd {
		clawdOn = false
	} else if raw := strings.TrimSpace(os.Getenv(clawdEnv)); raw != "" {
		if b, berr := parseBoolToggle(raw); berr == nil {
			clawdOn = b
		}
	}

	activeTransport, activeSpec, allTransports, terr := resolvePeerTransports(peer, req.transport)
	if terr != nil {
		fmt.Fprintf(errw, "geminus: p2p: %v\n", terr)
		return 1, ""
	}
	var legacyNotice string
	if strings.TrimSpace(req.transport) == "" && activeTransport == "tailscale" && peer.IgnoredLegacyTransport && peer.LegacyTransportNotice != "" {
		legacyNotice = peer.LegacyTransportNotice
	}

	isTier2 := peer.IsTier2() || (activeSpec != nil && (activeSpec.Tier == 2 || activeSpec.NormalizedDriver() == "tor"))
	var listPeersFn func(context.Context) []peerEntry
	if !isTier2 {
		listPeersFn = func(lctx context.Context) []peerEntry {
			curCfg, lerr := profile.LoadLocalConfig()
			if lerr != nil {
				curCfg = cfg
			}
			peers, _, _ := discoverUnifiedPeers(lctx, curCfg, home, false)
			return peers
		}
	}

	p2pCfg := p2pConfig{
		enabled:         true,
		peerName:        targetName,
		tier:            peer.Tier,
		identity:        peer.Identity,
		peerPub:         peer.PeerPub,
		ownerKey:        peer.OwnerKey,
		udpAddr:         peer.UDP,
		relayURL:        peer.Relay,
		hop1URL:         peer.Hop1,
		hop2URL:         peer.Hop2,
		slotIn:          peer.SlotIn,
		slotOut:         peer.SlotOut,
		torSOCKS5:       peer.TorSOCKS5,
		onionAddr:       peer.Onion,
		transportName:   activeTransport,
		transportSpec:   activeSpec,
		transports:      allTransports,
		storeDir:        peer.StoreDir,
		runtime:         peer.Runtime,
		cwd:             peer.CWD,
		model:           peer.Model,
		effort:          peer.Effort,
		mode:            peer.Mode,
		postHuman:       postHuman,
		clawd:           clawdOn,
		knownPeers:      knownPeers,
		listPeers:       listPeersFn,
		allowLegacyHint: !isTier2,
		legacyNotice:    legacyNotice,
		saveUI:          saveUI,
		timeout:         p2pDefaultTimeout,
		turnTimeout:     p2pDefaultTurnTimeout,
		sharedLines:     sharedLines,
	}
	if peer.Cover != nil {
		p2pCfg.cover = *peer.Cover
	}
	if harnessOverride != "" {
		p2pCfg.runtime = harnessOverride
	}
	if p2pCfg.runtime == "" {
		p2pCfg.runtime = "hermes"
	}
	if cwdOverride != "" {
		p2pCfg.cwd = cwdOverride
	}
	if p2pCfg.cwd == "" {
		p2pCfg.cwd = "."
	}

	// Default P2P Tier 1 keeps on-demand /update enabled unless --no-ota is
	// passed, while background startup/ticker polling stays disabled unless
	// explicitly opted in via cfg.P2P.AutoUpdateCheck. Tier 2 (Tor) strictly
	// disables OTA completely to preserve P-CERT Tier 2 isolation.
	var ota p2pOTA
	if !req.noOTA && !isTier2 {
		ota = newDefaultP2POTA(cfg.P2PAutoUpdateCheckEnabled())
	}
	return runP2PWithConfig(ctx, p2pCfg, ota, in, out, errw)
}

func formatVerifyPeerPathTruth(ctx context.Context, ins p2p.TailscaleInspector, peer profile.LocalP2PPeer) string {
	if peer.IsTier2() {
		return "Tier 2 Tor (.onion; anonymous circuit, NOT direct P2P)"
	}
	if ins == nil {
		return "UNVERIFIED (Tailscale LocalAPI unavailable)"
	}
	vctx, cancel := context.WithTimeout(ctx, tailscaleDiscoveryTimeout)
	defer cancel()

	info, err := ins.ResolvePeer(vctx, peer.Name, peer.TailscaleNode)
	if err != nil {
		switch {
		case errors.Is(err, p2p.ErrTailscaleNeedsLogin), errors.Is(err, p2p.ErrTailscaleNotLoggedIn):
			return "UNVERIFIED (Tailscale not logged in; run 'tailscale up')"
		case errors.Is(err, p2p.ErrTailscaleKeyExpired):
			return "UNVERIFIED (Tailscale node key expired)"
		case errors.Is(err, p2p.ErrTailscalePeerOffline):
			return "UNVERIFIED (Tailscale peer offline)"
		case errors.Is(err, p2p.ErrTailscalePeerNotFound):
			return "UNVERIFIED (peer not found in local tailnet)"
		default:
			return "UNVERIFIED (Tailscale LocalAPI unavailable; direct P2P not claimed)"
		}
	}

	rep, ierr := ins.InspectPeerPath(vctx, info.IP)
	if ierr != nil {
		return "UNVERIFIED (Tailscale path inspection failed; direct P2P not claimed)"
	}
	switch rep.Kind {
	case p2p.PathDirect:
		if rtt := formatTailscaleDiscoveryRTT(rep.Latency); rtt != "" {
			return fmt.Sprintf("DIRECT P2P (%s, %s) -> %s:%d", rep.Endpoint, rtt, info.IP, profile.DefaultTailscalePort)
		}
		return fmt.Sprintf("DIRECT P2P (%s) -> %s:%d", rep.Endpoint, info.IP, profile.DefaultTailscalePort)
	case p2p.PathDERP:
		if rtt := formatTailscaleDiscoveryRTT(rep.Latency); rtt != "" {
			return fmt.Sprintf("⚠ RELAYED via Tailscale DERP (%s) — direct UDP P2P infeasible (rtt=%s)", rep.DERPLabel(), rtt)
		}
		return fmt.Sprintf("⚠ RELAYED via Tailscale DERP (%s) — direct UDP P2P infeasible", rep.DERPLabel())
	default:
		return "UNVERIFIED (Tailscale LocalAPI reported no verified direct UDP endpoint)"
	}
}

// runVerifyCommand runs `geminus verify`: proves the compiled P2P stack out of
// the box and prints local Tailscale P2P readiness, live peer path truth where
// reachable, and OTA channel/pin configuration.
func runVerifyCommand(ctx context.Context, out, errw io.Writer) int {
	if err := p2p.RunSelfVerify(ctx, out); err != nil {
		fmt.Fprintf(errw, "geminus: verify: %v\n", sanitize(err.Error()))
		return 1
	}
	cfg, _ := profile.LoadLocalConfig()
	home, _ := profile.HermesHome()
	peers := cfg.ListP2PPeers(home)
	sort.Strings(peers)
	ch := cfg.Channel
	if ch == "" {
		if updates.IsBetaRelease(version.Version) {
			ch = updates.ChannelBeta
		} else {
			ch = updates.ChannelLatest
		}
	}
	pin := emptyAsNone(cfg.PinnedVersion)
	bgOTA := "disabled (on-demand only)"
	if cfg.P2PAutoUpdateCheckEnabled() {
		bgOTA = "enabled"
	}
	fmt.Fprintf(out, "Default transport: P2P · Tailscale P2P (mode=%s, port=%d, fail-closed; zero silent Honcho/relay fallback)\n",
		cfg.EffectiveTailscaleMode(), profile.DefaultTailscalePort)
	fmt.Fprintf(out, "Runtime:           %s (%s/%s)\n", version.Version, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(out, "OTA config:        channel=%s pin=%s background_ota=%s\n", ch, pin, bgOTA)
	if len(peers) == 0 {
		fmt.Fprintf(out, "Configured P2P peers: (none; run 'geminus p2p init' and 'geminus p2p trust <PEER> <pub.json>')\n")
		return 0
	}
	fmt.Fprintf(out, "Configured P2P peers (%d): %s\n", len(peers), strings.Join(peers, ", "))
	ins := p2p.SystemTailscaleInspector()
	for _, name := range peers {
		peer, ok := cfg.ResolveP2PPeerIn(name, home)
		if !ok {
			continue
		}
		fmt.Fprintf(out, "  - %-14s %s\n", name+":", formatVerifyPeerPathTruth(ctx, ins, peer))
	}
	return 0
}
