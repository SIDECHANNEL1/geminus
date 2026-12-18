package chat

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
)

var (
	p2pClientTSNetReconnectDialCap  = 45 * time.Second
	p2pClientTSNetMidTurnRecoverCap = 30 * time.Second
	p2pStreamKeepaliveInterval      = 30 * time.Second
	p2pStreamKeepaliveWriteTimeout  = 10 * time.Second
	p2pReconnectSleep               = p2pSleepJitter
)

const (
	p2pClientReconnectMaxAttempts = 5
	p2pClientReconnectMinDelay    = 250 * time.Millisecond
	p2pClientReconnectMaxDelay    = 4 * time.Second
	p2pClientReconnectDialCap     = 15 * time.Second
	p2pClientMidTurnRecoverCap    = 10 * time.Second
)

type p2pPathEvent struct {
	Notice   string
	Report   p2p.TailscalePathReport
	HasPath  bool
	FatalErr error
}

func isTSNetConfig(cfg p2pConfig) bool {
	if cfg.transportSpec == nil || cfg.transportSpec.NormalizedDriver() != "tailscale" {
		return false
	}
	return p2p.ResolveTailscaleMode(*cfg.transportSpec) == "tsnet"
}

func configRequiresDirectTailscale(cfg p2pConfig) bool {
	if cfg.transportSpec == nil || cfg.transportSpec.NormalizedDriver() != "tailscale" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(cfg.transportSpec.Extra["require_direct"]), "true")
}

func isPermanentReconnectError(err error) bool {
	if err == nil {
		return false
	}
	return p2p.IsPermanentTailscaleError(err) ||
		errors.Is(err, p2pcrypto.ErrPeerUnauthorized) ||
		errors.Is(err, p2p.ErrInvalidTransport) ||
		errors.Is(err, p2pwire.ErrTargetPeerMismatch)
}

func formatDirectRequiredViolation(rep p2p.TailscalePathReport) error {
	reason := strings.TrimSpace(rep.InfeasibleReason)
	if reason == "" {
		reason = "direct UDP endpoint could not be verified"
	}
	return fmt.Errorf("%w: %w: path is %s (%s)", p2pwire.ErrFailClosed, p2p.ErrTailscaleDirectRequired, rep.StatusValue(), reason)
}

func formatReconnectRTT(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
}

func buildTailscalePathTransitionNotice(
	now time.Time,
	prev p2p.TailscalePathReport,
	hadPrev bool,
	next p2p.TailscalePathReport,
	hasNext bool,
) string {
	if !hadPrev || !hasNext {
		return ""
	}
	ts := now.Format("15:04:05")
	if prev.Kind == next.Kind {
		if next.Kind == p2p.PathDERP && prev.DERPLabel() != next.DERPLabel() {
			return fmt.Sprintf(
				"⚠ [%s] Tailscale DERP relay changed: DERP (%s) -> RELAYED via Tailscale DERP (%s) — direct UDP P2P infeasible",
				ts, prev.DERPLabel(), next.DERPLabel(),
			)
		}
		return ""
	}

	switch next.Kind {
	case p2p.PathDirect:
		epDesc := strings.TrimSpace(next.Endpoint)
		if rtt := formatReconnectRTT(next.Latency); rtt != "" && epDesc != "" {
			epDesc = fmt.Sprintf("%s, %s", epDesc, rtt)
		}
		if prev.Kind == p2p.PathDERP {
			return fmt.Sprintf("◆ [%s] Tailscale path upgraded: DERP (%s) -> DIRECT P2P (%s)", ts, prev.DERPLabel(), epDesc)
		}
		return fmt.Sprintf("◆ [%s] Tailscale path upgraded: UNVERIFIED -> DIRECT P2P (%s)", ts, epDesc)
	case p2p.PathDERP:
		fromLabel := "direct"
		if prev.Kind == p2p.PathUnknown {
			fromLabel = "UNVERIFIED"
		}
		return fmt.Sprintf(
			"⚠ [%s] Tailscale path degraded: %s -> RELAYED via Tailscale DERP (%s) — direct UDP P2P infeasible",
			ts, fromLabel, next.DERPLabel(),
		)
	default:
		fromLabel := string(prev.Kind)
		if prev.Kind == p2p.PathDERP {
			fromLabel = fmt.Sprintf("DERP (%s)", prev.DERPLabel())
		}
		return fmt.Sprintf("⚠ [%s] Tailscale path degraded: %s -> UNVERIFIED", ts, fromLabel)
	}
}

func reconnectDialTimeout(cfg p2pConfig) time.Duration {
	capTimeout := p2pClientReconnectDialCap
	if isTSNetConfig(cfg) {
		capTimeout = p2pClientTSNetReconnectDialCap
	}
	if cfg.timeout > 0 && cfg.timeout < capTimeout {
		return cfg.timeout
	}
	return capTimeout
}

func midTurnRecoverTimeout(cfg p2pConfig) time.Duration {
	capTimeout := p2pClientMidTurnRecoverCap
	if isTSNetConfig(cfg) {
		capTimeout = p2pClientTSNetMidTurnRecoverCap
	}
	if cfg.timeout > 0 && cfg.timeout < capTimeout {
		return cfg.timeout
	}
	return capTimeout
}

func isStreamKeepaliveBearer(kind string) bool {
	return kind == "tailscale-tsnet" || kind == "tailscale-system"
}

// p2pConnector owns the active fail-closed P2P Endpoint and its optional cover
// or stream-keepalive loop for a live chat session. When the underlying bearer
// closes due to a transient drop, it re-dials the exact configured P2P bearer,
// completes a fresh Hybrid PQ Noise_IK handshake, and re-evaluates live
// Tailscale direct-vs-DERP path truth without ever touching Honcho or
// downgrading the privacy tier.
type p2pConnector struct {
	runCtx  context.Context
	cfg     p2pConfig
	localID *p2pcrypto.PeerIdentity
	peerPub p2pcrypto.PeerPublic
	tier    p2pwire.TransportMode
	store   *p2pwire.LocalStore
	dialFn  func(context.Context, p2pConfig, *p2pcrypto.PeerIdentity, p2pcrypto.PeerPublic) (p2p.FrameConn, error)
	nowFn   func() time.Time

	opMu            sync.Mutex // Serializes reconnects and transport switches.
	mu              sync.Mutex
	ep              *p2p.Endpoint
	reconnects      int
	closed          bool
	coverCancel     context.CancelFunc
	coverDone       chan struct{}
	lastPath        p2p.TailscalePathReport
	hasPath         bool
	pathFatalErr    error
	pathObserver    func(p2pPathEvent)
	pendingNotices  []string
}

func newP2PConnector(
	runCtx context.Context,
	cfg p2pConfig,
	localID *p2pcrypto.PeerIdentity,
	peerPub p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	initial *p2p.Endpoint,
) *p2pConnector {
	if tier == p2pwire.ModeP2PPrivacyTier2 {
		cfg.tier = 2
	}
	if runCtx == nil {
		runCtx = context.Background()
	}
	c := &p2pConnector{
		runCtx:  runCtx,
		cfg:     cfg,
		localID: localID,
		peerPub: peerPub,
		tier:    tier,
		store:   store,
		ep:      initial,
		dialFn:  dialP2PBearer,
		nowFn:   time.Now,
	}
	if initial != nil && initial.Bearer != nil {
		if rep, ok := initial.PathReport(); ok {
			if rep.CheckedAt.IsZero() {
				ictx, icancel := context.WithTimeout(runCtx, p2pStreamKeepaliveWriteTimeout)
				if inspected, has, ierr := initial.InspectPath(ictx, true); ierr == nil && has {
					rep = inspected
				}
				icancel()
			}
			c.lastPath = rep
			c.hasPath = true
			if configRequiresDirectTailscale(cfg) && rep.Kind != p2p.PathDirect {
				c.pathFatalErr = formatDirectRequiredViolation(rep)
				c.closed = true
				_ = initial.Bearer.Close()
				return c
			}
		}
	}
	c.mu.Lock()
	c.startCoverLocked(initial)
	c.mu.Unlock()
	return c
}

func (c *p2pConnector) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func (c *p2pConnector) SetPathObserver(fn func(p2pPathEvent)) {
	c.mu.Lock()
	c.pathObserver = fn
	c.mu.Unlock()
}

func (c *p2pConnector) LastPathReport() (p2p.TailscalePathReport, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastPath, c.hasPath
}

func (c *p2pConnector) FatalError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pathFatalErr
}

func (c *p2pConnector) drainPendingNotices() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pendingNotices) == 0 {
		return nil
	}
	out := append([]string(nil), c.pendingNotices...)
	c.pendingNotices = nil
	return out
}

func (c *p2pConnector) recordTransitionLocked(next p2p.TailscalePathReport, hasNext bool, cfg p2pConfig) (notice string, fatalErr error, obs func(p2pPathEvent)) {
	obs = c.pathObserver
	prev, hadPrev := c.lastPath, c.hasPath
	c.lastPath, c.hasPath = next, hasNext
	if !hasNext {
		return "", nil, obs
	}
	ts := c.now()
	notice = buildTailscalePathTransitionNotice(ts, prev, hadPrev, next, true)
	if configRequiresDirectTailscale(cfg) && next.Kind != p2p.PathDirect {
		fatalErr = formatDirectRequiredViolation(next)
		c.pathFatalErr = fatalErr
		c.closed = true
		failLine := fmt.Sprintf(
			"✗ [%s] Tailscale require_direct violated: path is %s; closing session fail-closed",
			ts.Format("15:04:05"), next.NetworkPathSummary(),
		)
		if notice != "" {
			notice = notice + "\n" + failLine
		} else {
			notice = failLine
		}
	}
	if notice != "" && obs == nil {
		c.pendingNotices = append(c.pendingNotices, notice)
	}
	return notice, fatalErr, obs
}

func (c *p2pConnector) inspectEndpointPath(ctx context.Context, ep *p2p.Endpoint, allowDiscoProbe bool) (p2p.TailscalePathReport, bool, error) {
	if ep == nil || ep.Bearer == nil {
		return p2p.TailscalePathReport{Kind: p2p.PathUnknown}, false, nil
	}
	if ctx == nil {
		ctx = c.runCtx
	}
	timeout := p2pStreamKeepaliveWriteTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ictx, icancel := context.WithTimeout(ctx, timeout)
	rep, hasPath, err := ep.InspectPath(ictx, allowDiscoProbe)
	icancel()
	if !hasPath {
		return rep, false, nil
	}
	if err != nil {
		cached, ok := ep.PathReport()
		return cached, ok, err
	}

	c.mu.Lock()
	if c.closed || c.ep != ep {
		c.mu.Unlock()
		return rep, true, nil
	}
	notice, fatalErr, obs := c.recordTransitionLocked(rep, true, c.cfg)
	var cancelCover context.CancelFunc
	if fatalErr != nil && c.coverCancel != nil {
		cancelCover = c.coverCancel
		c.coverCancel = nil
	}
	c.mu.Unlock()

	if cancelCover != nil {
		cancelCover()
	}
	if fatalErr != nil && ep.Bearer != nil {
		_ = ep.Bearer.Close()
	}
	if obs != nil && (notice != "" || fatalErr != nil) {
		obs(p2pPathEvent{
			Notice:   notice,
			Report:   rep,
			HasPath:  true,
			FatalErr: fatalErr,
		})
	}
	return rep, true, fatalErr
}

// RefreshPath re-evaluates live path truth on the active endpoint (for example
// during /status or /proof), emitting a transition notice if the path shifted.
func (c *p2pConnector) RefreshPath(ctx context.Context, allowDiscoProbe bool) (p2p.TailscalePathReport, bool) {
	ep := c.Endpoint()
	if ep == nil {
		return c.LastPathReport()
	}
	rep, hasPath, _ := c.inspectEndpointPath(ctx, ep, allowDiscoProbe)
	if !hasPath {
		return ep.PathReport()
	}
	return rep, true
}

func (c *p2pConnector) startCoverLocked(ep *p2p.Endpoint) {
	if ep == nil || c.closed {
		return
	}
	var interval, timeout time.Duration
	passivePathCheck := false
	switch {
	case c.cfg.cover:
		interval = p2pCoverInterval
		timeout = c.cfg.timeout
		if timeout <= 0 {
			timeout = p2pDefaultTimeout
		}
		passivePathCheck = ep.Bearer != nil && isStreamKeepaliveBearer(ep.Bearer.Kind()) && p2pStreamKeepaliveInterval > 0
	case ep.Bearer != nil && isStreamKeepaliveBearer(ep.Bearer.Kind()) && p2pStreamKeepaliveInterval > 0:
		interval = p2pStreamKeepaliveInterval
		timeout = p2pStreamKeepaliveWriteTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		passivePathCheck = true
	default:
		return
	}
	coverCtx, coverCancel := context.WithCancel(c.runCtx)
	done := make(chan struct{})
	c.coverCancel = coverCancel
	c.coverDone = done
	isCoverMode := c.cfg.cover
	recheckEvery := p2pStreamKeepaliveInterval
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		lastPathCheck := c.now()
		for {
			select {
			case <-coverCtx.Done():
				return
			case <-ticker.C:
				tickCtx, tickCancel := context.WithTimeout(coverCtx, timeout)
				err := ep.SendEncrypted(tickCtx, p2pwire.StreamInteractive, p2pcrypto.FrameKindCover, nil)
				tickCancel()
				if err != nil {
					if coverCtx.Err() == nil && ep.Bearer != nil {
						_ = ep.Bearer.Close()
					}
					return
				}
				if passivePathCheck && (!isCoverMode || c.now().Sub(lastPathCheck) >= recheckEvery) {
					lastPathCheck = c.now()
					if _, _, perr := c.inspectEndpointPath(coverCtx, ep, false); perr != nil && errors.Is(perr, p2p.ErrTailscaleDirectRequired) {
						return
					}
				}
			}
		}
	}()
}

func (c *p2pConnector) detachCoverLocked() func() {
	cancel := c.coverCancel
	done := c.coverDone
	c.coverCancel = nil
	c.coverDone = nil
	return func() {
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
	}
}

func (c *p2pConnector) Endpoint() *p2p.Endpoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ep
}

func (c *p2pConnector) Config() p2pConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

func (c *p2pConnector) Tier() p2pwire.TransportMode {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tier
}

// SwitchTransport commits the endpoint, reconnect route and tier together.
// Session IDs belong to prompt envelopes and are never regenerated here.
func (c *p2pConnector) SwitchTransport(ctx context.Context, cfg p2pConfig, name string) (*p2p.Endpoint, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	if c.closed {
		fatal := c.pathFatalErr
		c.mu.Unlock()
		if fatal != nil {
			return nil, fatal
		}
		return nil, fmt.Errorf("%w: %w", p2pwire.ErrFailClosed, p2p.ErrClosed)
	}
	tier := c.tier
	c.mu.Unlock()
	newEP, newTier, err := switchP2PTransport(ctx, tier, &cfg, name, c.localID, c.peerPub, c.store)
	if err != nil {
		return nil, err
	}

	rep, hasPath, _ := newEP.InspectPath(ctx, true)
	if !hasPath {
		rep, hasPath = newEP.PathReport()
	}
	if hasPath && configRequiresDirectTailscale(cfg) && rep.Kind != p2p.PathDirect {
		_ = newEP.Bearer.Close()
		return nil, formatDirectRequiredViolation(rep)
	}

	c.mu.Lock()
	if c.closed {
		fatal := c.pathFatalErr
		c.mu.Unlock()
		_ = newEP.Bearer.Close()
		if fatal != nil {
			return nil, fatal
		}
		return nil, fmt.Errorf("%w: %w", p2pwire.ErrFailClosed, p2p.ErrClosed)
	}
	waitOldCover := c.detachCoverLocked()
	oldEP := c.ep
	c.ep, c.cfg, c.tier = newEP, cfg, newTier
	c.lastPath, c.hasPath = rep, hasPath
	obs := c.pathObserver
	c.startCoverLocked(newEP)
	c.mu.Unlock()

	waitOldCover()
	if oldEP != nil && oldEP.Bearer != nil {
		_ = oldEP.Bearer.Close()
	}
	if obs != nil && hasPath {
		obs(p2pPathEvent{Report: rep, HasPath: true})
	}
	return newEP, nil
}

func (c *p2pConnector) ReconnectCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reconnects
}

func (c *p2pConnector) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ep == nil {
		return true
	}
	return p2p.IsBearerClosed(c.ep.Bearer)
}

func (c *p2pConnector) Close() {
	c.mu.Lock()
	c.closed = true
	waitCover := c.detachCoverLocked()
	ep := c.ep
	c.ep = nil
	c.mu.Unlock()

	waitCover()
	if ep != nil && ep.Bearer != nil {
		_ = ep.Bearer.Close()
	}
}

// Reconnect dials a fresh bearer for the exact configured P2P tier and performs
// a new Hybrid PQ Noise_IK handshake with 5-attempt bounded jittered exponential
// backoff (250ms..4s), aborting immediately on permanent errors.
func (c *p2pConnector) Reconnect(ctx context.Context) (*p2p.Endpoint, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if ctx == nil {
		ctx = c.runCtx
	}
	c.mu.Lock()
	if c.closed {
		fatal := c.pathFatalErr
		c.mu.Unlock()
		if fatal != nil {
			return nil, fatal
		}
		return nil, fmt.Errorf("%w: %w", p2pwire.ErrFailClosed, p2p.ErrClosed)
	}
	waitCover := c.detachCoverLocked()
	oldEp := c.ep
	cfg := c.cfg
	tier := c.tier
	dialFn := c.dialFn
	c.mu.Unlock()

	waitCover()
	if oldEp != nil && oldEp.Bearer != nil {
		_ = oldEp.Bearer.Close()
	}
	if dialFn == nil {
		dialFn = dialP2PBearer
	}

	dialTimeout := reconnectDialTimeout(cfg)
	sleepFn := p2pReconnectSleep
	if sleepFn == nil {
		sleepFn = p2pSleepJitter
	}

	var lastErr error
	backoff := p2pClientReconnectMinDelay
	for attempt := 0; attempt < p2pClientReconnectMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %w", p2pwire.ErrFailClosed, err)
		}
		if attempt > 0 {
			if !sleepFn(ctx, backoff) {
				return nil, fmt.Errorf("%w: %w", p2pwire.ErrFailClosed, ctx.Err())
			}
			backoff *= 2
			if backoff > p2pClientReconnectMaxDelay {
				backoff = p2pClientReconnectMaxDelay
			}
		}

		hsCtx, hsCancel := context.WithTimeout(ctx, dialTimeout)
		bearer, err := dialFn(hsCtx, cfg, c.localID, c.peerPub)
		if err != nil {
			hsCancel()
			lastErr = err
			if isPermanentReconnectError(err) {
				break
			}
			continue
		}
		newEp, err := p2p.DialSession(hsCtx, bearer, c.localID, c.peerPub, tier, c.store)
		if err != nil {
			hsCancel()
			_ = bearer.Close()
			lastErr = err
			if isPermanentReconnectError(err) {
				break
			}
			continue
		}

		rep, hasPath, _ := newEp.InspectPath(hsCtx, true)
		hsCancel()
		if !hasPath {
			rep, hasPath = newEp.PathReport()
		}
		if hasPath && configRequiresDirectTailscale(cfg) && rep.Kind != p2p.PathDirect {
			_ = bearer.Close()
			lastErr = formatDirectRequiredViolation(rep)
			break
		}

		c.mu.Lock()
		if c.closed {
			fatal := c.pathFatalErr
			c.mu.Unlock()
			_ = bearer.Close()
			if fatal != nil {
				return nil, fatal
			}
			return nil, fmt.Errorf("%w: %w", p2pwire.ErrFailClosed, p2p.ErrClosed)
		}
		c.ep = newEp
		c.reconnects++
		notice, fatalErr, obs := c.recordTransitionLocked(rep, hasPath, cfg)
		if fatalErr != nil {
			c.mu.Unlock()
			_ = bearer.Close()
			if obs != nil {
				obs(p2pPathEvent{Notice: notice, Report: rep, HasPath: hasPath, FatalErr: fatalErr})
			}
			return nil, fatalErr
		}
		c.startCoverLocked(newEp)
		c.mu.Unlock()

		if obs != nil && (notice != "" || hasPath) {
			obs(p2pPathEvent{Notice: notice, Report: rep, HasPath: hasPath})
		}
		return newEp, nil
	}

	if lastErr == nil {
		lastErr = p2p.ErrBearerFailed
	}
	if errors.Is(lastErr, p2pwire.ErrFailClosed) {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: reconnect failed: %w", p2pwire.ErrFailClosed, lastErr)
}

// SendTurn executes one interactive P2P turn with fail-closed auto-recovery:
//   - If the bearer died while idle (or before the prompt left the socket),
//     it reconnects and sends the prompt transparently with zero duplicate execution.
//   - If the bearer died mid-turn after the prompt was already transmitted, it
//     never replays the non-idempotent prompt; instead it reconnects the bearer
//     for subsequent turns and reports the mid-turn drop cleanly.
func (c *p2pConnector) SendTurn(
	ctx context.Context,
	ownerPriv ed25519.PrivateKey,
	prompt p2pwire.PromptEnvelope,
	onDelta func(string),
	onAsk p2p.ClientAskHandler,
	onStatus func(string),
) (string, error) {
	notify := func(msg string) {
		if onStatus != nil && msg != "" {
			onStatus(msg)
		}
	}
	flushNotices := func() {
		for _, n := range c.drainPendingNotices() {
			notify(n)
		}
	}

	if fatal := c.FatalError(); fatal != nil {
		flushNotices()
		return "", fatal
	}

	ep := c.Endpoint()
	if ep == nil || p2p.IsBearerClosed(ep.Bearer) {
		notify("P2P connection closed; reconnecting…")
		var err error
		ep, err = c.Reconnect(ctx)
		flushNotices()
		if err != nil {
			return "", err
		}
		notify("P2P reconnected (fresh Noise_IK session)")
	}

	reply, err := ep.SendPromptAndRecvInteractive(ctx, ownerPriv, prompt, onDelta, onAsk)
	flushNotices()
	if err == nil {
		return reply, nil
	}

	if fatal := c.FatalError(); fatal != nil {
		return "", fatal
	}

	// Pre-send drop: the prompt never left the socket, so reconnecting and
	// sending once cannot duplicate remote side effects.
	if errors.Is(err, p2p.ErrPromptNotSent) && ctx.Err() == nil && !isPermanentReconnectError(err) {
		notify("P2P connection dropped before send; reconnecting…")
		newEp, rerr := c.Reconnect(ctx)
		flushNotices()
		if rerr != nil {
			return "", rerr
		}
		notify("P2P reconnected; sending prompt…")
		res, serr := newEp.SendPromptAndRecvInteractive(ctx, ownerPriv, prompt, onDelta, onAsk)
		flushNotices()
		return res, serr
	}

	// Mid-turn drop (not caller cancel / timeout / permanent error): never
	// replay the in-flight prompt, but restore the bearer immediately so the
	// next turn works.
	if ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) && !isPermanentReconnectError(err) &&
		(errors.Is(err, p2p.ErrClosed) || errors.Is(err, p2pwire.ErrFailClosed) || p2p.IsBearerClosed(ep.Bearer)) {
		recTimeout := midTurnRecoverTimeout(c.Config())
		recCtx, recCancel := context.WithTimeout(c.runCtx, recTimeout)
		_, rerr := c.Reconnect(recCtx)
		recCancel()
		flushNotices()
		if rerr == nil {
			notify("P2P reconnected for next turn (in-flight turn was not replayed)")
		}
	}
	return reply, err
}

func p2pSleepJitter(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		d += time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(d/4+1))
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
