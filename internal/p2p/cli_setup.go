//go:build !notsnet

package p2p

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func init() {
	interactiveTSNetLoginHook = runInteractiveTSNetLoginReal
}

func runInteractiveTSNetLoginReal(ctx context.Context, cfg tsnetInteractiveLoginConfig, stdout io.Writer) error {
	if !isInteractiveTTYFn(os.Stdin, stdout) {
		return errors.New("tsnet-login requires an interactive TTY on both stdin and stdout (refusing to run when piped or redirected; never write login URLs to logs/pipes; prefer default OS Tailscale mode=system with 'tailscale up')")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}

	lock, err := tryLockTSNetDir(cfg.StateDir)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	spec := TransportSpec{
		Driver:     "tailscale",
		Mode:       tailscaleModeTSNet,
		StateDir:   cfg.StateDir,
		Hostname:   cfg.Hostname,
		ControlURL: cfg.ControlURL,
		AuthKeyEnv: cfg.AuthKeyEnv,
	}
	srv := newTailscaleServer(spec, cfg.Hostname)
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		tightenTSNetStateDirFiles(cfg.StateDir)
		return fmt.Errorf("%w: start embedded tsnet: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()))
	}

	loginCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type upResult struct {
		st  *TailscaleStatus
		err error
	}
	upCh := make(chan upResult, 1)
	go func() {
		rawSt, uerr := srv.Up(loginCtx)
		upCh <- upResult{st: convertIPNStatus(rawSt), err: uerr}
	}()

	lc, lcErr := srv.LocalClient()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	var (
		lastAuthURL        string
		printedMachineAuth bool
		res                upResult
	)
waitLoop:
	for {
		select {
		case res = <-upCh:
			break waitLoop
		case <-ticker.C:
			if lcErr != nil || lc == nil {
				continue
			}
			pollCtx, pollCancel := context.WithTimeout(loginCtx, time.Second)
			st, serr := lc.StatusWithoutPeers(pollCtx)
			pollCancel()
			if serr != nil || st == nil {
				continue
			}
			authURL := strings.TrimSpace(st.AuthURL)
			if authURL != "" && authURL != lastAuthURL {
				if !isInteractiveTTYFn(os.Stdin, stdout) {
					cancel()
					_ = srv.Close()
					<-upCh
					tightenTSNetStateDirFiles(cfg.StateDir)
					return errors.New("tsnet-login requires an interactive TTY on both stdin and stdout (refusing to write login URLs to non-TTY stream)")
				}
				fmt.Fprintf(stdout, "Open this URL in your browser to authenticate tsnet node %s:\n  %s\n", srv.Hostname, authURL)
				lastAuthURL = authURL
			}
			if strings.TrimSpace(st.BackendState) == "NeedsMachineAuth" && !printedMachineAuth {
				fmt.Fprintf(stdout, "Waiting for tailnet admin machine approval for tsnet node %s...\n", srv.Hostname)
				printedMachineAuth = true
			}
		}
	}

	_ = srv.Close()
	tightenTSNetStateDirFiles(cfg.StateDir)

	if res.err != nil {
		if errors.Is(res.err, context.DeadlineExceeded) || errors.Is(loginCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w: interactive tsnet login timed out after %s", ErrTailscaleNeedsLogin, timeout)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: interactive tsnet login failed: %s", ErrTailscaleNeedsLogin, RedactTailscaleSecrets(res.err.Error()))
	}

	var ips []string
	if res.st != nil {
		for _, ip := range res.st.TailscaleIPs {
			ips = append(ips, ip.String())
		}
	}
	if len(ips) > 0 {
		fmt.Fprintf(stdout, "tsnet login complete: hostname=%s ips=%s state_dir=%s\n", srv.Hostname, strings.Join(ips, ","), cfg.StateDir)
	} else {
		fmt.Fprintf(stdout, "tsnet login complete: hostname=%s state_dir=%s\n", srv.Hostname, cfg.StateDir)
	}
	return nil
}
