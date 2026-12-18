//go:build notsnet

package p2p

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

type cliTailscaleStatusSource struct {
	binary string
	runCmd func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (s *cliTailscaleStatusSource) bin() string {
	if s != nil && strings.TrimSpace(s.binary) != "" {
		return strings.TrimSpace(s.binary)
	}
	return "tailscale"
}

func (s *cliTailscaleStatusSource) exec(ctx context.Context, args ...string) ([]byte, error) {
	if s != nil && s.runCmd != nil {
		return s.runCmd(ctx, s.bin(), args...)
	}
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	return cmd.CombinedOutput()
}

func (s *cliTailscaleStatusSource) Status(ctx context.Context) (*TailscaleStatus, error) {
	out, err := s.exec(ctx, "status", "--json")
	if err != nil {
		// Even on non-zero exit, tailscale status --json sometimes writes a JSON status document.
		if len(out) > 0 {
			if st, perr := parseTailscaleStatusJSON(out); perr == nil && st != nil && st.BackendState != "" {
				return st, nil
			}
		}
		detail := RedactTailscaleSecrets(strings.TrimSpace(string(out)))
		if detail != "" {
			return nil, fmt.Errorf("%w: tailscale status --json: %s (%s)", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()), detail)
		}
		return nil, fmt.Errorf("%w: tailscale status --json: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()))
	}
	st, perr := parseTailscaleStatusJSON(out)
	if perr != nil {
		return nil, fmt.Errorf("%w: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(perr.Error()))
	}
	return st, nil
}

func (s *cliTailscaleStatusSource) PingDisco(ctx context.Context, peerIP netip.Addr) (*TailscalePingResult, error) {
	ip := peerIP.Unmap().WithZone("")
	if !ip.IsValid() {
		return nil, fmt.Errorf("%w: invalid peer IP for tailscale ping", ErrInvalidTransport)
	}
	out, err := s.exec(ctx, "ping", "--c=1", "--timeout=2s", ip.String())
	if len(out) > 0 {
		if pr, perr := parseTailscalePingOutput(string(out)); perr == nil && pr != nil {
			return pr, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("tailscale ping: %s", RedactTailscaleSecrets(err.Error()))
	}
	return parseTailscalePingOutput(string(out))
}

func newDefaultSystemTailscaleInspector() TailscaleInspector {
	return NewTailscaleInspector(&cliTailscaleStatusSource{})
}
