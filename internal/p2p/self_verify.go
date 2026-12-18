package p2p

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
)

// SessionPathProof pairs a live cryptographic SessionProof with authoritative
// Layer 1 network path truth (DIRECT P2P, RELAYED via Tailscale DERP, or
// UNVERIFIED) so relayed or unverified sessions are never labelled direct.
type SessionPathProof struct {
	SessionProof
	Path             TailscalePathReport
	HasTailscalePath bool
	NetworkPath      string
}

// PathReport returns the active bearer's cached TailscalePathReport when
// e.Bearer implements PathReporter.
func (e *Endpoint) PathReport() (TailscalePathReport, bool) {
	if e == nil || e.Bearer == nil {
		return TailscalePathReport{Kind: PathUnknown}, false
	}
	return BearerPathReport(e.Bearer)
}

// InspectPath re-evaluates live network path truth on e.Bearer when supported.
func (e *Endpoint) InspectPath(ctx context.Context, allowDiscoProbe bool) (TailscalePathReport, bool, error) {
	if e == nil || e.Bearer == nil {
		return TailscalePathReport{Kind: PathUnknown}, false, nil
	}
	return InspectBearerPath(ctx, e.Bearer, allowDiscoProbe)
}

// SecurityProofWithPath extracts a live cryptographic SessionProof combined
// with authoritative network path truth from e.Bearer.
func (e *Endpoint) SecurityProofWithPath(ownerPub ed25519.PublicKey) SessionPathProof {
	base := e.SecurityProof(ownerPub)
	rep, ok := e.PathReport()
	return base.WithPathReport(rep, ok)
}

// WithTailscalePath attaches an explicit TailscalePathReport to p.
func (p SessionProof) WithTailscalePath(rep TailscalePathReport) SessionPathProof {
	return p.WithPathReport(rep, true)
}

// WithPathReport attaches network path truth to p, classifying non-direct,
// relayed, and unverified bearers honestly without ever claiming direct P2P
// without LocalAPI + Disco verification.
func (p SessionProof) WithPathReport(rep TailscalePathReport, hasTailscaleReport bool) SessionPathProof {
	if hasTailscaleReport || strings.HasPrefix(p.Bearer, "tailscale") {
		if rep.Kind == "" {
			rep.Kind = PathUnknown
		}
		return SessionPathProof{
			SessionProof:     p,
			Path:             rep,
			HasTailscalePath: true,
			NetworkPath:      rep.NetworkPathSummary(),
		}
	}
	networkPath := classifyNonTailscaleBearerPath(p.Bearer)
	return SessionPathProof{
		SessionProof: p,
		Path:         TailscalePathReport{Kind: PathUnknown},
		NetworkPath:  networkPath,
	}
}

func classifyNonTailscaleBearerPath(bearerKind string) string {
	switch {
	case bearerKind == "tor-socks5":
		return "RELAYED via Tor v3 onion circuit (Tier 2 anonymous; NOT direct P2P)"
	case strings.Contains(bearerKind, "relay") || strings.HasPrefix(bearerKind, "nostr"):
		return fmt.Sprintf("RELAYED via %s (NOT direct P2P)", bearerKind)
	default:
		return "UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)"
	}
}

// FormatBannerWithPath renders SessionProof's compact banner augmented with live path truth.
func (p SessionProof) FormatBannerWithPath(rep TailscalePathReport) string {
	return p.WithTailscalePath(rep).FormatBanner()
}

// FormatDetailedWithPath renders SessionProof's /proof report augmented with live path truth.
func (p SessionProof) FormatDetailedWithPath(rep TailscalePathReport) string {
	return p.WithTailscalePath(rep).FormatDetailed()
}

// FormatBanner renders the compact connection proof banner including verified path truth.
func (sp SessionPathProof) FormatBanner() string {
	base := sp.SessionProof.FormatBanner()
	if sp.HasTailscalePath {
		return base + "\np2p-path:  " + sp.Path.FormatBannerLine()
	}
	return base + "\np2p-path:  " + sp.NetworkPath
}

// FormatDetailed renders the full /proof report including network_path,
// Tailscale node/endpoint/DERP details, direct-infeasibility reason, and Sibyl relay status.
func (sp SessionPathProof) FormatDetailed() string {
	var b strings.Builder
	b.WriteString(sp.SessionProof.FormatDetailed())
	fmt.Fprintf(&b, "\n  network_path:  %s", sp.NetworkPath)

	if sp.HasTailscalePath {
		if nodes := formatProofTailscaleNodes(sp.Path); nodes != "" {
			fmt.Fprintf(&b, "\n  ts_nodes:      %s", nodes)
		}
		switch sp.Path.Kind {
		case PathDirect:
			if ep := strings.TrimSpace(sp.Path.Endpoint); ep != "" {
				if sp.Path.Latency > 0 {
					fmt.Fprintf(&b, "\n  ts_endpoint:   %s (direct UDP WireGuard · rtt=%s)", ep, formatPathRTT(sp.Path.Latency))
				} else {
					fmt.Fprintf(&b, "\n  ts_endpoint:   %s (direct UDP WireGuard)", ep)
				}
			}
		case PathDERP:
			code := strings.TrimSpace(sp.Path.DERPRegionCode)
			if code != "" || sp.Path.DERPRegionID != 0 {
				if code == "" {
					code = "unknown"
				}
				if sp.Path.Latency > 0 {
					fmt.Fprintf(&b, "\n  ts_derp:       region=%s (id=%d) · rtt=%s", code, sp.Path.DERPRegionID, formatPathRTT(sp.Path.Latency))
				} else {
					fmt.Fprintf(&b, "\n  ts_derp:       region=%s (id=%d)", code, sp.Path.DERPRegionID)
				}
			}
			if pr := strings.TrimSpace(sp.Path.PeerRelay); pr != "" {
				fmt.Fprintf(&b, "\n  ts_peer_relay: %s", pr)
			}
			if reason := strings.TrimSpace(sp.Path.InfeasibleReason); reason != "" {
				fmt.Fprintf(&b, "\n  infeasible:    %s", reason)
			}
		default:
			if reason := strings.TrimSpace(sp.Path.InfeasibleReason); reason != "" {
				fmt.Fprintf(&b, "\n  infeasible:    %s", reason)
			}
		}
		if warn := strings.TrimSpace(sp.Path.KeyExpiryWarning); warn != "" {
			fmt.Fprintf(&b, "\n  ts_key_expiry: %s", warn)
		}
	}

	fmt.Fprintf(&b, "\n  sibyl_relay:   not used (honcho=disabled · background_ota=disabled)")
	return b.String()
}

func formatProofTailscaleNodes(rep TailscalePathReport) string {
	selfName := firstNonEmpty(rep.SelfDNSName, rep.SelfHostName)
	peerName := firstNonEmpty(rep.PeerDNSName, rep.PeerHostName)
	target := strings.TrimSpace(rep.TargetAddr)
	if target == "" && rep.PeerIP.IsValid() {
		target = rep.PeerIP.String()
	}
	switch {
	case selfName != "" && peerName != "" && target != "":
		return fmt.Sprintf("%s -> %s (%s)", selfName, peerName, target)
	case peerName != "" && target != "":
		return fmt.Sprintf("%s (%s)", peerName, target)
	case selfName != "" && peerName != "":
		return fmt.Sprintf("%s -> %s", selfName, peerName)
	case target != "":
		return target
	default:
		return ""
	}
}
