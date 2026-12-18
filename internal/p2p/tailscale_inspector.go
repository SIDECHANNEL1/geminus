//go:build !notsnet

package p2p

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

type tailscaleLocalAPIClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	Ping(ctx context.Context, ip netip.Addr, pingType tailcfg.PingType) (*ipnstate.PingResult, error)
}

var _ tailscaleLocalAPIClient = (*local.Client)(nil)

// TSNetLocalClientProvider is satisfied by *tsnet.Server (via srv.LocalClient())
// and test fakes without coupling callers directly to a concrete server struct.
type TSNetLocalClientProvider interface {
	LocalClient() (*local.Client, error)
}

type localAPIStatusSource struct {
	client tailscaleLocalAPIClient
}

func (s *localAPIStatusSource) Status(ctx context.Context) (*TailscaleStatus, error) {
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("%w: nil Tailscale LocalAPI client", ErrTailscaleUnavailable)
	}
	st, err := s.client.Status(ctx)
	if err != nil {
		return nil, err
	}
	return convertIPNStatus(st), nil
}

func (s *localAPIStatusSource) PingDisco(ctx context.Context, peerIP netip.Addr) (*TailscalePingResult, error) {
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("%w: nil Tailscale LocalAPI client", ErrTailscaleUnavailable)
	}
	pr, err := s.client.Ping(ctx, peerIP.Unmap().WithZone(""), tailcfg.PingDisco)
	if err != nil {
		return nil, err
	}
	return convertIPNPingResult(pr), nil
}

func newDefaultSystemTailscaleInspector() TailscaleInspector {
	return NewLocalClientTailscaleInspector(&local.Client{})
}

// NewLocalClientTailscaleInspector builds a TailscaleInspector backed by a
// tailscale.com/client/local.Client (&local.Client{} for OS system mode, or
// srv.LocalClient() for embedded tsnet).
func NewLocalClientTailscaleInspector(client *local.Client) TailscaleInspector {
	if client == nil {
		client = &local.Client{}
	}
	return NewTailscaleInspector(&localAPIStatusSource{client: client})
}

// NewTSNetTailscaleInspector constructs a TailscaleInspector bound to an
// embedded tsnet.Server's in-process LocalClient().
func NewTSNetTailscaleInspector(srv TSNetLocalClientProvider) (TailscaleInspector, error) {
	if srv == nil {
		return nil, fmt.Errorf("%w: nil tsnet server", ErrTailscaleUnavailable)
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("%w: tsnet LocalClient: %s", ErrTailscaleUnavailable, RedactTailscaleSecrets(err.Error()))
	}
	return NewLocalClientTailscaleInspector(lc), nil
}

func convertIPNStatus(st *ipnstate.Status) *TailscaleStatus {
	if st == nil {
		return nil
	}
	out := &TailscaleStatus{
		BackendState:   st.BackendState,
		TailscaleIPs:   copyCleanAddrs(st.TailscaleIPs),
		MagicDNSSuffix: st.MagicDNSSuffix,
	}
	if st.Self != nil {
		self := convertIPNPeerStatus(st.Self)
		out.Self = &self
	}
	if len(st.Peer) > 0 {
		out.Peers = make([]TailscalePeerStatus, 0, len(st.Peer))
		for _, ps := range st.Peer {
			if ps == nil {
				continue
			}
			out.Peers = append(out.Peers, convertIPNPeerStatus(ps))
		}
		out.Peers = sortedPeersCopy(out.Peers)
	}
	return out
}

func convertIPNPeerStatus(ps *ipnstate.PeerStatus) TailscalePeerStatus {
	var expiry *time.Time
	if ps.KeyExpiry != nil {
		t := *ps.KeyExpiry
		expiry = &t
	}
	return TailscalePeerStatus{
		ID:           string(ps.ID),
		HostName:     ps.HostName,
		DNSName:      ps.DNSName,
		TailscaleIPs: copyCleanAddrs(ps.TailscaleIPs),
		Online:       ps.Online,
		Active:       ps.Active,
		CurAddr:      ps.CurAddr,
		Relay:        ps.Relay,
		PeerRelay:    ps.PeerRelay,
		Expired:      ps.Expired,
		KeyExpiry:    expiry,
	}
}

func convertIPNPingResult(pr *ipnstate.PingResult) *TailscalePingResult {
	if pr == nil {
		return nil
	}
	var latency time.Duration
	if pr.LatencySeconds > 0 {
		latency = time.Duration(pr.LatencySeconds * float64(time.Second))
	}
	return &TailscalePingResult{
		IP:             pr.IP,
		NodeIP:         pr.NodeIP,
		NodeName:       pr.NodeName,
		Err:            RedactTailscaleSecrets(pr.Err),
		Latency:        latency,
		Endpoint:       pr.Endpoint,
		PeerRelay:      pr.PeerRelay,
		DERPRegionID:   int(pr.DERPRegionID),
		DERPRegionCode: pr.DERPRegionCode,
	}
}

func copyCleanAddrs(in []netip.Addr) []netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(in))
	for _, ip := range in {
		u := ip.Unmap().WithZone("")
		if u.IsValid() {
			out = append(out, u)
		}
	}
	return out
}
