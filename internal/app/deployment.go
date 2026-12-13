package app

import (
	"context"
	"time"

	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

// DeploymentAuthorities must authenticate and authorize the exact deployment
// registration, including current credentials, policy, key and revocation state.
// Their stores remain borrowed until Tunnel.Run has actually returned.
type DeploymentAuthorities struct {
	Outgoing          *OutgoingHTTPS
	tunnelCredentials *tunnelCredentials
	Incoming          delivery.HandlerConfig
	RuntimeAuthority  *delivery.RuntimeAuthorityConfig
	CheckSecurity     func(context.Context) (time.Time, error)
}

// BootstrapTunnel loads an operator-protected transport profile and creates the
// SDK runtime without acquiring credentials or connecting. Authorities are
// mandatory; a static config never supplies an allow provider or replay store.
// This explicit I/O bootstrap is separate from the I/O-free NewTunnel.
func BootstrapTunnel(ctx context.Context, d config.Deployment, a DeploymentAuthorities) (*Tunnel, error) {
	if ctx == nil || a.CheckSecurity == nil || !a.Incoming.NativeExpiry {
		return nil, ErrTunnelConfig
	}
	transport, err := a.loadTransport(ctx, d)
	if err != nil {
		return nil, err
	}
	return a.newDeploymentTunnel(d.ServiceGatewayURL(), TunnelConfig{QUIC: transport.QUIC, Incoming: a.Incoming, RuntimeAuthority: a.RuntimeAuthority, CheckSecurity: boundTrustSecurity(a.CheckSecurity, transport.ValidUntil)})
}

func boundTrustSecurity(check func(context.Context) (time.Time, error), until time.Time) func(context.Context) (time.Time, error) {
	return func(ctx context.Context) (time.Time, error) {
		if !time.Now().Before(until) {
			return time.Time{}, ErrSecurityState
		}
		lease, err := check(ctx)
		// Preserve invalid provider results for the runtime's independent validation;
		// capping an overlong lease would otherwise turn invalid input into an allow.
		now := time.Now()
		if err != nil || !now.Before(until) || !now.Before(lease) || lease.After(now.Add(5*time.Second)) {
			return time.Time{}, ErrSecurityState
		}
		if until.Before(lease) {
			lease = until
		}
		return lease, nil
	}
}

func (a DeploymentAuthorities) loadTransport(ctx context.Context, d config.Deployment) (config.TransportSecurity, error) {
	transport, err := config.LoadTransportSecurity(ctx, d)
	if err != nil {
		return config.TransportSecurity{}, err
	}
	if err = a.bindQUIC(&transport.QUIC); err != nil {
		return config.TransportSecurity{}, err
	}
	return transport, nil
}
