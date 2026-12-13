package app

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/revocation"
)

// OutgoingHTTPS enables signed background service calls for a deployment.
// ServerRoots and GatewayOwner describe its service listener, independently of
// QUIC. CheckSigningKey authenticates the configured generation for this caller
// and returns its original authorization bound (at most five seconds ahead).
type OutgoingHTTPS struct {
	ServerRoots     *x509.CertPool
	GatewayOwner    string
	SigningKey      client.HMACKey
	KeyNotAfter     time.Time
	CheckSigningKey func(ctx context.Context, caller, keyID string) (time.Time, error)
	MaxConcurrent   int
}

type outgoingClient struct {
	sdk    *client.Client
	origin string
}

func (a DeploymentAuthorities) newDeploymentTunnel(origin string, c TunnelConfig) (*Tunnel, error) {
	if a.Outgoing != nil {
		if a.tunnelCredentials == nil || c.QUIC.CredentialRevocations == nil {
			return nil, ErrTunnelConfig
		}
		outgoing, err := a.tunnelCredentials.source.outgoingConfig(origin, *a.Outgoing)
		if err != nil {
			return nil, err
		}
		c.outgoing = outgoing
	}
	return NewTunnel(c)
}

func (s *CredentialRevocations) outgoingConfig(origin string, c OutgoingHTTPS) (*client.ServiceHTTPConfig, error) {
	key := revocation.CredentialEntry{ServiceID: s.recipient, Kind: "hmac_key_id", Value: c.SigningKey.ID}
	if !s.usable(context.Background()) || !slices.Contains(s.owners, c.GatewayOwner) || key.Validate() != nil || c.CheckSigningKey == nil || !time.Now().Before(c.KeyNotAfter) {
		return nil, ErrTunnelConfig
	}
	// Keep only the public key identity and authorization callback in the closure.
	// The SDK validates and owns its own copy of the secret and listener trust.
	check, hard := c.CheckSigningKey, c.KeyNotAfter
	return &client.ServiceHTTPConfig{
		ServerRoots: c.ServerRoots, SigningKey: c.SigningKey, MaxConcurrent: c.MaxConcurrent,
		GatewayCredential: &client.GatewayCredentialBinding{Origin: origin, Owner: c.GatewayOwner},
		CheckCredential: func(ctx context.Context, entry revocation.CredentialEntry) (time.Time, error) {
			if entry.Kind != "hmac_key_id" {
				return s.CheckCredentialFreshness(ctx, entry)
			}
			if entry != key || !s.usable(ctx) || !time.Now().Before(hard) {
				return time.Time{}, ErrSecurityState
			}
			until, err := check(ctx, key.ServiceID, key.Value)
			now := time.Now()
			if err != nil || !now.Before(until) || until.After(now.Add(5*time.Second)) {
				return time.Time{}, ErrSecurityState
			}
			fresh, err := s.CheckCredentialFreshness(ctx, key)
			if err != nil {
				return time.Time{}, err
			}
			if hard.Before(until) {
				until = hard
			}
			if fresh.Before(until) {
				until = fresh
			}
			if !time.Now().Before(until) {
				return time.Time{}, ErrSecurityState
			}
			return until, nil
		},
	}, nil
}

// ServiceHTTPClient returns a fresh client locked to the deployment HTTPS origin.
// The SDK enforces readiness and accepted credentials on each request.
func (r *Tunnel) ServiceHTTPClient() (*http.Client, error) {
	if r.outgoing == nil {
		return nil, ErrTunnelConfig
	}
	return r.outgoing.sdk.ServiceHTTPClient(r.outgoing.origin)
}

// NewServiceRequest discovers the mount using the same origin as ServiceHTTPClient.
func (r *Tunnel) NewServiceRequest(ctx context.Context, method, target, mount, uri string, body io.Reader) (*http.Request, error) {
	if r.outgoing == nil {
		return nil, ErrTunnelConfig
	}
	return r.outgoing.sdk.NewServiceRequest(ctx, r.outgoing.origin, method, target, mount, uri, body)
}

func (r *SQLiteTunnel) ServiceHTTPClient() (*http.Client, error) { return r.tunnel.ServiceHTTPClient() }
func (r *SQLiteTunnel) NewServiceRequest(ctx context.Context, method, target, mount, uri string, body io.Reader) (*http.Request, error) {
	return r.tunnel.NewServiceRequest(ctx, method, target, mount, uri, body)
}
