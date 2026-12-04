package app

import (
	"context"
	"errors"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

// IssuerAuthority owns the configured SDK issuer and its incoming verifier.
// Run/Refresh must succeed before tunnel preflight. It is borrowed by bound
// tunnels; stop/join those users before Shutdown. No other authority is supplied.
type IssuerAuthority struct {
	issuer   *delegation.Issuer
	incoming *delivery.Verifier
	caUntil  time.Time // zero for typed profiles; file profile bounds every configured CA
}

// NewIssuerAuthority is typed trusted startup configuration, not a file schema
// or CLI switch. The SDK copies roots, claim maps and attribute headers. There
// is no I/O, background worker, initial allow snapshot or implicit trust fallback.
func NewIssuerAuthority(c delegation.IssuerConfig, headers map[string]string) (*IssuerAuthority, error) {
	if len(headers) != len(c.Claims.Attributes) {
		return nil, ErrTunnelConfig
	}
	for logical := range c.Claims.Attributes {
		if headers[logical] == "" {
			return nil, ErrTunnelConfig
		}
	}
	issuer, err := delegation.NewIssuer(c)
	if err != nil {
		return nil, ErrTunnelConfig
	}
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: issuer.Verifier(), AttributeHeaders: headers})
	if err != nil {
		_ = issuer.Shutdown(context.Background())
		return nil, ErrTunnelConfig
	}
	return &IssuerAuthority{issuer: issuer, incoming: verifier}, nil
}
func (s *IssuerAuthority) Run(ctx context.Context) error      { return s.issuer.Run(ctx) }
func (s *IssuerAuthority) Refresh(ctx context.Context) error  { return s.issuer.Refresh(ctx) }
func (s *IssuerAuthority) Shutdown(ctx context.Context) error { return s.issuer.Shutdown(ctx) }

// Bind installs only issuer verification and its health gate. Prepare/Authorize,
// signing keys, credential/user revocations and replay remain mandatory caller
// inputs. Replacing an existing verifier is rejected, including background-only
// overrides. The bound configuration shares one issuer across all tunnel users.
func (s *IssuerAuthority) Bind(a DeploymentAuthorities) (DeploymentAuthorities, error) {
	if s == nil || s.issuer == nil || s.incoming == nil || a.Incoming.Verifier != nil || a.CheckSecurity == nil || !a.Incoming.NativeExpiry {
		return DeploymentAuthorities{}, ErrTunnelConfig
	}
	a.Incoming.Verifier = s.incoming
	prior := a.CheckSecurity
	a.CheckSecurity = func(ctx context.Context) (time.Time, error) {
		initial, err := s.health(ctx)
		if err != nil {
			return time.Time{}, ErrSecurityState
		}
		until, err := prior(ctx)
		now := time.Now()
		if err != nil || !now.Before(until) || until.After(now.Add(5*time.Second)) {
			return time.Time{}, ErrSecurityState
		}
		current, err := s.health(ctx)
		if err != nil {
			return time.Time{}, ErrSecurityState
		}
		if current.Before(initial) {
			initial = current
		}
		if initial.Before(until) {
			until = initial
		}
		if ctx.Err() != nil || !time.Now().Before(until) {
			return time.Time{}, ErrSecurityState
		}
		return until, nil
	}
	return a, nil
}

// LoadIssuerAuthority reads an operator-protected issuer subprofile, captures
// explicit CA trust, and builds an initially unready owned source. It performs
// no HTTP fetch, SDK tunnel acquisition, listener startup or mode transition.
func LoadIssuerAuthority(ctx context.Context, name string) (*IssuerAuthority, error) {
	profile, err := config.LoadIssuerProfile(ctx, name)
	if err != nil {
		return nil, err
	}
	settings, headers, until, err := profile.Settings()
	if err != nil {
		return nil, err
	}
	source, err := NewIssuerAuthority(settings, headers)
	if err != nil {
		return nil, err
	}
	source.caUntil = until
	if ctx.Err() != nil {
		_ = source.Shutdown(context.Background())
		return nil, errors.Join(config.ErrIssuerProfile, ctx.Err())
	}
	return source, nil
}

func (s *IssuerAuthority) health(ctx context.Context) (time.Time, error) {
	until, err := s.issuer.Health(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !s.caUntil.IsZero() && s.caUntil.Before(until) {
		until = s.caUntil
	}
	if !time.Now().Before(until) {
		return time.Time{}, ErrSecurityState
	}
	return until, nil
}
