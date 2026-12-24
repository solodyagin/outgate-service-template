package app

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-service-template/internal/config"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

type milestoneJWT struct {
	Issuer           string `json:"issuer"`
	AccessKey        []byte `json:"access_key"`
	DelegationKey    []byte `json:"delegation_key"`
	JWKSURL          string `json:"jwks_url"`
	BrowserSSE       bool   `json:"browser_sse,omitempty"`
	BrowserWebSocket bool   `json:"browser_websocket,omitempty"`
}

func (c *milestoneJWT) valid(raw json.RawMessage, until time.Time) bool {
	if c == nil || bytes.Equal(c.AccessKey, c.DelegationKey) || len(c.AccessKey) > 1024 || len(c.DelegationKey) > 1024 ||
		(c.JWKSURL == "") == (len(c.DelegationKey) == 0) || until.After(time.Now().Add(5*time.Minute)) {
		return false
	}
	var fields map[string]json.RawMessage
	expected := 3
	if c.BrowserSSE {
		expected++
	}
	if c.BrowserWebSocket {
		expected++
	}
	if json.Unmarshal(raw, &fields) != nil || len(fields) != expected || c.BrowserSSE != (fields["browser_sse"] != nil) || fields["issuer"] == nil || fields["access_key"] == nil ||
		c.BrowserWebSocket != (fields["browser_websocket"] != nil) ||
		(c.JWKSURL == "" && fields["delegation_key"] == nil) || (c.JWKSURL != "" && fields["jwks_url"] == nil) {
		return false
	}
	if _, err := milestoneRSA(c.AccessKey); err != nil {
		return false
	}
	if c.JWKSURL != "" {
		return c.Issuer != ""
	}
	_, err := c.delegationVerifier(until)
	return err == nil
}

func milestoneRSA(der []byte) (*rsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	rsaKey, ok := key.(*rsa.PublicKey)
	if err != nil || !ok || rsaKey.N.BitLen() < 2048 || rsaKey.N.BitLen() > 4096 || rsaKey.E != 65537 {
		return nil, ErrMilestone
	}
	return rsaKey, nil
}

func (c milestoneJWT) delegationVerifier(until time.Time) (*delegation.Verifier, error) {
	key, err := milestoneRSA(c.DelegationKey)
	if err != nil {
		return nil, err
	}
	return delegation.New(delegation.Config{
		Issuer: c.Issuer, Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"},
		Keys: delegation.KeySnapshot{Keys: map[string]*rsa.PublicKey{"delegation-1": key}, LoadedAt: time.Now(), ValidUntil: until},
	})
}

func (c milestoneJWT) access(until time.Time, users *UserRevocations) (*handlers.Access, error) {
	if users == nil {
		return nil, ErrMilestone
	}
	key, err := milestoneRSA(c.AccessKey)
	if err != nil {
		return nil, err
	}
	return handlers.NewAccess(c.Issuer, key, until, users.CheckUser), nil
}

func (c milestoneJWT) incoming(until time.Time) (*delivery.Verifier, error) {
	issuer, err := c.delegationVerifier(until)
	if err != nil {
		return nil, err
	}
	return delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: issuer})
}

func (c milestoneJWT) managedIssuer(ctx context.Context, caFile string) (*IssuerAuthority, error) {
	roots, until, err := config.LoadMilestoneRoots(ctx, caFile)
	if err != nil {
		return nil, err
	}
	issuer, err := NewIssuerAuthority(delegation.IssuerConfig{
		Issuer: c.Issuer, Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"},
		Interval: 30 * time.Second, JWKS: delegation.JWKSConfig{URL: c.JWKSURL, Roots: roots, TTL: 90 * time.Second},
	}, nil)
	if err != nil {
		return nil, err
	}
	issuer.caUntil = until
	return issuer, nil
}
