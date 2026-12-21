package app

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

type milestoneJWT struct {
	Issuer        string `json:"issuer"`
	AccessKey     []byte `json:"access_key"`
	DelegationKey []byte `json:"delegation_key"`
}

func (c *milestoneJWT) valid(raw json.RawMessage, until time.Time) bool {
	if c == nil || bytes.Equal(c.AccessKey, c.DelegationKey) || len(c.AccessKey) > 1024 || len(c.DelegationKey) > 1024 {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["issuer"] == nil || fields["access_key"] == nil || fields["delegation_key"] == nil {
		return false
	}
	if _, err := milestoneRSA(c.AccessKey); err != nil {
		return false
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

func (c milestoneJWT) handlers(until time.Time, users *UserRevocations) (*delivery.Verifier, *handlers.Access, error) {
	if users == nil {
		return nil, nil, ErrMilestone
	}
	issuer, err := c.delegationVerifier(until)
	if err != nil {
		return nil, nil, err
	}
	incoming, err := delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: issuer})
	if err != nil {
		return nil, nil, err
	}
	key, err := milestoneRSA(c.AccessKey)
	if err != nil {
		return nil, nil, err
	}
	return incoming, handlers.NewAccess(c.Issuer, key, until, users.CheckUser), nil
}
