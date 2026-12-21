package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

type mixedMilestoneConfig struct {
	GatewaySPKI   [32]byte `json:"gateway_spki"`
	GatewaySerial string   `json:"gateway_serial"`
	CallerGrantID string   `json:"caller_grant_id"`
	ReplayEpoch   [32]byte `json:"replay_epoch"`
}

func (c *mixedMilestoneConfig) valid(raw json.RawMessage, epoch [32]byte, recipientGrant string) bool {
	if c == nil || c.GatewaySPKI == ([32]byte{}) || c.ReplayEpoch == ([32]byte{}) || c.ReplayEpoch == epoch || c.CallerGrantID == recipientGrant {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 4 {
		return false
	}
	for _, field := range []string{"gateway_spki", "gateway_serial", "caller_grant_id", "replay_epoch"} {
		if fields[field] == nil {
			return false
		}
	}
	return (revocation.CredentialEntry{ServiceID: "gateway", Kind: "certificate_serial", Value: c.GatewaySerial}).Validate() == nil &&
		(revocation.CredentialEntry{ServiceID: "caller", Kind: "grant_id", Value: c.CallerGrantID}).Validate() == nil
}

// The mixed profile uses one short-lived immutable installation policy and key.
// The gateway independently enforces durable policy and verifies the caller's
// mTLS identity. The recipient owns its connection state and observes durable
// revocations for both grants, the gateway certificate and the recipient key.
func runMixedMilestone(ctx context.Context, root string, c milestoneConfig, q client.QUICConfig, leaf *x509.Certificate, hard time.Time, check func(context.Context, revocation.CredentialEntry) (time.Time, error), store replayBackend) error {
	key, err := readMilestoneRecipientKey(filepath.Join(root, "recipient.key"))
	if err != nil {
		return err
	}
	defer clear(key.Secret)
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway})
	if err != nil {
		return err
	}
	mixed := *c.Mixed
	localSPKI := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	gatewaySPKI := revocation.CredentialEntry{ServiceID: "gateway", Kind: "spki_sha256", Value: hex.EncodeToString(mixed.GatewaySPKI[:])}
	gatewaySerial := revocation.CredentialEntry{ServiceID: "gateway", Kind: "certificate_serial", Value: mixed.GatewaySerial}
	publicTargets := []revocation.CredentialEntry{
		{ServiceID: "demo", Kind: "grant_id", Value: c.GrantID},
		{ServiceID: "demo", Kind: "spki_sha256", Value: hex.EncodeToString(localSPKI[:])},
		{ServiceID: "demo", Kind: "certificate_serial", Value: leaf.SerialNumber.Text(16)},
		gatewaySPKI, gatewaySerial,
	}
	signedTargets := append(publicTargets[:len(publicTargets):len(publicTargets)],
		revocation.CredentialEntry{ServiceID: "caller", Kind: "grant_id", Value: mixed.CallerGrantID},
		revocation.CredentialEntry{ServiceID: "demo", Kind: "hmac_key_id", Value: key.ID},
	)
	// Match the actual connector certificate coordinates before registration,
	// in addition to the SDK's TLS verification and durable credential checks.
	q.CredentialRevocations.CheckCredential = func(ctx context.Context, target revocation.CredentialEntry) (time.Time, error) {
		if target.ServiceID == "gateway" && target != gatewaySPKI && target != gatewaySerial {
			return time.Time{}, delivery.ErrForbidden
		}
		return check(ctx, target)
	}
	reg := c.Registration
	publicBinding := delivery.Binding{Target: reg.ServiceID, Instance: reg.InstanceID, Version: reg.Version, Prefix: reg.Paths[0]}
	signedBinding := publicBinding
	signedBinding.Caller, signedBinding.GrantID = "caller", mixed.CallerGrantID

	checkSecurity := func(ctx context.Context) (time.Time, error) {
		return milestoneCredentialLease(ctx, hard, publicTargets, check)
	}
	var tunnel *Tunnel
	admit := func(ctx context.Context, meta httpsig.Request, targets []revocation.CredentialEntry) (time.Time, error) {
		path, err := v1.DecodeRoutePath(meta.RawURI)
		if err != nil || path != publicBinding.Prefix || meta.Method != http.MethodGet {
			return time.Time{}, delivery.ErrForbidden
		}
		before := tunnel.Status()
		if !before.Connected || before.State != sessionstate.Ready || store.Ready(ctx) != nil {
			return time.Time{}, delivery.ErrUnavailable
		}
		until, err := milestoneCredentialLease(ctx, hard, targets, check)
		after := tunnel.Status()
		if err != nil || !after.Connected || after.State != sessionstate.Ready || after.ConnectedSince != before.ConnectedSince || after.ReadySince != before.ReadySince {
			if errors.Is(err, revocation.ErrCredentialRevoked) {
				return time.Time{}, delivery.ErrForbidden
			}
			return time.Time{}, delivery.ErrUnavailable
		}
		return until, nil
	}
	incoming := delivery.HandlerConfig{
		Verifier: verifier, NativeExpiry: true,
		Public: &delivery.PublicConfig{Authorize: func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (delivery.Binding, time.Time, error) {
			if !mixed.gatewayPeer(peer) {
				return delivery.Binding{}, time.Time{}, delivery.ErrDelivery
			}
			until, err := admit(ctx, meta, publicTargets)
			return publicBinding, until, err
		}},
		Prepare: func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (delivery.Key, delivery.Binding, error) {
			if !mixed.gatewayPeer(peer) {
				return delivery.Key{}, delivery.Binding{}, delivery.ErrDelivery
			}
			if _, err := admit(ctx, meta, signedTargets); err != nil {
				return delivery.Key{}, delivery.Binding{}, err
			}
			return key, signedBinding, nil
		},
		Authorize: func(ctx context.Context, meta httpsig.Request, verified delivery.Verified) (time.Time, error) {
			if _, user := verified.Identity(); user || verified.Binding() != signedBinding {
				return time.Time{}, delivery.ErrForbidden
			}
			return admit(ctx, meta, signedTargets)
		},
	}
	authorities := DeploymentAuthorities{Incoming: incoming, CheckSecurity: checkSecurity}
	tunnel, err = NewTunnel(bindReplay(config.TransportSecurity{QUIC: q, ValidUntil: hard}, "outgate:recipient:demo", store, authorities))
	if err != nil {
		return err
	}
	return tunnel.Run(ctx)
}

func (c mixedMilestoneConfig) gatewayPeer(peer *tls.ConnectionState) bool {
	// delivery has already checked TLS 1.3 and the verified chain.
	leaf := peer.VerifiedChains[0][0]
	return sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == c.GatewaySPKI && leaf.SerialNumber.Text(16) == c.GatewaySerial
}

func milestoneCredentialLease(ctx context.Context, hard time.Time, targets []revocation.CredentialEntry, check func(context.Context, revocation.CredentialEntry) (time.Time, error)) (time.Time, error) {
	until := hard
	for _, target := range targets {
		bound, err := check(ctx, target)
		if err != nil {
			return time.Time{}, err
		}
		if bound.Before(until) {
			until = bound
		}
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, delivery.ErrUnavailable
	}
	return until, nil
}

func readMilestoneRecipientKey(name string) (delivery.Key, error) {
	encodedLen := base64.StdEncoding.EncodedLen(32)
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(encodedLen) {
		return delivery.Key{}, ErrMilestone
	}
	file, err := os.Open(name)
	if err != nil {
		return delivery.Key{}, ErrMilestone
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return delivery.Key{}, ErrMilestone
	}
	encoded, err := io.ReadAll(io.LimitReader(file, int64(encodedLen+1)))
	defer clear(encoded)
	if err != nil || len(encoded) != encodedLen {
		return delivery.Key{}, ErrMilestone
	}
	secret := make([]byte, base64.StdEncoding.DecodedLen(encodedLen))
	n, err := base64.StdEncoding.Strict().Decode(secret, encoded)
	if err != nil || n != 32 {
		clear(secret)
		return delivery.Key{}, ErrMilestone
	}
	return delivery.Key{ID: "recipient-1", Secret: secret[:n]}, nil
}
