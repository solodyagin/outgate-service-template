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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-service-template/internal/config"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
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
func runMixedMilestone(ctx context.Context, root string, c milestoneConfig, q client.QUICConfig, leaf *x509.Certificate, hard time.Time, check func(context.Context, revocation.CredentialEntry) (time.Time, error), store replayBackend, users *UserRevocations) error {
	key, err := readMilestoneRecipientKey(filepath.Join(root, "recipient.key"))
	if err != nil {
		return err
	}
	defer clear(key.Secret)
	var verifier *delivery.Verifier
	var access *handlers.Access
	var issuer *IssuerAuthority
	if c.JWT == nil {
		verifier, err = delivery.New(delivery.Config{Leg: httpsig.Gateway})
	} else {
		access, err = c.JWT.access(hard, users)
		if err == nil && c.JWT.JWKSURL == "" {
			verifier, err = c.JWT.incoming(hard)
		}
	}
	if err != nil {
		return err
	}
	if c.JWT != nil && c.JWT.JWKSURL != "" {
		issuer, err = c.JWT.managedIssuer(ctx, filepath.Join(root, "issuer-jwks-ca.pem"))
		if err != nil {
			return err
		}
		if err = issuer.Refresh(ctx); err != nil {
			_ = issuer.Shutdown(context.Background())
			return err
		}
		sourceCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		done := make(chan error, 1)
		go func() { done <- issuer.Run(sourceCtx) }()
		defer func() {
			cancel()
			_ = issuer.Shutdown(context.Background())
			<-done
		}()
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
	binding := func(meta httpsig.Request, signed bool) (delivery.Binding, error) {
		path, err := v1.DecodeRoutePath(meta.RawURI)
		method := http.MethodGet
		if c.MixedUpload && path == milestoneUploadPath {
			if signed {
				return delivery.Binding{}, delivery.ErrForbidden
			}
			method = http.MethodPost
		}
		if err != nil || !slices.Contains(reg.Paths, path) || meta.Method != method {
			return delivery.Binding{}, delivery.ErrForbidden
		}
		result := delivery.Binding{Target: reg.ServiceID, Instance: reg.InstanceID, Version: reg.Version, Prefix: path}
		if signed {
			result.Caller, result.GrantID = "caller", mixed.CallerGrantID
		}
		return result, nil
	}

	checkSecurity := func(ctx context.Context) (time.Time, error) {
		return milestoneCredentialLease(ctx, hard, publicTargets, check)
	}
	var tunnel *Tunnel
	admit := func(ctx context.Context, targets []revocation.CredentialEntry, original client.ClientStatus, duringDrain bool) (time.Time, error) {
		if !sameMilestoneHTTPSession(original, tunnel.Status(), duringDrain) || store.Ready(ctx) != nil {
			return time.Time{}, delivery.ErrUnavailable
		}
		until, err := milestoneCredentialLease(ctx, hard, targets, check)
		if err != nil || !sameMilestoneHTTPSession(original, tunnel.Status(), duringDrain) {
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
			expected, err := binding(meta, false)
			if err != nil {
				return delivery.Binding{}, time.Time{}, err
			}
			// WSS can still deliver starts ordered before the gateway drain
			// fence. They passed transport admission and still need this authority
			// check, like renewals of existing browser streams.
			duringDrain := c.WSS || c.JWT != nil && (c.JWT.BrowserWebSocket && expected.Prefix == handlers.BrowserSocketPath ||
				c.JWT.BrowserSSE && expected.Prefix == handlers.BrowserEventsPath)
			until, err := admit(ctx, publicTargets, tunnel.Status(), duringDrain)
			return expected, until, err
		}},
		Prepare: func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (delivery.Key, delivery.Binding, error) {
			if !mixed.gatewayPeer(peer) {
				return delivery.Key{}, delivery.Binding{}, delivery.ErrDelivery
			}
			expected, err := binding(meta, true)
			if err != nil {
				return delivery.Key{}, delivery.Binding{}, err
			}
			if _, err := admit(ctx, signedTargets, tunnel.Status(), false); err != nil {
				return delivery.Key{}, delivery.Binding{}, err
			}
			return key, expected, nil
		},
		Authorize: func(ctx context.Context, meta httpsig.Request, verified delivery.Verified) (time.Time, error) {
			expected, err := binding(meta, true)
			id, user := verified.Identity()
			if err != nil || verified.Binding() != expected || user != (expected.Prefix == "/protected") {
				return time.Time{}, delivery.ErrForbidden
			}
			until, err := admit(ctx, signedTargets, tunnel.Status(), false)
			if err != nil || !user {
				return until, err
			}
			userUntil, err := users.CheckUser(ctx, id)
			if userUntil.Before(until) {
				until = userUntil
			}
			return until, err
		},
	}
	var uploadRenewal *delivery.SecurityRenewal
	if c.MixedUpload {
		uploadRenewal, err = delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: milestoneUploadMaxActive})
		if err != nil {
			return err
		}
		incoming.Public.HTTPRenewal = &delivery.PublicHTTPRenewalConfig{
			Paths: []string{milestoneUploadPath}, Renewal: uploadRenewal,
			Authorize: func(ctx context.Context, peer *tls.ConnectionState, meta httpsig.Request) (delivery.Binding, delivery.RenewalAuthority, error) {
				if !mixed.gatewayPeer(peer) {
					return delivery.Binding{}, delivery.RenewalAuthority{}, delivery.ErrDelivery
				}
				expected, err := binding(meta, false)
				if err != nil {
					return delivery.Binding{}, delivery.RenewalAuthority{}, err
				}
				original := tunnel.Status()
				// WSS starts preceding the drain fence can still reach admission.
				initial, err := admit(ctx, publicTargets, original, c.WSS)
				if err != nil {
					return delivery.Binding{}, delivery.RenewalAuthority{}, err
				}
				return expected, delivery.RenewalAuthority{
					ExpiresAt: hard, FreshUntil: initial,
					Check: func(ctx context.Context) (time.Time, error) {
						return admit(ctx, publicTargets, original, true)
					},
				}, nil
			},
		}
	}
	var renewal *delivery.SecurityRenewal
	if c.JWT != nil && (c.JWT.BrowserSSE || c.JWT.BrowserWebSocket) {
		renewal, err = delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 8, MaxPerPublicSession: 2})
		if err != nil {
			return err
		}
		incoming.Public.Session = &delivery.PublicSessionConfig{
			Renewal: renewal, CheckUser: users.CheckUser,
			Authenticate: func(r *http.Request) error {
				if tunnel.Status().State != sessionstate.Ready {
					return delivery.ErrUnavailable
				}
				return access.AuthenticateSession(r)
			},
		}
		if c.JWT.BrowserSSE {
			incoming.Public.Session.Paths = []string{handlers.BrowserEventsPath}
		}
		if c.JWT.BrowserWebSocket {
			incoming.Public.Session.WebSocketPaths = []string{handlers.BrowserSocketPath}
		}
	}
	authorities := DeploymentAuthorities{Incoming: incoming, CheckSecurity: checkSecurity}
	if issuer != nil {
		authorities, err = issuer.Bind(authorities)
		if err != nil {
			return err
		}
	}
	bound := bindReplay(config.TransportSecurity{QUIC: q, ValidUntil: hard}, "outgate:recipient:demo", store, authorities)
	bound.access = access
	if c.MixedUpload {
		bound.uploadInstance = reg.InstanceID
	}
	if c.WSS {
		tunnel, err = newMilestoneWSSTunnel(bound, c, mixed.gatewayPeer)
	} else {
		tunnel, err = NewTunnel(bound)
	}
	if err != nil {
		return err
	}
	runErr := tunnel.Run(ctx)
	if renewal.Active() != 0 {
		return errors.Join(runErr, milestoneStageFailure("public session slot cleanup"))
	}
	if uploadRenewal.Active() != 0 {
		return errors.Join(runErr, milestoneStageFailure("public upload slot cleanup"))
	}
	if errors.Is(runErr, ErrSecurityState) {
		return errors.Join(runErr, milestoneStageFailure("tunnel security check"))
	}
	var clientErr *client.Error
	if errors.As(runErr, &clientErr) {
		// Use the SDK's safe code. Connector errors may include remote data.
		stage := "tunnel " + string(clientErr.Code)
		var application *quic.ApplicationError
		var transport *quic.TransportError
		var stream *quic.StreamError
		switch {
		case errors.As(runErr, &application):
			stage += fmt.Sprintf(" (QUIC application 0x%x)", uint64(application.ErrorCode))
		case errors.As(runErr, &transport):
			stage += fmt.Sprintf(" (QUIC transport 0x%x)", uint64(transport.ErrorCode))
		case errors.As(runErr, &stream):
			stage += fmt.Sprintf(" (QUIC stream 0x%x)", uint64(stream.ErrorCode))
		}
		return errors.Join(runErr, milestoneStageFailure(stage))
	}
	return runErr
}

func sameMilestoneHTTPSession(original, current client.ClientStatus, duringDrain bool) bool {
	return original.Connected && current.Connected && !original.ConnectedSince.IsZero() &&
		current.ConnectedSince.Equal(original.ConnectedSince) && current.Transport == original.Transport &&
		(current.State == sessionstate.Ready && current.ReadySince.Equal(original.ReadySince) ||
			duringDrain && current.State == sessionstate.Draining && current.LastErrorCode != client.SecurityFailure)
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
