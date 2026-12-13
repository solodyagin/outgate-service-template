package app

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/revocation"
)

var ErrCredentialRevocations = errors.New("service: credential revocation state unavailable")

type credentialRevocationStore interface {
	Position(context.Context) (revocation.Position, error)
	CheckCredentialFreshness(context.Context, revocation.CredentialEntry) (time.Time, error)
	Close() error
}
type credentialRevocationSync interface {
	Sync(context.Context) error
	Run(context.Context) error
	Shutdown(context.Context) error
}

// CredentialRevocations owns one existing durable database and one SDK synchronizer.
// Construction starts no HTTP/workers. The epoch is independently provisioned;
// neither a network response nor this bootstrap initializes/recreates state.
// Bound handlers/tunnels must be stopped/joined before disposing this authority.
type CredentialRevocations struct {
	recipient        string
	owners           []string
	store            credentialRevocationStore
	source           credentialRevocationSync
	hard             time.Time
	mu               sync.Mutex
	started, closing bool
	done             chan struct{}
	closeErr         error // published by closing done
}

func OpenCredentialRevocations(ctx context.Context, c revocation.CredentialSQLiteConfig, input revocation.CredentialSyncConfig) (*CredentialRevocations, error) {
	if ctx == nil || input.Store != nil {
		return nil, ErrTunnelConfig
	}
	if !credentialRevocationContext(ctx) {
		return nil, credentialRevocationError(ctx)
	}
	store, err := revocation.OpenCredentialSQLite(ctx, c)
	if err != nil {
		return nil, credentialRevocationError(ctx)
	}
	input.Store = store
	source, err := revocation.NewCredentialSynchronizer(ctx, input)
	if err != nil {
		_ = store.Close()
		return nil, credentialRevocationError(ctx)
	}
	// The SDK has already validated and copied the bounded certificate chain/key.
	leaf, err := x509.ParseCertificate(input.Certificate.Certificate[0])
	if err != nil {
		_ = source.Shutdown(context.Background())
		_ = store.Close()
		return nil, ErrCredentialRevocations
	}
	if !credentialRevocationContext(ctx) {
		_ = source.Shutdown(context.Background())
		_ = store.Close()
		return nil, credentialRevocationError(ctx)
	}
	hard := input.CredentialExpiresAt
	if leaf.NotAfter.Before(hard) {
		hard = leaf.NotAfter
	}
	return &CredentialRevocations{recipient: c.ServiceID, owners: slices.Clone(c.Owners), store: store, source: source, hard: hard, done: make(chan struct{})}, nil
}

func credentialRevocationContext(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Now().Before(deadline)
}
func credentialRevocationError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return errors.Join(ErrCredentialRevocations, ctx.Err())
	}
	if ctx != nil {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return errors.Join(ErrCredentialRevocations, context.DeadlineExceeded)
		}
	}
	return ErrCredentialRevocations
}
func (s *CredentialRevocations) usable(ctx context.Context) bool {
	if s == nil || !credentialRevocationContext(ctx) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closing && s.store != nil && s.source != nil && s.done != nil && time.Now().Before(s.hard)
}

// Health reports only authenticated credential-snapshot availability. It supplies no
// grant, policy, per-target credential or replay authorization.
func (s *CredentialRevocations) Health(ctx context.Context) (time.Time, error) {
	if !s.usable(ctx) {
		return time.Time{}, credentialRevocationError(ctx)
	}
	position, err := s.store.Position(ctx)
	if err != nil || position.FullRequired || !s.usable(ctx) {
		return time.Time{}, credentialRevocationError(ctx)
	}
	until := position.ValidUntil
	if !time.Now().Before(until) || until.After(time.Now().Add(5*time.Second)) {
		return time.Time{}, ErrCredentialRevocations
	}
	if s.hard.Before(until) {
		until = s.hard
	}
	if !time.Now().Before(until) || until.After(time.Now().Add(5*time.Second)) {
		return time.Time{}, ErrCredentialRevocations
	}
	return until, nil
}
func (s *CredentialRevocations) CheckCredentialFreshness(ctx context.Context, target revocation.CredentialEntry) (time.Time, error) {
	if !s.usable(ctx) {
		return time.Time{}, credentialRevocationError(ctx)
	}
	until, err := s.store.CheckCredentialFreshness(ctx, target)
	if !s.usable(ctx) {
		return time.Time{}, credentialRevocationError(ctx)
	}
	if errors.Is(err, revocation.ErrCredentialRevoked) {
		return time.Time{}, delivery.ErrForbidden
	}
	if err != nil {
		return time.Time{}, credentialRevocationError(ctx)
	}
	if !time.Now().Before(until) || until.After(time.Now().Add(5*time.Second)) {
		return time.Time{}, ErrCredentialRevocations
	}
	if s.hard.Before(until) {
		until = s.hard
	}
	if !time.Now().Before(until) || until.After(time.Now().Add(5*time.Second)) {
		return time.Time{}, ErrCredentialRevocations
	}
	return until, nil
}
func (s *CredentialRevocations) Sync(ctx context.Context) error {
	if !s.usable(ctx) {
		return credentialRevocationError(ctx)
	}
	if err := s.source.Sync(ctx); err != nil {
		return credentialRevocationError(ctx)
	}
	if !s.usable(ctx) {
		return credentialRevocationError(ctx)
	}
	return nil
}

// Run starts one owned polling lifecycle. Its exit closes the source/store after
// actual SDK cleanup; Shutdown timeout never frees a still-running owner.
func (s *CredentialRevocations) Run(ctx context.Context) error {
	if !s.usable(ctx) {
		return credentialRevocationError(ctx)
	}
	s.mu.Lock()
	if s.started || s.closing {
		s.mu.Unlock()
		return ErrCredentialRevocations
	}
	s.started = true
	s.mu.Unlock()
	err := s.source.Run(ctx)
	s.beginShutdown()
	<-s.done
	if err != nil {
		return errors.Join(credentialRevocationError(ctx), s.closeErr)
	}
	return s.closeErr
}
func (s *CredentialRevocations) beginShutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return
	}
	s.closing = true
	go func() {
		// One retained cleanup owner, including when a caller stops waiting.
		if err := s.source.Shutdown(context.Background()); err != nil {
			s.closeErr = ErrCredentialRevocations
		}
		if err := s.store.Close(); err != nil {
			s.closeErr = ErrCredentialRevocations
		}
		close(s.done)
	}()
}
func (s *CredentialRevocations) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil || s.source == nil || s.store == nil || s.done == nil {
		return ErrTunnelConfig
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, shutdownTimeout)
		defer cancel()
	}
	s.beginShutdown()
	select {
	case <-s.done:
		return s.closeErr
	case <-ctx.Done():
		return credentialRevocationError(ctx)
	}
}

// Bind copies an existing runtime authority, preserving Lookup and CheckUser.
// Apply user binding first if needed. Owned replay/bootstrap still binds renewal
// only in NewTunnel; no credential/policy authority is fabricated by this helper.
func (s *CredentialRevocations) Bind(a DeploymentAuthorities) (DeploymentAuthorities, error) {
	if a.tunnelCredentials != nil || s == nil || s.store == nil || s.source == nil || a.RuntimeAuthority == nil || a.RuntimeAuthority.Lookup == nil || a.RuntimeAuthority.CheckCredential != nil || a.CheckSecurity == nil || a.Incoming.Prepare == nil || a.Incoming.Authorize == nil || !a.Incoming.NativeExpiry || a.Incoming.Renewal == nil || a.Incoming.BindRenewal != nil {
		return DeploymentAuthorities{}, ErrTunnelConfig
	}
	runtime := *a.RuntimeAuthority
	runtime.CheckCredential = s.CheckCredentialFreshness
	a.RuntimeAuthority = &runtime
	priorSecurity := a.CheckSecurity
	a.CheckSecurity = func(ctx context.Context) (time.Time, error) {
		initial, err := s.Health(ctx)
		if err != nil {
			return time.Time{}, err
		}
		until, err := priorSecurity(ctx)
		now := time.Now()
		if err != nil || !now.Before(until) || until.After(now.Add(5*time.Second)) {
			return time.Time{}, ErrSecurityState
		}
		current, err := s.Health(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if initial.Before(until) {
			until = initial
		}
		if current.Before(until) {
			until = current
		}
		if !s.usable(ctx) || !time.Now().Before(until) {
			return time.Time{}, credentialRevocationError(ctx)
		}
		return until, nil
	}
	priorAuthorize := a.Incoming.Authorize
	a.Incoming.Authorize = func(ctx context.Context, meta httpsig.Request, verified delivery.Verified) (time.Time, error) {
		initial, err := s.Health(ctx)
		if err != nil {
			return time.Time{}, err
		}
		until, err := priorAuthorize(ctx, meta, verified)
		if err != nil {
			return time.Time{}, err
		}
		if !time.Now().Before(until) {
			return time.Time{}, delivery.ErrUnavailable
		}
		current, err := s.Health(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if initial.Before(until) {
			until = initial
		}
		if current.Before(until) {
			until = current
		}
		if !s.usable(ctx) || !time.Now().Before(until) {
			return time.Time{}, credentialRevocationError(ctx)
		}
		return until, nil
	}
	return a, nil
}

// BindTunnel combines Bind with registration and ongoing QUIC checks against
// this same source. gatewayOwner is the provisioned identity of the verified
// transport endpoint, independent of the incoming HMAC key owner.
func (s *CredentialRevocations) BindTunnel(a DeploymentAuthorities, gatewayOwner string) (DeploymentAuthorities, error) {
	if !s.usable(context.Background()) || s.recipient == "" || !slices.Contains(s.owners, gatewayOwner) {
		return DeploymentAuthorities{}, ErrTunnelConfig
	}
	bound, err := s.Bind(a)
	if err != nil {
		return DeploymentAuthorities{}, err
	}
	bound.tunnelCredentials = &tunnelCredentials{source: s, gatewayOwner: gatewayOwner}
	return bound, nil
}

type tunnelCredentials struct {
	source       *CredentialRevocations
	gatewayOwner string
}

// bindQUIC is applied after parsing the transport profile and before any
// replay DB is opened. No profile can replace the selected authority.
func (a DeploymentAuthorities) bindQUIC(q *client.QUICConfig) error {
	if q == nil || q.CredentialRevocations != nil {
		return ErrTunnelConfig
	}
	binding := a.tunnelCredentials
	if binding == nil {
		return nil
	}
	if q.Register.ServiceID != binding.source.recipient || q.Development || a.RuntimeAuthority == nil || a.RuntimeAuthority.CheckCredential == nil {
		return ErrTunnelConfig
	}
	q.CredentialRevocations = &client.QUICCredentialRevocations{
		GatewayOwner:    binding.gatewayOwner,
		CheckCredential: binding.source.CheckCredentialFreshness,
	}
	return nil
}
