package app

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/revocation"
)

var ErrUserRevocations = errors.New("service: user revocation state unavailable")

type userRevocationStore interface {
	Position(context.Context) (revocation.Position, error)
	CheckUser(context.Context, delegation.Identity) (time.Time, error)
	Close() error
}
type userRevocationSync interface {
	Sync(context.Context) error
	Run(context.Context) error
	Shutdown(context.Context) error
}

// UserRevocations owns one existing durable database and one SDK synchronizer.
// Construction starts no HTTP/workers. The epoch is independently provisioned;
// neither a network response nor this bootstrap initializes/recreates state.
// Bound tunnel users must be stopped/joined before disposing this authority.
type UserRevocations struct {
	store            userRevocationStore
	source           userRevocationSync
	hard             time.Time
	mu               sync.Mutex
	started, closing bool
	done             chan struct{}
	closeErr         error // published by closing done
}

func OpenUserRevocations(ctx context.Context, c revocation.SQLiteConfig, input revocation.SyncConfig) (*UserRevocations, error) {
	if ctx == nil || input.Store != nil {
		return nil, ErrTunnelConfig
	}
	if !userRevocationContext(ctx) {
		return nil, userRevocationError(ctx)
	}
	store, err := revocation.OpenSQLite(ctx, c)
	if err != nil {
		return nil, userRevocationError(ctx)
	}
	input.Store = store
	source, err := revocation.NewSynchronizer(ctx, input)
	if err != nil {
		_ = store.Close()
		return nil, userRevocationError(ctx)
	}
	// The SDK has already validated and copied the bounded certificate chain/key.
	leaf, err := x509.ParseCertificate(input.Certificate.Certificate[0])
	if err != nil {
		_ = source.Shutdown(context.Background())
		_ = store.Close()
		return nil, ErrUserRevocations
	}
	if !userRevocationContext(ctx) {
		_ = source.Shutdown(context.Background())
		_ = store.Close()
		return nil, userRevocationError(ctx)
	}
	hard := input.CredentialExpiresAt
	if leaf.NotAfter.Before(hard) {
		hard = leaf.NotAfter
	}
	return &UserRevocations{store: store, source: source, hard: hard, done: make(chan struct{})}, nil
}

func userRevocationContext(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Now().Before(deadline)
}
func userRevocationError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return errors.Join(ErrUserRevocations, ctx.Err())
	}
	if ctx != nil {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return errors.Join(ErrUserRevocations, context.DeadlineExceeded)
		}
	}
	return ErrUserRevocations
}
func (s *UserRevocations) usable(ctx context.Context) bool {
	if s == nil || !userRevocationContext(ctx) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closing && s.store != nil && s.source != nil && time.Now().Before(s.hard)
}

// Health reports only authenticated user-snapshot availability. It supplies no
// user identity, grant, policy, credential-revocation or replay authorization.
func (s *UserRevocations) Health(ctx context.Context) (time.Time, error) {
	if !s.usable(ctx) {
		return time.Time{}, userRevocationError(ctx)
	}
	position, err := s.store.Position(ctx)
	if err != nil || position.FullRequired || !s.usable(ctx) {
		return time.Time{}, userRevocationError(ctx)
	}
	until := position.ValidUntil
	if s.hard.Before(until) {
		until = s.hard
	}
	if !time.Now().Before(until) {
		return time.Time{}, ErrUserRevocations
	}
	return until, nil
}
func (s *UserRevocations) CheckUser(ctx context.Context, id delegation.Identity) (time.Time, error) {
	if !s.usable(ctx) {
		return time.Time{}, userRevocationError(ctx)
	}
	until, err := s.store.CheckUser(ctx, id)
	if !s.usable(ctx) {
		return time.Time{}, userRevocationError(ctx)
	}
	if errors.Is(err, revocation.ErrRevoked) {
		return time.Time{}, delivery.ErrForbidden
	}
	if err != nil {
		return time.Time{}, userRevocationError(ctx)
	}
	if s.hard.Before(until) {
		until = s.hard
	}
	if !time.Now().Before(until) {
		return time.Time{}, ErrUserRevocations
	}
	return until, nil
}
func (s *UserRevocations) Sync(ctx context.Context) error {
	if !s.usable(ctx) {
		return userRevocationError(ctx)
	}
	if err := s.source.Sync(ctx); err != nil {
		return userRevocationError(ctx)
	}
	if !s.usable(ctx) {
		return userRevocationError(ctx)
	}
	return nil
}

// Run starts one owned polling lifecycle. Its exit closes the source/store after
// actual SDK cleanup; Shutdown timeout never frees a still-running owner.
func (s *UserRevocations) Run(ctx context.Context) error {
	if !s.usable(ctx) {
		return userRevocationError(ctx)
	}
	s.mu.Lock()
	if s.started || s.closing {
		s.mu.Unlock()
		return ErrUserRevocations
	}
	s.started = true
	s.mu.Unlock()
	err := s.source.Run(ctx)
	s.beginShutdown()
	<-s.done
	if err != nil {
		return errors.Join(userRevocationError(ctx), s.closeErr)
	}
	return s.closeErr
}
func (s *UserRevocations) beginShutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return
	}
	s.closing = true
	go func() {
		// One retained cleanup owner, including when a caller stops waiting.
		if err := s.source.Shutdown(context.Background()); err != nil {
			s.closeErr = ErrUserRevocations
		}
		if err := s.store.Close(); err != nil {
			s.closeErr = ErrUserRevocations
		}
		close(s.done)
	}()
}
func (s *UserRevocations) Shutdown(ctx context.Context) error {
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
		return userRevocationError(ctx)
	}
}

// Bind installs admission and renewal user checks without manufacturing the
// independent Lookup/Prepare/Authorize/CheckSecurity authority. Runtime binding
// is deferred to NewTunnel so owned replay bootstrap can first supply its store.
func (s *UserRevocations) Bind(a DeploymentAuthorities, runtime delivery.RuntimeAuthorityConfig) (DeploymentAuthorities, error) {
	if s == nil || s.store == nil || s.source == nil || a.RuntimeAuthority != nil || runtime.Lookup == nil || runtime.CheckUser != nil || a.CheckSecurity == nil || a.Incoming.Authorize == nil || a.Incoming.Prepare == nil || !a.Incoming.NativeExpiry || a.Incoming.Renewal == nil || a.Incoming.BindRenewal != nil {
		return DeploymentAuthorities{}, ErrTunnelConfig
	}
	runtime.CheckUser = s.CheckUser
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
		if current.Before(initial) {
			initial = current
		}
		if initial.Before(until) {
			until = initial
		}
		if !s.usable(ctx) || !time.Now().Before(until) {
			return time.Time{}, userRevocationError(ctx)
		}
		return until, nil
	}
	priorAuthorize := a.Incoming.Authorize
	a.Incoming.Authorize = func(ctx context.Context, meta httpsig.Request, verified delivery.Verified) (time.Time, error) {
		check := func() (time.Time, error) {
			if id, user := verified.Identity(); user {
				return s.CheckUser(ctx, id)
			}
			return s.Health(ctx)
		}
		initial, err := check()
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
		current, err := check()
		if err != nil {
			return time.Time{}, err
		}
		if current.Before(initial) {
			initial = current
		}
		if initial.Before(until) {
			until = initial
		}
		if !s.usable(ctx) || !time.Now().Before(until) {
			return time.Time{}, userRevocationError(ctx)
		}
		return until, nil
	}
	return a, nil
}
