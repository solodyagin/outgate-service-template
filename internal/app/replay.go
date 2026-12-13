package app

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

var ErrReplayState = errors.New("service: replay state unavailable")

type replayBackend interface {
	httpsig.ReplayStore
	Health(context.Context) (time.Time, error)
	Ready(context.Context) error
	Close() error
}

// SQLiteTunnel owns its replay store. Close timeout retains that owner until Run
// has actually joined every SDK handler and template observer. Other authority
// stores remain borrowed. Construction opens only an existing initialized DB.
type SQLiteTunnel struct {
	tunnel           *Tunnel
	store            replayBackend
	mu               sync.Mutex
	started, closing bool
	done             chan struct{}
	closeErr         error // published by closing done
}

// BootstrapSQLiteTunnel binds one durable namespace across the incoming mux,
// readiness probe and security observer. The caller must not provide a competing
// ReplayStore/namespace. Initialization is a separate explicit SDK operation;
// missing state never triggers InitializeSQLite or a memory fallback.
func BootstrapSQLiteTunnel(ctx context.Context, d config.Deployment, c replay.SQLiteConfig, a DeploymentAuthorities) (*SQLiteTunnel, error) {
	if ctx == nil || a.CheckSecurity == nil || !a.Incoming.NativeExpiry || a.Incoming.ReplayStore != nil || a.Incoming.ReplayNamespace != "" {
		return nil, ErrTunnelConfig
	}
	transport, err := a.loadTransport(ctx, d)
	if err != nil {
		return nil, err
	}
	store, err := replay.OpenSQLite(ctx, c)
	if err != nil {
		return nil, safeReplayError(ctx)
	}
	tunnel, err := a.newDeploymentTunnel(d.ServiceGatewayURL(), bindReplay(transport, c.Namespace, store, a))
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	return &SQLiteTunnel{tunnel: tunnel, store: store, done: make(chan struct{})}, nil
}

func bindReplay(transport config.TransportSecurity, namespace string, store replayBackend, a DeploymentAuthorities) TunnelConfig {
	incoming := a.Incoming
	incoming.ReplayStore = store
	incoming.ReplayNamespace = namespace
	q := transport.QUIC
	q.Register.ReadinessCheckConfigured = true
	q.Session.ReadinessCheck = store.Ready
	check := replaySecurity(store, boundTrustSecurity(a.CheckSecurity, transport.ValidUntil))
	return TunnelConfig{QUIC: q, Incoming: incoming, RuntimeAuthority: a.RuntimeAuthority, CheckSecurity: check}
}

func safeReplayError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return errors.Join(ErrReplayState, ctx.Err())
	}
	return ErrReplayState
}

func replaySecurity(store replayBackend, check func(context.Context) (time.Time, error)) func(context.Context) (time.Time, error) {
	return func(ctx context.Context) (time.Time, error) {
		// Health deliberately tolerates warmup. Ready/Reserve retain the original
		// 120s barrier; healthy recovery must not trigger reconnect/reset loops.
		if _, err := store.Health(ctx); err != nil {
			return time.Time{}, safeReplayError(ctx)
		}
		until, err := check(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if _, err := store.Health(ctx); err != nil {
			return time.Time{}, safeReplayError(ctx)
		}
		return until, nil
	}
}

func (r *SQLiteTunnel) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrTunnelConfig
	}
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		return client.ErrClientClosed
	}
	if r.started {
		r.mu.Unlock()
		return client.ErrAlreadyStarted
	}
	r.started = true
	r.mu.Unlock()
	err := r.tunnel.Run(ctx)
	r.finish()
	return errors.Join(err, r.closeErr)
}

func (r *SQLiteTunnel) finish() {
	// Exactly one owner calls this: Run, or the pre-Run Close worker. The mutex
	// makes those paths mutually exclusive, including concurrent Run/Close calls.
	if err := r.store.Close(); err != nil {
		r.closeErr = ErrReplayState
	}
	close(r.done)
}

func (r *SQLiteTunnel) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrTunnelConfig
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, shutdownTimeout)
		defer cancel()
	}
	r.mu.Lock()
	idle := !r.started && !r.closing
	r.closing = true
	r.mu.Unlock()
	if idle {
		// A never-run SDK client has no acquired credentials, handlers or observers.
		// Keep cleanup owned even if the caller stops waiting for Close.
		go func() { _ = r.tunnel.Close(context.Background()); r.finish() }()
	}
	var err error
	if !idle {
		err = r.tunnel.Close(ctx)
	}
	select {
	case <-r.done:
		return errors.Join(err, r.closeErr)
	default:
	}
	select {
	case <-r.done:
		return errors.Join(err, r.closeErr)
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
}

func (r *SQLiteTunnel) WaitReady(ctx context.Context) error { return r.tunnel.WaitReady(ctx) }
func (r *SQLiteTunnel) Status() client.ClientStatus         { return r.tunnel.Status() }
