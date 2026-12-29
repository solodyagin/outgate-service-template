package app

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

var (
	ErrTunnelConfig  = errors.New("service: invalid tunnel configuration")
	ErrSecurityState = errors.New("service: security state unavailable")
)

// TunnelConfig is trusted integration input, not an environment/file schema.
// CheckSecurity must verify the installed policy, key, credential revocation and
// durable replay/recovery dependencies for this exact registration. A cached key
// or successful TLS handshake alone cannot grant readiness. Its returned lease
// must be current and at most five seconds when the check completes.
type TunnelConfig struct {
	outgoing       *client.ServiceHTTPConfig
	access         *handlers.Access
	uploadInstance string
	QUIC           client.QUICConfig
	Incoming       delivery.HandlerConfig
	// RuntimeAuthority is bound only after owned replay bootstrap supplies its store.
	// Lookup remains a mandatory independent current authority provider.
	RuntimeAuthority *delivery.RuntimeAuthorityConfig
	CheckSecurity    func(context.Context) (time.Time, error)
	Interval         time.Duration // default1s; may only tighten
	Timeout          time.Duration // default1s; may only tighten
}

type tunnelClient interface {
	Run(context.Context) error
	Close(context.Context) error
	WaitReady(context.Context) error
	Status() client.ClientStatus
	BeginSecurityRenewal() func(bool, time.Time) error
	Revoke()
}

// Tunnel owns the SDK Run and one security observer. Its input callbacks and
// stores remain borrowed: join Run before disposing them, even if Close times out.
// Construction performs no I/O. It does not enable a CLI mode or issue credentials.
type Tunnel struct {
	outgoing          *outgoingClient
	sdk               tunnelClient
	check             func(context.Context) (time.Time, error)
	interval, timeout time.Duration
	started           atomic.Bool
	done              chan struct{}
}

func NewTunnel(c TunnelConfig) (*Tunnel, error) {
	if c.Interval == 0 {
		c.Interval = time.Second
	}
	if c.Timeout == 0 {
		c.Timeout = time.Second
	}
	if c.Incoming.Public != nil && c.QUIC.Register.PathMode == "strip" {
		return nil, ErrTunnelConfig
	}
	if c.CheckSecurity == nil || c.Interval <= 0 || c.Interval > time.Second || c.Timeout <= 0 || c.Timeout > time.Second || c.QUIC.Development || c.QUIC.Session.SecurityReady || !c.QUIC.Session.SecurityDeadline.IsZero() || !c.Incoming.NativeExpiry {
		return nil, ErrTunnelConfig
	}
	if c.RuntimeAuthority != nil {
		var err error
		c.Incoming, err = delivery.BindRuntimeRenewal(c.Incoming, *c.RuntimeAuthority)
		if err != nil {
			return nil, ErrTunnelConfig
		}
	}
	r := &Tunnel{check: c.CheckSecurity, interval: c.Interval, timeout: c.Timeout, done: make(chan struct{})}
	sdk, err := client.New(client.Config{
		QUIC:             &c.QUIC,
		ServiceHTTP:      c.outgoing,
		IncomingDelivery: &c.Incoming,
		Handler: c.applicationHandler(func() bool {
			return r.sdk.Status().State == sessionstate.Ready
		}),
	})
	if err != nil {
		return nil, ErrTunnelConfig
	}
	r.sdk = sdk
	if c.outgoing != nil {
		r.outgoing = &outgoingClient{sdk: sdk, origin: c.outgoing.GatewayCredential.Origin}
	}
	return r, nil
}

// Run starts once. A failed preflight never starts SDK connection acquisition.
// Security failure is terminal; shutdown cannot manufacture a new allow lease.
func (r *Tunnel) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrTunnelConfig
	}
	if !r.started.CompareAndSwap(false, true) {
		return client.ErrAlreadyStarted
	}
	defer close(r.done)
	if r.sdk.Status().State == sessionstate.Closed {
		return client.ErrClientClosed
	}
	if err := r.probe(ctx); err != nil {
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return errors.Join(err, r.sdk.Close(shutdown))
	}
	// Accepted streams still require fresh authority while SDK Close drains.
	watchCtx, stopWatch := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWatch()
	watchResult, runResult := make(chan error, 1), make(chan error, 1)
	go func() { watchResult <- r.watch(watchCtx) }()
	go func() { runResult <- r.sdk.Run(ctx) }()
	var runErr, watchErr error
	var ran, watched bool
	select {
	case runErr = <-runResult:
		ran = true
	case watchErr = <-watchResult:
		watched = true
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	closeErr := r.sdk.Close(shutdown)
	cancel()
	stopWatch()
	// Close's deadline bounds graceful waiting, not actual callback/body cleanup.
	if !ran {
		runErr = <-runResult
	}
	if !watched {
		watchErr = <-watchResult
	}
	if ctx.Err() == context.Canceled {
		// Close's deadline is an expected force boundary on process shutdown.
		// Run was joined above. Preserve security and other cleanup failures.
		timeout := &client.Error{Code: client.ShutdownTimeout}
		if errors.Is(runErr, timeout) {
			runErr = nil
		}
		if closeErr == context.DeadlineExceeded || errors.Is(closeErr, timeout) {
			closeErr = nil
		}
	}
	return errors.Join(runErr, closeErr, watchErr)
}

func (r *Tunnel) WaitReady(ctx context.Context) error { return r.sdk.WaitReady(ctx) }
func (r *Tunnel) Status() client.ClientStatus         { return r.sdk.Status() }

// Close requests SDK shutdown and waits for the template's actual security owner
// too. A timeout does not mean Run finished or its borrowed stores may be closed.
func (r *Tunnel) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrTunnelConfig
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, shutdownTimeout)
		defer cancel()
	}
	err := r.sdk.Close(ctx)
	if r.started.Load() {
		select {
		case <-r.done:
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		}
	}
	return err
}

func (r *Tunnel) watch(ctx context.Context) error {
	for {
		timer := time.NewTimer(r.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if err := r.probe(ctx); err != nil {
			if ctx.Err() != nil && !errors.Is(err, ErrSecurityState) {
				return nil
			}
			return err
		}
	}
}

type securityResult struct {
	until time.Time
	err   error
}

func (r *Tunnel) probe(ctx context.Context) error {
	started := time.Now()
	attempt, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Capture the session before consulting external sources. A result from
	// preflight or a superseded transport must never authorize its successor.
	apply := r.sdk.BeginSecurityRenewal()
	result := make(chan securityResult, 1)
	go func() {
		var value securityResult
		defer func() {
			if recover() != nil {
				value = securityResult{err: ErrSecurityState}
			}
			result <- value
		}()
		value.until, value.err = r.check(attempt)
	}()
	var value securityResult
	var received bool
	select {
	case value = <-result:
		received = true
	case <-attempt.Done():
	}
	now := time.Now()
	deadline, _ := attempt.Deadline()
	var err error
	if ctx.Err() != nil {
		err = ctx.Err()
	} else if !received || attempt.Err() != nil || !now.Before(deadline) || now.Before(started) || value.err != nil || !now.Before(value.until) || value.until.After(now.Add(5*time.Second)) {
		err = ErrSecurityState
		// Revoke native I/O before joining a blocked observer. No replacement
		// callback starts, and a late successful result cannot revive the client.
		r.sdk.Revoke()
	} else {
		err = apply(true, value.until)
		// Before Run/while connecting there is no session to update. Initial
		// readiness remains false; a fresh observation is required after attach.
		if errors.Is(err, client.ErrClientNotReady) || errors.Is(err, client.ErrClientClosed) {
			err = nil
		} else if err != nil {
			r.sdk.Revoke()
			err = ErrSecurityState
		}
	}
	if !received {
		<-result // retain actual callback ownership, including after cancellation
	}
	return err
}
