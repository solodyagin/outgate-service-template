package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
)

// Test-only lifecycle seam. It does not emulate TLS, HTTP/3, replay or issuer
// authority; real SDK construction/acquisition failures are tested separately.
type lifecycleClient struct {
	mu      sync.Mutex
	state   client.ClientStatus
	running bool
	stop    chan struct{}
	done    chan struct{}
	started chan struct{}
	updates chan time.Time
	once    sync.Once
	ended   sync.Once
	revoked atomic.Bool
}

func newLifecycleClient() *lifecycleClient {
	return &lifecycleClient{state: client.ClientStatus{State: sessionstate.Created}, stop: make(chan struct{}), done: make(chan struct{}), started: make(chan struct{}), updates: make(chan time.Time, 16)}
}
func (c *lifecycleClient) Run(ctx context.Context) error {
	c.mu.Lock()
	if c.state.State == sessionstate.Closed {
		c.mu.Unlock()
		return client.ErrClientClosed
	}
	c.running = true
	c.state.State = sessionstate.Registered
	close(c.started)
	c.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-c.stop:
	}
	c.mu.Lock()
	c.state.State = sessionstate.Closed
	c.mu.Unlock()
	c.ended.Do(func() { close(c.done) })
	return nil
}
func (c *lifecycleClient) stopClient() {
	c.once.Do(func() { close(c.stop) })
	c.mu.Lock()
	if !c.running {
		c.state.State = sessionstate.Closed
		c.ended.Do(func() { close(c.done) })
	}
	c.mu.Unlock()
}
func (c *lifecycleClient) Close(ctx context.Context) error {
	c.stopClient()
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *lifecycleClient) Revoke() { c.revoked.Store(true); c.stopClient() }
func (c *lifecycleClient) Status() client.ClientStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}
func (c *lifecycleClient) BeginSecurityRenewal() func(bool, time.Time) error {
	c.mu.Lock()
	attached := c.running
	c.mu.Unlock()
	return func(ready bool, until time.Time) error {
		if !attached {
			return client.ErrClientNotReady
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.running {
			return client.ErrClientNotReady
		}
		if c.state.State == sessionstate.Closed {
			return client.ErrClientClosed
		}
		if ready {
			c.state.State = sessionstate.Ready
			c.updates <- until
		}
		return nil
	}
}
func (c *lifecycleClient) WaitReady(ctx context.Context) error {
	select {
	case <-c.updates:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func testTunnel(check func(context.Context) (time.Time, error)) (*Tunnel, *lifecycleClient) {
	c := newLifecycleClient()
	return &Tunnel{sdk: c, check: check, interval: 10 * time.Millisecond, timeout: time.Second, done: make(chan struct{})}, c
}

func TestTunnelRejectsFailedPreflightBeforeRunAndSanitizesErrors(t *testing.T) {
	for _, fault := range []string{"error", "panic", "zero", "expired", "overlong"} {
		t.Run(fault, func(t *testing.T) {
			r, c := testTunnel(func(context.Context) (time.Time, error) {
				switch fault {
				case "error":
					return time.Time{}, errors.New("private test secret")
				case "panic":
					panic("private test secret")
				case "expired":
					return time.Now().Add(-time.Second), nil
				case "overlong":
					return time.Now().Add(6 * time.Second), nil
				default:
					return time.Time{}, nil
				}
			})
			err := r.Run(t.Context())
			if !errors.Is(err, ErrSecurityState) || strings.Contains(err.Error(), "private") || !c.revoked.Load() {
				t.Fatal("unsafe preflight result", err)
			}
			select {
			case <-c.started:
				t.Fatal("failed preflight started SDK")
			default:
			}
			if !errors.Is(r.Run(t.Context()), client.ErrAlreadyStarted) {
				t.Fatal("Run was reusable after terminal failure")
			}
		})
	}
}

func TestTunnelHealthyLifecycleAndSingleRun(t *testing.T) {
	r, c := testTunnel(func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	await(t, c.started)
	if !errors.Is(r.Run(ctx), client.ErrAlreadyStarted) {
		t.Fatal("concurrent Run admitted")
	}
	readyCtx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := r.WaitReady(readyCtx); err != nil || r.Status().State != sessionstate.Ready {
		t.Fatal("fresh check did not update SDK", err)
	}
	cancel()
	if err := <-done; err != nil || c.revoked.Load() {
		t.Fatal("normal shutdown was treated as revoke", err)
	}
	if err := r.Close(readyCtx); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelBlockedObserverRevokesBeforeJoinAndCannotRevive(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	r, c := testTunnel(func(context.Context) (time.Time, error) {
		if calls.Add(1) == 3 {
			close(entered)
			<-release
		}
		return time.Now().Add(time.Second), nil
	})
	r.timeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- r.Run(t.Context()) }()
	await(t, entered)
	await(t, c.done)
	if !c.revoked.Load() || calls.Load() != 3 {
		t.Fatal("timeout did not revoke or spawned replacement")
	}
	select {
	case <-r.done:
		t.Fatal("blocked callback owner was released")
	default:
	}
	closeCtx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := r.Close(closeCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Close did not retain observer ownership", err)
	}
	release <- struct{}{}
	if err := <-done; !errors.Is(err, ErrSecurityState) || calls.Load() != 3 {
		t.Fatal("late success revived security", err)
	}
}

func TestTunnelCancellationJoinsPreflightWithoutRevoking(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	r, c := testTunnel(func(context.Context) (time.Time, error) {
		close(entered)
		<-release
		return time.Now().Add(time.Second), nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	await(t, entered)
	cancel()
	select {
	case <-r.done:
		t.Fatal("canceled preflight released live observer")
	default:
	}
	release <- struct{}{}
	if err := <-done; !errors.Is(err, context.Canceled) || c.revoked.Load() {
		t.Fatal("bad cancellation result", err)
	}
}

type denyReplay struct{}

func (denyReplay) Reserve(context.Context, httpsig.Reservation) error {
	return httpsig.ErrReplayUnavailable
}

// Valid constructor input deliberately denies every request and fails credential
// acquisition. No test callback here is a production security authority.
func preparedTunnel(t *testing.T, acquired *atomic.Int32) TunnelConfig {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway})
	if err != nil {
		t.Fatal(err)
	}
	return TunnelConfig{
		QUIC: client.QUICConfig{Address: "127.0.0.1:1", ServerName: "gateway.test", TrustDomain: "test.example", ServerRoots: roots, ClientRoots: roots,
			Register: v1.Register{Type: "register", ProtocolVersion: 1, ProtocolMinor: 1, Capabilities: v1.BaselineCapabilities(), RequiredCapabilities: v1.BaselineCapabilities(), ServiceID: "reports", InstanceID: "reports-1", Version: "1.0.0", Paths: []string{"/reports"}, PathMode: "preserve", MaxConcurrentRequests: 10},
			Credentials: func(context.Context) (client.CredentialSnapshot, error) {
				acquired.Add(1)
				return client.CredentialSnapshot{}, &client.Error{Code: client.InvalidConfig}
			}},
		Incoming: delivery.HandlerConfig{Verifier: verifier, ReplayStore: denyReplay{}, ReplayNamespace: "reports-1", NativeExpiry: true,
			Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (delivery.Key, delivery.Binding, error) {
				return delivery.Key{}, delivery.Binding{}, delivery.ErrUnavailable
			},
			Authorize: func(context.Context, httpsig.Request, delivery.Verified) (time.Time, error) {
				return time.Time{}, delivery.ErrUnavailable
			}},
		CheckSecurity: func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil },
	}
}

func TestTunnelActualSDKConstructorAndAcquisition(t *testing.T) {
	var acquired atomic.Int32
	cfg := preparedTunnel(t, &acquired)
	r, err := NewTunnel(cfg)
	if err != nil || acquired.Load() != 0 {
		t.Fatal("constructor performed I/O or rejected config", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err = r.Run(ctx)
	var sdkErr *client.Error
	if !errors.As(err, &sdkErr) || sdkErr.Code != client.InvalidConfig || acquired.Load() != 1 {
		t.Fatal("SDK lifecycle did not execute credential source", err, acquired.Load())
	}
	await(t, r.done)
	for _, change := range []func(*TunnelConfig){
		func(c *TunnelConfig) { c.CheckSecurity = nil },
		func(c *TunnelConfig) { c.Incoming.NativeExpiry = false },
		func(c *TunnelConfig) { c.QUIC.Development = true },
		func(c *TunnelConfig) { c.QUIC.Session.SecurityReady = true },
		func(c *TunnelConfig) { c.QUIC.Session.SecurityDeadline = time.Now().Add(time.Hour) },
		func(c *TunnelConfig) { c.Interval = 2 * time.Second },
		func(c *TunnelConfig) { c.Timeout = -time.Second },
		func(c *TunnelConfig) { c.Incoming.Authorize = nil },
	} {
		copy := cfg
		change(&copy)
		if _, err := NewTunnel(copy); !errors.Is(err, ErrTunnelConfig) {
			t.Fatal("invalid/mixed security configuration accepted", err)
		}
	}
}

func TestTunnelMixedIngressRequiresExplicitPublicAuthority(t *testing.T) {
	var acquired atomic.Int32
	cfg := preparedTunnel(t, &acquired)
	cfg.QUIC.Register.PathMode = "preserve"
	cfg.QUIC.Register.RewriteMountHeaders = false
	var publicCalls atomic.Int32
	cfg.Incoming.Public = &delivery.PublicConfig{Authorize: func(context.Context, *tls.ConnectionState, httpsig.Request) (delivery.Binding, time.Time, error) {
		publicCalls.Add(1)
		return delivery.Binding{}, time.Time{}, delivery.ErrUnavailable
	}}
	tunnel, err := NewTunnel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if publicCalls.Load() != 0 || acquired.Load() != 0 {
		t.Fatal("construction consulted authority")
	}
	if err = tunnel.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	cfg.QUIC.Register.PathMode = "strip"
	if _, err = NewTunnel(cfg); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("mixed strip profile was not rejected before connect", err)
	}
	cfg.QUIC.Register.PathMode = "preserve"
	cfg.Incoming.Public.Authorize = nil
	if _, err = NewTunnel(cfg); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("missing public provider accepted", err)
	}
}
