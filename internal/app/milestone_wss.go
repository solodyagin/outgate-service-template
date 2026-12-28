package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/transport/wss"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

type milestoneWSSClient struct {
	mu            sync.Mutex
	status        client.ClientStatus
	mux           *wss.Mux
	connect       context.CancelFunc
	closed        bool
	running       bool
	done          chan struct{}
	q             client.QUICConfig
	url           string
	verify        func(*tls.ConnectionState) bool
	handler       *delivery.Handler
	checkSecurity func(context.Context) (time.Time, error)
}

func newMilestoneWSSTunnel(c TunnelConfig, installation milestoneConfig, verify func(*tls.ConnectionState) bool) (*Tunnel, error) {
	endpoint, err := url.Parse(installation.Endpoint)
	if err != nil || c.outgoing != nil {
		return nil, ErrTunnelConfig
	}
	endpoint.Scheme, endpoint.Path = "wss", "/tunnel"
	if c.RuntimeAuthority != nil {
		c.Incoming, err = delivery.BindRuntimeRenewal(c.Incoming, *c.RuntimeAuthority)
		if err != nil {
			return nil, ErrTunnelConfig
		}
	}
	sdk := &milestoneWSSClient{
		q: c.QUIC, url: endpoint.String(), verify: verify, done: make(chan struct{}),
		checkSecurity: c.CheckSecurity, status: client.ClientStatus{State: sessionstate.Created, Transport: "wss"},
	}
	sdk.handler, err = delivery.NewManagedHandler(c.Incoming, handlers.NewWithAccess(func() bool {
		return sdk.Status().State == sessionstate.Ready
	}, c.access))
	if err != nil {
		return nil, err
	}
	return &Tunnel{sdk: sdk, check: c.CheckSecurity, interval: time.Second, timeout: time.Second, done: make(chan struct{})}, nil
}

func (c *milestoneWSSClient) Run(ctx context.Context) error {
	c.mu.Lock()
	if c.closed || c.running {
		c.mu.Unlock()
		return client.ErrClientClosed
	}
	c.running = true
	connect, cancel := context.WithCancel(ctx)
	c.connect = cancel
	c.status.State = sessionstate.Connecting
	c.mu.Unlock()
	defer cancel()
	defer func() {
		c.mu.Lock()
		c.status.State = sessionstate.Closed
		c.status.Connected = false
		c.closed = true
		c.mu.Unlock()
		close(c.done)
	}()
	defer c.handler.Shutdown(context.Background())
	snapshot, err := c.q.Credentials(connect)
	if err != nil {
		return err
	}
	defer clear(snapshot.Credential)
	if snapshot.Generation == 0 {
		return ErrSecurityState
	}
	reg := c.q.Register
	generation := v1.U64(snapshot.Generation)
	reg.CredentialGeneration = &generation
	reg.Capabilities = append(slices.Clone(reg.Capabilities), "credential_generation")
	reg.RequiredCapabilities = append(slices.Clone(reg.RequiredCapabilities), "credential_generation")
	tlsConfig := &tls.Config{
		RootCAs: c.q.ServerRoots, ServerName: c.q.ServerName,
		Certificates: []tls.Certificate{snapshot.Certificate}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || !c.verify(&state) {
				return ErrSecurityState
			}
			return nil
		},
	}
	carrier, err := wss.Dial(connect, c.url, tlsConfig, string(snapshot.Credential), reg)
	clear(snapshot.Credential)
	if err != nil {
		return milestoneStageFailure("WSS registration")
	}
	defer carrier.Close()
	deadline, err := c.checkSecurity(connect)
	if err != nil {
		return err
	}
	mux, err := wss.NewMux(carrier, sessionstate.Service, deadline, c.handler)
	if err != nil {
		return milestoneStageFailure("WSS session startup")
	}
	defer mux.Wait()
	defer mux.Close()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.mux = mux
	c.status.ConnectedSince = time.Now()
	c.mu.Unlock()
	_, ack := carrier.Registration()
	return c.control(mux, ack)
}

func (c *milestoneWSSClient) control(mux *wss.Mux, ack v1.RegisterAck) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var nextProbe, nextStatus time.Time
	var reported bool
	for {
		select {
		case <-mux.Done():
			return nil
		case now := <-tick.C:
			snap := mux.Snapshot()
			if snap.Phase == sessionstate.Closed {
				return nil
			}
			if snap.Phase == sessionstate.Draining {
				_ = mux.UnregisterIfIdle()
				continue
			}
			if !now.Before(nextProbe) {
				err := mux.Probe(context.Background(), c.q.Session.ReadinessCheck)
				if err != nil && !errors.Is(err, sessionstate.ErrState) {
					if errors.Is(err, sessionstate.ErrTimeout) {
						return nil
					}
					return milestoneStageFailure("WSS readiness")
				}
				nextProbe = now.Add(time.Duration(ack.Readiness.IntervalMS) * time.Millisecond)
			}
			if !now.Before(nextStatus) || (!reported && snap.LocalReady) {
				if err := mux.PublishStatus(); err != nil {
					if errors.Is(err, sessionstate.ErrState) || errors.Is(err, sessionstate.ErrTimeout) {
						return nil
					}
					return milestoneStageFailure("WSS status")
				}
				nextStatus = now.Add(time.Duration(ack.Timeouts.StatusIntervalMS) * time.Millisecond)
			}
			if !reported && mux.Snapshot().Phase == sessionstate.Ready {
				fmt.Fprintln(os.Stderr, "service: WSS milestone ready")
				reported = true
			}
		}
	}
}

func (c *milestoneWSSClient) Status() client.ClientStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mux != nil {
		snapshot := c.mux.Snapshot()
		if snapshot.Phase == sessionstate.Ready && c.status.State != sessionstate.Ready {
			c.status.ReadySince = time.Now()
		}
		c.status.State, c.status.Connected = snapshot.Phase, snapshot.TransportActive
	}
	return c.status
}

func (c *milestoneWSSClient) WaitReady(ctx context.Context) error {
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for c.Status().State != sessionstate.Ready {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
			return client.ErrClientClosed
		case <-tick.C:
		}
	}
	return nil
}

func (c *milestoneWSSClient) BeginSecurityRenewal() func(bool, time.Time) error {
	c.mu.Lock()
	mux := c.mux
	c.mu.Unlock()
	return func(ready bool, deadline time.Time) error {
		if mux == nil {
			return client.ErrClientNotReady
		}
		select {
		case <-mux.Done():
			return client.ErrClientClosed
		default:
			err := mux.RenewSecurity(ready, deadline)
			if errors.Is(err, sessionstate.ErrState) || errors.Is(err, sessionstate.ErrTimeout) {
				return client.ErrClientClosed
			}
			return err
		}
	}
}

func (c *milestoneWSSClient) Close(ctx context.Context) error {
	c.mu.Lock()
	c.closed = true
	mux, running := c.mux, c.running
	if mux == nil && c.connect != nil {
		c.connect()
	}
	c.mu.Unlock()
	if !running {
		return nil
	}
	if mux != nil {
		deadline, ok := ctx.Deadline()
		if !ok {
			deadline = time.Now().Add(shutdownTimeout)
		}
		_ = mux.BeginDrain(deadline)
	}
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		if mux != nil {
			_ = mux.Close()
		}
		return ctx.Err()
	}
}

func (c *milestoneWSSClient) Revoke() {
	c.mu.Lock()
	mux, cancel := c.mux, c.connect
	c.status.LastErrorCode = client.SecurityFailure
	c.closed = true
	c.mu.Unlock()
	if mux != nil {
		mux.Revoke()
	} else if cancel != nil {
		cancel()
	}
}

type milestoneStageFailure string

func (e milestoneStageFailure) Error() string { return string(e) }
