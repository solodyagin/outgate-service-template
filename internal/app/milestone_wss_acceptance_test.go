//go:build outgate_acceptance

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/transport/quicsession"
)

// The gateway mixed-transport acceptance test starts this peer in a separate
// process. Its isolated fixture authority permits only the provisioned public
// route. Closing stdin requests a normal service shutdown.
func TestMixedTransportWSSPeer(t *testing.T) {
	if os.Getenv("OUTGATE_MIXED_WSS_PEER") != "1" {
		t.Skip("started by the gateway mixed transport acceptance test")
	}
	var fixture struct {
		URL                       string
		Register                  v1.Register
		Certificate, Key, CA      []byte
		GatewayCertificate, Grant []byte
	}
	if err := json.NewDecoder(os.Stdin).Decode(&fixture); err != nil {
		t.Fatal("invalid mixed transport fixture")
	}
	cert, err := tls.X509KeyPair(fixture.Certificate, fixture.Key)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := x509.ParseCertificate(fixture.GatewayCertificate)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(fixture.CA) {
		t.Fatal("invalid fixture CA")
	}
	reg := fixture.Register
	if reg.Validate() != nil || reg.CredentialGeneration == nil || len(reg.Paths) != 1 {
		t.Fatal("invalid fixture registration")
	}
	source, err := client.StaticCredentials(client.CredentialSnapshot{
		Certificate: cert, Credential: fixture.Grant, Generation: uint64(*reg.CredentialGeneration),
	})
	if err != nil {
		t.Fatal(err)
	}
	reg.CredentialGeneration = nil
	clear(fixture.Grant)
	clear(fixture.Key)

	verify := func(peer *tls.ConnectionState) bool {
		return len(peer.VerifiedChains) != 0 && peer.VerifiedChains[0][0].Equal(gateway)
	}
	check := func(ctx context.Context) (time.Time, error) {
		return time.Now().Add(4 * time.Second), ctx.Err()
	}
	binding := delivery.Binding{Target: reg.ServiceID, Instance: reg.InstanceID, Version: reg.Version, Prefix: reg.Paths[0]}
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := delivery.NewManagedHandler(delivery.HandlerConfig{
		Verifier: verifier, ReplayStore: denyReplay{}, ReplayNamespace: "mixed-test", NativeExpiry: true,
		Prepare: func(context.Context, *tls.ConnectionState, httpsig.Request) (delivery.Key, delivery.Binding, error) {
			return delivery.Key{}, delivery.Binding{}, delivery.ErrForbidden
		},
		Authorize: func(context.Context, httpsig.Request, delivery.Verified) (time.Time, error) {
			return time.Time{}, delivery.ErrForbidden
		},
		Public: &delivery.PublicConfig{Authorize: func(ctx context.Context, peer *tls.ConnectionState, req httpsig.Request) (delivery.Binding, time.Time, error) {
			if !verify(peer) || req.Method != http.MethodGet || req.RawURI != binding.Prefix {
				return delivery.Binding{}, time.Time{}, delivery.ErrForbidden
			}
			return binding, time.Now().Add(4 * time.Second), ctx.Err()
		}},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "wss")
	}))
	if err != nil {
		t.Fatal(err)
	}
	// The production client adds the generation capability on every connection.
	generationCapability := func(capability string) bool { return capability == "credential_generation" }
	reg.Capabilities = slices.DeleteFunc(reg.Capabilities, generationCapability)
	reg.RequiredCapabilities = slices.DeleteFunc(reg.RequiredCapabilities, generationCapability)
	if err := reg.Validate(); err != nil {
		t.Fatal("invalid fixture after removing negotiated capabilities", err)
	}
	sdk := &milestoneWSSClient{
		done: make(chan struct{}), url: fixture.URL, handler: handler,
		q: client.QUICConfig{
			Register: reg, Credentials: source, ServerRoots: roots,
			Session: quicsession.Options{ReadinessCheck: func(ctx context.Context) error { return ctx.Err() }},
		},
		checkSecurity: check, verify: verify, status: client.ClientStatus{State: sessionstate.Created, Transport: "wss"},
	}
	tunnel := &Tunnel{sdk: sdk, check: check, interval: time.Second, timeout: time.Second, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	if err := tunnel.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMilestoneWSSUpgradeRetry(t *testing.T) {
	for _, test := range []struct {
		name     string
		statuses []int
	}{
		{"overload then denial", []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusForbidden}},
		{"authentication rejected", []int{http.StatusUnauthorized}},
		{"access denied", []int{http.StatusForbidden}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := credentialSourceSetup(t)
			var attempts atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.URL.Path != "/tunnel" ||
					r.Header.Get("Sec-WebSocket-Protocol") != "outgate.tunnel.v1" {
					t.Error("unexpected WSS request")
				}
				index := int(attempts.Add(1) - 1)
				if index >= len(test.statuses) {
					t.Error("retried after terminal refusal")
					index = len(test.statuses) - 1
				}
				w.WriteHeader(test.statuses[index])
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
				Certificates: []tls.Certificate{fixture.serverCertificate}, ClientCAs: fixture.roots}
			server.StartTLS()
			defer server.Close()

			var unused atomic.Int32
			config := preparedTunnel(t, &unused)
			config.QUIC.ServerRoots = fixture.roots
			config.QUIC.ServerName = "127.0.0.1"
			config.Incoming.NativeExpiry = true
			config.QUIC.Credentials = func(context.Context) (client.CredentialSnapshot, error) {
				return client.CredentialSnapshot{Certificate: fixture.syncConfig.Certificate,
					Credential: []byte("grant.test-secret"), Generation: 1}, nil
			}
			tunnel, err := newMilestoneWSSTunnel(config, milestoneConfig{Endpoint: server.URL}, func(state *tls.ConnectionState) bool {
				return state.VerifiedChains[0][0].Equal(fixture.serverCertificate.Leaf)
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = tunnel.Run(ctx)
			var failure *client.Error
			if !errors.As(err, &failure) || failure.Code != client.SecurityFailure || int(attempts.Load()) != len(test.statuses) {
				t.Fatalf("got %v after %d attempts, want security failure after %d", err, attempts.Load(), len(test.statuses))
			}
		})
	}
}
