//go:build outgate_acceptance

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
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
