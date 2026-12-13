package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delivery"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

func tunnelAuthorities(t *testing.T, a DeploymentAuthorities) DeploymentAuthorities {
	t.Helper()
	var err error
	a.Incoming.Renewal, err = delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 2})
	userMust(t, err)
	a.RuntimeAuthority = &delivery.RuntimeAuthorityConfig{Lookup: func(context.Context, delivery.AuthorityQuery) (delivery.AuthorityState, error) {
		t.Error("unexpected business authorization")
		return delivery.AuthorityState{}, delivery.ErrUnavailable
	}}
	a.CheckSecurity = func(context.Context) (time.Time, error) { return time.Now().Add(4 * time.Second), nil }
	return a
}

func TestCredentialTunnelBinding(t *testing.T) {
	f := credentialSourceSetup(t)
	userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
	s := f.open(t)
	d, _, a := sqliteFixture(t)
	a = tunnelAuthorities(t, a)
	f.config.Owners[2] = "changed"
	for _, owner := range []string{"", "changed", "unprovisioned"} {
		if _, err := s.BindTunnel(a, owner); !errors.Is(err, ErrTunnelConfig) {
			t.Fatal("untrusted owner")
		}
	}
	b, err := s.BindTunnel(a, "gateway")
	userMust(t, err)
	if _, err = s.BindTunnel(b, "gateway"); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("duplicate binding")
	}
	transport, err := b.loadTransport(t.Context(), d)
	userMust(t, err)
	q := transport.QUIC
	if q.CredentialRevocations == nil || q.CredentialRevocations.GatewayOwner != "gateway" || b.RuntimeAuthority.CheckCredential == nil || a.RuntimeAuthority.CheckCredential != nil || f.calls.Load() != 0 {
		t.Fatal("incomplete or eager binding")
	}
	if err = b.bindQUIC(&q); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("credential override")
	}
	q.CredentialRevocations = nil
	q.Register.ServiceID = "sender"
	if err = b.bindQUIC(&q); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("foreign recipient accepted")
	}
	userMust(t, s.Shutdown(t.Context()))
	if _, err = s.BindTunnel(a, "gateway"); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("closed source accepted")
	}
}

// Use the production transport loader, including the credential manifest.
func credentialDeployment(t *testing.T, f *credentialSourceFixture, address, origin string) (config.Deployment, []byte) {
	t.Helper()
	root := t.TempDir()
	write := func(name string, data []byte) { userMust(t, os.WriteFile(filepath.Join(root, name), data, 0600)) }
	pair := f.syncConfig.Certificate
	write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[1]}))
	write("service.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	userMust(t, err)
	write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	grant := []byte(credentialGrant + "." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	write("grant", grant)
	write("manifest.json", []byte(`{"generation":"1","certificate_file":"service.pem","private_key_file":"key.pem","deployment_grant_file":"grant"}`))
	b, err := json.Marshal(map[string]string{"profile": "outgate-template-transport-v1", "mode": "production", "server_name": "127.0.0.1", "trust_domain": "test.example", "server_ca_file": "root.pem", "service_ca_file": "root.pem", "credential_root": ".", "credential_manifest": "manifest.json"})
	userMust(t, err)
	write("transport.json", b)
	env := map[string]string{"OUTGATE_GATEWAY_ADDR": address, "OUTGATE_SERVICE_GATEWAY_URL": origin, "OUTGATE_SERVICE_ID": "reports", "OUTGATE_INSTANCE_ID": "reports-1", "OUTGATE_SERVICE_VERSION": "1.0.0", "OUTGATE_TRANSPORT": "quic", "OUTGATE_SERVICE_PATHS": "/reports", "OUTGATE_SECURITY_CONFIG": filepath.Join(root, "transport.json")}
	d, err := config.LoadDeployment(func(k string) string { return env[k] })
	userMust(t, err)
	return d, grant
}

func TestCredentialTunnelNativeRevocation(t *testing.T) {
	for _, owned := range []bool{false, true} {
		name := "borrowed-replay"
		if owned {
			name = "owned-replay"
		}
		t.Run(name, func(t *testing.T) {
			f := credentialSourceSetup(t)
			userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
			s := f.open(t)
			listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientCAs: f.roots, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{v1.QUICALPN}}, nil)
			userMust(t, err)
			defer listener.Close()
			d, grant := credentialDeployment(t, f, listener.Addr().String(), "https://127.0.0.1")
			_, replayConfig, a := sqliteFixture(t)
			a, err = s.BindTunnel(tunnelAuthorities(t, a), "gateway")
			userMust(t, err)
			var tunnel interface {
				Run(context.Context) error
				Close(context.Context) error
				WaitReady(context.Context) error
			}
			if owned {
				initializeReplay(t, replayConfig)
				tunnel, err = BootstrapSQLiteTunnel(t.Context(), d, replayConfig, a)
			} else {
				a.Incoming.ReplayStore = denyReplay{}
				a.Incoming.ReplayNamespace = "reports-1"
				tunnel, err = BootstrapTunnel(t.Context(), d, a)
			}
			userMust(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			userMust(t, s.Sync(ctx))
			done := make(chan error, 1)
			go func() { done <- tunnel.Run(ctx) }()
			defer tunnel.Close(ctx)
			conn, carrier := acceptCredentialTunnel(t, ctx, listener, grant, owned)
			defer carrier.Close()
			if !owned {
				userMust(t, tunnel.WaitReady(ctx))
			}
			target := revocation.CredentialEntry{Kind: "certificate_serial", Value: "2", ServiceID: "gateway"}
			if owned {
				target = revocation.CredentialEntry{Kind: "grant_id", Value: credentialGrant, ServiceID: "reports"}
			}
			f.revoke(target)
			start := time.Now()
			userMust(t, s.Sync(ctx))
			if _, err = s.Health(ctx); err != nil {
				t.Fatal("source unavailable instead of targeted revoke", err)
			}
			select {
			case <-conn.Context().Done():
			case <-time.After(5 * time.Second):
				t.Fatal("QUIC still open")
			}
			if _, err = s.Health(ctx); err != nil {
				t.Fatal("stream survived until credential source expiry", err)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("late revocation")
			}
			select {
			case err = <-done:
				var failure *client.Error
				if !errors.As(err, &failure) || failure.Code != client.SecurityFailure {
					t.Fatal("missing security failure", err)
				}
			case <-ctx.Done():
				t.Fatal("tunnel did not join")
			}
		})
	}
}

func acceptCredentialTunnel(t *testing.T, ctx context.Context, listener *quic.Listener, grant []byte, owned bool) (*quic.Conn, *quiccontrol.Carrier) {
	t.Helper()
	conn, err := listener.Accept(ctx)
	userMust(t, err)
	carrier, err := quiccontrol.Accept(ctx, conn, quiccontrol.Options{}, func(_ context.Context, peer tls.ConnectionState, credential []byte, r v1.Register) (v1.RegisterAck, error) {
		if len(peer.VerifiedChains) == 0 || !bytes.Equal(credential, grant) || r.ServiceID != "reports" || r.ReadinessCheckConfigured != owned {
			return v1.RegisterAck{}, ErrTunnelConfig
		}
		expiry := time.Now().Add(10 * time.Minute).Unix()
		return v1.RegisterAck{Type: "register_ack", ProtocolVersion: 1, ProtocolMinor: r.ProtocolMinor, Capabilities: r.Capabilities, RequiredCapabilities: r.RequiredCapabilities, SessionID: "AAECAwQFBgcICQoLDA0ODw", RouteRevision: 1, Paths: []v1.RegisterAckPath{{Path: "/reports", State: "active"}},
			Limits:               v1.RegisterAckLimits{MaxControlBytes: 65536, MaxChunkBytes: 32768, InitialWindowBytes: 65536, MaxHeaderBytes: 32768, MaxRawURIBytes: 8192, MaxInflight: 10, BufferBytes: 16777216},
			Timeouts:             v1.RegisterAckTimeouts{RegisterMS: 10000, WriteMS: 10000, CancelAckMS: 10000, StatusIntervalMS: 5000, StatusStaleMS: 15000, DrainMS: 30000},
			Readiness:            v1.RegisterAckReadiness{Required: owned, IntervalMS: 5000, TimeoutMS: 2000, FailureThreshold: 3, SuccessThreshold: 2, StaleAfterMS: 15000},
			CredentialGeneration: r.CredentialGeneration, CredentialExpiresAt: &expiry, ReadyNotBefore: time.Now().Add(-time.Second).Unix()}, nil
	})
	userMust(t, err)
	return conn, carrier
}
