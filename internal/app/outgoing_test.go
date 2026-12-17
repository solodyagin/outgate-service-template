package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

func outgoingFixture(f *credentialSourceFixture) *OutgoingHTTPS {
	return &OutgoingHTTPS{
		ServerRoots: f.roots, GatewayOwner: "gateway-signer", SigningKey: client.HMACKey{ID: "reports-key", Secret: bytes.Repeat([]byte{4}, 32)}, KeyNotAfter: time.Now().Add(time.Hour),
		CheckSigningKey: func(context.Context, string, string) (time.Time, error) { return time.Now().Add(5 * time.Second), nil },
	}
}

func TestOutgoingDeploymentChecks(t *testing.T) {
	f := credentialSourceSetup(t)
	userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
	s := f.open(t)
	d, db, a := sqliteFixture(t)
	a = tunnelAuthorities(t, a)
	a.Incoming.ReplayStore = denyReplay{}
	a.Incoming.ReplayNamespace = "reports-1"
	a.Outgoing = outgoingFixture(f)
	if _, err := BootstrapTunnel(t.Context(), d, a); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("outgoing without source")
	}
	bound, err := s.BindTunnel(a, "gateway")
	userMust(t, err)
	for _, mutate := range []func(*OutgoingHTTPS){
		func(o *OutgoingHTTPS) { o.ServerRoots = nil },
		func(o *OutgoingHTTPS) { o.GatewayOwner = "unknown" },
		func(o *OutgoingHTTPS) { o.SigningKey.ID = "invalid id" },
		func(o *OutgoingHTTPS) { o.SigningKey.Secret = nil },
		func(o *OutgoingHTTPS) { o.CheckSigningKey = nil },
		func(o *OutgoingHTTPS) { o.KeyNotAfter = time.Now() },
	} {
		candidate := bound
		candidate.Outgoing = outgoingFixture(f)
		mutate(candidate.Outgoing)
		if _, err = BootstrapTunnel(t.Context(), d, candidate); !errors.Is(err, ErrTunnelConfig) {
			t.Fatal("incomplete outgoing authority", err)
		}
	}
	bound.Outgoing = nil
	plain, err := BootstrapTunnel(t.Context(), d, bound)
	userMust(t, err)
	if _, err = plain.ServiceHTTPClient(); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("outgoing enabled implicitly")
	}
	userMust(t, plain.Close(t.Context()))
	bound.Outgoing = outgoingFixture(f)
	bound.Incoming.ReplayStore = nil
	bound.Incoming.ReplayNamespace = ""
	initializeReplay(t, db)
	owned, err := BootstrapSQLiteTunnel(t.Context(), d, db, bound)
	userMust(t, err)
	_, err = owned.ServiceHTTPClient()
	userMust(t, err)
	if _, err = owned.NewServiceRequest(t.Context(), "GET", "sender", "api", "/", nil); !errors.Is(err, client.ErrClientNotReady) {
		t.Fatal(err)
	}
	userMust(t, owned.Close(t.Context()))
	if _, err = owned.ServiceHTTPClient(); !errors.Is(err, client.ErrClientClosed) {
		t.Fatal(err)
	}
	if f.calls.Load() != 0 {
		t.Fatal("unexpected fetch")
	}
}

func TestOutgoingSigningLease(t *testing.T) {
	f := credentialSourceSetup(t)
	userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
	s := f.open(t)
	userMust(t, s.Sync(t.Context()))
	o := outgoingFixture(f)
	key := revocation.CredentialEntry{ServiceID: "reports", Kind: "hmac_key_id", Value: o.SigningKey.ID}
	o.KeyNotAfter = time.Now().Add(time.Second)
	for _, until := range []time.Time{{}, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), time.Now().Add(3 * time.Second)} {
		o.CheckSigningKey = func(context.Context, string, string) (time.Time, error) { return until, nil }
		cfg, err := s.outgoingConfig("https://gateway.test", *o)
		userMust(t, err)
		expiry, err := cfg.CheckCredential(t.Context(), key)
		if until.After(o.KeyNotAfter) && until.Before(time.Now().Add(5*time.Second)) {
			if err != nil || !expiry.Equal(o.KeyNotAfter) {
				t.Fatal("original key deadline lost", err)
			}
		} else if err == nil {
			t.Fatal("invalid key lease accepted")
		}
	}
}

func TestOutgoingHTTPSNative(t *testing.T) {
	for _, mode := range []string{"key", "gateway", "key-authority", "snapshot"} {
		t.Run(mode, func(t *testing.T) {
			f := credentialSourceSetup(t)
			userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
			s := f.open(t)
			listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientCAs: f.roots, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{v1.QUICALPN}}, nil)
			userMust(t, err)
			defer listener.Close()
			profile, err := httpsig.New(httpsig.Config{Leg: httpsig.Call})
			userMust(t, err)
			var calls, discovered, checks atomic.Int32
			var disabled atomic.Bool
			ended := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("X-Outgate-Deployment-Grant-ID") != credentialGrant {
					t.Error("missing mTLS/grant")
				}
				if r.URL.Path == "/outgate/discovery/services/sender" {
					discovered.Add(1)
					if r.Header.Get("Signature") != "" {
						t.Error("unexpected business signature")
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(v1.DiscoveryResponse{ServiceID: "sender", RouteRevision: 1, Mounts: map[string]v1.DiscoveryMount{"api": {Path: "/sender", PathMode: "strip"}}})
					return
				}
				if calls.Add(1) != 1 {
					t.Error("repeated dispatch")
					return
				}
				var headers []v1.Header
				for name, values := range r.Header {
					for _, v := range values {
						headers = append(headers, v1.Header{strings.ToLower(name), v})
					}
				}
				key := outgoingFixture(f).SigningKey
				verified, err := profile.Verify(httpsig.Request{Method: r.Method, Scheme: "https", Authority: r.Host, RawURI: r.RequestURI, Headers: headers}, key.ID, key.Secret, time.Now())
				if err != nil || verified.Info().Caller != "reports" || verified.Info().Target != "sender" || r.RequestURI != "/sender/feed?x=1" || r.Header.Get("X-Outgate-Expected-Route-Revision") != "1" {
					t.Error("incorrect signed request", err)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, ": open\n\n")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				close(ended)
				// Do not race cancellation with a successful final chunk.
				panic(http.ErrAbortHandler)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: f.roots}
			server.StartTLS()
			defer server.Close()
			d, grant := credentialDeployment(t, f, listener.Addr().String(), server.URL)
			_, _, a := sqliteFixture(t)
			a, err = s.BindTunnel(tunnelAuthorities(t, a), "gateway")
			userMust(t, err)
			a.Incoming.ReplayStore = denyReplay{}
			a.Incoming.ReplayNamespace = "reports-1"
			a.Outgoing = outgoingFixture(f)
			a.Outgoing.CheckSigningKey = func(_ context.Context, caller, keyID string) (time.Time, error) {
				checks.Add(1)
				if caller != "reports" || keyID != "reports-key" {
					t.Error("wrong signing identity")
				}
				if disabled.Load() {
					return time.Time{}, ErrSecurityState
				}
				return time.Now().Add(5 * time.Second), nil
			}
			var publish func(string, bool)
			if mode == "snapshot" {
				a.Outgoing.Authority, publish = outgoingSnapshotFixture(t, f, server.URL)
				a.Outgoing.CheckSigningKey = nil
			}
			tunnel, err := BootstrapTunnel(t.Context(), d, a)
			userMust(t, err)
			clear(a.Outgoing.SigningKey.Secret)
			a.Outgoing.CheckSigningKey = nil
			a.Outgoing.GatewayOwner = "changed"
			h, err := tunnel.ServiceHTTPClient()
			userMust(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			userMust(t, s.Sync(ctx))
			done := make(chan error, 1)
			go func() { done <- tunnel.Run(ctx) }()
			conn, carrier := acceptCredentialTunnel(t, ctx, listener, grant, false)
			defer carrier.Close()
			userMust(t, tunnel.WaitReady(ctx))
			userMust(t, s.Sync(ctx))
			if publish != nil {
				publish("1", true)
			}
			req, err := tunnel.NewServiceRequest(ctx, "GET", "sender", "api", "/feed?x=1", nil)
			userMust(t, err)
			if checks.Load() != 0 {
				t.Fatal("discovery used business signing authority")
			}
			resp, err := h.Do(req)
			userMust(t, err)
			defer resp.Body.Close()
			// Read while the response is live. Reading only after asynchronous
			// cleanup would test the already-closed body, not the streaming read.
			readDone := make(chan error, 1)
			go func() { _, readErr := io.Copy(io.Discard, resp.Body); readDone <- readErr }()
			if discovered.Load() != 1 || mode != "snapshot" && checks.Load() == 0 {
				t.Fatal("incorrect discovery/signing checks")
			}
			if mode == "key" {
				// Cross both the initial snapshot and template CheckSecurity deadlines
				// while keeping this same TLS stream open.
				for range 6 {
					select {
					case <-ended:
						t.Fatal("healthy SSE ended at its initial security lease")
					case <-conn.Context().Done():
						t.Fatal("healthy QUIC session expired")
					case <-time.After(time.Second):
					}
					userMust(t, s.Sync(ctx))
				}
				if checks.Load() < 3 {
					t.Fatal("missing signing renewals")
				}
			}
			start := time.Now()
			switch mode {
			case "key":
				f.revoke(revocation.CredentialEntry{Kind: "hmac_key_id", ServiceID: "reports", Value: "reports-key"})
			case "gateway":
				f.revoke(revocation.CredentialEntry{Kind: "certificate_serial", ServiceID: "gateway-signer", Value: "2"})
			case "key-authority":
				disabled.Store(true)
			case "snapshot":
				publish("2", false)
			}
			userMust(t, s.Sync(ctx))
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("call stayed open")
			}
			if time.Since(start) > 5*time.Second || calls.Load() != 1 {
				t.Fatal("late cancellation or replay")
			}
			select {
			case err = <-readDone:
				if err == nil {
					t.Fatal("unexpected clean EOF")
				}
			case <-ctx.Done():
				t.Fatal("stream reader did not unblock")
			}
			if _, err = s.Health(ctx); err != nil {
				t.Fatal("unavailable source", err)
			}
			var failure *client.Error
			if _, err = h.Do(req.Clone(req.Context())); !errors.As(err, &failure) || failure.Code != client.SecurityFailure || calls.Load() != 1 {
				t.Fatal("revocation bypassed")
			}
			if conn.Context().Err() != nil {
				t.Fatal("unrelated QUIC registration revoked")
			}
			userMust(t, tunnel.WaitReady(ctx))
			_ = carrier.Revoke()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("tunnel cleanup stalled")
			}
		})
	}
}

func outgoingSnapshotFixture(t *testing.T, f *credentialSourceFixture, origin string) (*config.OutgoingAuthority, func(string, bool)) {
	t.Helper()
	root, dir := t.TempDir(), t.TempDir()
	checkpoint := filepath.Join(root, "checkpoint.json")
	epoch := [32]byte{1}
	encodedEpoch := hex.EncodeToString(epoch[:])
	source, err := config.NewOutgoingAuthority(checkpoint, dir, epoch)
	userMust(t, err)
	leaf := f.syncConfig.Certificate.Leaf
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return source, func(revision string, allow bool) {
		t.Helper()
		now := time.Now()
		rules := []any{map[string]any{"target": "sender", "method": "GET", "discovery": true}}
		if allow {
			rules = append(rules, map[string]any{"target": "sender", "method": "GET", "prefix": "/sender"})
		}
		data, err := json.Marshal(map[string]any{
			"epoch": encodedEpoch, "revision": revision, "observed_at": now, "valid_until": now.Add(5 * time.Second),
			"caller": "reports", "instance": "reports-1", "version": "1.0.0", "origin": origin, "gateway_owner": "gateway-signer",
			"credential_generation": "1", "spki_sha256": hex.EncodeToString(spki[:]), "certificate_serial": leaf.SerialNumber.Text(16),
			"grant_id": credentialGrant, "grant_not_after": f.syncConfig.CredentialExpiresAt,
			"signing_key_id": "reports-key", "signing_key_not_after": now.Add(time.Minute), "role": "round_robin", "enabled": true, "rules": rules,
		})
		userMust(t, err)
		digest := sha256.Sum256(data)
		head, err := json.Marshal(map[string]string{"epoch": encodedEpoch, "revision": revision, "sha256": hex.EncodeToString(digest[:])})
		userMust(t, err)
		userMust(t, os.WriteFile(filepath.Join(dir, revision+".json"), data, 0600))
		userMust(t, os.WriteFile(checkpoint+".next", head, 0600))
		userMust(t, os.Rename(checkpoint+".next", checkpoint))
	}
}
