package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
)

func userMust(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type userSourceFixture struct {
	config            revocation.SQLiteConfig
	syncConfig        revocation.SyncConfig
	serverCertificate tls.Certificate
	roots             *x509.CertPool
	calls, fulls      atomic.Int32
	revoked, fail     atomic.Bool
	cursor            atomic.Uint64
}

func userSourceSetup(t *testing.T) *userSourceFixture {
	t.Helper()
	f := &userSourceFixture{config: revocation.SQLiteConfig{Path: filepath.Join(t.TempDir(), "users.db"), ServiceID: "reports", Epoch: [32]byte{7}, Capacity: 32, MaxBatch: 32}}
	f.cursor.Store(1)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userMust(t, err)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	userMust(t, err)
	ca, err = x509.ParseCertificate(raw)
	userMust(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	f.roots = roots
	issue := func(serial int64, client bool) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		userMust(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		if client {
			u, err := url.Parse("spiffe://test.example/service/reports/instance/reports-1")
			userMust(t, err)
			leaf.URIs = []*url.URL{u}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, key)
		userMust(t, err)
		return tls.Certificate{Certificate: [][]byte{der, raw}, PrivateKey: k}
	}
	f.serverCertificate = issue(2, false)
	f.syncConfig = revocation.SyncConfig{ServerRoots: roots, Certificate: issue(3, true), TrustDomain: "test.example", GrantID: base64.RawURLEncoding.EncodeToString(make([]byte, 16)), CredentialExpiresAt: now.Add(30 * time.Minute)}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.URL.Path != "/outgate/revocations" || r.URL.Query().Get("scope") != "user" || r.Header.Get("X-Outgate-Deployment-Grant-ID") != f.syncConfig.GrantID {
			t.Error("unbound mTLS request")
			w.WriteHeader(403)
			return
		}
		if f.fail.Load() {
			w.WriteHeader(503)
			return
		}
		full := r.URL.Query().Get("cursor") == ""
		if full {
			f.fulls.Add(1)
		}
		base, _ := strconv.ParseUint(r.URL.Query().Get("cursor"), 10, 64)
		observed := time.Now().Unix()
		response := v1.UserRevocationsResponse{ServiceID: "reports", Scope: "user", Epoch: hex.EncodeToString(f.config.Epoch[:]), Full: full, BaseCursor: v1.U64(base), Cursor: v1.U64(f.cursor.Load()), ObservedAt: v1.U64(observed), ValidUntil: v1.U64(observed + 30), Entries: []v1.UserRevocationEntry{}}
		if f.revoked.Load() && (full || base < 2) {
			response.Entries = append(response.Entries, v1.UserRevocationEntry{Kind: "sid", Issuer: "https://issuer.example", Value: "sid-1", ExpiresAt: v1.U64(observed + 3600)})
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		// Run cancellation may close the socket while this test response is written.
		_ = json.NewEncoder(w).Encode(response)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	f.syncConfig.Endpoint = server.URL + "/outgate/revocations"
	return f
}
func (f *userSourceFixture) open(t *testing.T) *UserRevocations {
	t.Helper()
	source, err := OpenUserRevocations(t.Context(), f.config, f.syncConfig)
	userMust(t, err)
	t.Cleanup(func() { userMust(t, source.Shutdown(context.Background())) })
	return source
}
func userIdentity() delegation.Identity {
	return delegation.Identity{Issuer: "https://issuer.example", Subject: "user", Actor: "sender", Target: "reports", KeyID: "key", SessionID: "sid-1", TokenID: "jti-1", ExpiresAt: time.Now().Add(5 * time.Minute)}
}

func TestUserRevocationBootstrapDurableFullDeltaRecovery(t *testing.T) {
	f := userSourceSetup(t)
	if _, err := OpenUserRevocations(t.Context(), f.config, f.syncConfig); !errors.Is(err, ErrUserRevocations) {
		t.Fatal("missing state accepted", err)
	}
	if _, err := os.Stat(f.config.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bootstrap initialized state")
	}
	userMust(t, revocation.InitializeSQLite(t.Context(), f.config))
	wrong := f.config
	wrong.Epoch[0]++
	if _, err := OpenUserRevocations(t.Context(), wrong, f.syncConfig); !errors.Is(err, ErrUserRevocations) {
		t.Fatal("foreign epoch accepted")
	}
	input := f.syncConfig
	input.Endpoint = "http://private.invalid/outgate/revocations"
	if _, err := OpenUserRevocations(t.Context(), f.config, input); !errors.Is(err, ErrUserRevocations) {
		t.Fatal("unsafe source accepted")
	}
	s := f.open(t)
	id := userIdentity()
	if f.calls.Load() != 0 {
		t.Fatal("constructor performed HTTP")
	}
	if _, err := s.Health(t.Context()); err == nil {
		t.Fatal("unbootstrapped source healthy")
	}
	if _, err := s.CheckUser(t.Context(), id); err == nil {
		t.Fatal("missing Full allowed user")
	}
	userMust(t, s.Sync(t.Context()))
	if _, err := s.CheckUser(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	foreign := id
	foreign.Target = "other"
	if _, err := s.CheckUser(t.Context(), foreign); err == nil {
		t.Fatal("foreign target accepted")
	}
	f.cursor.Store(2)
	f.revoked.Store(true)
	userMust(t, s.Sync(t.Context()))
	if _, err := s.CheckUser(t.Context(), id); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("durable revocation not applied", err)
	}
	f.fail.Store(true)
	if err := s.Sync(t.Context()); !errors.Is(err, ErrUserRevocations) || strings.Contains(err.Error(), "http") {
		t.Fatal("unsafe failure", err)
	}
	if _, err := s.Health(t.Context()); err == nil {
		t.Fatal("failed fetch retained freshness")
	}
	f.fail.Store(false)
	f.revoked.Store(false)
	userMust(t, s.Sync(t.Context()))
	if _, err := s.CheckUser(t.Context(), id); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("Full omission unrevoked user")
	}
	other := id
	other.SessionID = "sid-2"
	if _, err := s.CheckUser(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if f.fulls.Load() != 2 {
		t.Fatal("failed fetch did not require Full")
	}
	userMust(t, s.Shutdown(t.Context()))
	if _, err := s.Health(t.Context()); err == nil {
		t.Fatal("closed source healthy")
	}
	reopened := f.open(t)
	if _, err := reopened.CheckUser(t.Context(), other); err == nil {
		t.Fatal("restart trusted old snapshot")
	}
	userMust(t, reopened.Sync(t.Context()))
	if _, err := reopened.CheckUser(t.Context(), id); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("restart lost durable revocation")
	}
	// Run cancellation joins synchronization and closes the store for a clean reopen.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	beforeRun := f.calls.Load()
	go func() { done <- reopened.Run(ctx) }()
	deadline := time.Now().Add(time.Second)
	for f.calls.Load() == beforeRun {
		if time.Now().After(deadline) {
			t.Fatal("Run did not start synchronization")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not join")
	}
	select {
	case <-reopened.done:
	default:
		t.Fatal("Run returned before closing owned store")
	}
	userMust(t, reopened.Shutdown(t.Context()))
	again := f.open(t)
	if _, err := again.Health(t.Context()); err == nil {
		t.Fatal("reopened state ready without Full")
	}
}

type userReplay struct{ calls atomic.Int32 }

func (s *userReplay) Reserve(context.Context, httpsig.Reservation) error { s.calls.Add(1); return nil }

func userSignedDelivery(t *testing.T) (httpsig.Request, delivery.Key, delivery.Binding, *delivery.Verifier) {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	userMust(t, err)
	now := time.Now()
	id := userIdentity()
	id.ExpiresAt = now.Add(4 * time.Minute)
	payload, err := json.Marshal(map[string]any{"iss": id.Issuer, "aud": id.Target, "sub": id.Subject, "sid": id.SessionID, "jti": id.TokenID, "act": map[string]string{"sub": id.Actor}, "roles": []string{"reader"}, "iat": now.Unix(), "exp": id.ExpiresAt.Unix()})
	userMust(t, err)
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"outgate-delegation+jwt","kid":"key"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	sig, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
	userMust(t, err)
	jwt, err := delegation.New(delegation.Config{Issuer: id.Issuer, Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"}, Keys: delegation.KeySnapshot{Keys: map[string]*rsa.PublicKey{"key": &private.PublicKey}, LoadedAt: now.Add(-time.Second), ValidUntil: now.Add(4 * time.Minute)}})
	userMust(t, err)
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: jwt})
	userMust(t, err)
	binding := delivery.Binding{Caller: id.Actor, Target: id.Target, GrantID: "grant", Instance: "reports-1", Version: "v1", Prefix: "/api"}
	meta := httpsig.Request{Method: "GET", Scheme: "https", Authority: "gateway.example", RawURI: "/api/events", Headers: []v1.Header{{"x-outgate-caller-service", binding.Caller}, {"x-outgate-target-service", binding.Target}, {"x-outgate-deployment-grant-id", binding.GrantID}, {"x-outgate-hop-limit", "3"}, {"x-tunnel-instance", binding.Instance}, {"x-tunnel-version", binding.Version}, {"x-forwarded-prefix", binding.Prefix}, {"x-outgate-context-headers", `["x-user-id","x-user-roles"]`}, {"x-user-id", id.Subject}, {"x-user-roles", `["reader"]`}, {"x-outgate-user-assertion", message + "." + base64.RawURLEncoding.EncodeToString(sig)}}}
	key := delivery.Key{ID: "hmac", Secret: []byte(strings.Repeat("s", 32))}
	profile, err := httpsig.New(httpsig.Config{Leg: httpsig.Gateway})
	userMust(t, err)
	signature, err := profile.Sign(meta, key.ID, key.Secret, now)
	userMust(t, err)
	meta.Headers = append(meta.Headers, v1.Header{"signature-input", signature.SignatureInput}, v1.Header{"signature", signature.Signature})
	return meta, key, binding, verifier
}

func TestUserRevocationBoundNativeIncomingRenewal(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP1", true: "HTTP2"}[h2], func(t *testing.T) {
			f := userSourceSetup(t)
			userMust(t, revocation.InitializeSQLite(t.Context(), f.config))
			s := f.open(t)
			meta, key, binding, verifier := userSignedDelivery(t)
			replay := &userReplay{}
			pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 4, Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond})
			userMust(t, err)
			var admitted, lookups, dispatches atomic.Int32
			a := DeploymentAuthorities{Incoming: delivery.HandlerConfig{Verifier: verifier, ReplayStore: replay, ReplayNamespace: "reports-1", NativeExpiry: true, Renewal: pool,
				Prepare: func(ctx context.Context, peer *tls.ConnectionState, _ httpsig.Request) (delivery.Key, delivery.Binding, error) {
					if peer == nil || len(peer.VerifiedChains) == 0 {
						return delivery.Key{}, delivery.Binding{}, delivery.ErrForbidden
					}
					return key, binding, nil
				},
				Authorize: func(context.Context, httpsig.Request, delivery.Verified) (time.Time, error) {
					admitted.Add(1)
					return time.Now().Add(time.Second), nil
				},
			}, CheckSecurity: func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil }}
			runtime := delivery.RuntimeAuthorityConfig{Lookup: func(ctx context.Context, q delivery.AuthorityQuery) (delivery.AuthorityState, error) {
				lookups.Add(1)
				until := time.Now().Add(time.Minute)
				return delivery.AuthorityState{Binding: q.Binding, PeerSPKI: q.PeerSPKI, Key: key, SessionID: "registered-session", SessionExpiresAt: until, GrantExpiresAt: until, KeyExpiresAt: until, KeyHealthyUntil: until, ReplayReadyUntil: until, SessionActive: true, GrantActive: true, PolicyAllowed: true}, nil
			}}
			bound, err := s.Bind(a, runtime)
			userMust(t, err)
			if a.RuntimeAuthority != nil || a.Incoming.BindRenewal != nil || runtime.CheckUser != nil {
				t.Fatal("binding mutated caller")
			}
			if _, err := bound.CheckSecurity(t.Context()); err == nil {
				t.Fatal("missing Full made security ready")
			}
			userMust(t, s.Sync(t.Context()))
			if _, err := bound.CheckSecurity(t.Context()); err != nil {
				t.Fatal(err)
			}
			incoming, err := delivery.BindRuntimeRenewal(bound.Incoming, *bound.RuntimeAuthority)
			userMust(t, err)
			entered, ended := make(chan struct{}, 1), make(chan struct{}, 1)
			h, err := delivery.NewHandler(incoming, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatches.Add(1)
				verified, _, ok := delivery.FromContext(r.Context())
				if _, has := verified.Identity(); !ok || !has {
					t.Error("missing verified user")
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: ready\n\n")
				w.(http.Flusher).Flush()
				entered <- struct{}{}
				<-r.Context().Done()
				ended <- struct{}{}
			}))
			userMust(t, err)
			server := httptest.NewUnstartedServer(h)
			server.EnableHTTP2 = h2
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientCAs: f.roots, ClientAuth: tls.RequireAndVerifyClientCert}
			server.StartTLS()
			defer server.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, Certificates: []tls.Certificate{f.syncConfig.Certificate}}, ForceAttemptHTTP2: h2}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			request := func() *http.Request {
				r, err := http.NewRequestWithContext(t.Context(), meta.Method, server.URL+meta.RawURI, nil)
				userMust(t, err)
				r.Host = meta.Authority
				for _, h := range meta.Headers {
					r.Header.Add(h[0], h[1])
				}
				return r
			}
			response, err := client.Do(request())
			userMust(t, err)
			defer response.Body.Close()
			if response.StatusCode != 200 || h2 && response.ProtoMajor != 2 {
				t.Fatal("native stream admission failed", response.StatusCode, response.Proto)
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("handler not entered")
			}
			f.cursor.Store(2)
			f.revoked.Store(true)
			userMust(t, s.Sync(t.Context()))
			select {
			case <-ended:
			case <-time.After(2 * time.Second):
				t.Fatal("revoked native stream not canceled")
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if lookups.Load() == 0 || admitted.Load() != 1 || dispatches.Load() != 1 || replay.calls.Load() != 1 {
				t.Fatal("renewal repeated admission/replay/dispatch")
			}
			denied, err := client.Do(request())
			userMust(t, err)
			_ = denied.Body.Close()
			if denied.StatusCode != 403 || admitted.Load() != 1 || replay.calls.Load() != 1 {
				t.Fatal("revoked user passed admission", denied.StatusCode)
			}
		})
	}
}

func TestUserRevocationDeferredRuntimeBindingAndSecurityFences(t *testing.T) {
	f := userSourceSetup(t)
	userMust(t, revocation.InitializeSQLite(t.Context(), f.config))
	s := f.open(t)
	userMust(t, s.Sync(t.Context()))
	d, c, a := sqliteFixture(t)
	initializeReplay(t, c)
	pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 2})
	userMust(t, err)
	a.Incoming.Renewal = pool
	var queries atomic.Int32
	lookup := delivery.RuntimeAuthorityConfig{Lookup: func(context.Context, delivery.AuthorityQuery) (delivery.AuthorityState, error) {
		queries.Add(1)
		return delivery.AuthorityState{}, delivery.ErrUnavailable
	}}
	bound, err := s.Bind(a, lookup)
	userMust(t, err)
	if bound.Incoming.ReplayStore != nil || bound.Incoming.ReplayNamespace != "" || bound.RuntimeAuthority == nil {
		t.Fatal("replay injected before owner bootstrap")
	}
	owned, err := BootstrapSQLiteTunnel(t.Context(), d, c, bound)
	userMust(t, err)
	userMust(t, owned.Close(t.Context()))
	borrowed := bound
	borrowed.Incoming.ReplayStore = &userReplay{}
	borrowed.Incoming.ReplayNamespace = "reports-1"
	tunnel, err := BootstrapTunnel(t.Context(), d, borrowed)
	userMust(t, err)
	userMust(t, tunnel.Close(t.Context()))
	if queries.Load() != 0 || a.RuntimeAuthority != nil || lookup.CheckUser != nil {
		t.Fatal("constructor invoked authority or changed caller")
	}
	for _, change := range []func(*DeploymentAuthorities){
		func(a *DeploymentAuthorities) { a.CheckSecurity = nil },
		func(a *DeploymentAuthorities) { a.Incoming.Prepare = nil },
		func(a *DeploymentAuthorities) { a.Incoming.Authorize = nil },
		func(a *DeploymentAuthorities) { a.Incoming.NativeExpiry = false },
		func(a *DeploymentAuthorities) { a.Incoming.Renewal = nil },
		func(a *DeploymentAuthorities) { a.RuntimeAuthority = &lookup },
		func(a *DeploymentAuthorities) {
			a.Incoming.BindRenewal = func(context.Context, *tls.ConnectionState, httpsig.Request, delivery.Verified, delivery.Key) (delivery.RenewalAuthority, error) {
				return delivery.RenewalAuthority{}, delivery.ErrUnavailable
			}
		},
	} {
		invalid := a
		change(&invalid)
		if _, err := s.Bind(invalid, lookup); !errors.Is(err, ErrTunnelConfig) {
			t.Fatal("mixed/incomplete authorities accepted")
		}
	}
	conflicting := lookup
	conflicting.CheckUser = s.CheckUser
	if _, err := s.Bind(a, conflicting); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("user authority override accepted")
	}
	if _, err := s.Bind(a, delivery.RuntimeAuthorityConfig{}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("missing Lookup accepted")
	}
	// The old authority must return a valid lease; min/capping cannot fix it.
	for _, until := range []time.Time{time.Now().Add(-time.Second), time.Now().Add(time.Minute)} {
		invalid := a
		invalid.CheckSecurity = func(context.Context) (time.Time, error) { return until, nil }
		bound, err := s.Bind(invalid, lookup)
		userMust(t, err)
		if _, err := bound.CheckSecurity(t.Context()); err == nil {
			t.Fatal("invalid prior lease capped into allow")
		}
	}
	// Availability may be lost while the independent provider is running.
	invalid := a
	invalid.CheckSecurity = func(ctx context.Context) (time.Time, error) {
		f.fail.Store(true)
		_ = s.Sync(ctx)
		return time.Now().Add(time.Second), nil
	}
	lost, err := s.Bind(invalid, lookup)
	userMust(t, err)
	if _, err := lost.CheckSecurity(t.Context()); err == nil {
		t.Fatal("failure during provider was ignored")
	}
	f.fail.Store(false)
	userMust(t, s.Sync(t.Context()))
	meta, key, binding, verifier := userSignedDelivery(t)
	verified, err := verifier.Verify(meta, key, binding, time.Now())
	userMust(t, err)
	invalid = a
	invalid.Incoming.Authorize = func(ctx context.Context, _ httpsig.Request, _ delivery.Verified) (time.Time, error) {
		f.cursor.Store(2)
		f.revoked.Store(true)
		userMust(t, s.Sync(ctx))
		return time.Now().Add(time.Second), nil
	}
	revoked, err := s.Bind(invalid, lookup)
	userMust(t, err)
	if _, err := revoked.Incoming.Authorize(t.Context(), meta, verified); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("revocation during policy check ignored", err)
	}
	// Configured credential expiry is an independent hard gate even with fresh Full.
	s.hard = time.Now().Add(-time.Second)
	if _, err := s.Health(t.Context()); err == nil {
		t.Fatal("expired credential accepted")
	}
}

type heldUserSync struct {
	entered, release chan struct{}
	shutdowns        atomic.Int32
}

func (s *heldUserSync) Sync(context.Context) error { return nil }
func (s *heldUserSync) Run(context.Context) error  { return nil }
func (s *heldUserSync) Shutdown(context.Context) error {
	s.shutdowns.Add(1)
	close(s.entered)
	<-s.release
	return nil
}

type countedUserStore struct{ closed atomic.Int32 }

func (s *countedUserStore) Close() error { s.closed.Add(1); return nil }
func (s *countedUserStore) Position(context.Context) (revocation.Position, error) {
	return revocation.Position{ValidUntil: time.Now().Add(time.Second)}, nil
}
func (s *countedUserStore) CheckUser(context.Context, delegation.Identity) (time.Time, error) {
	return time.Now().Add(time.Second), nil
}

func TestUserRevocationShutdownRetainsSingleCleanupOwner(t *testing.T) {
	backend := &countedUserStore{}
	syncer := &heldUserSync{entered: make(chan struct{}), release: make(chan struct{})}
	s := &UserRevocations{store: backend, source: syncer, hard: time.Now().Add(time.Minute), done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	err := s.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("shutdown did not retain blocked owner", err)
	}
	<-syncer.entered
	if backend.closed.Load() != 0 {
		t.Fatal("store closed under live sync owner")
	}
	if _, err := s.Health(t.Context()); err == nil {
		t.Fatal("closing source allowed health")
	}
	if _, err := s.CheckUser(t.Context(), userIdentity()); err == nil {
		t.Fatal("closing source allowed user")
	}
	if err := s.Sync(t.Context()); err == nil {
		t.Fatal("closing source allowed sync")
	}
	close(syncer.release)
	userMust(t, s.Shutdown(t.Context()))
	userMust(t, s.Shutdown(t.Context()))
	if syncer.shutdowns.Load() != 1 || backend.closed.Load() != 1 {
		t.Fatal("replacement/double cleanup owner")
	}
	if err := (&UserRevocations{}).Shutdown(t.Context()); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("zero source accepted")
	}
	if _, err := OpenUserRevocations(nil, revocation.SQLiteConfig{}, revocation.SyncConfig{}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("nil context accepted")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := OpenUserRevocations(canceled, revocation.SQLiteConfig{}, revocation.SyncConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

type expiredUserContext struct{ context.Context }

func (expiredUserContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }
func TestUserRevocationContextAndOverrideRefusals(t *testing.T) {
	ctx := expiredUserContext{t.Context()}
	if _, err := OpenUserRevocations(ctx, revocation.SQLiteConfig{}, revocation.SyncConfig{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("absolute expired context accepted", err)
	}
	if _, err := OpenUserRevocations(t.Context(), revocation.SQLiteConfig{}, revocation.SyncConfig{Store: new(revocation.SQLite)}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("competing store accepted", err)
	}
	store := &countedUserStore{}
	s := &UserRevocations{store: store, source: &heldUserSync{}, hard: time.Now().Add(time.Minute)}
	for _, ctx := range []context.Context{nil, ctx} {
		if _, err := s.Health(ctx); err == nil {
			t.Fatal("invalid Health context accepted")
		}
		if _, err := s.CheckUser(ctx, userIdentity()); err == nil {
			t.Fatal("invalid CheckUser context accepted")
		}
	}
	bound := time.Now().Add(time.Second)
	s.hard = bound
	until, err := s.Health(t.Context())
	userMust(t, err)
	if until.After(bound) {
		t.Fatal("snapshot health extended credential bound")
	}
	until, err = s.CheckUser(t.Context(), userIdentity())
	userMust(t, err)
	if until.After(bound) {
		t.Fatal("user lease extended credential bound")
	}
}
