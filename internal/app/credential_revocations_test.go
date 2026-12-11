package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
)

const credentialGrant = "AAAAAAAAAAAAAAAAAAAAAA"
const credentialCallerGrant = "AQEBAQEBAQEBAQEBAQEBAQ"

type credentialSourceFixture struct {
	config                                revocation.CredentialSQLiteConfig
	syncConfig                            revocation.CredentialSyncConfig
	serverCertificate, gatewayCertificate tls.Certificate
	roots                                 *x509.CertPool
	mu                                    sync.Mutex
	cursor                                uint64
	entries                               []revocation.CredentialEntry
	fail                                  bool
	calls, fulls                          atomic.Int32
}

func credentialSourceSetup(t *testing.T) *credentialSourceFixture {
	t.Helper()
	f := &credentialSourceFixture{config: revocation.CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "credentials.db"), ServiceID: "reports", Epoch: [32]byte{9}, Owners: []string{"reports", "sender", "gateway", "gateway-signer"}, Capacity: 128, MaxBatch: 128}, cursor: 1}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userMust(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	userMust(t, err)
	ca, err = x509.ParseCertificate(raw)
	userMust(t, err)
	f.roots = x509.NewCertPool()
	f.roots.AddCert(ca)
	issue := func(serial int64, service string) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		userMust(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		if service != "" {
			instance := "gateway-1"
			if service == "reports" {
				instance = "reports-1"
			}
			u, err := url.Parse("spiffe://test.example/service/" + service + "/instance/" + instance)
			userMust(t, err)
			leaf.URIs = []*url.URL{u}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, caKey)
		userMust(t, err)
		parsed, err := x509.ParseCertificate(der)
		userMust(t, err)
		return tls.Certificate{Certificate: [][]byte{der, raw}, PrivateKey: k, Leaf: parsed}
	}
	f.serverCertificate = issue(2, "")
	f.gatewayCertificate = issue(4, "gateway")
	f.syncConfig = revocation.CredentialSyncConfig{ServerRoots: f.roots, Certificate: issue(3, "reports"), TrustDomain: "test.example", GrantID: credentialGrant, CredentialExpiresAt: now.Add(20 * time.Minute)}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.Method != "GET" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.URL.Path != "/outgate/revocations" || r.URL.Query().Get("scope") != "credential" || r.Header.Get("X-Outgate-Deployment-Grant-ID") != credentialGrant {
			t.Error("unbound credential source request")
			w.WriteHeader(403)
			return
		}
		full := r.URL.Query().Get("cursor") == ""
		if full {
			f.fulls.Add(1)
		}
		base, _ := strconv.ParseUint(r.URL.Query().Get("cursor"), 10, 64)
		f.mu.Lock()
		cursor := f.cursor
		failed := f.fail
		entries := append([]revocation.CredentialEntry{}, f.entries...)
		f.mu.Unlock()
		if failed {
			w.WriteHeader(503)
			return
		}
		if !full && base == cursor {
			entries = []revocation.CredentialEntry{}
		}
		observed := time.Now().Unix()
		result := v1.CredentialRevocationsResponse{ServiceID: "reports", Scope: "credential", Epoch: hex.EncodeToString(f.config.Epoch[:]), Full: full, BaseCursor: v1.U64(base), Cursor: v1.U64(cursor), ObservedAt: v1.U64(observed), ValidUntil: v1.U64(observed + 5), Entries: entries}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(result)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientCAs: f.roots, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	f.syncConfig.Endpoint = server.URL + "/outgate/revocations"
	return f
}
func (f *credentialSourceFixture) open(t *testing.T) *CredentialRevocations {
	t.Helper()
	s, err := OpenCredentialRevocations(t.Context(), f.config, f.syncConfig)
	userMust(t, err)
	t.Cleanup(func() { userMust(t, s.Shutdown(context.Background())) })
	return s
}
func (f *credentialSourceFixture) revoke(entry revocation.CredentialEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cursor++
	f.entries = append(f.entries, entry)
}
func credentialSignerTarget() revocation.CredentialEntry {
	return revocation.CredentialEntry{Kind: "hmac_key_id", ServiceID: "gateway-signer", Value: "hmac"}
}

func TestCredentialRevocationsExistingDurableFullDeltaRecovery(t *testing.T) {
	f := credentialSourceSetup(t)
	if _, err := OpenCredentialRevocations(t.Context(), f.config, f.syncConfig); !errors.Is(err, ErrCredentialRevocations) {
		t.Fatal("missing DB created")
	}
	userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
	s := f.open(t)
	if f.calls.Load() != 0 {
		t.Fatal("constructor fetched source")
	}
	if _, err := s.Health(t.Context()); !errors.Is(err, ErrCredentialRevocations) {
		t.Fatal("Open reused freshness")
	}
	userMust(t, s.Sync(t.Context()))
	until, err := s.CheckCredentialFreshness(t.Context(), credentialSignerTarget())
	userMust(t, err)
	if until.After(time.Now().Add(5 * time.Second)) {
		t.Fatal("overlong credential freshness")
	}
	f.revoke(credentialSignerTarget())
	userMust(t, s.Sync(t.Context()))
	if _, err = s.CheckCredentialFreshness(t.Context(), credentialSignerTarget()); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("Delta did not revoke", err)
	}
	userMust(t, s.Sync(t.Context())) // Heartbeat.
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	if err = s.Sync(t.Context()); !errors.Is(err, ErrCredentialRevocations) || strings.Contains(err.Error(), "https") {
		t.Fatal("failed fetch admitted/leaked URL", err)
	}
	if _, err = s.Health(t.Context()); err == nil {
		t.Fatal("fetch failure left health ready")
	}
	f.mu.Lock()
	f.fail = false
	f.entries = nil
	f.mu.Unlock() // Full omission cannot remove known tombstone.
	before := f.fulls.Load()
	userMust(t, s.Sync(t.Context()))
	if f.fulls.Load() != before+1 {
		t.Fatal("failure recovery skipped Full")
	}
	if _, err = s.CheckCredentialFreshness(t.Context(), credentialSignerTarget()); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("Full omission unrevoked")
	}
	userMust(t, s.Shutdown(t.Context()))
	next := f.open(t)
	if _, err = next.Health(t.Context()); err == nil {
		t.Fatal("restart reused persisted lease")
	}
	userMust(t, next.Sync(t.Context()))
	if _, err = next.CheckCredentialFreshness(t.Context(), credentialSignerTarget()); !errors.Is(err, delivery.ErrForbidden) {
		t.Fatal("restart lost permanent tombstone")
	}
}

func credentialSignedDelivery(t *testing.T, user bool) (httpsig.Request, delivery.Key, delivery.Binding, *delivery.Verifier) {
	t.Helper()
	meta, key, binding, verifier := userSignedDelivery(t)
	binding.GrantID = credentialCallerGrant
	fields := make([]v1.Header, 0, len(meta.Headers))
	for _, field := range meta.Headers {
		if field[0] == "signature-input" || field[0] == "signature" {
			continue
		}
		if !user && (strings.HasPrefix(field[0], "x-user-") || field[0] == "x-outgate-user-assertion") {
			continue
		}
		if field[0] == "x-outgate-deployment-grant-id" {
			field[1] = binding.GrantID
		}
		if !user && field[0] == "x-outgate-context-headers" {
			field[1] = "[]"
		}
		fields = append(fields, field)
	}
	meta.Headers = fields
	profile, err := httpsig.New(httpsig.Config{Leg: httpsig.Gateway})
	userMust(t, err)
	signed, err := profile.Sign(meta, key.ID, key.Secret, time.Now())
	userMust(t, err)
	meta.Headers = append(meta.Headers, v1.Header{"signature-input", signed.SignatureInput}, v1.Header{"signature", signed.Signature})
	if !user {
		verifier, err = delivery.New(delivery.Config{Leg: httpsig.Gateway})
		userMust(t, err)
	}
	return meta, key, binding, verifier
}
func credentialAuthorities(t *testing.T, f *credentialSourceFixture, key delivery.Key, binding delivery.Binding, verifier *delivery.Verifier, admitted *atomic.Int32) DeploymentAuthorities {
	t.Helper()
	pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 4, Interval: 100 * time.Millisecond, Timeout: time.Second})
	userMust(t, err)
	a := DeploymentAuthorities{Incoming: delivery.HandlerConfig{Verifier: verifier, ReplayStore: &userReplay{}, ReplayNamespace: "reports-1", NativeExpiry: true, Renewal: pool,
		Prepare: func(_ context.Context, peer *tls.ConnectionState, _ httpsig.Request) (delivery.Key, delivery.Binding, error) {
			if peer == nil || len(peer.VerifiedChains) == 0 || sha256.Sum256(peer.VerifiedChains[0][0].RawSubjectPublicKeyInfo) != sha256.Sum256(f.gatewayCertificate.Leaf.RawSubjectPublicKeyInfo) {
				return delivery.Key{}, delivery.Binding{}, delivery.ErrForbidden
			}
			return key, binding, nil
		}, Authorize: func(context.Context, httpsig.Request, delivery.Verified) (time.Time, error) {
			admitted.Add(1)
			return time.Now().Add(5 * time.Second), nil
		},
	}, CheckSecurity: func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil }}
	ownSPKI := sha256.Sum256(f.syncConfig.Certificate.Leaf.RawSubjectPublicKeyInfo)
	a.RuntimeAuthority = &delivery.RuntimeAuthorityConfig{Lookup: func(_ context.Context, q delivery.AuthorityQuery) (delivery.AuthorityState, error) {
		end := time.Now().Add(time.Minute)
		return delivery.AuthorityState{Binding: q.Binding, PeerSPKI: q.PeerSPKI, Key: key, SessionID: "registered-reports-1", SessionExpiresAt: end, GrantExpiresAt: end, KeyExpiresAt: end, KeyHealthyUntil: end, ReplayReadyUntil: end, SessionActive: true, GrantActive: true, PolicyAllowed: true,
			Credentials: delivery.CredentialAuthorityState{PeerOwner: "gateway", SignerOwner: "gateway-signer", RecipientSPKI: ownSPKI, RecipientSerial: f.syncConfig.Certificate.Leaf.SerialNumber.Text(16), RecipientGrantID: credentialGrant, RecipientCertificateExpiresAt: f.syncConfig.Certificate.Leaf.NotAfter, RecipientGrantExpiresAt: f.syncConfig.CredentialExpiresAt},
		}, nil
	}}
	return a
}

func TestCredentialRevocationsBoundNativeIncomingAndUserComposition(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, mode := range []string{"signer revoke", "caller grant revoke", "source unavailable", "user revoke"} {
			t.Run(strconv.FormatBool(h2)+"/"+mode, func(t *testing.T) {
				f := credentialSourceSetup(t)
				userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
				s := f.open(t)
				meta, key, binding, verifier := credentialSignedDelivery(t, mode == "user revoke")
				var admitted, dispatches atomic.Int32
				a := credentialAuthorities(t, f, key, binding, verifier, &admitted)
				originalRuntime := a.RuntimeAuthority
				var users *UserRevocations
				var uf *userSourceFixture
				if mode == "user revoke" {
					uf = userSourceSetup(t)
					userMust(t, revocation.InitializeSQLite(t.Context(), uf.config))
					users = uf.open(t)
					userMust(t, users.Sync(t.Context()))
					runtime := *a.RuntimeAuthority
					a.RuntimeAuthority = nil
					var err error
					a, err = users.Bind(a, runtime)
					userMust(t, err)
				}
				priorRuntime := a.RuntimeAuthority
				bound, err := s.Bind(a)
				userMust(t, err)
				if a.RuntimeAuthority != priorRuntime || priorRuntime.CheckCredential != nil || originalRuntime.CheckCredential != nil {
					t.Fatal("binding mutated caller authority")
				}
				if mode == "user revoke" && bound.RuntimeAuthority.CheckUser == nil {
					t.Fatal("credential binding discarded user check")
				}
				if _, err = bound.CheckSecurity(t.Context()); err == nil {
					t.Fatal("uninitialized Full allowed readiness")
				}
				userMust(t, s.Sync(t.Context()))
				_, err = bound.CheckSecurity(t.Context())
				userMust(t, err)
				incoming, err := delivery.BindRuntimeRenewal(bound.Incoming, *bound.RuntimeAuthority)
				userMust(t, err)
				ended := make(chan struct{}, 1)
				h, err := delivery.NewManagedHandler(incoming, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					dispatches.Add(1)
					_, _ = io.WriteString(w, "data: ready\n\n")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					ended <- struct{}{}
				}))
				userMust(t, err)
				server := httptest.NewUnstartedServer(h)
				server.EnableHTTP2 = h2
				server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.serverCertificate}, ClientCAs: f.roots, ClientAuth: tls.RequireAndVerifyClientCert}
				server.StartTLS()
				t.Cleanup(server.Close)
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					userMust(t, h.Shutdown(ctx))
				})
				tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, Certificates: []tls.Certificate{f.gatewayCertificate}}, ForceAttemptHTTP2: h2}
				defer tr.CloseIdleConnections()
				client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
				request := func() *http.Request {
					r, err := http.NewRequestWithContext(t.Context(), meta.Method, server.URL+meta.RawURI, nil)
					userMust(t, err)
					r.Host = meta.Authority
					for _, field := range meta.Headers {
						r.Header.Add(field[0], field[1])
					}
					return r
				}
				response, err := client.Do(request())
				userMust(t, err)
				defer response.Body.Close()
				if response.StatusCode != 200 || h2 && response.ProtoMajor != 2 {
					t.Fatal("native admission failed", response.StatusCode, response.Proto)
				}
				// A probe timeout is an I/O budget, not the replacement source lease.
				time.Sleep(1200 * time.Millisecond)
				select {
				case <-ended:
					t.Fatal("healthy renewal expired before failure")
				default:
				}
				start := time.Now()
				switch mode {
				case "signer revoke":
					f.revoke(credentialSignerTarget())
					userMust(t, s.Sync(t.Context()))
				case "caller grant revoke":
					f.revoke(revocation.CredentialEntry{Kind: "grant_id", ServiceID: "sender", Value: credentialCallerGrant})
					userMust(t, s.Sync(t.Context()))
				case "source unavailable":
					f.mu.Lock()
					f.fail = true
					f.mu.Unlock()
					if err = s.Sync(t.Context()); !errors.Is(err, ErrCredentialRevocations) {
						t.Fatal("failed source not closed")
					}
				case "user revoke":
					uf.cursor.Store(2)
					uf.revoked.Store(true)
					userMust(t, users.Sync(t.Context()))
				}
				_, readErr := io.ReadAll(response.Body)
				if readErr == nil || time.Since(start) > 5*time.Second {
					t.Fatal("credential/user failure did not reset native stream≤5s", readErr, time.Since(start))
				}
				select {
				case <-ended:
				case <-time.After(time.Second):
					t.Fatal("handler context not canceled")
				}
				replay := a.Incoming.ReplayStore.(*userReplay)
				if admitted.Load() != 1 || dispatches.Load() != 1 || replay.calls.Load() != 1 {
					t.Fatal("renewal repeated admission/replay/dispatch")
				}
				denied, err := client.Do(request())
				userMust(t, err)
				_ = denied.Body.Close()
				status := 403
				if mode == "source unavailable" {
					status = 503
				}
				if denied.StatusCode != status || replay.calls.Load() != 1 {
					t.Fatal("denial passed replay", denied.StatusCode)
				}
				userMust(t, h.Shutdown(t.Context()))
			})
		}
	}
}

type countedCredentialStore struct {
	closed atomic.Int32
	lease  time.Time
}

func (s *countedCredentialStore) Position(context.Context) (revocation.Position, error) {
	return revocation.Position{ValidUntil: s.lease}, nil
}
func (s *countedCredentialStore) CheckCredentialFreshness(context.Context, revocation.CredentialEntry) (time.Time, error) {
	return s.lease, nil
}
func (s *countedCredentialStore) Close() error { s.closed.Add(1); return nil }

func TestCredentialRevocationsShutdownAndOverrides(t *testing.T) {
	store := &countedCredentialStore{lease: time.Now().Add(3 * time.Second)}
	syncer := &heldUserSync{entered: make(chan struct{}), release: make(chan struct{})}
	s := &CredentialRevocations{store: store, source: syncer, hard: time.Now().Add(time.Minute), done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Shutdown lost actual owner", err)
	}
	<-syncer.entered
	if store.closed.Load() != 0 {
		t.Fatal("store closed before source cleanup")
	}
	if _, err := s.Health(t.Context()); err == nil {
		t.Fatal("closing owner reported healthy")
	}
	if _, err := s.CheckCredentialFreshness(t.Context(), credentialSignerTarget()); err == nil {
		t.Fatal("closing owner granted freshness")
	}
	if err := s.Sync(t.Context()); err == nil {
		t.Fatal("closing owner started fetch")
	}
	close(syncer.release)
	userMust(t, s.Shutdown(t.Context()))
	userMust(t, s.Shutdown(t.Context()))
	if syncer.shutdowns.Load() != 1 || store.closed.Load() != 1 {
		t.Fatal("replacement/double cleanup owner")
	}
	if _, err := OpenCredentialRevocations(nil, revocation.CredentialSQLiteConfig{}, revocation.CredentialSyncConfig{}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("nil context accepted")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := OpenCredentialRevocations(canceled, revocation.CredentialSQLiteConfig{}, revocation.CredentialSyncConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel not retained")
	}
	if _, err := OpenCredentialRevocations(expiredUserContext{t.Context()}, revocation.CredentialSQLiteConfig{}, revocation.CredentialSyncConfig{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("absolute expired context accepted")
	}
	if _, err := OpenCredentialRevocations(t.Context(), revocation.CredentialSQLiteConfig{}, revocation.CredentialSyncConfig{Store: new(revocation.CredentialSQLite)}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("foreign store accepted")
	}
	if err := (&CredentialRevocations{}).Shutdown(t.Context()); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("zero owner accepted")
	}
}

func TestCredentialRevocationsRunOwnsSourceAndClosesAfterCancel(t *testing.T) {
	f := credentialSourceSetup(t)
	f.syncConfig.Interval = 500 * time.Millisecond
	f.syncConfig.Timeout = 500 * time.Millisecond
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
	s := f.open(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for f.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if f.calls.Load() < 2 {
		t.Fatal("Run did not poll")
	}
	if err := s.Run(t.Context()); !errors.Is(err, ErrCredentialRevocations) {
		t.Fatal("second Run owner admitted")
	}
	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	for time.Now().Before(deadline) {
		if _, err := s.Health(t.Context()); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	_, err := s.Health(t.Context())
	userMust(t, err)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("Run lost cancel", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not join cleanup")
	}
	if _, err = s.Health(t.Context()); err == nil {
		t.Fatal("Run exit retained authority")
	}
	userMust(t, s.Shutdown(t.Context()))
}

func TestCredentialRevocationsDeferredReplayBindingAndFailClosedState(t *testing.T) {
	f := credentialSourceSetup(t)
	userMust(t, revocation.InitializeCredentialSQLite(t.Context(), f.config))
	s := f.open(t)
	d, c, a := sqliteFixture(t)
	initializeReplay(t, c)
	var calls atomic.Int32
	a.Incoming.Renewal, _ = delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 2})
	a.RuntimeAuthority = &delivery.RuntimeAuthorityConfig{Lookup: func(context.Context, delivery.AuthorityQuery) (delivery.AuthorityState, error) {
		calls.Add(1)
		return delivery.AuthorityState{}, delivery.ErrUnavailable
	}}
	bound, err := s.Bind(a)
	userMust(t, err)
	if bound.Incoming.ReplayStore != nil || bound.Incoming.ReplayNamespace != "" || bound.Incoming.BindRenewal != nil || calls.Load() != 0 {
		t.Fatal("binding fabricated authority/replay")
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
	if calls.Load() != 0 {
		t.Fatal("constructor queried authority")
	}
	for _, change := range []func(*DeploymentAuthorities){
		func(a *DeploymentAuthorities) { a.RuntimeAuthority = nil }, func(a *DeploymentAuthorities) { a.RuntimeAuthority = &delivery.RuntimeAuthorityConfig{} },
		func(a *DeploymentAuthorities) {
			copy := *a.RuntimeAuthority
			copy.CheckCredential = s.CheckCredentialFreshness
			a.RuntimeAuthority = &copy
		},
		func(a *DeploymentAuthorities) { a.CheckSecurity = nil }, func(a *DeploymentAuthorities) { a.Incoming.Prepare = nil }, func(a *DeploymentAuthorities) { a.Incoming.Authorize = nil },
		func(a *DeploymentAuthorities) { a.Incoming.NativeExpiry = false }, func(a *DeploymentAuthorities) { a.Incoming.Renewal = nil },
		func(a *DeploymentAuthorities) {
			a.Incoming.BindRenewal = func(context.Context, *tls.ConnectionState, httpsig.Request, delivery.Verified, delivery.Key) (delivery.RenewalAuthority, error) {
				return delivery.RenewalAuthority{}, nil
			}
		},
	} {
		candidate := a
		change(&candidate)
		if _, err = s.Bind(candidate); !errors.Is(err, ErrTunnelConfig) {
			t.Fatal("override/incomplete authority accepted")
		}
	}
	userMust(t, s.Sync(t.Context()))
	for _, lease := range []time.Time{time.Time{}, time.Now().Add(-time.Second), time.Now().Add(time.Minute)} {
		candidate := a
		candidate.CheckSecurity = func(context.Context) (time.Time, error) { return lease, nil }
		invalid, err := s.Bind(candidate)
		userMust(t, err)
		if _, err = invalid.CheckSecurity(t.Context()); err == nil {
			t.Fatal("invalid independent security lease became allow")
		}
	}
	candidate := a
	candidate.CheckSecurity = func(ctx context.Context) (time.Time, error) {
		f.mu.Lock()
		f.fail = true
		f.mu.Unlock()
		_ = s.Sync(ctx)
		return time.Now().Add(time.Second), nil
	}
	raced, err := s.Bind(candidate)
	userMust(t, err)
	if _, err = raced.CheckSecurity(t.Context()); err == nil {
		t.Fatal("source failure during policy lookup ignored")
	}
	// Never turn an overlong source lease into an allow by capping it to hard expiry.
	mock := &countedCredentialStore{lease: time.Now().Add(time.Minute)}
	malformed := &CredentialRevocations{store: mock, source: &heldUserSync{}, hard: time.Now().Add(time.Second), done: make(chan struct{})}
	if _, err = malformed.Health(t.Context()); err == nil {
		t.Fatal("overlong source health capped into allow")
	}
	if _, err = malformed.CheckCredentialFreshness(t.Context(), credentialSignerTarget()); err == nil {
		t.Fatal("overlong source freshness capped into allow")
	}
}
