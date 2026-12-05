package app

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func TestFileIssuerAuthorityBindingsSignedIncomingAndLifecycle(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var rotate atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		kid := "key"
		if rotate.Load() {
			kid = "rotated"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": kid, "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "issuer-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	profileFields := map[string]any{"profile": "outgate-template-issuer-v1", "mode": "production", "issuer": "https://issuer.example", "jwks_url": server.URL + "/jwks", "ca_file": "issuer-ca.pem", "clock_skew": "0s", "cache_ttl": "5m", "refresh_interval": "1m", "fetch_timeout": "2s", "claims": map[string]string{"user_id": "sub", "roles": "roles", "session_id": "sid"}, "attribute_headers": map[string]string{}}
	raw, err := json.Marshal(profileFields)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "issuer.json")
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	source, err := LoadIssuerAuthority(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Shutdown(context.Background())
	var acquired atomic.Int32
	prepared := preparedTunnel(t, &acquired)
	prepared.Incoming.Verifier = nil
	var checked atomic.Int32
	a := DeploymentAuthorities{Incoming: prepared.Incoming, CheckSecurity: func(context.Context) (time.Time, error) { checked.Add(1); return time.Now().Add(time.Second), nil }}
	bound, err := source.Bind(a)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 || a.Incoming.Verifier != nil || bound.Incoming.ReplayStore != a.Incoming.ReplayStore {
		t.Fatal("constructor I/O or caller/replay override")
	}
	if _, err := bound.CheckSecurity(t.Context()); err == nil || checked.Load() != 0 {
		t.Fatal("unloaded issuer ready")
	}
	loadedAt := time.Now()
	if err := source.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := bound.CheckSecurity(t.Context()); err != nil {
		t.Fatal("fresh issuer could not compose current authorities", err)
	}
	now := time.Now()
	fields, _ := json.Marshal(map[string]any{"iss": "https://issuer.example", "aud": "reports", "sub": "user", "roles": []string{"reader"}, "sid": "sid-1", "jti": "jti-1", "act": map[string]string{"sub": "sender"}, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"outgate-delegation+jwt","kid":"key"}`)) + "." + base64.RawURLEncoding.EncodeToString(fields)
	digest := sha256.Sum256([]byte(message))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	binding := delivery.Binding{Caller: "sender", Target: "reports", GrantID: "grant", Instance: "reports-1", Version: "v1", Prefix: "/api"}
	request := httpsig.Request{Method: "GET", Scheme: "https", Authority: "gateway.example", RawURI: "/api/hello", Headers: []v1.Header{{"x-outgate-caller-service", "sender"}, {"x-outgate-target-service", "reports"}, {"x-outgate-deployment-grant-id", "grant"}, {"x-outgate-hop-limit", "3"}, {"x-tunnel-instance", "reports-1"}, {"x-tunnel-version", "v1"}, {"x-forwarded-prefix", "/api"}, {"x-outgate-context-headers", `["x-user-id","x-user-roles"]`}, {"x-user-id", "user"}, {"x-user-roles", `["reader"]`}, {"x-outgate-user-assertion", message + "." + base64.RawURLEncoding.EncodeToString(sig)}}}
	hmac := delivery.Key{ID: "key", Secret: []byte(strings.Repeat("s", 32))}
	profile, err := httpsig.New(httpsig.Config{Leg: httpsig.Gateway})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := profile.Sign(request, hmac.ID, hmac.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	request.Headers = append(request.Headers, v1.Header{"signature-input", signature.SignatureInput}, v1.Header{"signature", signature.Signature})
	verified, err := bound.Incoming.Verifier.Verify(request, hmac, binding, time.Now())
	if err != nil {
		t.Fatal("managed issuer not attached to incoming verifier", err)
	}
	if id, ok := verified.Identity(); !ok || id.SessionID != "sid-1" {
		t.Fatal("verified identity missing")
	}
	// Exercise the published SDK context adapter through the file-backed binding.
	// Keep the real shared 30s gate; no private loader seams or local replace.
	rotate.Store(true)
	message = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"outgate-delegation+jwt","kid":"rotated"}`)) + "." + base64.RawURLEncoding.EncodeToString(fields)
	digest = sha256.Sum256([]byte(message))
	sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	rotated := request
	rotated.Headers = append([]v1.Header(nil), request.Headers[:len(request.Headers)-2]...)
	for n, header := range rotated.Headers {
		if header[0] == "x-outgate-user-assertion" {
			rotated.Headers[n][1] = message + "." + base64.RawURLEncoding.EncodeToString(sig)
		}
	}
	signature, err = profile.Sign(rotated, hmac.ID, hmac.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rotated.Headers = append(rotated.Headers, v1.Header{"signature-input", signature.SignatureInput}, v1.Header{"signature", signature.Signature})
	if _, err := bound.Incoming.Verifier.VerifyContext(t.Context(), rotated, hmac, binding); err == nil || calls.Load() != 1 {
		t.Fatal("shared gate bypassed")
	}
	timer := time.NewTimer(time.Until(loadedAt.Add(31 * time.Second)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if _, err := bound.Incoming.Verifier.Verify(rotated, hmac, binding, time.Now()); err == nil || calls.Load() != 1 {
		t.Fatal("local verifier fetched keys")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := bound.Incoming.Verifier.VerifyContext(canceled, rotated, hmac, binding); err == nil || calls.Load() != 1 {
		t.Fatal("canceled verification fetched keys")
	}
	verified, err = bound.Incoming.Verifier.VerifyContext(t.Context(), rotated, hmac, binding)
	if err != nil || calls.Load() != 2 {
		t.Fatal("file binding did not enable bounded rotation", err)
	}
	if id, ok := verified.Identity(); !ok || id.KeyID != "rotated" {
		t.Fatal("rotated identity missing")
	}
	if _, err := source.Bind(bound); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("verifier override accepted")
	}
	invalid := a
	invalid.CheckSecurity = func(context.Context) (time.Time, error) { return time.Now().Add(6 * time.Second), nil }
	bad, err := source.Bind(invalid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.CheckSecurity(t.Context()); err == nil {
		t.Fatal("invalid lease capped into allow")
	}
	// File trust expiry is an independent hard gate, even for a usable cache.
	originalUntil := source.caUntil
	short := time.Now().Add(100 * time.Millisecond)
	source.caUntil = short
	until, err := bound.CheckSecurity(t.Context())
	if err != nil || !until.Equal(short) {
		t.Fatal("file CA expiry not applied", err)
	}
	source.caUntil = time.Now().Add(-time.Second)
	if _, err := bound.CheckSecurity(t.Context()); err == nil {
		t.Fatal("expired file CA allowed security")
	}
	if _, err := source.issuer.Health(t.Context()); err != nil {
		t.Fatal("test did not isolate file trust gate")
	}
	source.caUntil = originalUntil
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- source.Run(ctx) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("issuer Run not joined")
	}
	if _, err := bound.CheckSecurity(t.Context()); err == nil {
		t.Fatal("closed issuer ready")
	}
	if _, err := bound.Incoming.Verifier.Verify(request, hmac, binding, time.Now()); err == nil {
		t.Fatal("borrowed incoming verifier survived source shutdown")
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected incoming source fetches")
	}
}

func TestIssuerAuthorityRejectsIncompleteSettings(t *testing.T) {
	if _, err := NewIssuerAuthority(delegation.IssuerConfig{}, nil); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("incomplete profile accepted")
	}
	if _, err := (&IssuerAuthority{}).Bind(DeploymentAuthorities{}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("zero authority accepted")
	}
}
