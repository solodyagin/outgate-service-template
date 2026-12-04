package config

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
)

func issuerFields() map[string]any {
	return map[string]any{
		"profile": "outgate-template-issuer-v1", "mode": "production", "issuer": "https://issuer.example", "jwks_url": "https://issuer.example/jwks", "ca_file": "trust.pem", "clock_skew": "30s", "cache_ttl": "5m", "refresh_interval": "1m", "fetch_timeout": "2s",
		"claims": map[string]any{"user_id": "sub", "roles": "roles", "session_id": "sid", "tenant_id": "tenant"}, "attribute_headers": map[string]any{"tenant_id": "X-User-Tenant-ID"},
	}
}
func writeIssuerFields(t *testing.T, root string, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "issuer.json")
	writeTransportTestFile(t, name, b)
	return name
}
func issuerProfileFixture(t *testing.T) (string, string, map[string]any) {
	t.Helper()
	root := t.TempDir()
	writeTransportTestFile(t, filepath.Join(root, "trust.pem"), transportCA(t, nil))
	fields := issuerFields()
	return writeIssuerFields(t, root, fields), root, fields
}

func TestIssuerProfileOwnedSnapshotSDKValidationAndRelativeCA(t *testing.T) {
	name, root, _ := issuerProfileFixture(t)
	profile, err := LoadIssuerProfile(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	c, headers, until, err := profile.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://issuer.example" || c.JWKS.URL != "https://issuer.example/jwks" || c.JWKS.Timeout != 2*time.Second || c.JWKS.TTL != 5*time.Minute || c.ClockSkew != 30*time.Second || c.Interval != time.Minute || headers["tenant_id"] != "X-User-Tenant-ID" || c.Claims.Attributes["tenant_id"] != "tenant" || !time.Now().Before(until) {
		t.Fatal("wrong issuer snapshot")
	}
	owner, err := delegation.NewIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Shutdown(context.Background())
	if _, err := delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: owner.Verifier(), AttributeHeaders: headers}); err != nil {
		t.Fatal("profile does not bind to SDK incoming", err)
	}
	if _, err := owner.Health(t.Context()); err == nil {
		t.Fatal("profile validation created trusted initial keys")
	}
	c.Claims.Attributes["tenant_id"] = "changed"
	headers["tenant_id"] = "changed"
	originalPool := c.JWKS.Roots
	c.JWKS.Roots.AddCert(&x509.Certificate{Raw: []byte("independent-test-cert"), RawSubject: []byte("independent-test-subject")})
	again, againHeaders, againUntil, err := profile.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if again.Claims.Attributes["tenant_id"] != "tenant" || againHeaders["tenant_id"] != "X-User-Tenant-ID" || again.JWKS.Roots == originalPool || len(again.JWKS.Roots.Subjects()) != 1 || !againUntil.Equal(until) {
		t.Fatal("snapshot ownership leaked")
	}
	// Startup snapshot does not silently reload a later disk replacement.
	writeTransportTestFile(t, filepath.Join(root, "trust.pem"), []byte("corrupt"))
	if _, _, _, err := profile.Settings(); err != nil {
		t.Fatal("snapshot re-read disk")
	}
	if _, err := LoadIssuerProfile(t.Context(), name); !errors.Is(err, ErrIssuerProfile) {
		t.Fatal("new load ignored corrupt CA")
	}
	if _, _, _, err := (IssuerProfile{}).Settings(); !errors.Is(err, ErrIssuerProfile) {
		t.Fatal("zero snapshot accepted")
	}
}

func TestIssuerProfileRejectsIncompleteUnsafeAndUnsupportedSettings(t *testing.T) {
	cases := map[string][]any{
		"profile": {"other"}, "mode": {"development", "local", ""},
		"issuer":     {"http://issuer.example", "https://issuer.example?x=1", "https://user:private-secret@issuer.example", nil},
		"jwks_url":   {"http://issuer.example/jwks", "https://issuer.example/jwks?", "https://issuer.example/jwks#", strings.Repeat("a", 4097)},
		"ca_file":    {"", "private-secret.pem", ".", " file.pem"},
		"clock_skew": {"-1s", "31s", "bad", 30}, "cache_ttl": {"0s", "6m", "30s"}, "refresh_interval": {"0s", "29s", "3m", "5m"}, "fetch_timeout": {"0s", "3s", "-1s"},
		"claims":            {nil, []any{}, map[string]any{"user_id": "sub", "roles": "sub", "session_id": "sid"}, map[string]any{"user_id": nil, "roles": "roles", "session_id": "sid"}, map[string]any{"roles": "roles", "session_id": "sid"}},
		"attribute_headers": {nil, []any{}, map[string]any{}, map[string]any{"other": "X-User-Other"}, map[string]any{"tenant_id": "Authorization"}, map[string]any{"tenant_id": "X-User-ID"}, map[string]any{"tenant_id": nil}},
	}
	for field, values := range cases {
		for _, value := range values {
			t.Run(field, func(t *testing.T) {
				name, root, fields := issuerProfileFixture(t)
				fields[field] = value
				writeIssuerFields(t, root, fields)
				got, err := LoadIssuerProfile(t.Context(), name)
				if !errors.Is(err, ErrIssuerProfile) || !reflect.DeepEqual(got, IssuerProfile{}) {
					t.Fatal("invalid profile accepted", err)
				}
				if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "private-secret") {
					t.Fatal("unsafe diagnostic")
				}
			})
		}
	}
	for _, field := range []string{"profile", "mode", "issuer", "jwks_url", "ca_file", "clock_skew", "cache_ttl", "refresh_interval", "fetch_timeout", "claims", "attribute_headers"} {
		t.Run("missing_"+field, func(t *testing.T) {
			name, root, fields := issuerProfileFixture(t)
			delete(fields, field)
			writeIssuerFields(t, root, fields)
			if _, err := LoadIssuerProfile(t.Context(), name); !errors.Is(err, ErrIssuerProfile) {
				t.Fatal("missing field accepted")
			}
		})
	}
}

func TestIssuerProfileStrictJSONBoundsCancellationAndMinimalMapping(t *testing.T) {
	name, root, fields := issuerProfileFixture(t)
	baseline, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{}`), []byte(`{"issuer":"a","issuer":"b"}`), []byte(`{"issuer":"a","iss\u0075er":"b"}`), []byte(`{"claims":{"a":"1","a":"2"}}`), []byte(`{} {}`), []byte("{\"x\":\"\xff\"}"), []byte(strings.Repeat(" ", 65537))} {
		writeTransportTestFile(t, name, raw)
		if _, err := LoadIssuerProfile(t.Context(), name); !errors.Is(err, ErrIssuerProfile) {
			t.Fatal("bad JSON accepted")
		}
	}
	fields["unknown"] = "value"
	writeIssuerFields(t, root, fields)
	if _, err := LoadIssuerProfile(t.Context(), name); !errors.Is(err, ErrIssuerProfile) {
		t.Fatal("unknown field accepted")
	}
	delete(fields, "unknown")
	fields["MODE"] = fields["mode"]
	delete(fields, "mode")
	writeIssuerFields(t, root, fields)
	if _, err := LoadIssuerProfile(t.Context(), name); !errors.Is(err, ErrIssuerProfile) {
		t.Fatal("case alias accepted")
	}
	writeTransportTestFile(t, name, baseline)
	atBound := append(append([]byte(nil), baseline...), []byte(strings.Repeat(" ", 65536-len(baseline)))...)
	writeTransportTestFile(t, name, atBound)
	if _, err := LoadIssuerProfile(t.Context(), name); err != nil {
		t.Fatal("exact size bound rejected", err)
	}
	if _, err := LoadIssuerProfile(nil, name); !errors.Is(err, ErrIssuerProfile) {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := LoadIssuerProfile(ctx, name); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation")
	}
	fields = issuerFields()
	fields["clock_skew"] = "0s"
	fields["cache_ttl"] = "1m"
	fields["refresh_interval"] = "30s"
	delete(fields["claims"].(map[string]any), "tenant_id")
	fields["attribute_headers"] = map[string]any{}
	writeIssuerFields(t, root, fields)
	profile, err := LoadIssuerProfile(t.Context(), name)
	if err != nil {
		t.Fatal("minimal profile rejected", err)
	}
	c, headers, _, err := profile.Settings()
	if err != nil || len(headers) != 0 || len(c.Claims.Attributes) != 0 || c.ClockSkew != 0 {
		t.Fatal("minimal mapping changed", err)
	}
}

func TestIssuerProfileCapturesEarliestCAExpiry(t *testing.T) {
	name, root, _ := issuerProfileFixture(t)
	earlier := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	bundle := append(transportCA(t, nil), transportCA(t, func(c *x509.Certificate) { c.NotAfter = earlier })...)
	writeTransportTestFile(t, filepath.Join(root, "trust.pem"), bundle)
	profile, err := LoadIssuerProfile(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	_, _, until, err := profile.Settings()
	if err != nil || !until.Equal(earlier) {
		t.Fatal("CA bound lost", err)
	}
	profile.validUntil = time.Now().Add(-time.Second)
	if _, _, _, err := profile.Settings(); !errors.Is(err, ErrIssuerProfile) {
		t.Fatal("expired profile exported settings")
	}
}

func FuzzIssuerProfile(f *testing.F) {
	b, _ := json.Marshal(issuerFields())
	f.Add(b)
	f.Add([]byte(`{"claims":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		name := filepath.Join(t.TempDir(), "issuer.json")
		writeTransportTestFile(t, name, data)
		profile, err := LoadIssuerProfile(t.Context(), name)
		if err != nil {
			if !errors.Is(err, ErrIssuerProfile) || !reflect.DeepEqual(profile, IssuerProfile{}) {
				t.Fatal("unsafe partial profile")
			}
			return
		}
		settings, headers, until, err := profile.Settings()
		if err != nil || settings.JWKS.Roots == nil || until.IsZero() || len(headers) != len(settings.Claims.Attributes) {
			t.Fatal("invalid successful profile", err)
		}
	})
}

func TestIssuerProductionExampleLoadsWithProvisionedTrust(t *testing.T) {
	raw, err := os.ReadFile("../../configs/issuer.production.example.json")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "trust"), 0700); err != nil {
		t.Fatal(err)
	}
	writeTransportTestFile(t, filepath.Join(root, "trust", "issuer-ca.pem"), transportCA(t, nil))
	name := filepath.Join(root, "issuer.json")
	writeTransportTestFile(t, name, raw)
	profile, err := LoadIssuerProfile(t.Context(), name)
	if err != nil {
		t.Fatal("example does not match profile contract", err)
	}
	c, headers, _, err := profile.Settings()
	if err != nil || c.Issuer != "https://identity.example.com/" || headers["tenant_id"] != "X-User-Tenant-ID" {
		t.Fatal("example mapping changed", err)
	}
}
