package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-service-template/internal/config"
)

func TestBootstrapTunnelRequiresIndependentAuthoritiesAndLoadsActualSDK(t *testing.T) {
	var acquired atomic.Int32
	prepared := preparedTunnel(t, &acquired)
	root := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A test CA is written as a real PEM file; the SDK constructor remains real.
	ca := bootstrapCA(t)
	write("ca.pem", ca)
	b, err := json.Marshal(map[string]string{"profile": "outgate-template-transport-v1", "mode": "production", "server_name": "gateway.test", "trust_domain": "test.example", "server_ca_file": "ca.pem", "service_ca_file": "ca.pem", "credential_root": ".", "credential_manifest": "missing-manifest.json"})
	if err != nil {
		t.Fatal(err)
	}
	write("transport.json", b)
	env := map[string]string{"OUTGATE_GATEWAY_ADDR": "127.0.0.1:1", "OUTGATE_SERVICE_GATEWAY_URL": "https://gateway.test", "OUTGATE_SERVICE_ID": "reports", "OUTGATE_INSTANCE_ID": "reports-1", "OUTGATE_SERVICE_VERSION": "1.0.0", "OUTGATE_TRANSPORT": "quic", "OUTGATE_SERVICE_PATHS": "/reports", "OUTGATE_SECURITY_CONFIG": filepath.Join(root, "transport.json")}
	d, err := config.LoadDeployment(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BootstrapTunnel(t.Context(), d, DeploymentAuthorities{}); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("missing authorities accepted")
	}
	var calls atomic.Int32
	runtime, err := BootstrapTunnel(t.Context(), d, DeploymentAuthorities{Incoming: prepared.Incoming, CheckSecurity: func(context.Context) (time.Time, error) { calls.Add(1); return time.Now().Add(time.Second), nil }})
	if err != nil || calls.Load() != 0 || acquired.Load() != 0 {
		t.Fatal("bootstrap invoked a provider", err)
	}
	// Missing manifest is retriable in the real SDK, so bound Run by cancellation.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err = runtime.Run(ctx)
	if calls.Load() == 0 || strings.Contains(fmtError(err), root) {
		t.Fatal("preflight missing or unsafe lifecycle error")
	}
	select {
	case <-runtime.done:
	default:
		t.Fatal("runtime did not join")
	}
	if err := runtime.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
func fmtError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestTrustBoundSecurityNeverManufacturesProviderAllow(t *testing.T) {
	for _, fault := range []string{"expired_root", "provider_error", "zero", "expired_lease", "overlong", "valid", "cap"} {
		t.Run(fault, func(t *testing.T) {
			until := time.Now().Add(time.Hour)
			if fault == "expired_root" {
				until = time.Now().Add(-time.Second)
			}
			if fault == "cap" {
				until = time.Now().Add(time.Second)
			}
			calls := 0
			check := boundTrustSecurity(func(context.Context) (time.Time, error) {
				calls++
				switch fault {
				case "provider_error":
					return time.Time{}, errors.New("private test secret")
				case "zero":
					return time.Time{}, nil
				case "expired_lease":
					return time.Now().Add(-time.Second), nil
				case "overlong":
					return time.Now().Add(10 * time.Second), nil
				default:
					return time.Now().Add(3 * time.Second), nil
				}
			}, until)
			lease, err := check(t.Context())
			valid := fault == "valid" || fault == "cap"
			if valid {
				if err != nil || !time.Now().Before(lease) || lease.After(until) {
					t.Fatal("invalid bounded lease", err)
				}
				if fault == "cap" && !lease.Equal(until) {
					t.Fatal("CA bound lost")
				}
			} else {
				if !errors.Is(err, ErrSecurityState) || !lease.IsZero() {
					t.Fatal("manufactured allow")
				}
			}
			if fault == "expired_root" && calls != 0 {
				t.Fatal("provider called after trust expiry")
			}
		})
	}
}

func bootstrapCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
