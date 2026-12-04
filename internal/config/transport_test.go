package config

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transportCA(t *testing.T, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if mutate != nil {
		mutate(cert)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func transportFixture(t *testing.T) (Deployment, string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	writeTransportTestFile(t, filepath.Join(root, "ca.pem"), transportCA(t, nil))
	fields := map[string]string{"profile": "outgate-template-transport-v1", "mode": "production", "server_name": "gateway.example", "trust_domain": "example.test", "server_ca_file": "ca.pem", "service_ca_file": "ca.pem", "credential_root": "credentials", "credential_manifest": "manifest.json"}
	writeTransportProfile(t, root, fields)
	env := deploymentEnv()
	env["OUTGATE_SECURITY_CONFIG"] = filepath.Join(root, "transport.json")
	d, err := LoadDeployment(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return d, root, fields
}
func writeTransportTestFile(t *testing.T, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func writeTransportProfile(t *testing.T, root string, fields map[string]string) {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	writeTransportTestFile(t, filepath.Join(root, "transport.json"), b)
}

func TestLoadTransportSecurityUsesExplicitRootsAndLazySDKCredentials(t *testing.T) {
	d, root, _ := transportFixture(t)
	// The manifest deliberately does not exist: startup must not acquire it.
	loaded, err := LoadTransportSecurity(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.QUIC.ServerRoots.Subjects()) != 1 || len(loaded.QUIC.ClientRoots.Subjects()) != 1 || loaded.QUIC.Register.ServiceID != "example" || loaded.QUIC.Address != d.GatewayAddress() || loaded.QUIC.Development || loaded.QUIC.Session.SecurityReady || !loaded.QUIC.Session.SecurityDeadline.IsZero() || !time.Now().Before(loaded.ValidUntil) {
		t.Fatal("wrong transport snapshot")
	}
	// The SDK now reads a manifest relative to its captured credential root.
	if err := os.Mkdir(filepath.Join(root, "credentials"), 0700); err != nil {
		t.Fatal(err)
	}
	writeTransportTestFile(t, filepath.Join(root, "credentials", "manifest.json"), []byte(`{"generation":"1","certificate_file":"missing.pem","private_key_file":"missing.key","deployment_grant_file":"missing.grant"}`))
	_, err = loaded.QUIC.Credentials(t.Context())
	if err == nil || strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "missing.pem") {
		t.Fatal("credential failure was not safe")
	}
	// Trust is a snapshot, not an implicit reload of a subsequently changed file.
	writeTransportTestFile(t, filepath.Join(root, "ca.pem"), []byte("invalid"))
	if len(loaded.QUIC.ServerRoots.Subjects()) != 1 {
		t.Fatal("trust snapshot changed")
	}
	if _, err := LoadTransportSecurity(t.Context(), d); !errors.Is(err, ErrTransportSecurity) {
		t.Fatal("changed CA accepted")
	}
}

func TestTransportProfileRejectsUnknownMissingAndCaseAliasedFields(t *testing.T) {
	for _, fault := range []string{"unknown", "missing", "null", "duplicate", "escaped_duplicate", "wrong_case", "extra_json", "development", "profile", "server_name", "trust_domain", "missing_ca", "directory_ca", "invalid_utf8", "oversize", "nil_context", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			d, root, fields := transportFixture(t)
			var raw []byte
			ctx := t.Context()
			switch fault {
			case "unknown":
				fields["extra"] = "private-secret"
			case "missing":
				delete(fields, "credential_manifest")
			case "development":
				fields["mode"] = "development"
			case "profile":
				fields["profile"] = "other"
			case "server_name":
				fields["server_name"] = "bad/name"
			case "trust_domain":
				fields["trust_domain"] = "bad/name"
			case "missing_ca":
				fields["server_ca_file"] = "private-secret.pem"
			case "directory_ca":
				fields["server_ca_file"] = "."
			case "wrong_case":
				fields["MODE"] = fields["mode"]
				delete(fields, "mode")
			case "null":
				raw = []byte(`{"profile":null}`)
			case "duplicate":
				raw = []byte(`{"mode":"production","mode":"production"}`)
			case "escaped_duplicate":
				raw = []byte(`{"mode":"production","m\u006fde":"production"}`)
			case "extra_json":
				raw = []byte(`{} {}`)
			case "invalid_utf8":
				raw = []byte("{\"x\":\"\xff\"}")
			case "oversize":
				raw = []byte(strings.Repeat(" ", 65537))
			case "nil_context":
				ctx = nil
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			writeTransportProfile(t, root, fields)
			if raw != nil {
				writeTransportTestFile(t, filepath.Join(root, "transport.json"), raw)
			}
			result, err := LoadTransportSecurity(ctx, d)
			if !errors.Is(err, ErrTransportSecurity) || result.QUIC.Credentials != nil || !result.ValidUntil.IsZero() {
				t.Fatal("invalid profile accepted", err)
			}
			if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "private-secret") {
				t.Fatal("unsafe error")
			}
			if fault == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost")
			}
		})
	}
}

func TestTransportRootsRejectsMalformedAndIneligibleCAs(t *testing.T) {
	ca := transportCA(t, nil)
	faults := map[string][]byte{"empty": nil, "junk": append([]byte("junk\n"), ca...), "trailer": append(append([]byte{}, ca...), []byte("junk")...), "duplicate": append(append([]byte{}, ca...), ca...), "malformed_first": append([]byte("-----BEGIN CERTIFICATE-----\nbad\n"), ca...), "wrong_block": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("bad")}), "not_ca": transportCA(t, func(c *x509.Certificate) { c.IsCA = false }), "expired": transportCA(t, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), "future": transportCA(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }), "usage": transportCA(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }), "oversize": []byte(strings.Repeat("a", 1024*1024+1))}
	for fault, b := range faults {
		t.Run(fault, func(t *testing.T) {
			d, root, _ := transportFixture(t)
			writeTransportTestFile(t, filepath.Join(root, "ca.pem"), b)
			if _, err := LoadTransportSecurity(t.Context(), d); !errors.Is(err, ErrTransportSecurity) {
				t.Fatal("invalid roots accepted")
			}
		})
	}
}

func TestTransportRootsSelectsEarliestExpiry(t *testing.T) {
	d, root, _ := transportFixture(t)
	earlier := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	bundle := append(transportCA(t, nil), transportCA(t, func(c *x509.Certificate) { c.NotAfter = earlier })...)
	writeTransportTestFile(t, filepath.Join(root, "ca.pem"), bundle)
	loaded, err := LoadTransportSecurity(t.Context(), d)
	if err != nil || !loaded.ValidUntil.Equal(earlier) || len(loaded.QUIC.ServerRoots.Subjects()) != 2 {
		t.Fatal("wrong CA bound", err)
	}
}

func FuzzTransportProfile(f *testing.F) {
	f.Add([]byte(`{"profile":"outgate-template-transport-v1"}`))
	f.Add([]byte(`{"mode":"production","mode":"development"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		// Exercise bounded file/JSON parsing without generating keys per input.
		env := deploymentEnv()
		root := t.TempDir()
		env["OUTGATE_SECURITY_CONFIG"] = filepath.Join(root, "transport.json")
		writeTransportTestFile(t, env["OUTGATE_SECURITY_CONFIG"], b)
		d, err := LoadDeployment(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadTransportSecurity(t.Context(), d)
		if err != nil {
			if !errors.Is(err, ErrTransportSecurity) || loaded.QUIC.Credentials != nil {
				t.Fatal("unsafe partial result")
			}
			return
		}
		// Absolute references are allowed by the deployment contract. A fuzz
		// input could reference an existing CA; validate that success is whole.
		if loaded.QUIC.Credentials == nil || loaded.QUIC.Register.Validate() != nil || loaded.ValidUntil.IsZero() {
			t.Fatal("invalid transport snapshot")
		}
	})
}

func TestTransportCredentialSourceUsesCapturedRootAndNewManifestGeneration(t *testing.T) {
	d, root, _ := transportFixture(t)
	loaded, err := LoadTransportSecurity(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	credentials := filepath.Join(root, "credentials")
	if err := os.Mkdir(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeTransportTestFile(t, filepath.Join(credentials, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeTransportTestFile(t, filepath.Join(credentials, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	// Canonical base64url of sixteen and thirty-two zero bytes; test-only grant.
	grant := "AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	writeTransportTestFile(t, filepath.Join(credentials, "grant"), []byte(grant))
	for _, generation := range []string{"1", "2"} {
		manifest := `{"generation":"` + generation + `","certificate_file":"cert.pem","private_key_file":"key.pem","deployment_grant_file":"grant"}`
		writeTransportTestFile(t, filepath.Join(credentials, "manifest.json"), []byte(manifest))
		snapshot, err := loaded.QUIC.Credentials(t.Context())
		if err != nil || string(snapshot.Credential) != grant || snapshot.Certificate.Leaf == nil || snapshot.Generation != uint64(generation[0]-'0') {
			t.Fatal("SDK manifest source was not bound correctly", err)
		}
		clear(snapshot.Credential)
	}
	// Source parsing is exercised here; this self-signed leaf would intentionally
	// fail connector trust/identity checks and is not network acceptance evidence.
}
