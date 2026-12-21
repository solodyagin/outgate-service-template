package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/solodyagin/outgate-sdk/client"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

var ErrTransportSecurity = errors.New("service: transport security configuration unavailable")

// TransportSecurity holds an owned startup trust snapshot and a lazy SDK
// credential source. ValidUntil bounds every subsequent security observation.
// This is only transport bootstrap; incoming policy/replay/revocation authorities
// are required independently. Deployment must protect the directory tree/ACLs.
type TransportSecurity struct {
	QUIC       client.QUICConfig
	ValidUntil time.Time
}

// LoadTransportSecurity reads the versioned transport subprofile referenced by
// Deployment. Relative references resolve against the config directory, never a
// later working directory. Credentials are read by the SDK only during Run.
// Filesystem calls require trusted local regular files; ctx cannot interrupt an
// OS read. No listeners, background tasks or initialized state stores are created.
func LoadTransportSecurity(ctx context.Context, d Deployment) (TransportSecurity, error) {
	fail := func() (TransportSecurity, error) {
		if ctx != nil && ctx.Err() != nil {
			return TransportSecurity{}, errors.Join(ErrTransportSecurity, ctx.Err())
		}
		return TransportSecurity{}, ErrTransportSecurity
	}
	if ctx == nil {
		return fail()
	}
	register, err := d.Register()
	if err != nil {
		return fail()
	}
	name, err := filepath.Abs(d.SecurityConfig())
	if err != nil {
		return fail()
	}
	data, err := readTransportFile(ctx, name, v1.MaxControlBytes)
	if err != nil {
		return fail()
	}
	defer clear(data)
	if v1.ValidateControlJSON(data) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != 8 {
		return fail()
	}
	expected := []string{"profile", "mode", "server_name", "trust_domain", "server_ca_file", "service_ca_file", "credential_manifest", "credential_root"}
	values := make(map[string]string, len(expected))
	for _, key := range expected {
		var value string
		if json.Unmarshal(fields[key], &value) != nil || value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsFunc(value, unicode.IsControl) {
			return fail()
		}
		values[key] = value
	}
	if values["profile"] != "outgate-template-transport-v1" || values["mode"] != "production" {
		return fail()
	}
	root := filepath.Dir(name)
	resolve := func(path string) string {
		if filepath.IsAbs(path) {
			return path
		}
		return filepath.Join(root, path)
	}
	serverRoots, serverUntil, err := loadTransportRoots(ctx, resolve(values["server_ca_file"]))
	if err != nil {
		return fail()
	}
	serviceRoots, serviceUntil, err := loadTransportRoots(ctx, resolve(values["service_ca_file"]))
	if err != nil {
		return fail()
	}
	source, err := client.FileCredentials(resolve(values["credential_root"]), values["credential_manifest"])
	if err != nil {
		return fail()
	}
	q := client.QUICConfig{Address: d.GatewayAddress(), ServerName: values["server_name"], TrustDomain: values["trust_domain"], ServerRoots: serverRoots, ClientRoots: serviceRoots, Register: register, Credentials: source}
	// Use the pinned SDK validator without dialing or invoking the source.
	if _, err := client.NewQUICConnector(q); err != nil || ctx.Err() != nil {
		return fail()
	}
	until := serverUntil
	if serviceUntil.Before(until) {
		until = serviceUntil
	}
	if !time.Now().Before(until) {
		return fail()
	}
	return TransportSecurity{QUIC: q, ValidUntil: until}, nil
}

func readTransportFile(ctx context.Context, name string, maximum int) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ErrTransportSecurity
	}
	before, err := os.Stat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > int64(maximum) {
		return nil, ErrTransportSecurity
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, ErrTransportSecurity
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return nil, ErrTransportSecurity
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(maximum)+1))
	after, statErr := f.Stat()
	if err != nil || statErr != nil || len(b) == 0 || len(b) > maximum || int64(len(b)) != opened.Size() || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) || ctx.Err() != nil {
		clear(b)
		return nil, ErrTransportSecurity
	}
	return b, nil
}

func loadTransportRoots(ctx context.Context, name string) (*x509.CertPool, time.Time, error) {
	data, err := readTransportFile(ctx, name, 1024*1024)
	if err != nil {
		return nil, time.Time{}, ErrTransportSecurity
	}
	defer clear(data)
	pool := x509.NewCertPool()
	seen := make(map[[32]byte]bool)
	var until time.Time
	now := time.Now()
	for len(bytes.TrimSpace(data)) != 0 {
		data = bytes.TrimSpace(data)
		// pem.Decode otherwise searches past junk or a malformed first block.
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "-----END CERTIFICATE-----"
		if !bytes.HasPrefix(data, []byte(begin)) {
			return nil, time.Time{}, ErrTransportSecurity
		}
		endAt := bytes.Index(data, []byte(end))
		if endAt < len(begin) || bytes.Contains(data[len(begin):endAt], []byte("-----BEGIN ")) {
			return nil, time.Time{}, ErrTransportSecurity
		}
		endAt += len(end)
		block, rest := pem.Decode(data[:endAt])
		if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, time.Time{}, ErrTransportSecurity
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		digest := sha256.Sum256(block.Bytes)
		if err != nil || seen[digest] || len(seen) >= 64 || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || len(cert.UnhandledCriticalExtensions) != 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return nil, time.Time{}, ErrTransportSecurity
		}
		seen[digest] = true
		pool.AddCert(cert)
		if until.IsZero() || cert.NotAfter.Before(until) {
			until = cert.NotAfter
		}
		data = data[endAt:]
	}
	if until.IsZero() {
		return nil, time.Time{}, ErrTransportSecurity
	}
	return pool, until, nil
}

// LoadMilestoneRoots reuses the bounded strict CA loader for the explicit
// isolated public HTTP profile; it does not select ambient trust.
func LoadMilestoneRoots(ctx context.Context, name string) (*x509.CertPool, time.Time, error) {
	return loadTransportRoots(ctx, name)
}
