package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func deploymentEnv() map[string]string {
	return map[string]string{
		"OUTGATE_GATEWAY_ADDR": "gateway.example:443", "OUTGATE_SERVICE_GATEWAY_URL": "https://services.example:8443",
		"OUTGATE_SERVICE_ID": "example", "OUTGATE_INSTANCE_ID": "instance-1", "OUTGATE_SERVICE_VERSION": "build-1", "OUTGATE_TRANSPORT": "quic",
		"OUTGATE_SERVICE_PATHS": "/api/v1,/api/v2/", "OUTGATE_MOUNTS": `{"v1":"/api/v1","v2":"/api/v2/"}`, "OUTGATE_SECURITY_CONFIG": "config/security.json",
	}
}

func TestDeploymentSnapshotUsesStrictPinnedWireRegistration(t *testing.T) {
	env := deploymentEnv()
	d, err := LoadDeployment(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	env["OUTGATE_SERVICE_ID"] = "changed"
	r, err := d.Register()
	if err != nil {
		t.Fatal(err)
	}
	if r.ServiceID != "example" || r.Paths[1] != "/api/v2/" || r.Mounts["v2"] != "/api/v2/" || r.PathMode != "preserve" || r.RewriteMountHeaders || r.CredentialGeneration != nil || r.ReadinessCheckConfigured || r.MaxConcurrentRequests != 128 {
		t.Fatalf("unexpected registration: %+v", r)
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := v1.DecodeRegister(encoded)
	if err != nil || !reflect.DeepEqual(r, wire) {
		t.Fatal("invalid wire registration", err)
	}
	r.Paths[0] = "/changed"
	r.Mounts["v1"] = "/changed"
	r.Capabilities[0] = "changed"
	r.RequiredCapabilities[0] = "changed"
	again, err := d.Register()
	if err != nil || again.Paths[0] != "/api/v1" || again.Mounts["v1"] != "/api/v1" || again.Capabilities[0] == "changed" || again.RequiredCapabilities[0] == "changed" {
		t.Fatal("snapshot was mutable", err)
	}
	if d.GatewayAddress() != "gateway.example:443" || d.ServiceGatewayURL() != "https://services.example:8443" || d.SecurityConfig() != "config/security.json" {
		t.Fatal("unexpected deployment settings")
	}
	if _, err := (Deployment{}).Register(); !errors.Is(err, ErrDeployment) {
		t.Fatal("zero deployment accepted")
	}
}

func TestDeploymentRejectsIncompleteAmbiguousAndUnsafeSettings(t *testing.T) {
	cases := map[string][]string{
		"SERVICE_MODE":                {"local", "development", "PRODUCTION", " production"},
		"OUTGATE_GATEWAY_ADDR":        {"", "https://gateway.example:443", "gateway.example", ":443", "gateway.example:0", "gateway.example:+443", "gateway.example:65536", "bad host:443", "[fe80::1%eth0]:443", "gateway.example:443/path"},
		"OUTGATE_SERVICE_GATEWAY_URL": {"", "http://services.example", "https://user:secret@services.example", "https://services.example/path", "https://services.example?", "https://services.example#", "https://services.example:", "https://services.example:0", "https://services.example:65536", "https://services.example:+443", "https://[::1]:", "https://::1", "https://bad_host", "https://services.example/%2f"},
		"OUTGATE_SERVICE_ID":          {"", "bad/id", " private-secret "}, "OUTGATE_INSTANCE_ID": {"", "bad/id"},
		"OUTGATE_SERVICE_VERSION": {"", " ", "secret\nvalue", strings.Repeat("a", 129)}, "OUTGATE_TRANSPORT": {"", "auto", "wss", "QUIC"},
		"OUTGATE_SERVICE_PATHS":   {"", "/api/v1,", "/api/v1, /api/v2", "/api/v1,/api/v1/", "/api/../v1", "/api%2fv1", "/api//v1", strings.Repeat("/a,", 32) + "/b", strings.Repeat("a", 32769)},
		"OUTGATE_MOUNTS":          {`{}`, `null`, `[]`, `{"v1":null}`, `{"v1":1}`, `{"v1":"/api/v1","v1":"/api/v1"}`, `{"v\u0031":"/api/v1","v1":"/api/v1"}`, `{"v1":"/api/v1"} {}`, `{"v1":"/different"}`, `{"v2":"/api/v2"}`, `{"BAD":"/api/v1"}`, "{\"v1\":\"\xff\"}"},
		"OUTGATE_SECURITY_CONFIG": {"", " private-secret.json", "secret\npath", strings.Repeat("a", 4097)},
	}
	for field, values := range cases {
		for _, value := range values {
			t.Run(field, func(t *testing.T) {
				env := deploymentEnv()
				env[field] = value
				d, err := LoadDeployment(func(k string) string { return env[k] })
				if !errors.Is(err, ErrDeployment) {
					t.Fatalf("invalid value accepted for %s", field)
				}
				if strings.Contains(err.Error(), "private-secret") || strings.Contains(err.Error(), "user:secret") || d.GatewayAddress() != "" {
					t.Fatal("failed load exposed input or partial configuration")
				}
			})
		}
	}
	if _, err := LoadDeployment(nil); !errors.Is(err, ErrDeployment) {
		t.Fatal("nil environment accepted")
	}
}

func TestDeploymentProductionDefaultsIPv6AndOptionalMounts(t *testing.T) {
	for _, mode := range []string{"", "production"} {
		env := deploymentEnv()
		env["SERVICE_MODE"] = mode
		env["OUTGATE_GATEWAY_ADDR"] = "[::1]:443"
		env["OUTGATE_SERVICE_GATEWAY_URL"] = "https://[::1]:8443/"
		env["OUTGATE_MOUNTS"] = ""
		env["OUTGATE_SECURITY_CONFIG"] = `C:\service\security.json`
		d, err := LoadDeployment(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		r, err := d.Register()
		if err != nil || r.Mounts != nil || len(r.Capabilities) != len(v1.BaselineCapabilities()) || d.SecurityConfig() != env["OUTGATE_SECURITY_CONFIG"] {
			t.Fatal("optional mounts or portable reference failed", err)
		}
		if _, err := Load(func(k string) string { return env[k] }); err == nil {
			t.Fatal("production CLI opened before security bootstrap")
		}
	}
}

func FuzzDeploymentMountsAndPaths(f *testing.F) {
	f.Add(`/api/v1,/api/v2/`, `{"v1":"/api/v1"}`)
	f.Add(`/api/v1`, `{"v1":null}`)
	f.Fuzz(func(t *testing.T, paths, mounts string) {
		env := deploymentEnv()
		env["OUTGATE_SERVICE_PATHS"] = paths
		env["OUTGATE_MOUNTS"] = mounts
		d, err := LoadDeployment(func(k string) string { return env[k] })
		if err != nil {
			if !errors.Is(err, ErrDeployment) {
				t.Fatal("unsafe error type")
			}
			return
		}
		r, err := d.Register()
		if err != nil || r.Validate() != nil {
			t.Fatal("accepted deployment has invalid registration")
		}
	})
}

func TestDeploymentAcceptsJSONWhitespaceAndBoundsEncodedRegistration(t *testing.T) {
	env := deploymentEnv()
	env["OUTGATE_MOUNTS"] = "{\n\t\"v1\": \"/api/v1\"\n}"
	if _, err := LoadDeployment(func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	env["OUTGATE_MOUNTS"] = ""
	// HTML-sensitive path bytes expand when encoding the wire message.
	env["OUTGATE_SERVICE_PATHS"] = "/" + strings.Repeat("<", 8000) + ",/" + strings.Repeat(">", 8000)
	if _, err := LoadDeployment(func(k string) string { return env[k] }); !errors.Is(err, ErrDeployment) {
		t.Fatal("oversized wire message accepted")
	}
}
