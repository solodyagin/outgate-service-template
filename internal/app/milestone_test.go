package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
)

func TestMilestoneUploadRenewalKeepsOriginalSession(t *testing.T) {
	original := client.ClientStatus{
		Connected: true, State: sessionstate.Ready, Transport: "quic",
		ConnectedSince: time.Unix(1, 0), ReadySince: time.Unix(2, 0),
	}
	draining := original
	draining.State, draining.ReadySince = sessionstate.Draining, time.Time{}
	newConnection := original
	newConnection.ConnectedSince = time.Unix(3, 0)
	newReadiness := original
	newReadiness.ReadySince = time.Unix(3, 0)
	revoked := draining
	revoked.LastErrorCode = client.SecurityFailure
	disconnected := original
	disconnected.Connected = false
	for _, tc := range []struct {
		name        string
		current     client.ClientStatus
		duringDrain bool
		want        bool
	}{
		{"original ready session", original, false, true},
		{"existing upload during drain", draining, true, true},
		{"new QUIC admission during drain", draining, false, false},
		{"reconnected session", newConnection, true, false},
		{"replaced readiness epoch", newReadiness, true, false},
		{"security failure during drain", revoked, true, false},
		{"disconnected session", disconnected, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameMilestoneHTTPSession(original, tc.current, tc.duringDrain); got != tc.want {
				t.Fatalf("same session = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestMilestoneRejectsUnsupportedAuthorityAndNeverBootstrapsStores(t *testing.T) {
	root := t.TempDir()
	name := filepath.Join(root, "service.json")
	caps := v1.BaselineCapabilities()
	c := milestoneConfig{Profile: milestoneProfile, ArtifactDigest: "sha256:invalid", Address: "127.0.0.1:17171", Endpoint: "https://127.0.0.1:19443/outgate/revocations", ServerName: "127.0.0.1", TrustDomain: "outgate.test", GrantID: "public-id", ValidUntil: time.Now().Add(time.Hour), RevocationEpoch: [32]byte{1}, Registration: v1.Register{Type: "register", ProtocolVersion: 1, ProtocolMinor: 1, Capabilities: caps, RequiredCapabilities: caps, ServiceID: "demo", InstanceID: "demo-1", Version: "1.0.0", Paths: []string{"/hello"}, PathMode: "preserve", MaxConcurrentRequests: 16, ReadinessCheckConfigured: true}}
	write := func(c milestoneConfig) {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(c)
	if _, _, err := readMilestone(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	if err := RunMilestone(t.Context(), name); err == nil {
		t.Fatal("wrong executable digest accepted")
	}
	if files, _ := filepath.Glob(filepath.Join(root, "*.db*")); len(files) != 0 {
		t.Fatal("launch created storage without explicit provisioning")
	}
	for _, edit := range []func(*milestoneConfig){
		func(c *milestoneConfig) { c.Profile = "production" },
		func(c *milestoneConfig) { c.Endpoint = "https://203.0.113.1/outgate/revocations" },
		func(c *milestoneConfig) { c.Registration.Paths = []string{"/admin"} },
		func(c *milestoneConfig) { c.ValidUntil = time.Now().Add(-time.Second) },
	} {
		invalid := c
		edit(&invalid)
		write(invalid)
		if _, _, err := readMilestone(t.Context(), name); err == nil {
			t.Fatal("unsupported profile accepted")
		}
	}
	write(c)
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{`{"Profile":"public-http-milestone-v1",`, `{"unknown":true,`} {
		data := append([]byte(prefix), b[1:]...)
		if err = os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = readMilestone(t.Context(), name); err == nil {
			t.Fatal("case alias or unknown authority field accepted")
		}
	}
}

func TestMilestonePrivateNetworkPinsBothEndpointsToThePrivateHost(t *testing.T) {
	base := milestoneConfig{
		Profile: protectedMilestoneProfile, MixedUpload: true, PrivateNetwork: true,
		Address: "10.203.0.1:17171", ServerName: "10.203.0.1",
		Endpoint: "https://10.203.0.1:19443/outgate/revocations",
	}
	if !base.validEndpoints() {
		t.Fatal("explicit private IPv4 endpoints refused")
	}

	for _, test := range []struct {
		name string
		edit func(*milestoneConfig)
	}{
		{"missing opt in", func(c *milestoneConfig) { c.PrivateNetwork = false }},
		{"ordinary profile", func(c *milestoneConfig) { c.MixedUpload = false }},
		{"different authority", func(c *milestoneConfig) { c.Endpoint = "https://10.203.0.2:19443/outgate/revocations" }},
		{"public authority", func(c *milestoneConfig) {
			c.Address, c.ServerName, c.Endpoint = "192.0.2.1:17171", "192.0.2.1", "https://192.0.2.1:19443/outgate/revocations"
		}},
		{"wrong TLS name", func(c *milestoneConfig) { c.ServerName = "10.203.0.2" }},
		{"missing explicit port", func(c *milestoneConfig) { c.Endpoint = "https://10.203.0.1/outgate/revocations" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := base
			test.edit(&c)
			if c.validEndpoints() {
				t.Fatal("unsafe private endpoints accepted")
			}
		})
	}
}
