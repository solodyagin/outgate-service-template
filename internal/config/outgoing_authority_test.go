package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
)

func TestOutgoingAuthorityCheckpointRecovery(t *testing.T) {
	root := t.TempDir()
	snapshots := filepath.Join(root, "snapshots")
	if err := os.Mkdir(snapshots, 0700); err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(root, "checkpoint.json")
	epoch := [32]byte{1}
	open := func() *OutgoingAuthority {
		t.Helper()
		source, err := NewOutgoingAuthority(checkpoint, snapshots, epoch)
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	now := time.Now()
	s := outgoingSnapshot{
		Epoch: hex.EncodeToString(epoch[:]), Revision: 1, ObservedAt: now, ValidUntil: now.Add(5 * time.Second),
		Caller: "reports", Instance: "instance-1", Version: "v1", Origin: "https://gateway.example", GatewayOwner: "gateway",
		Generation: 1, SPKI: strings.Repeat("a", 64), Serial: "3", GrantID: "AAAAAAAAAAAAAAAAAAAAAA", GrantNotAfter: now.Add(time.Hour),
		SigningKeyID: "caller-key", SigningNotAfter: now.Add(time.Minute), Role: "primary", Enabled: true,
		Rules: []outgoingRule{{Target: "target", Method: "GET", Prefix: "/api"}, {Target: "target", Method: "GET", Discovery: true}, {Target: "target", Method: "GET", Prefix: "/api/private", Deny: true}},
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	publish := func(s outgoingSnapshot) ([]byte, []byte) {
		t.Helper()
		data := marshal(s)
		digest := sha256.Sum256(data)
		head := marshal(outgoingCheckpoint{Epoch: s.Epoch, Revision: s.Revision, SHA256: hex.EncodeToString(digest[:])})
		write(filepath.Join(snapshots, strconv.FormatUint(uint64(s.Revision), 10)+".json"), data)
		write(checkpoint, head)
		return data, head
	}
	oldData, oldHead := publish(s)
	q := client.ServiceHTTPAuthorityQuery{
		Caller: s.Caller, Instance: s.Instance, Version: s.Version, Origin: s.Origin, GatewayOwner: s.GatewayOwner,
		CredentialGeneration: 1, CertificateSPKI: s.SPKI, CertificateSerial: s.Serial, GrantID: s.GrantID,
		SigningKeyID: s.SigningKeyID, Target: "target", Method: "GET", Path: "/api/resource",
	}
	source := open()
	lease, err := source.Check(t.Context(), q)
	if err != nil || !lease.FreshUntil.Equal(s.ValidUntil) || !lease.HardUntil.Equal(s.SigningNotAfter) {
		t.Fatal("valid evidence denied", err)
	}
	deny := func(source *OutgoingAuthority, q client.ServiceHTTPAuthorityQuery) {
		t.Helper()
		if _, err := source.Check(t.Context(), q); !errors.Is(err, ErrOutgoingAuthority) {
			t.Fatal("invalid authority was accepted", err)
		}
	}
	for _, alter := range []func(*client.ServiceHTTPAuthorityQuery){
		func(q *client.ServiceHTTPAuthorityQuery) { q.CredentialGeneration++ },
		func(q *client.ServiceHTTPAuthorityQuery) { q.CertificateSerial = "4" },
		func(q *client.ServiceHTTPAuthorityQuery) { q.SigningKeyID = "retired-key" },
		func(q *client.ServiceHTTPAuthorityQuery) { q.Path = "/apiv2" },
		func(q *client.ServiceHTTPAuthorityQuery) { q.Path = "/api/private/items" },
		func(q *client.ServiceHTTPAuthorityQuery) { q.Method = "POST" },
		func(q *client.ServiceHTTPAuthorityQuery) { q.Delegated = true },
	} {
		invalid := q
		alter(&invalid)
		deny(source, invalid)
	}
	discovery := q
	discovery.Discovery, discovery.Path, discovery.SigningKeyID = true, "/outgate/discovery/services/target", ""
	if lease, err = source.Check(t.Context(), discovery); err != nil || !lease.HardUntil.Equal(s.GrantNotAfter) {
		t.Fatal("valid discovery denied", err)
	}
	s.Revision = 2
	s.Rules = s.Rules[1:]
	currentData, currentHead := publish(s)
	deny(source, q)
	write(checkpoint, oldHead)
	deny(source, q)
	write(checkpoint, currentHead)
	write(filepath.Join(snapshots, "2.json"), oldData)
	deny(open(), discovery)
	write(filepath.Join(snapshots, "2.json"), currentData)
	if _, err = open().Check(t.Context(), discovery); err != nil {
		t.Fatal("current snapshot unavailable after reopening", err)
	}
	s.Revision = 3
	s.ObservedAt, s.ValidUntil = now.Add(-time.Minute), now.Add(-time.Minute+5*time.Second)
	publish(s)
	deny(open(), discovery)
	wrongEpoch, err := NewOutgoingAuthority(checkpoint, snapshots, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	deny(wrongEpoch, discovery)
}
