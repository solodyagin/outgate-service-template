package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
)

var ErrOutgoingAuthority = errors.New("service: outgoing HTTPS authority unavailable or denied")

// OutgoingAuthority reads deployment-owned evidence. The independently
// protected checkpoint authenticates the current immutable snapshot by digest.
// The gate bounds filesystem ownership to one operation, including cleanup.
type OutgoingAuthority struct {
	checkpoint, directory, epoch string
	gate                         chan struct{}
	latest                       outgoingCheckpoint // owned by gate
}

type outgoingCheckpoint struct {
	Epoch    string `json:"epoch"`
	Revision v1.U64 `json:"revision"`
	SHA256   string `json:"sha256"`
}

type outgoingSnapshot struct {
	Epoch           string         `json:"epoch"`
	Revision        v1.U64         `json:"revision"`
	ObservedAt      time.Time      `json:"observed_at"`
	ValidUntil      time.Time      `json:"valid_until"`
	Caller          string         `json:"caller"`
	Instance        string         `json:"instance"`
	Version         string         `json:"version"`
	Origin          string         `json:"origin"`
	GatewayOwner    string         `json:"gateway_owner"`
	Generation      v1.U64         `json:"credential_generation"`
	SPKI            string         `json:"spki_sha256"`
	Serial          string         `json:"certificate_serial"`
	GrantID         string         `json:"grant_id"`
	GrantNotAfter   time.Time      `json:"grant_not_after"`
	SigningKeyID    string         `json:"signing_key_id"`
	SigningNotAfter time.Time      `json:"signing_key_not_after"`
	Role            string         `json:"role"`
	Enabled         bool           `json:"enabled"`
	Rules           []outgoingRule `json:"rules"`
}

type outgoingRule struct {
	Target    string `json:"target"`
	Method    string `json:"method"`
	Prefix    string `json:"prefix"`
	Discovery bool   `json:"discovery"`
	Delegated bool   `json:"delegated"`
	Deny      bool   `json:"deny"`
}

// NewOutgoingAuthority binds the absolute source locations and trusted epoch.
// Deployment provisions the epoch and checkpoint independently of snapshot
// backups. File I/O happens only when Check is called.
func NewOutgoingAuthority(checkpoint, directory string, epoch [32]byte) (*OutgoingAuthority, error) {
	if !issuerText(checkpoint) || !issuerText(directory) || epoch == ([32]byte{}) {
		return nil, ErrOutgoingAuthority
	}
	checkpoint, checkpointErr := filepath.Abs(checkpoint)
	directory, directoryErr := filepath.Abs(directory)
	if checkpointErr != nil || directoryErr != nil || withinDirectory(directory, checkpoint) {
		return nil, ErrOutgoingAuthority
	}
	return &OutgoingAuthority{checkpoint: checkpoint, directory: directory, epoch: hex.EncodeToString(epoch[:]), gate: make(chan struct{}, 1)}, nil
}

func withinDirectory(directory, name string) bool {
	relative, err := filepath.Rel(directory, name)
	return err == nil && relative != ".." && filepath.IsLocal(relative)
}

func (a *OutgoingAuthority) Check(ctx context.Context, q client.ServiceHTTPAuthorityQuery) (client.ServiceHTTPAuthorityLease, error) {
	denied := client.ServiceHTTPAuthorityLease{}
	if a == nil || a.gate == nil || ctx == nil || ctx.Err() != nil {
		return denied, ErrOutgoingAuthority
	}
	select {
	case a.gate <- struct{}{}:
		defer func() { <-a.gate }()
	case <-ctx.Done():
		return denied, ErrOutgoingAuthority
	}
	head, err := a.readCheckpoint(ctx)
	if err != nil || !a.observe(head) {
		return denied, ErrOutgoingAuthority
	}
	name := filepath.Join(a.directory, strconv.FormatUint(uint64(head.Revision), 10)+".json")
	data, err := readTransportFile(ctx, name, v1.MaxControlBytes)
	if err != nil {
		return denied, ErrOutgoingAuthority
	}
	digest := sha256.Sum256(data)
	var snapshot outgoingSnapshot
	if hex.EncodeToString(digest[:]) != head.SHA256 || !decodeAuthorityJSON(data, &snapshot) || snapshot.Epoch != head.Epoch || snapshot.Revision != head.Revision || !snapshot.valid() {
		return denied, ErrOutgoingAuthority
	}
	current, err := a.readCheckpoint(ctx)
	if err != nil || !a.observe(current) || current != head || ctx.Err() != nil {
		return denied, ErrOutgoingAuthority
	}
	return snapshot.authorize(q, time.Now())
}

func (a *OutgoingAuthority) observe(head outgoingCheckpoint) bool {
	if head.Revision < a.latest.Revision || head.Revision == a.latest.Revision && head != a.latest {
		return false
	}
	a.latest = head
	return true
}

func (a *OutgoingAuthority) readCheckpoint(ctx context.Context) (outgoingCheckpoint, error) {
	data, err := readTransportFile(ctx, a.checkpoint, 512)
	var head outgoingCheckpoint
	if err != nil || !decodeAuthorityJSON(data, &head) || head.Epoch != a.epoch || head.Revision == 0 || !authorityCredential("outgate", "spki_sha256", head.SHA256) {
		return outgoingCheckpoint{}, ErrOutgoingAuthority
	}
	return head, nil
}

func decodeAuthorityJSON(data []byte, target any) bool {
	if v1.ValidateControlJSON(data) != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil
}

func authorityCredential(owner, kind, value string) bool {
	return (revocation.CredentialEntry{ServiceID: owner, Kind: kind, Value: value}).Validate() == nil
}

func (s outgoingSnapshot) valid() bool {
	if s.Generation == 0 || s.ObservedAt.IsZero() || !s.ValidUntil.After(s.ObservedAt) || s.ValidUntil.Sub(s.ObservedAt) > 5*time.Second ||
		s.GrantNotAfter.IsZero() || s.SigningNotAfter.IsZero() || !issuerText(s.Instance) || !issuerText(s.Version) || !issuerText(s.Origin) ||
		!authorityCredential(s.Caller, "grant_id", s.GrantID) || !authorityCredential(s.Caller, "spki_sha256", s.SPKI) ||
		!authorityCredential(s.Caller, "certificate_serial", s.Serial) || !authorityCredential(s.Caller, "hmac_key_id", s.SigningKeyID) ||
		!authorityCredential(s.GatewayOwner, "service", "") || s.Rules == nil || len(s.Rules) > 256 {
		return false
	}
	switch s.Role {
	case "primary", "standby", "round_robin", "unavailable":
	default:
		return false
	}
	for _, rule := range s.Rules {
		if !authorityCredential(rule.Target, "service", "") {
			return false
		}
		if rule.Discovery {
			if rule.Method != http.MethodGet || rule.Prefix != "" || rule.Delegated || rule.Deny {
				return false
			}
			continue
		}
		prefix, err := v1.NormalizePrefix(rule.Prefix)
		if err != nil || prefix != rule.Prefix || rule.Method == "*" || rule.Deny && rule.Delegated || v1.ValidateHTTPRequestMetadata(rule.Method, "outgate", "/", []v1.Header{}) != nil {
			return false
		}
	}
	return true
}

func (s outgoingSnapshot) authorize(q client.ServiceHTTPAuthorityQuery, now time.Time) (client.ServiceHTTPAuthorityLease, error) {
	denied := client.ServiceHTTPAuthorityLease{}
	if !s.Enabled || s.Role == "unavailable" || now.Before(s.ObservedAt) || !now.Before(s.ValidUntil) || !now.Before(s.GrantNotAfter) ||
		q.Caller != s.Caller || q.Instance != s.Instance || q.Version != s.Version || q.Origin != s.Origin || q.GatewayOwner != s.GatewayOwner ||
		q.CredentialGeneration != uint64(s.Generation) || q.CertificateSPKI != s.SPKI || q.CertificateSerial != s.Serial || q.GrantID != s.GrantID {
		return denied, ErrOutgoingAuthority
	}
	hard := s.GrantNotAfter
	if !q.Discovery {
		if q.SigningKeyID != s.SigningKeyID || !now.Before(s.SigningNotAfter) {
			return denied, ErrOutgoingAuthority
		}
		if s.SigningNotAfter.Before(hard) {
			hard = s.SigningNotAfter
		}
	}
	for _, rule := range s.Rules {
		if rule.Deny && !q.Discovery && rule.Target == q.Target && rule.Method == q.Method && v1.MatchesPrefix(rule.Prefix, q.Path) {
			return denied, ErrOutgoingAuthority
		}
	}
	for _, rule := range s.Rules {
		if !rule.Deny && rule.Target == q.Target && rule.Method == q.Method && rule.Delegated == q.Delegated && rule.Discovery == q.Discovery &&
			(rule.Discovery && q.SigningKeyID == "" && q.Path == "/outgate/discovery/services/"+q.Target || !rule.Discovery && v1.MatchesPrefix(rule.Prefix, q.Path)) {
			return client.ServiceHTTPAuthorityLease{FreshUntil: s.ValidUntil, HardUntil: hard}, nil
		}
	}
	return denied, ErrOutgoingAuthority
}
