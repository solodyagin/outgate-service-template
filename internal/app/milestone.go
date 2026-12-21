package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-service-template/internal/config"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

const milestoneProfile = "public-http-milestone-v1"
const mixedMilestoneProfile = "mixed-http-milestone-v1"

var ErrMilestone = errors.New("service: HTTP milestone unavailable")

type milestoneConfig struct {
	ArtifactDigest  string                `json:"artifact_digest"`
	Profile         string                `json:"profile"`
	Address         string                `json:"address"`
	Endpoint        string                `json:"revocation_endpoint"`
	ServerName      string                `json:"server_name"`
	TrustDomain     string                `json:"trust_domain"`
	Registration    v1.Register           `json:"registration"`
	GrantID         string                `json:"grant_id"`
	ValidUntil      time.Time             `json:"valid_until"`
	RevocationEpoch [32]byte              `json:"revocation_epoch"`
	Mixed           *mixedMilestoneConfig `json:"mixed,omitempty"`
}

func readMilestone(ctx context.Context, name string) (milestoneConfig, string, error) {
	var c milestoneConfig
	absolute, err := filepath.Abs(name)
	if err != nil {
		return c, "", ErrMilestone
	}
	b, err := os.Open(absolute)
	if err != nil {
		return c, "", ErrMilestone
	}
	defer b.Close()
	st, err := b.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > v1.MaxControlBytes {
		return c, "", ErrMilestone
	}
	data, err := io.ReadAll(io.LimitReader(b, v1.MaxControlBytes+1))
	if err != nil || len(data) > v1.MaxControlBytes || v1.ValidateControlJSON(data) != nil {
		return c, "", ErrMilestone
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return c, "", ErrMilestone
	}
	for _, key := range []string{"artifact_digest", "profile", "address", "revocation_endpoint", "server_name", "trust_domain", "registration", "grant_id", "valid_until", "revocation_epoch"} {
		if fields[key] == nil {
			return c, "", ErrMilestone
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || c.TrustDomain != "outgate.test" || c.GrantID == "" || c.RevocationEpoch == ([32]byte{}) || !time.Now().Before(c.ValidUntil) || ctx.Err() != nil {
		return c, "", ErrMilestone
	}
	switch c.Profile {
	case milestoneProfile:
		if len(fields) != 10 {
			return c, "", ErrMilestone
		}
	case mixedMilestoneProfile:
		if len(fields) != 11 || !c.Mixed.valid(fields["mixed"], c.RevocationEpoch, c.GrantID) {
			return c, "", ErrMilestone
		}
	default:
		return c, "", ErrMilestone
	}
	host, port, err := net.SplitHostPort(c.Address)
	ip := net.ParseIP(host)
	endpoint, e := url.Parse(c.Endpoint)
	if err != nil || ip == nil || !ip.IsLoopback() || port == "" || port == "0" || c.ServerName != host || e != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "/outgate/revocations" || endpoint.RawPath != "" || net.ParseIP(endpoint.Hostname()) == nil || !net.ParseIP(endpoint.Hostname()).IsLoopback() {
		return c, "", ErrMilestone
	}
	r := c.Registration
	if r.Validate() != nil || r.ServiceID != "demo" || r.InstanceID != "demo-1" || r.Version != "1.0.0" || len(r.Paths) != 1 || r.Paths[0] != "/hello" || r.PathMode != "preserve" || r.RewriteMountHeaders || !r.ReadinessCheckConfigured || r.CredentialGeneration != nil {
		return c, "", ErrMilestone
	}
	return c, filepath.Dir(absolute), nil
}

// RunMilestone uses explicit loopback installation profiles and the authenticated
// gateway credential feed. The mixed profile also opens owned recipient replay.
func RunMilestone(ctx context.Context, name string) (failure error) {
	if ctx == nil {
		return ErrMilestone
	}
	c, root, err := readMilestone(ctx, name)
	if err != nil {
		return err
	}
	defer func() {
		if failure != nil {
			failure = ErrMilestone
		}
	}()
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	artifact, err := os.Open(executable)
	if err != nil {
		return err
	}
	hash := sha256.New()
	n, hashErr := io.Copy(hash, io.LimitReader(artifact, (1<<30)+1))
	artifact.Close()
	if hashErr != nil || n < 1 || n > 1<<30 || c.ArtifactDigest != "sha256:"+hex.EncodeToString(hash.Sum(nil)) {
		return ErrMilestone
	}
	serverRoots, serverUntil, err := config.LoadMilestoneRoots(ctx, filepath.Join(root, "ca.pem"))
	if err != nil {
		return err
	}
	source, err := client.FileCredentials(root, "credentials.json")
	if err != nil {
		return err
	}
	snapshot, err := source(ctx)
	if err != nil {
		return err
	}
	defer clear(snapshot.Credential)
	grantID, _, ok := strings.Cut(string(snapshot.Credential), ".")
	if !ok || grantID != c.GrantID || snapshot.Generation != 1 {
		return ErrMilestone
	}
	hard := c.ValidUntil
	if serverUntil.Before(hard) {
		hard = serverUntil
	}
	if snapshot.Certificate.Leaf.NotAfter.Before(hard) {
		hard = snapshot.Certificate.Leaf.NotAfter
	}
	owners := []string{"demo", "gateway"}
	var recipientReplay *replay.SQLite
	if c.Mixed != nil {
		owners = append(owners, "caller")
		recipientReplay, err = replay.OpenSQLite(ctx, replay.SQLiteConfig{
			Path: filepath.Join(root, "service-replay.db"), Namespace: "outgate:recipient:demo",
			Epoch: c.Mixed.ReplayEpoch, Capacity: 2000, CallerCapacity: 1000, AdmittedRPS: 2, AdmittedBurst: 8,
		})
		if err != nil {
			return err
		}
		defer func() { failure = errors.Join(failure, recipientReplay.Close()) }()
	}
	store, err := revocation.OpenCredentialSQLite(ctx, revocation.CredentialSQLiteConfig{Path: filepath.Join(root, "service-revocations.db"), Epoch: c.RevocationEpoch, ServiceID: "demo", Owners: owners, Capacity: 1024, MaxBatch: 128})
	if err != nil {
		return err
	}
	defer store.Close()
	syncer, err := revocation.NewCredentialSynchronizer(ctx, revocation.CredentialSyncConfig{Store: store, Endpoint: c.Endpoint, TrustDomain: c.TrustDomain, GrantID: c.GrantID, ServerRoots: serverRoots, Certificate: snapshot.Certificate, CredentialExpiresAt: hard, Interval: time.Second, Timeout: time.Second})
	if err != nil {
		return err
	}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	syncDone := make(chan error, 1)
	go func() { syncDone <- syncer.Run(lifetime) }()
	defer func() { cancel(); _ = syncer.Shutdown(context.Background()); <-syncDone }()
	// The gateway's replay barrier is real. Only startup waiting is retried here;
	// no application request has been sent and no credential is fabricated.
	startup, stopStartup := context.WithTimeout(lifetime, 180*time.Second)
	defer stopStartup()
	for {
		if _, err = store.CheckCredentialFreshness(startup, revocation.CredentialEntry{ServiceID: "demo", Kind: "grant_id", Value: c.GrantID}); err == nil {
			break
		}
		if errors.Is(err, revocation.ErrCredentialRevoked) {
			return ErrMilestone
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-startup.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return nil
			}
			return ErrMilestone
		case <-timer.C:
		}
	}
	staticSource, err := client.StaticCredentials(snapshot)
	if err != nil {
		return err
	}
	q := client.QUICConfig{Address: c.Address, ServerName: c.ServerName, TrustDomain: c.TrustDomain, ServerRoots: serverRoots, ClientRoots: serverRoots, Register: c.Registration, Credentials: staticSource, CredentialRevocations: &client.QUICCredentialRevocations{GatewayOwner: "gateway", CheckCredential: store.CheckCredentialFreshness}}
	if c.Mixed != nil {
		return runMixedMilestone(lifetime, root, c, q, snapshot.Certificate.Leaf, hard, store.CheckCredentialFreshness, recipientReplay)
	}
	q.Session.ReadinessCheck = func(ctx context.Context) error { return ctx.Err() }
	var sdk *client.Client
	handler := handlers.New(func() bool { return sdk != nil && sdk.Status().State == sessionstate.Ready })
	publicOnly := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Signature") != "" || r.Header.Get("Signature-Input") != "" || r.Header.Get("X-Outgate-Caller-Service") != "" {
			http.Error(w, "signed delivery unavailable", http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	})
	sdk, err = client.New(client.Config{QUIC: &q, Handler: publicOnly})
	if err != nil {
		return err
	}
	runDone := make(chan error, 1)
	go func() { runDone <- sdk.Run(lifetime) }()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	readyReported := false
	var runErr error
	joined := false
	for {
		select {
		case <-ctx.Done():
		case runErr = <-runDone:
			joined = true
		case <-ticker.C:
			apply := sdk.BeginSecurityRenewal()
			until, checkErr := store.CheckCredentialFreshness(lifetime, revocation.CredentialEntry{ServiceID: "demo", Kind: "grant_id", Value: c.GrantID})
			if hard.Before(until) {
				until = hard
			}
			if checkErr != nil || !time.Now().Before(until) {
				sdk.Revoke()
				failure = ErrMilestone
				break
			}
			checkErr = apply(true, until)
			if checkErr != nil && !errors.Is(checkErr, client.ErrClientNotReady) && !errors.Is(checkErr, client.ErrClientClosed) {
				sdk.Revoke()
				failure = ErrMilestone
				break
			}
			if !readyReported && sdk.Status().State == sessionstate.Ready {
				fmt.Fprintln(os.Stderr, "service: public HTTP milestone ready")
				readyReported = true
			}
			continue
		}
		break
	}
	closeCtx, stopClose := context.WithTimeout(context.Background(), 30*time.Second)
	closeErr := sdk.Close(closeCtx)
	stopClose()
	if !joined {
		runErr = <-runDone
	}
	if failure != nil {
		return failure
	}
	if ctx.Err() != nil {
		return closeErr
	}
	return errors.Join(runErr, closeErr)
}
