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
	"slices"
	"strconv"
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
const protectedMilestoneProfile = "protected-http-milestone-v1"

var ErrMilestone = errors.New("service: HTTP milestone unavailable")

type milestoneConfig struct {
	ArtifactDigest  string                `json:"artifact_digest"`
	WSS             bool                  `json:"wss,omitempty"`
	MixedUpload     bool                  `json:"mixed_upload,omitempty"`
	PrivateNetwork  bool                  `json:"private_network,omitempty"`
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
	JWT             *milestoneJWT         `json:"jwt,omitempty"`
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
	case protectedMilestoneProfile:
		expectedFields := 12
		if c.WSS {
			expectedFields++
		}
		if c.MixedUpload {
			expectedFields++
		}
		if c.PrivateNetwork {
			expectedFields++
		}
		if len(fields) != expectedFields || !c.Mixed.valid(fields["mixed"], c.RevocationEpoch, c.GrantID) || !c.JWT.valid(fields["jwt"], c.ValidUntil) {
			return c, "", ErrMilestone
		}
	default:
		return c, "", ErrMilestone
	}
	if !c.validEndpoints() {
		return c, "", ErrMilestone
	}
	r := c.Registration
	paths := []string{"/hello"}
	if c.JWT != nil {
		paths = append(paths, "/protected")
		if c.MixedUpload {
			paths = append(paths, milestoneUploadPath)
		}
		if c.JWT.BrowserSSE {
			paths = append(paths, handlers.BrowserEventsPath)
		}
		if c.JWT.BrowserWebSocket {
			paths = append(paths, handlers.BrowserSocketPath)
		}
	}
	instance := "demo-1"
	if c.MixedUpload && c.WSS {
		instance = "demo-2"
	}
	if r.Validate() != nil || r.ServiceID != "demo" || r.InstanceID != instance || r.Version != "1.0.0" || !slices.Equal(r.Paths, paths) || r.PathMode != "preserve" || r.RewriteMountHeaders || !r.ReadinessCheckConfigured || r.CredentialGeneration != nil {
		return c, "", ErrMilestone
	}
	return c, filepath.Dir(absolute), nil
}

func (c milestoneConfig) validEndpoints() bool {
	host, port, err := net.SplitHostPort(c.Address)
	ip := net.ParseIP(host)
	endpoint, endpointErr := url.Parse(c.Endpoint)
	if err != nil || ip == nil || port == "" || port == "0" || c.ServerName != host || endpointErr != nil ||
		endpoint.Scheme != "https" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Path != "/outgate/revocations" || endpoint.RawPath != "" {
		return false
	}
	if !c.PrivateNetwork {
		endpointIP := net.ParseIP(endpoint.Hostname())
		return ip.IsLoopback() && endpointIP != nil && endpointIP.IsLoopback()
	}
	if c.Profile != protectedMilestoneProfile || !c.MixedUpload || ip.To4() == nil || !ip.IsPrivate() ||
		ip.String() != host || endpoint.Hostname() != host {
		return false
	}
	for _, value := range []string{port, endpoint.Port()} {
		number, err := strconv.ParseUint(value, 10, 16)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != value {
			return false
		}
	}
	return true
}

// RunMilestone uses explicit isolated demo installation profiles and the authenticated
// gateway credential feed. The mixed profile also opens owned recipient replay.
func RunMilestone(ctx context.Context, name string) (failure error) {
	if ctx == nil {
		return ErrMilestone
	}
	c, root, err := readMilestone(ctx, name)
	if err != nil {
		return err
	}
	stage := "credentials"
	defer func() {
		if failure != nil {
			var stageFailure milestoneStageFailure
			if errors.As(failure, &stageFailure) {
				stage = stageFailure.Error()
			}
			failure = fmt.Errorf("%w: %s", ErrMilestone, stage)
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
	credentialPoll := time.Second
	if c.PrivateNetwork {
		// The isolated remote profile needs room for the mTLS handshake and
		// durable snapshot. Keep the protocol's 2s/2s polling limits and the
		// SDK's independent 5s freshness and fail-closed behavior.
		credentialPoll = 2 * time.Second
	}
	syncer, err := revocation.NewCredentialSynchronizer(ctx, revocation.CredentialSyncConfig{Store: store, Endpoint: c.Endpoint, TrustDomain: c.TrustDomain, GrantID: c.GrantID, ServerRoots: serverRoots, Certificate: snapshot.Certificate, CredentialExpiresAt: hard, Interval: credentialPoll, Timeout: credentialPoll})
	if err != nil {
		return err
	}
	// Keep the credential and user authorities available until tunnel drain has
	// joined. Canceling a synchronizer immediately invalidates its snapshot.
	sourceCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	var syncDone chan error
	defer func() {
		cancel()
		_ = syncer.Shutdown(context.Background())
		if syncDone != nil {
			<-syncDone
		}
	}()
	var users *UserRevocations
	if c.JWT != nil {
		stage = "user revocations"
		users, err = OpenUserRevocations(ctx, revocation.SQLiteConfig{
			Path: filepath.Join(root, "service-users.db"), ServiceID: "demo", Epoch: c.RevocationEpoch, Capacity: 128, MaxBatch: 128,
		}, revocation.SyncConfig{
			Endpoint: c.Endpoint, TrustDomain: c.TrustDomain, GrantID: c.GrantID, ServerRoots: serverRoots,
			Certificate: snapshot.Certificate, CredentialExpiresAt: hard, Interval: 2 * time.Second, Timeout: time.Second,
		})
		if err != nil {
			return err
		}
		usersDone := make(chan error, 1)
		go func() { usersDone <- users.Run(sourceCtx) }()
		defer func() {
			cancel()
			stopErr, runErr := users.Shutdown(context.Background()), <-usersDone
			if errors.Is(runErr, context.Canceled) {
				runErr = nil
			}
			if failure == nil && (stopErr != nil || runErr != nil) {
				stage = "user revocation shutdown"
			}
			failure = errors.Join(failure, stopErr, runErr)
		}()
	}
	// Poll the source and check its grant sequentially during startup. A
	// freshness check against an empty store invalidates any in-flight
	// snapshot, so concurrent polling can starve synchronization at real RTT.
	stage = "credential synchronization"
	startup, stopStartup := context.WithTimeout(ctx, 180*time.Second)
	defer stopStartup()
	grantTarget := revocation.CredentialEntry{ServiceID: "demo", Kind: "grant_id", Value: c.GrantID}
	for {
		next := time.Now().Add(credentialPoll)
		if err = syncer.Sync(startup); err == nil {
			if _, err = store.CheckCredentialFreshness(startup, grantTarget); err == nil {
				break
			}
			if errors.Is(err, revocation.ErrCredentialRevoked) {
				return ErrMilestone
			}
		}
		timer := time.NewTimer(time.Until(next))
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
	syncDone = make(chan error, 1)
	go func() { syncDone <- syncer.Run(sourceCtx) }()
	staticSource, err := client.StaticCredentials(snapshot)
	if err != nil {
		return err
	}
	q := client.QUICConfig{Address: c.Address, ServerName: c.ServerName, TrustDomain: c.TrustDomain, ServerRoots: serverRoots, ClientRoots: serverRoots, Register: c.Registration, Credentials: staticSource, CredentialRevocations: &client.QUICCredentialRevocations{GatewayOwner: "gateway", CheckCredential: store.CheckCredentialFreshness}}
	stage = "tunnel"
	if c.Mixed != nil {
		return runMixedMilestone(ctx, root, c, q, snapshot.Certificate.Leaf, hard, store.CheckCredentialFreshness, recipientReplay, users)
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
	go func() { runDone <- sdk.Run(ctx) }()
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
			until, checkErr := store.CheckCredentialFreshness(ctx, revocation.CredentialEntry{ServiceID: "demo", Kind: "grant_id", Value: c.GrantID})
			if ctx.Err() != nil {
				break
			}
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
