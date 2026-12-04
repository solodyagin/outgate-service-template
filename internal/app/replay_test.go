package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

func sqliteFixture(t *testing.T) (config.Deployment, replay.SQLiteConfig, DeploymentAuthorities) {
	t.Helper()
	var acquired atomic.Int32
	prepared := preparedTunnel(t, &acquired)
	root := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", bootstrapCA(t))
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
	c := replay.SQLiteConfig{Path: filepath.Join(root, "replay.db"), Namespace: "reports-1", Epoch: [32]byte{1}, Capacity: 1000, CallerCapacity: 500, AdmittedRPS: 5, AdmittedBurst: 100}
	prepared.Incoming.ReplayStore = nil
	prepared.Incoming.ReplayNamespace = ""
	return d, c, DeploymentAuthorities{Incoming: prepared.Incoming, CheckSecurity: prepared.CheckSecurity}
}
func initializeReplay(t *testing.T, c replay.SQLiteConfig) {
	t.Helper()
	if err := replay.InitializeSQLite(t.Context(), c); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteBootstrapRequiresExplicitInitializationAndIndependentEpoch(t *testing.T) {
	d, c, a := sqliteFixture(t)
	if _, err := BootstrapSQLiteTunnel(t.Context(), d, c, a); !errors.Is(err, ErrReplayState) {
		t.Fatal("missing state accepted")
	}
	if _, err := os.Stat(c.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing state recreated")
	}
	initializeReplay(t, c)
	if err := replay.InitializeSQLite(t.Context(), c); err == nil {
		t.Fatal("explicit initialization overwrote existing state")
	}
	wrong := c
	wrong.Epoch[0]++
	if _, err := BootstrapSQLiteTunnel(t.Context(), d, wrong, a); !errors.Is(err, ErrReplayState) {
		t.Fatal("epoch mismatch accepted")
	}
	conflicting := a
	conflicting.Incoming.ReplayStore = denyReplay{}
	if _, err := BootstrapSQLiteTunnel(t.Context(), d, c, conflicting); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("store override accepted")
	}
	conflicting = a
	conflicting.Incoming.ReplayNamespace = "other"
	if _, err := BootstrapSQLiteTunnel(t.Context(), d, c, conflicting); !errors.Is(err, ErrTunnelConfig) {
		t.Fatal("namespace override accepted")
	}
	r, err := BootstrapSQLiteTunnel(t.Context(), d, c, a)
	if err != nil {
		t.Fatal(err)
	}
	if a.Incoming.ReplayStore != nil || a.Incoming.ReplayNamespace != "" {
		t.Fatal("mutated caller config")
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.Health(t.Context()); err == nil {
		t.Fatal("pre-Run Close retained an idle store")
	}
	if err := r.Run(t.Context()); !errors.Is(err, client.ErrClientClosed) {
		t.Fatal("Run after Close accepted", err)
	}
	reopened, err := replay.OpenSQLite(t.Context(), c)
	if err != nil {
		t.Fatal("clean close lost WAL", err)
	}
	defer reopened.Close()
	if _, err := reopened.Health(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Ready(t.Context()); err == nil {
		t.Fatal("reopen bypassed barrier")
	}
}

func TestSQLiteBindingKeepsWarmupOutOfSecurityHealth(t *testing.T) {
	d, c, a := sqliteFixture(t)
	initializeReplay(t, c)
	store, err := replay.OpenSQLite(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	transport, err := config.LoadTransportSecurity(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	bound := bindReplay(transport, c.Namespace, store, a)
	if bound.Incoming.ReplayStore != store || bound.Incoming.ReplayNamespace != c.Namespace || !bound.QUIC.Register.ReadinessCheckConfigured || bound.QUIC.Session.ReadinessCheck == nil {
		t.Fatal("replay bindings disagree")
	}
	before := time.Now()
	readyAt, err := store.Health(t.Context())
	if err != nil || readyAt.Before(before.Add(119*time.Second)) {
		t.Fatal("SDK barrier shortened", err)
	}
	if err := bound.QUIC.Session.ReadinessCheck(t.Context()); err == nil {
		t.Fatal("warmup ready")
	}
	if _, err := bound.CheckSecurity(t.Context()); err != nil {
		t.Fatal("healthy warmup revoked tunnel", err)
	}
	entry := httpsig.Reservation{Key: httpsig.ReplayKey{Leg: httpsig.Gateway, Namespace: c.Namespace, Caller: "caller", KeyID: "key", Nonce: "AAAAAAAAAAAAAAAAAAAAAA"}, RetainUntil: time.Now().Truncate(time.Second).Add(90 * time.Second)}
	if err := bound.Incoming.ReplayStore.Reserve(t.Context(), entry); err == nil {
		t.Fatal("warmup dispatch allowed")
	}
	if _, err := store.Health(t.Context()); err != nil {
		t.Fatal("failed reserve damaged healthy warmup")
	}
	// Closing a store during a trusted provider must invalidate that observation.
	changed := replaySecurity(store, func(context.Context) (time.Time, error) { _ = store.Close(); return time.Now().Add(time.Second), nil })
	if _, err := changed(t.Context()); !errors.Is(err, ErrReplayState) {
		t.Fatal("post-provider store fence missing")
	}
}

type trackedReplay struct {
	replayBackend
	closed atomic.Bool
}

func (s *trackedReplay) Close() error { s.closed.Store(true); return s.replayBackend.Close() }

func TestSQLiteOwnerSurvivesCloseTimeoutUntilObserverActuallyJoins(t *testing.T) {
	_, c, _ := sqliteFixture(t)
	initializeReplay(t, c)
	store, err := replay.OpenSQLite(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	tracked := &trackedReplay{replayBackend: store}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var count atomic.Int32
	tunnel, sdk := testTunnel(func(context.Context) (time.Time, error) {
		if count.Add(1) > 1 {
			once.Do(func() { close(entered) })
			<-release
		}
		return time.Now().Add(time.Second), nil
	})
	tunnel.check = replaySecurity(tracked, tunnel.check)
	r := &SQLiteTunnel{tunnel: tunnel, store: tracked, done: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- r.Run(t.Context()) }()
	await(t, entered)
	if err := r.Run(t.Context()); !errors.Is(err, client.ErrAlreadyStarted) {
		t.Fatal("second run accepted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := r.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Close did not time out", err)
	}
	if tracked.closed.Load() {
		t.Fatal("live observer lost store ownership")
	}
	if _, err := store.Health(t.Context()); err != nil {
		t.Fatal("store was closed before actual join", err)
	}
	close(release)
	select {
	case <-result:
	case <-time.After(time.Second):
		t.Fatal("Run did not join")
	}
	if !tracked.closed.Load() {
		t.Fatal("store not closed after join")
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Health(t.Context()); err == nil {
		t.Fatal("store remained open")
	}
	_ = sdk // lifecycle seam does not claim network readiness acceptance.
}

func TestSQLiteOwnerConcurrentRunAndClose(t *testing.T) {
	for i := 0; i < 20; i++ {
		_, c, _ := sqliteFixture(t)
		initializeReplay(t, c)
		store, err := replay.OpenSQLite(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		tunnel, _ := testTunnel(func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil })
		tracked := &trackedReplay{replayBackend: store}
		r := &SQLiteTunnel{tunnel: tunnel, store: tracked, done: make(chan struct{})}
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _ = r.Run(t.Context()) }()
		for n := 0; n < 2; n++ {
			go func() { defer wg.Done(); _ = r.Close(t.Context()) }()
		}
		wg.Wait()
		if !tracked.closed.Load() {
			t.Fatal("concurrent lifecycle leaked store")
		}
	}
}

// Opt-in real-time acceptance; never shorten the SDK recovery barrier in tests.
func TestSQLiteRealRecoveryBarrierAndDurableCommit(t *testing.T) {
	if os.Getenv("OUTGATE_TEST_REPLAY_WARMUP") != "1" {
		t.Skip("set OUTGATE_TEST_REPLAY_WARMUP=1 for the real 120s recovery barrier")
	}
	d, c, a := sqliteFixture(t)
	initializeReplay(t, c)
	store, err := replay.OpenSQLite(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	transport, err := config.LoadTransportSecurity(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	bound := bindReplay(transport, c.Namespace, store, a)
	readyAt, err := store.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := bound.QUIC.Session.ReadinessCheck(t.Context()); err == nil {
		t.Fatal("barrier did not close readiness")
	}
	if _, err := bound.CheckSecurity(t.Context()); err != nil {
		t.Fatal("healthy warmup is a security failure", err)
	}
	t.Log("waiting for actual SDK 120s recovery barrier")
	timer := time.NewTimer(time.Until(readyAt) + 100*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if err := bound.QUIC.Session.ReadinessCheck(t.Context()); err != nil {
		t.Fatal("actual barrier did not open", err)
	}
	entry := httpsig.Reservation{Key: httpsig.ReplayKey{Leg: httpsig.Gateway, Namespace: c.Namespace, Caller: "caller", KeyID: "key", Nonce: "AAAAAAAAAAAAAAAAAAAAAA"}, RetainUntil: time.Now().Truncate(time.Second).Add(90 * time.Second)}
	if err := bound.Incoming.ReplayStore.Reserve(t.Context(), entry); err != nil {
		t.Fatal("durable commit failed after recovery", err)
	}
	if err := bound.Incoming.ReplayStore.Reserve(t.Context(), entry); !errors.Is(err, httpsig.ErrReplay) {
		t.Fatal("nonce accepted twice", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := replay.OpenSQLite(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Health(t.Context()); err != nil {
		t.Fatal("persisted state lost", err)
	}
	if err := reopened.Reserve(t.Context(), entry); err == nil {
		t.Fatal("restart recovered old signature into an allow")
	}
}
