package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-service-template/internal/config"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

func TestRunRejectsModesBeforeOpeningListener(t *testing.T) {
	for _, mode := range []config.Mode{"", config.Production, config.Development, "unknown"} {
		err := run(t.Context(), config.Config{Mode: mode}, func(string, string) (net.Listener, error) {
			t.Fatal("nonlocal mode opened listener")
			return nil, nil
		})
		if err == nil {
			t.Fatalf("mode %q accepted", mode)
		}
	}
}

func TestRunReportsBindFailureAndChecksCancellation(t *testing.T) {
	failure := errors.New("test address in use")
	err := run(t.Context(), config.Config{Mode: config.Local}, func(network, address string) (net.Listener, error) {
		if network != "tcp4" || address != "127.0.0.1:8080" {
			t.Fatalf("unexpected listener: %s %s", network, address)
		}
		return nil, failure
	})
	if !errors.Is(err, failure) {
		t.Fatal("lost bind failure", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = run(ctx, config.Config{Mode: config.Local}, func(string, string) (net.Listener, error) {
		t.Fatal("canceled startup opened listener")
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("lost startup cancellation", err)
	}
}

type runningServer struct {
	ready    atomic.Bool
	url      string
	cancel   context.CancelFunc
	finished chan struct{}
	err      error // read only after finished closes
}

func start(t *testing.T, grace time.Duration, handler func(func() bool) http.Handler) *runningServer {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	s := &runningServer{url: "http://" + l.Addr().String(), cancel: cancel, finished: make(chan struct{})}
	h := handler(s.ready.Load)
	go func() {
		s.err = serve(ctx, l, &s.ready, h, grace)
		close(s.finished)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-s.finished:
		case <-time.After(5 * time.Second):
			_ = l.Close()
			t.Error("server did not stop")
		}
	})
	return s
}

func await(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server lifecycle")
	}
}

func request(client *http.Client, url string) (int, string, error) {
	r, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	return r.StatusCode, string(body), err
}

func testClient(t *testing.T) *http.Client {
	t.Helper()
	transport := &http.Transport{DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func TestActualHTTPStartAndStop(t *testing.T) {
	s := start(t, time.Second, handlers.New)
	client := testClient(t)
	for _, path := range []string{"/hello", "/health", "/ready"} {
		status, body, err := request(client, s.url+path)
		if err != nil || status != 200 || body == "" {
			t.Fatalf("%s: %d %q %v", path, status, body, err)
		}
	}
	s.cancel()
	await(t, s.finished)
	if s.err != nil || s.ready.Load() {
		t.Fatal("unclean shutdown", s.err)
	}
	if _, _, err := request(client, s.url+"/health"); err == nil {
		t.Fatal("server accepted request after shutdown")
	}
}

func TestGracefulDrainClearsReadinessWithoutCancelingRequest(t *testing.T) {
	entered, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	s := start(t, 3*time.Second, func(ready func() bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			select {
			case <-release:
				if ready() {
					t.Error("readiness remained true during drain")
				}
				_, _ = io.WriteString(w, "drained")
			case <-r.Context().Done():
				t.Error("graceful drain canceled active request")
			}
		})
	})
	client := testClient(t)
	go func() {
		status, body, err := request(client, s.url)
		if err != nil || status != 200 || body != "drained" {
			t.Errorf("drained request: %d %q %v", status, body, err)
		}
		close(completed)
	}()
	await(t, entered)
	s.cancel()
	deadline := time.Now().Add(time.Second)
	for s.ready.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s.ready.Load() {
		t.Fatal("readiness did not clear")
	}
	select {
	case <-s.finished:
		t.Fatal("shutdown did not wait for active request")
	default:
	}
	release <- struct{}{}
	await(t, completed)
	await(t, s.finished)
	if s.err != nil {
		t.Fatal(s.err)
	}
}

func TestDrainDeadlineForceClosesAndCancelsRequest(t *testing.T) {
	entered, canceled, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s := start(t, 20*time.Millisecond, func(func() bool) http.Handler {
		return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			close(entered)
			<-r.Context().Done()
			close(canceled)
		})
	})
	client := testClient(t)
	go func() {
		_, _, err := request(client, s.url)
		if err == nil {
			t.Error("force-closed request succeeded")
		}
		close(completed)
	}()
	await(t, entered)
	s.cancel()
	await(t, canceled)
	await(t, completed)
	await(t, s.finished)
	if !errors.Is(s.err, context.DeadlineExceeded) || s.ready.Load() {
		t.Fatal("lost drain deadline", s.err)
	}
}

type failedListener struct{ net.Listener }

func (failedListener) Accept() (net.Conn, error) { return nil, errors.New("test listener failed") }

func TestServeFailureClearsReadiness(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var ready atomic.Bool
	err = serve(t.Context(), failedListener{l}, &ready, handlers.New(ready.Load), time.Second)
	if err == nil || ready.Load() {
		t.Fatal("listener failure reported healthy", err)
	}
}
