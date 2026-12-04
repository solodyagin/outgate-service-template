// Package app owns local HTTP and prepared SDK runtimes. CLI tunnel modes remain disabled.
package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/solodyagin/outgate-service-template/internal/config"
	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

const shutdownTimeout = 30 * time.Second

func Run(ctx context.Context, cfg config.Config) error {
	return run(ctx, cfg, net.Listen)
}

// The listener factory allows tests to exercise the real server on an ephemeral
// loopback port. It is not a configurable public bind address.
func run(ctx context.Context, cfg config.Config, listen func(string, string) (net.Listener, error)) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	listener, err := listen("tcp4", config.LocalAddress)
	if err != nil {
		return err
	}
	var ready atomic.Bool
	return serve(ctx, listener, &ready, handlers.New(ready.Load), shutdownTimeout)
}

func serve(ctx context.Context, listener net.Listener, ready *atomic.Bool, handler http.Handler, grace time.Duration) error {
	requests, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		BaseContext:       func(net.Listener) context.Context { return requests },
	}
	defer server.Close()
	done := make(chan error, 1)
	ready.Store(true)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		ready.Store(false)
		return err
	case <-ctx.Done():
		ready.Store(false)
	}
	// Give active requests their own drain budget after the application context
	// has been canceled. Force-close connections if cooperative drain times out.
	shutdown, stop := context.WithTimeout(context.Background(), grace)
	defer stop()
	err := server.Shutdown(shutdown)
	if err != nil {
		cancel()
		err = errors.Join(err, server.Close())
	}
	serveErr := <-done
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	return errors.Join(err, serveErr)
}
