package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// now returns the server's current Unix timestamp.
func now() uint64 { return uint64(time.Now().Unix()) }

// serveUntilSignal controls the HTTP server lifetime.
func serveUntilSignal(address string, handler http.Handler) error {
	if err := validateListenAddress(address); err != nil {
		return err
	}
	server := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServe() }()
	slog.Info("trust API listening", "address", address)
	select {
	case err := <-stopped:
		return normalizeServerError(err)
	case <-ctx.Done():
		return shutdownServer(server)
	}
}

// validateListenAddress limits this development server to loopback interfaces.
func validateListenAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("local service requires a loopback IP address")
	}
	return nil
}

// shutdownServer drains active requests before exiting.
func shutdownServer(server *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return server.Shutdown(ctx)
}

// normalizeServerError treats a requested shutdown as a successful exit.
func normalizeServerError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
