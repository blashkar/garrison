// Command garrison-sidecar runs in an agent's network namespace and connects it
// to the gateway over mutual TLS. See internal/sidecar.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"github.com/blashkar/garrison/internal/serve"
	"github.com/blashkar/garrison/internal/sidecar"
)

func main() {
	if err := run(); err != nil {
		slog.Error("sidecar stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	gatewayURL := flag.String("gateway", "https://gateway:8443", "gateway URL")
	gatewayIDStr := flag.String("gateway-id", "spiffe://garrison.lab/gateway", "gateway SPIFFE ID")
	outbound := flag.String("outbound", "127.0.0.1:15001", "plain-HTTP listener for the agent (loopback only)")
	inbound := flag.String("inbound", "", "mTLS listener for the gateway; empty if the agent accepts no A2A traffic")
	local := flag.String("local", "http://127.0.0.1:8000", "the agent's own server, for inbound traffic")
	socket := flag.String("workload-api", "unix:///run/spire/sockets/agent.sock", "SPIRE Workload API address")
	flag.Parse()

	if err := sidecar.RequireLoopback(*outbound); err != nil {
		return fmt.Errorf("-outbound: %w", err)
	}
	gatewayID, err := spiffeid.FromString(*gatewayIDStr)
	if err != nil {
		return fmt.Errorf("-gateway-id: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	src, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(*socket)))
	if err != nil {
		return fmt.Errorf("SVID from the Workload API: %w", err)
	}
	defer src.Close()
	svid, err := src.GetX509SVID()
	if err != nil {
		return err
	}

	toGateway, err := sidecar.Proxy(*gatewayURL, &http.Transport{
		TLSClientConfig:   tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(gatewayID)),
		ForceAttemptHTTP2: true,
	})
	if err != nil {
		return err
	}
	servers := []*http.Server{{Addr: *outbound, Handler: toGateway, ReadHeaderTimeout: 10 * time.Second}}

	if *inbound != "" {
		toAgent, err := sidecar.Proxy(*local, nil)
		if err != nil {
			return err
		}
		servers = append(servers, &http.Server{
			Addr: *inbound, Handler: toAgent, ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: tlsconfig.MTLSServerConfig(src, src, tlsconfig.AuthorizeID(gatewayID)),
		})
	}

	// Both servers stop together: if one fails, or on a signal, requests in
	// flight finish (or are canceled after the grace) before the sidecar exits.
	ctx, stopAll := context.WithCancel(ctx)
	defer stopAll()
	errs := make(chan error, len(servers))
	for _, s := range servers {
		listen := s.ListenAndServe
		if s.TLSConfig != nil {
			listen = func() error { return s.ListenAndServeTLS("", "") }
		}
		go func() {
			err := serve.Run(ctx, s, listen, shutdownGrace)
			stopAll()
			errs <- err
		}()
	}
	slog.Info("sidecar ready", "id", svid.ID, "outbound", *outbound, "inbound", *inbound)
	var first error
	for range servers {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

// shutdownGrace is how long requests in flight get to finish on a signal
// before their contexts are canceled.
const shutdownGrace = 10 * time.Second
