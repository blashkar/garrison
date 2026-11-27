// Command garrison-gateway is the policy enforcement point every agent request
// goes through. See docs/architecture.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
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

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/gateway"
	"github.com/blashkar/garrison/internal/registry"
)

func main() {
	if err := run(); err != nil {
		slog.Error("gateway stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	regPath := flag.String("registry", "/etc/garrison/registry.yaml", "registry file")
	listen := flag.String("listen", ":8443", "mTLS listen address")
	auditPath := flag.String("audit", "/var/log/garrison/audit.jsonl", "audit log (JSON lines)")
	socket := flag.String("workload-api", "unix:///run/spire/sockets/agent.sock", "SPIRE Workload API address")
	flag.Parse()

	reg, err := registry.Load(*regPath)
	if err != nil {
		return err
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
	if svid.ID != reg.GatewayID {
		return fmt.Errorf("this workload is %s, but the registry names the gateway %s", svid.ID, reg.GatewayID)
	}

	f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	headers := map[string]string{}
	if v := os.Getenv("GARRISON_MODEL_AUTHORIZATION"); v != "" {
		headers["Authorization"] = v // the model credential, held here and nowhere else
	}
	g, err := gateway.New(gateway.Config{
		Registry: reg,
		Audit:    audit.New(f),
		AgentTLS: func(id spiffeid.ID) *tls.Config {
			return tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(id))
		},
		ModelHeaders: headers,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           g,
		TLSConfig:         tlsconfig.MTLSServerConfig(src, src, tlsconfig.AuthorizeMemberOf(reg.TrustDomain)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	slog.Info("gateway listening", "addr", *listen, "id", svid.ID, "agents", reg.Names())
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
