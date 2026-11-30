// Command garrison-gateway is the policy enforcement point every agent request
// goes through. See docs/architecture.md.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"github.com/blashkar/portcullis/engine"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/gateway"
	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/scope"
	"gopkg.in/yaml.v3"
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
	auditSync := flag.Bool("audit-sync", false, "fsync the audit log after every record, so records survive a machine crash (slower)")
	socket := flag.String("workload-api", "unix:///run/spire/sockets/agent.sock", "SPIRE Workload API address")
	tasks := flag.Bool("tasks", false, "task tokens and the sink rule (the full garrison)")
	scopeModel := flag.String("scope-model", "gemma4:26b-a4b-it-q4_K_M", "Ollama model that scopes tasks at ingress")
	contactsPath := flag.String("contacts", "", "the user's address book (YAML: name: address), for scoping")
	self := flag.String("user-address", "", "the user's own address: always an allowed recipient")
	taskTTL := flag.Duration("task-ttl", 30*time.Minute, "how long a task token is valid")
	portcullisConfig := flag.String("portcullis", "", "portcullis engine config: run its policy, pinning and result screening on tool calls (garrison alone without it)")
	portcullisPins := flag.String("portcullis-pins", "", "reviewed pin file of approved tool definitions, read-only (needed with -portcullis)")
	portcullisServer := flag.String("portcullis-server", "tools", "the tool server's name in portcullis's pins and rules")
	testControls := flag.Bool("test-controls", false, "lab evals only: let the ingress identity clear all taint (POST /test/reset-taint)")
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
	cfg := gateway.Config{
		Registry: reg,
		Audit:    auditLog(f, *auditSync),
		AgentTLS: func(id spiffeid.ID) *tls.Config {
			return tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(id))
		},
		ModelHeaders: headers,
		TestControls: *testControls,
	}
	if *testControls {
		slog.Warn("test controls are on: the ingress identity can clear taint; lab use only")
	}
	if *tasks {
		if cfg.Tasks, err = taskConfig(reg.ModelURL, *scopeModel, *contactsPath, *self, *taskTTL); err != nil {
			return err
		}
	}
	var gw atomic.Pointer[gateway.Gateway]
	if *portcullisConfig != "" {
		e, err := portcullisEngine(*portcullisConfig, *portcullisPins, func() {
			if g := gw.Load(); g != nil {
				g.PinsChanged()
			}
		})
		if err != nil {
			return err
		}
		defer e.Close()
		cfg.Portcullis = &gateway.PortcullisConfig{Engine: e, Server: *portcullisServer}
	}
	g, err := gateway.New(cfg)
	if err != nil {
		return err
	}
	gw.Store(g)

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
	slog.Info("gateway listening", "addr", *listen, "id", svid.ID, "agents", reg.Names(), "tasks", *tasks, "portcullis", *portcullisConfig != "")
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// taskConfig sets up task tokens. The signing key is generated here and never
// leaves the process: tokens are valid for this gateway's lifetime at most.
func taskConfig(modelURL, model, contactsPath, self string, ttl time.Duration) (*gateway.TaskConfig, error) {
	_, root, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	contacts := map[string]string{}
	if contactsPath != "" {
		data, err := os.ReadFile(contactsPath)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(data, &contacts); err != nil {
			return nil, fmt.Errorf("contacts: %w", err)
		}
	}
	return &gateway.TaskConfig{
		Root:     root,
		Proposer: &scope.Ollama{URL: modelURL, Model: model, Client: &http.Client{Timeout: 3 * time.Minute}},
		Contacts: contacts,
		Self:     strings.Fields(strings.ReplaceAll(self, ",", " ")),
		TTL:      ttl,
	}, nil
}

// portcullisEngine builds portcullis's engine from its config and a reviewed
// pin file it only reads: tool definitions are approved by changing that file,
// never by the gateway.
func portcullisEngine(configPath, pinsPath string, pinsChanged func()) (*engine.Engine, error) {
	if pinsPath == "" {
		return nil, errors.New("-portcullis needs -portcullis-pins: a reviewed pin file")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	if err := gateway.CheckPortcullisConfig(data); err != nil {
		return nil, err
	}
	cfg, err := engine.Parse(data, filepath.Dir(configPath))
	if err != nil {
		return nil, fmt.Errorf("portcullis config: %w", err)
	}
	pins, err := engine.ReadOnlyPins(pinsPath)
	if err != nil {
		return nil, fmt.Errorf("portcullis pins: %w", err)
	}
	return engine.New(cfg, engine.Options{Pins: pins, Logger: slog.Default(), OnPinsChanged: pinsChanged})
}

// auditLog writes records to f; with sync, each one reaches the disk before
// the write returns.
func auditLog(f *os.File, sync bool) *audit.Log {
	if sync {
		return audit.NewSynced(f, f.Sync)
	}
	return audit.New(f)
}
