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
	"strings"
	"sync/atomic"
	"time"

	"github.com/blashkar/portcullis/engine"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/gateway"
	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/scope"
	"github.com/blashkar/garrison/internal/serve"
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
	guard := flag.Bool("portcullis-guard", false, "let portcullis's config turn on its guard model, which sends tool results to Ollama (needs -portcullis and inject.guard in its config)")
	guardRemote := flag.Bool("portcullis-guard-remote", false, "let the guard model's Ollama be on another machine, which then receives tool results and error messages, redacted (needs -portcullis-guard)")
	modelMaxBody := flag.Int("model-max-body", gateway.DefaultModelMaxBody, "the largest model request body checked, in bytes; larger ones are refused (follows from the models' largest context)")
	modelMaxCalls := flag.Int("model-max-calls", gateway.DefaultModelMaxCalls, "how many model calls may be in flight at once, from all agents (bounds the memory their bodies hold)")
	modelMaxCallsPerAgent := flag.Int("model-max-calls-per-agent", gateway.DefaultModelMaxCallsPerAgent, "how many of those one agent may hold (times the agents with models, at most -model-max-calls)")
	modelWait := flag.Duration("model-wait", gateway.DefaultModelWait, "how long a model call waits for one of its agent's slots before it's refused")
	modelMaxWaiting := flag.Int("model-max-waiting-per-agent", gateway.DefaultModelMaxWaitingPerAgent, "how many of an agent's model calls may wait at once")
	approvals := flag.Bool("approvals", false, "hold a sink call the sink rule would refuse for an approver's decision instead (ADR-0008; needs -tasks)")
	holdTimeout := flag.Duration("hold-timeout", 2*time.Minute, "how long a held call waits for a decision; keep it under the agents' tool-call timeout")
	holdsPerTask := flag.Int("holds-per-task", gateway.DefaultHoldsPerTask, "the most calls one task may hold; after that they're refused")
	testControls := flag.Bool("test-controls", false, "lab evals only: let the ingress identity clear all taint and seen values (POST /test/reset-taint)")
	flag.Parse()

	reg, err := registry.Load(*regPath)
	if err != nil {
		return err
	}
	ctx, stop := serve.SignalContext(context.Background()) // a second signal stops at once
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
		ModelMaxBody: *modelMaxBody, ModelMaxCalls: *modelMaxCalls, ModelMaxCallsPerAgent: *modelMaxCallsPerAgent,
		ModelWait: *modelWait, ModelMaxWaitingPerAgent: *modelMaxWaiting,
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
	if *approvals {
		if *holdTimeout <= 0 || *holdsPerTask <= 0 {
			return errors.New("-hold-timeout and -holds-per-task must be positive")
		}
		cfg.Holds = &gateway.HoldConfig{
			Approvals: engine.NewApprovals(engine.ApprovalOptions{Timeout: *holdTimeout}),
			PerTask:   *holdsPerTask,
		}
	}
	var gw atomic.Pointer[gateway.Gateway]
	if *portcullisConfig != "" {
		var broker *engine.Approvals
		var approver engine.Approver
		if cfg.Holds != nil {
			broker = cfg.Holds.Approvals // one queue for every held call
			approver = gateway.HoldApprover(broker)
		}
		e, err := gateway.OpenPortcullis(*portcullisConfig, *portcullisPins, slog.Default(), func() {
			if g := gw.Load(); g != nil {
				g.PinsChanged()
			}
		}, approver, gateway.GuardOptions{Use: *guard, AllowRemote: *guardRemote})
		if err != nil {
			return err
		}
		defer e.Close()
		cfg.Portcullis = &gateway.PortcullisConfig{Engine: e, Server: *portcullisServer, Approvals: broker}
	}
	if (*guard || *guardRemote) && *portcullisConfig == "" {
		return errors.New("-portcullis-guard needs -portcullis")
	}
	if *guardRemote {
		slog.Warn("the guard model's Ollama may be on another machine: it receives tool results and error messages, redacted")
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
	slog.Info("gateway listening", "addr", *listen, "id", svid.ID, "agents", reg.Names(), "tasks", *tasks, "portcullis", *portcullisConfig != "", "guard", *guard, "approvals", *approvals)
	// On a signal, requests in flight finish (or are canceled after the
	// grace) and write their completion records before the audit log closes.
	return serve.Run(ctx, srv, func() error { return srv.ListenAndServeTLS("", "") }, serve.Grace)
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

// auditLog writes records to f; with sync, each one reaches the disk before
// the write returns.
func auditLog(f *os.File, sync bool) *audit.Log {
	if sync {
		return audit.NewSynced(f, f.Sync)
	}
	return audit.New(f)
}
