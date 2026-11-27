// Package gateway is garrison's policy enforcement point: every request from an
// agent, to a model, a tool or another agent, comes through here over mutual
// TLS, and is allowed or denied by who sent it.
//
// M2 decides on identity and the registry alone (I2, I3, I8, I9). Task tokens
// and taint (M3) add further stages to the same pipeline.
package gateway

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/registry"
)

// maxToolBody caps an MCP request the gateway reads to inspect, matching the
// MCP SDK's own default limit.
const maxToolBody = 4 << 20

// Config is what the gateway needs besides the registry.
type Config struct {
	Registry *registry.Registry
	Audit    *audit.Log
	// AgentTLS returns the client TLS config for connecting to an agent's
	// sidecar, authorizing exactly that agent's SPIFFE ID.
	AgentTLS func(id spiffeid.ID) *tls.Config
	// ModelHeaders are added to every model request: the credentials agents
	// never see (I3). Empty for a local Ollama.
	ModelHeaders map[string]string
}

// Gateway is an http.Handler. Serve it behind a TLS listener that requires and
// verifies client certificates; the handler checks again and fails closed if
// it finds none.
type Gateway struct {
	cfg    Config
	model  *httputil.ReverseProxy
	tools  *httputil.ReverseProxy
	agents map[string]*httputil.ReverseProxy
}

// New builds a gateway from a validated registry.
func New(cfg Config) (*Gateway, error) {
	g := &Gateway{cfg: cfg, agents: map[string]*httputil.ReverseProxy{}}
	var err error
	if g.model, err = proxyTo(cfg.Registry.ModelURL, "/model", nil); err != nil {
		return nil, fmt.Errorf("model upstream: %w", err)
	}
	if g.tools, err = proxyTo(cfg.Registry.ToolsURL, "", nil); err != nil {
		return nil, fmt.Errorf("tools upstream: %w", err)
	}
	for _, name := range cfg.Registry.Names() {
		a := cfg.Registry.ByName(name)
		if a.Inbound == "" {
			continue
		}
		tr := &http.Transport{TLSClientConfig: cfg.AgentTLS(a.ID), ForceAttemptHTTP2: true}
		if g.agents[name], err = proxyTo(a.Inbound, "/a2a/"+name, tr); err != nil {
			return nil, fmt.Errorf("agent %q inbound: %w", name, err)
		}
	}
	return g, nil
}

// proxyTo returns a reverse proxy to upstream that strips prefix from the path.
func proxyTo(upstream, prefix string, tr http.RoundTripper) (*httputil.ReverseProxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q", upstream)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, prefix)
			if pr.Out.URL.Path == "" {
				pr.Out.URL.Path = "/"
			}
			pr.Out.URL.RawPath = ""
			pr.SetURL(u) // joins u's path with the stripped path and sets the Host
		},
		Transport:     tr,
		FlushInterval: -1, // stream SSE and chunked responses as they come
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Warn("upstream failed", "url", upstream, "err", err)
			http.Error(w, "garrison: upstream unavailable", http.StatusBadGateway)
		},
	}, nil
}

// recorder captures the status code for the audit record.
type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }
func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := audit.Record{Time: start.UTC(), Route: "unknown"}
	rw := &recorder{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		rec.Status, rec.Millis = rw.status, time.Since(start).Milliseconds()
		if err := g.cfg.Audit.Write(rec); err != nil {
			slog.Error("audit write failed", "err", err)
		}
	}()
	deny := func(status int, reason string) {
		rec.Decision, rec.Reason = "deny", reason
		http.Error(rw, "garrison: "+reason, status)
	}

	// 1. Authenticate: the SPIFFE ID comes from the verified certificate only.
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		deny(http.StatusUnauthorized, "no client certificate")
		return
	}
	id, err := x509svid.IDFromCert(r.TLS.PeerCertificates[0])
	if err != nil {
		deny(http.StatusUnauthorized, "client certificate has no SPIFFE ID")
		return
	}
	rec.Caller = id.String()

	// 2. Registry: unknown workloads get nothing.
	agent := g.cfg.Registry.ByID(id)
	if agent == nil {
		deny(http.StatusForbidden, "caller is not in the registry")
		return
	}

	// Agents never supply credentials of their own (I3).
	r.Header.Del("Authorization")
	r.Header.Del("Proxy-Authorization")

	switch path := r.URL.Path; {
	case path == "/model" || strings.HasPrefix(path, "/model/"):
		rec.Route = "model"
		if !agent.Model {
			deny(http.StatusForbidden, "agent may not call the model")
			return
		}
		for k, v := range g.cfg.ModelHeaders {
			r.Header.Set(k, v)
		}
		rec.Decision = "allow"
		g.model.ServeHTTP(rw, r)

	case path == "/mcp" || strings.HasPrefix(path, "/mcp/"):
		rec.Route = "tools"
		g.serveTools(rw, r, agent, &rec, deny)

	case strings.HasPrefix(path, "/a2a/"):
		rec.Route = "a2a"
		name, _, _ := strings.Cut(strings.TrimPrefix(path, "/a2a/"), "/")
		rec.Target = name
		proxy, ok := g.agents[name]
		if !ok {
			deny(http.StatusNotFound, "no such agent")
			return
		}
		if !agent.MayDelegateTo(name) {
			deny(http.StatusForbidden, fmt.Sprintf("%s may not call %s", agent.Name, name))
			return
		}
		rec.Decision = "allow"
		proxy.ServeHTTP(rw, r)

	default:
		deny(http.StatusNotFound, "unknown route")
	}
}

// jsonRPC is the part of an MCP request the gateway reads.
type jsonRPC struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name string `json:"name"`
	} `json:"params"`
}

func (g *Gateway) serveTools(w http.ResponseWriter, r *http.Request, agent *registry.Agent,
	rec *audit.Record, deny func(int, string)) {
	if len(agent.Tools) == 0 {
		deny(http.StatusForbidden, "agent may not call tools")
		return
	}
	if r.Method != http.MethodPost {
		rec.Decision = "allow" // GET opens the server-to-client stream; DELETE ends a session
		g.tools.ServeHTTP(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxToolBody+1))
	if err != nil || len(body) > maxToolBody {
		deny(http.StatusRequestEntityTooLarge, "request too large to inspect")
		return
	}
	var msg jsonRPC
	if err := json.Unmarshal(body, &msg); err != nil {
		// A batch or malformed body: refuse rather than forward what wasn't inspected.
		deny(http.StatusBadRequest, "not a single JSON-RPC request")
		return
	}
	rec.Method = msg.Method
	if msg.Method == "tools/call" {
		rec.Target = msg.Params.Name
		if !agent.MayCallTool(msg.Params.Name) {
			rec.Decision, rec.Reason = "deny", fmt.Sprintf("%s may not call tool %s", agent.Name, msg.Params.Name)
			writeRPCError(w, msg.ID, rec.Reason)
			return
		}
	}
	rec.Decision = "allow"
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	g.tools.ServeHTTP(w, r)
}

// writeRPCError answers a denied tool call in-protocol, so the agent sees a
// tool error it can report rather than a transport failure.
func writeRPCError(w http.ResponseWriter, id json.RawMessage, reason string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]any{
			"isError": true,
			"content": []map[string]string{{"type": "text", "text": "garrison: " + reason}},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		slog.Warn("writing tool denial", "err", err)
	}
}
