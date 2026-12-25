package sidecar

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/blashkar/garrison/internal/testpki"
)

func serveTLS(t *testing.T, h http.Handler, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "https://" + ln.Addr().String()
}

func ids(t *testing.T) (td spiffeid.TrustDomain, gw, agent, other spiffeid.ID) {
	td = spiffeid.RequireTrustDomainFromString("garrison.test")
	return td, spiffeid.RequireFromSegments(td, "gateway"),
		spiffeid.RequireFromSegments(td, "agent", "researcher"),
		spiffeid.RequireFromSegments(td, "agent", "intruder")
}

func TestOutboundPresentsTheAgentIdentityToTheGateway(t *testing.T) {
	ca := testpki.NewCA(t, "garrison.test")
	_, gwID, agentID, _ := ids(t)

	var seen spiffeid.ID
	gwSrc := ca.For(t, gwID)
	gateway := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = x509svid.IDFromCert(r.TLS.PeerCertificates[0])
		fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI())
	}), tlsconfig.MTLSServerConfig(gwSrc, gwSrc, tlsconfig.AuthorizeAny()))

	agentSrc := ca.For(t, agentID)
	h, err := Proxy(gateway, &http.Transport{
		TLSClientConfig: tlsconfig.MTLSClientConfig(agentSrc, agentSrc, tlsconfig.AuthorizeID(gwID))})
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewServer(h) // the agent's plain-HTTP side
	defer local.Close()

	resp, err := http.Post(local.URL+"/mcp?x=1", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "POST /mcp?x=1" || seen != agentID {
		t.Fatalf("gateway saw %q from %v", body, seen)
	}
}

func TestOutboundRefusesAnImpostorGateway(t *testing.T) {
	ca := testpki.NewCA(t, "garrison.test")
	_, gwID, agentID, otherID := ids(t)

	// A server in the right trust domain, but not the gateway.
	impSrc := ca.For(t, otherID)
	reached := false
	imp := serveTLS(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }),
		tlsconfig.MTLSServerConfig(impSrc, impSrc, tlsconfig.AuthorizeAny()))

	agentSrc := ca.For(t, agentID)
	h, _ := Proxy(imp, &http.Transport{
		TLSClientConfig: tlsconfig.MTLSClientConfig(agentSrc, agentSrc, tlsconfig.AuthorizeID(gwID))})
	local := httptest.NewServer(h)
	defer local.Close()

	resp, err := http.Get(local.URL + "/model/x")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway || reached {
		t.Fatalf("status %d, impostor reached: %v", resp.StatusCode, reached)
	}
}

func TestInboundAcceptsOnlyTheGateway(t *testing.T) {
	ca := testpki.NewCA(t, "garrison.test")
	_, gwID, agentID, otherID := ids(t)

	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "agent")
	}))
	defer agent.Close()
	h, _ := Proxy(agent.URL, nil)
	agentSrc := ca.For(t, agentID)
	inbound := serveTLS(t, h, tlsconfig.MTLSServerConfig(agentSrc, agentSrc, tlsconfig.AuthorizeID(gwID)))

	call := func(as spiffeid.ID) error {
		src := ca.For(t, as)
		c := &http.Client{Transport: &http.Transport{
			TLSClientConfig: tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(agentID))}}
		resp, err := c.Get(inbound + "/")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := call(gwID); err != nil {
		t.Fatalf("gateway refused: %v", err)
	}
	if err := call(otherID); err == nil {
		t.Fatal("another agent reached the inbound side directly")
	}
}

func TestRequireLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:15001": true, "[::1]:15001": true, "localhost:15001": true,
		"0.0.0.0:15001": false, ":15001": false, "10.0.0.5:15001": false,
	} {
		if err := RequireLoopback(addr); (err == nil) != ok {
			t.Errorf("%s: err=%v", addr, err)
		}
	}
}

// The sidecar reaches the gateway over HTTP/2, which the gateway offers (as
// ListenAndServeTLS does): what the gateway's tests exercise over HTTP/2 is
// what agents' traffic is.
func TestTheSidecarReachesTheGatewayOverHTTP2(t *testing.T) {
	ca := testpki.NewCA(t, "garrison.test")
	_, gwID, agentID, _ := ids(t)
	gwSrc := ca.For(t, gwID)
	cfg := tlsconfig.MTLSServerConfig(gwSrc, gwSrc, tlsconfig.AuthorizeAny())
	cfg.NextProtos = []string{"h2", "http/1.1"}
	var proto int
	gateway := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.ProtoMajor
	}), cfg)
	agentSrc := ca.For(t, agentID)
	h, err := Proxy(gateway, ToGateway(tlsconfig.MTLSClientConfig(agentSrc, agentSrc, tlsconfig.AuthorizeID(gwID))))
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewServer(h)
	defer local.Close()
	resp, err := http.Post(local.URL+"/model/api/chat", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if proto != 2 {
		t.Fatalf("the gateway saw HTTP/%d", proto)
	}
}

// Neither of the sidecar's directions switches protocols: a request asking to
// is refused before it's forwarded, and an upstream's 101 isn't passed on.
func TestTheSidecarDoesntSwitchProtocols(t *testing.T) {
	var reached atomic.Int32
	switching := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		if !switching {
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
	}))
	defer upstream.Close()
	h, err := Proxy(upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(h)
	defer front.Close()
	for name, hdr := range map[string][2]string{
		"Upgrade":              {"Upgrade", "websocket"},
		"Connection, listed":   {"Connection", "keep-alive, Upgrade"},
		"Connection, any case": {"Connection", "UPGRADE"},
	} {
		req, _ := http.NewRequest("POST", front.URL+"/a2a/x/", strings.NewReader("{}"))
		req.Header.Set(hdr[0], hdr[1])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || reached.Load() != 0 {
			t.Fatalf("%s: status %d, upstream reached %d times", name, resp.StatusCode, reached.Load())
		}
	}
	switching = true
	resp, err := http.Post(front.URL+"/a2a/x/", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("an upstream's 101: status %d", resp.StatusCode)
	}
}
