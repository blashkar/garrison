package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	"github.com/blashkar/garrison/internal/sidecar"
)

// The whole chain, as the lab runs it: an agent's plain HTTP into its
// sidecar, mTLS to the gateway, mTLS to the worker's sidecar, plain HTTP to
// the worker, with the real proxies and SVIDs. A hole can show only once the
// pieces are combined, so the chain is tested as one: no request switches
// protocols anywhere along it, a worker's 101 reaches the caller as an error,
// and an ordinary message gets through.
func TestTheWholeChainDoesntSwitchProtocols(t *testing.T) {
	e := setup(t)
	var reached atomic.Int32
	var switching atomic.Bool
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		if !switching.Load() {
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("the worker couldn't answer 101: %v", err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.Copy(conn, conn)
	}))
	defer worker.Close()

	// The worker's inbound sidecar, behind the gateway's mTLS to the executor.
	inbound, err := sidecar.Proxy(worker.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.executor.respond = func(w http.ResponseWriter, r *http.Request, body []byte) {
		r2 := r.Clone(r.Context())
		r2.Body, r2.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		inbound.ServeHTTP(w, r2)
	}

	// The planner's outbound sidecar, presenting its SVID to the gateway.
	src := e.ca.For(t, id(t, "agent", "planner"))
	outbound, err := sidecar.Proxy(e.gwURL, sidecar.ToGateway(tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(e.gwID))))
	if err != nil {
		t.Fatal(err)
	}
	agentSide := httptest.NewServer(outbound)
	defer agentSide.Close()

	send := func(hdr ...string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", agentSide.URL+"/a2a/executor/", strings.NewReader(sendMessage("hi")))
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err) // a tunnel that got through times out here
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for name, hdr := range switchHeaders {
		if status := send(hdr...); status != http.StatusBadRequest || reached.Load() != 0 {
			t.Fatalf("%s: status %d, worker reached %d times", name, status, reached.Load())
		}
	}
	if status := send(); status != http.StatusOK || reached.Load() != 1 {
		t.Fatalf("an ordinary message: status %d, worker reached %d times", status, reached.Load())
	}
	switching.Store(true)
	if status := send(); status != http.StatusBadGateway {
		t.Fatalf("the worker's 101: status %d", status)
	}
}
