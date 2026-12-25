// Package sidecar runs next to an agent, in its network namespace, and holds
// the agent's SPIFFE identity so the agent never does (I3).
//
// Outbound: the agent sends plain HTTP to the sidecar on loopback; the sidecar
// forwards it to the gateway over mutual TLS, presenting the agent's SVID and
// accepting only the gateway's.
//
// Inbound: the gateway delivers A2A messages for the agent over mutual TLS; the
// sidecar accepts only the gateway's SVID and forwards to the agent on loopback.
// The agent listens on loopback only, so nothing else can reach it.
package sidecar

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/blashkar/garrison/internal/serve"
)

// ToGateway is the transport a sidecar reaches the gateway with: mTLS as
// tlsConfig says (the agent's SVID, the gateway's ID), over HTTP/2, which the
// gateway offers, so one connection carries an agent's concurrent calls.
func ToGateway(tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true}
}

// Proxy forwards every request to upstream, path and query unchanged.
func Proxy(upstream string, transport http.RoundTripper) (http.Handler, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", upstream)
	}
	rp := &httputil.ReverseProxy{
		Rewrite:        func(pr *httputil.ProxyRequest) { pr.SetURL(u) },
		Transport:      transport,
		FlushInterval:  -1,
		ModifyResponse: serve.RefuseSwitch, // no upstream turns a call into a raw tunnel
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Warn("forward failed", "upstream", upstream, "err", err)
			http.Error(w, "garrison sidecar: upstream unavailable", http.StatusBadGateway)
		},
	}
	// Neither direction switches protocols: the gateway checks HTTP
	// requests and responses, never raw bytes.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serve.AsksToSwitch(r) {
			http.Error(w, "garrison sidecar: requests that switch protocols aren't forwarded", http.StatusBadRequest)
			return
		}
		rp.ServeHTTP(w, r)
	}), nil
}

// RequireLoopback refuses a listen address that isn't on loopback: the plain
// HTTP side of the sidecar must never be reachable from the network.
func RequireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s is not a loopback address", addr)
	}
	return nil
}
