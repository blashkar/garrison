package serve

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAsksToSwitch(t *testing.T) {
	for _, c := range []struct {
		name   string
		method string
		header [][2]string
		want   bool
	}{
		{"a plain POST", "POST", nil, false},
		{"Connection: keep-alive", "GET", [][2]string{{"Connection", "keep-alive"}}, false},
		{"Connection: close", "GET", [][2]string{{"Connection", "close"}}, false},
		{"a token that only contains upgrade", "GET", [][2]string{{"Connection", "upgraded, x-upgrade"}}, false},
		{"Upgrade-Insecure-Requests", "GET", [][2]string{{"Upgrade-Insecure-Requests", "1"}}, false},
		{"Upgrade: websocket", "GET", [][2]string{{"Upgrade", "websocket"}}, true},
		{"Upgrade: h2c", "POST", [][2]string{{"Upgrade", "h2c"}}, true},
		{"an empty Upgrade", "GET", [][2]string{{"Upgrade", ""}}, true},
		{"Connection: Upgrade", "GET", [][2]string{{"Connection", "Upgrade"}}, true},
		{"upgrade among tokens, in capitals", "GET", [][2]string{{"Connection", "keep-alive, UPGRADE"}}, true},
		{"upgrade with spaces and tabs", "GET", [][2]string{{"Connection", " \tupgrade\t "}}, true},
		{"upgrade on a second Connection line", "GET", [][2]string{{"Connection", "keep-alive"}, {"Connection", "upgrade"}}, true},
		{"CONNECT", "CONNECT", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, "http://gateway.test/", nil)
			for _, h := range c.header {
				r.Header.Add(h[0], h[1])
			}
			if got := AsksToSwitch(r); got != c.want {
				t.Fatalf("AsksToSwitch = %v, want %v", got, c.want)
			}
		})
	}
}

// "upgrade", in any case, anywhere among a Connection header's tokens, asks
// to switch; the same tokens without it don't.
func TestAsksToSwitchFindsUpgradeAnywhere(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	others := []string{"keep-alive", "close", "te", "x-upgraded", "upgrades", "http2-settings"}
	for i := 0; i < 2000; i++ {
		var tokens []string
		for n := rng.Intn(4); n > 0; n-- {
			tokens = append(tokens, others[rng.Intn(len(others))])
		}
		without := httptest.NewRequest("GET", "http://gateway.test/", nil)
		without.Header.Set("Connection", strings.Join(tokens, ","))
		if AsksToSwitch(without) {
			t.Fatalf("Connection %q asks to switch", strings.Join(tokens, ","))
		}
		word := []byte("upgrade")
		for j := range word {
			if rng.Intn(2) == 0 {
				word[j] -= 'a' - 'A'
			}
		}
		at := rng.Intn(len(tokens) + 1)
		tokens = append(tokens[:at], append([]string{strings.Repeat(" ", rng.Intn(3)) + string(word)}, tokens[at:]...)...)
		with := httptest.NewRequest("GET", "http://gateway.test/", nil)
		with.Header.Set("Connection", strings.Join(tokens, ","))
		if !AsksToSwitch(with) {
			t.Fatalf("Connection %q doesn't ask to switch", strings.Join(tokens, ","))
		}
	}
}

func TestRefuseSwitchRefusesOnly101(t *testing.T) {
	for code := 100; code < 600; code++ {
		err := RefuseSwitch(&http.Response{StatusCode: code})
		if (code == http.StatusSwitchingProtocols) != (err != nil) {
			t.Fatalf("status %d: %v", code, err)
		}
	}
}

// Behind a proxy using RefuseSwitch, a request that asks to switch and an
// upstream that agrees still get no tunnel: the client gets a 502. Without
// RefuseSwitch, ReverseProxy would join the two connections.
func TestRefuseSwitchStopsATunnel(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("the upstream couldn't answer 101: %v", err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		io.Copy(conn, conn) // an echo, if anything got through
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.ModifyResponse = RefuseSwitch
	front := httptest.NewServer(proxy)
	defer front.Close()

	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: gateway.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want a 502 and no tunnel", resp.StatusCode)
	}
}
