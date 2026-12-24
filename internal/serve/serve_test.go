package serve

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// start runs h under Run on a local port and returns its URL, a stop
// function, and a channel with Run's result.
func start(t *testing.T, h http.Handler, grace time.Duration) (string, context.CancelFunc, chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	srv := &http.Server{Handler: h}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, srv, func() error { return srv.Serve(ln) }, grace) }()
	t.Cleanup(stop)
	return "http://" + ln.Addr().String(), stop, done
}

// A request in flight when the server is told to stop finishes, its caller
// gets the whole response, and Run returns only after its handler has: the
// handler's records are written before the process moves on.
func TestARequestInFlightFinishesBeforeRunReturns(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	url, stop, done := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		_, _ = io.WriteString(w, "complete")
		finished.Store(true)
	}), 5*time.Second)
	got := make(chan string, 1)
	go func() {
		resp, err := http.Get(url)
		if err != nil {
			got <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got <- string(b)
	}()
	<-arrived
	stop()
	select {
	case <-done:
		t.Fatal("Run returned while a request was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !finished.Load() {
		t.Fatal("Run returned before the handler finished")
	}
	if b := <-got; b != "complete" {
		t.Fatalf("the caller got %q", b)
	}
	// And no new connection is accepted.
	if _, err := http.Get(url); err == nil {
		t.Fatal("a request after shutdown was served")
	}
}

// A request still running after the grace period has its context canceled,
// so a call waiting on it (a held call, a stream) returns, and Run waits for
// it to.
func TestASlowRequestIsCanceledAfterTheGrace(t *testing.T) {
	arrived := make(chan struct{})
	var canceled, returned atomic.Bool
	url, stop, done := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-r.Context().Done()
		canceled.Store(true)
		time.Sleep(50 * time.Millisecond) // writing its records
		returned.Store(true)
	}), 200*time.Millisecond)
	go func() {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
		}
	}()
	<-arrived
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !canceled.Load() || !returned.Load() {
		t.Fatalf("canceled=%v returned=%v when Run returned", canceled.Load(), returned.Load())
	}
}

// A handler that ignores its context doesn't hold the process forever.
func TestAHandlerIgnoringItsContextIsReported(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	url, stop, done := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
	}), 100*time.Millisecond)
	go func() {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
		}
	}()
	<-arrived
	stop()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run reported a clean stop with a handler still running")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run waited forever")
	}
}

func TestAServerThatFailsReturnsItsError(t *testing.T) {
	boom := errors.New("listen failed")
	err := Run(context.Background(), &http.Server{}, func() error { return boom }, time.Second)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

// failing is a listener whose Accept fails once told to, as a listener that
// breaks mid-request does.
type failing struct {
	net.Listener
	fail chan struct{}
}

func (l *failing) Accept() (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	got := make(chan result, 1)
	go func() { c, err := l.Listener.Accept(); got <- result{c, err} }()
	select {
	case r := <-got:
		return r.c, r.err
	case <-l.fail:
		return nil, errors.New("the listener failed")
	}
}

// If the server itself fails, requests in flight still finish before Run
// returns, and Run returns the failure.
func TestAServerThatFailsStillLetsRequestsFinish(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fl := &failing{Listener: ln, fail: make(chan struct{})}
	arrived, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		_, _ = io.WriteString(w, "complete")
		finished.Store(true)
	})}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), srv, func() error { return srv.Serve(fl) }, 5*time.Second) }()
	got := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err != nil {
			got <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got <- string(b)
	}()
	<-arrived
	close(fl.fail)
	select {
	case <-done:
		t.Fatal("Run returned while a request was still running")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "the listener failed") {
		t.Fatalf("Run returned %v", err)
	}
	if !finished.Load() || <-got != "complete" {
		t.Fatal("the request in flight was cut")
	}
}

// When one of several servers fails, the others stop too, each letting its
// request in flight finish, and RunAll returns the failure.
func TestRunAllStopsTogetherAndLetsRequestsFinish(t *testing.T) {
	okLn, _ := net.Listen("tcp", "127.0.0.1:0")
	badLn, _ := net.Listen("tcp", "127.0.0.1:0")
	bad := &failing{Listener: badLn, fail: make(chan struct{})}
	arrived, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	okSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		finished.Store(true)
	})}
	badSrv := &http.Server{Handler: http.NotFoundHandler()}
	done := make(chan error, 1)
	go func() {
		done <- RunAll(context.Background(), []Server{
			{HTTP: okSrv, Listen: func() error { return okSrv.Serve(okLn) }},
			{HTTP: badSrv, Listen: func() error { return badSrv.Serve(bad) }},
		}, 5*time.Second)
	}()
	go func() {
		if resp, err := http.Get("http://" + okLn.Addr().String()); err == nil {
			resp.Body.Close()
		}
	}()
	<-arrived
	close(bad.fail)
	select {
	case <-done:
		t.Fatal("RunAll returned while a request was still running")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("RunAll didn't report the failed server")
	}
	if !finished.Load() {
		t.Fatal("the other server's request was cut")
	}
	if _, err := http.Get("http://" + okLn.Addr().String()); err == nil {
		t.Fatal("the other server still serves")
	}
}

// After the first signal, a second one stops the process at once. Checked in
// a child process: it starts a graceful stop that would take a minute, and
// must be gone well before that.
func TestASecondSignalStopsAtOnce(t *testing.T) {
	if os.Getenv("SERVE_SIGNAL_CHILD") == "1" {
		ctx, stop := SignalContext(context.Background())
		defer stop()
		fmt.Println("ready")
		<-ctx.Done()
		fmt.Println("stopping")
		time.Sleep(time.Minute) // a slow graceful stop
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestASecondSignalStopsAtOnce$")
	cmd.Env = append(os.Environ(), "SERVE_SIGNAL_CHILD=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(out)
	wait := func(want string) {
		t.Helper()
		for lines.Scan() {
			if lines.Text() == want {
				return
			}
		}
		t.Fatalf("the child never said %q", want)
	}
	wait("ready")
	_ = cmd.Process.Signal(syscall.SIGTERM)
	wait("stopping")
	start := time.Now()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the second signal took %s to stop the process", d)
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() {
		t.Fatalf("the child wasn't stopped by the signal: %v", cmd.ProcessState)
	}
}

// Docker must wait longer than the slowest graceful stop before it kills the
// gateway or a sidecar, or the records Run waits for are lost anyway.
func TestComposeWaitsForTheGracefulStop(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "compose.identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]struct {
			Entrypoint      []string `yaml:"entrypoint"`
			Image           string   `yaml:"image"`
			StopGracePeriod string   `yaml:"stop_grace_period"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, s := range f.Services {
		if name != "gateway" && !strings.HasPrefix(name, "sidecar-") {
			continue
		}
		n++
		d, err := time.ParseDuration(s.StopGracePeriod)
		if err != nil || d < StopTime+3*time.Second {
			t.Errorf("%s: stop_grace_period %q, want more than %s", name, s.StopGracePeriod, StopTime)
		}
	}
	if n < 2 {
		t.Fatalf("found %d gateway and sidecar services", n)
	}
}
