package serve

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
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
