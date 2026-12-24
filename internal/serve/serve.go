// Package serve runs HTTP servers until their context ends, then stops them
// without cutting requests off: so that a request's audit records are
// written before the process closes its log and exits.
package serve

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// Grace is how long requests in flight get to finish when a server stops
// (Run). Stopping can take up to StopTime: Grace for requests to finish,
// then Grace more for the ones canceled to return. Whatever supervises the
// process must allow at least that before killing it; in the lab, the
// compose files' stop_grace_period, which a test checks.
const Grace = 10 * time.Second

// StopTime is the longest Run takes to stop after its context ends.
const StopTime = 2 * Grace

// SignalContext returns a context that ends on the first SIGINT or SIGTERM.
// After that first signal the handler is removed, so a second one stops the
// process at once, as it would without this, instead of waiting for the
// graceful stop.
func SignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-c:
		case <-ctx.Done():
		}
		// The handler goes before the context ends: by the time anyone sees
		// the stop begin, a second signal has its default effect again.
		signal.Stop(c)
		cancel()
	}()
	return ctx, cancel
}

// Run serves srv with listen (srv.ListenAndServe, or ListenAndServeTLS with
// its arguments) until ctx ends or the server fails. Either way it stops:
//   - it stops accepting connections and lets requests in flight finish, for
//     up to grace (http.Server.Shutdown);
//   - then it cancels the requests still running, through their contexts, so
//     a call waiting (a held call, a stream) returns, and closes the server;
//   - and it returns only once every handler has returned, or after another
//     grace if one ignores its context.
//
// It returns the server's error if it failed, else nil (or an error if a
// handler outlived the stop).
//
// Run sets srv.Handler and srv.BaseContext; set the rest before calling it.
func Run(ctx context.Context, srv *http.Server, listen func() error, grace time.Duration) error {
	base, cancelRequests := context.WithCancel(context.Background())
	defer cancelRequests()
	var inFlight sync.WaitGroup
	h := srv.Handler
	if h == nil {
		h = http.DefaultServeMux
	}
	srv.BaseContext = func(net.Listener) context.Context { return base }
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		defer inFlight.Done()
		h.ServeHTTP(w, r)
	})

	served := make(chan error, 1)
	go func() { served <- listen() }()
	var failed error
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			failed = err
		}
		served <- err // read again below
	case <-ctx.Done():
	}

	shutdown, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	err := srv.Shutdown(shutdown) // waits for requests in flight, up to grace
	cancelRequests()
	if err != nil {
		_ = srv.Close()
	}
	if serr := <-served; failed == nil && serr != nil && !errors.Is(serr, http.ErrServerClosed) {
		failed = serr
	}
	done := make(chan struct{})
	go func() { inFlight.Wait(); close(done) }()
	select {
	case <-done:
		return failed
	case <-time.After(grace):
		return errors.Join(failed, errors.New("serve: requests still running after shutdown"))
	}
}

// Server is one server for RunAll, with the function that starts it.
type Server struct {
	HTTP   *http.Server
	Listen func() error
}

// RunAll runs servers together under Run: when ctx ends, or any one of them
// fails, all of them stop, each letting its requests in flight finish, and
// RunAll returns once they all have, with the first error.
func RunAll(ctx context.Context, servers []Server, grace time.Duration) error {
	ctx, stopAll := context.WithCancel(ctx)
	defer stopAll()
	errs := make(chan error, len(servers))
	for _, s := range servers {
		go func() {
			err := Run(ctx, s.HTTP, s.Listen, grace)
			stopAll()
			errs <- err
		}()
	}
	var first error
	for range servers {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}
