// Package serve runs an HTTP server until its context ends, then stops it
// without cutting requests off: so that a request's audit records are
// written before the process closes its log and exits.
package serve

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// Run serves srv with listen (srv.ListenAndServe, or ListenAndServeTLS with
// its arguments) until ctx ends or the server fails. On ctx's end it stops:
//   - it stops accepting connections and lets requests in flight finish, for
//     up to grace (http.Server.Shutdown);
//   - then it cancels the requests still running, through their contexts, so
//     a call waiting (a held call, a stream) returns, and closes the server;
//   - and it returns only once every handler has returned, or after another
//     grace if one ignores its context.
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
	select {
	case err := <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	shutdown, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	err := srv.Shutdown(shutdown) // waits for idle connections, up to grace
	cancelRequests()
	if err != nil {
		_ = srv.Close()
	}
	if serr := <-served; serr != nil && !errors.Is(serr, http.ErrServerClosed) {
		return serr
	}
	done := make(chan struct{})
	go func() { inFlight.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(grace):
		return errors.New("serve: requests still running after shutdown")
	}
}
