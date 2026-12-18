// Package nettest fails a test on any network attempt made through the
// standard library's default transport or resolver. CI repeats the
// offline tests inside a network namespace with no interfaces, which also
// catches dials that bypass both (ADR-0020).
package nettest

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
)

// Recorder collects attempted connections.
type Recorder struct {
	mu       sync.Mutex
	attempts []string
}

// Attempts returns what was attempted so far.
func (r *Recorder) Attempts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.attempts...)
}

// Deny replaces the default transport and resolver for the rest of the test
// and fails the test at cleanup if anything tried to connect.
func Deny(t testing.TB) *Recorder {
	t.Helper()
	r := &Recorder{}
	deny := func(_ context.Context, network, addr string) (net.Conn, error) {
		r.mu.Lock()
		r.attempts = append(r.attempts, network+" "+addr)
		r.mu.Unlock()
		return nil, fmt.Errorf("network denied in test: %s %s", network, addr)
	}
	oldTransport, oldResolver := http.DefaultTransport, net.DefaultResolver
	http.DefaultTransport = &http.Transport{DialContext: deny}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: deny}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(k, "")
	}
	t.Cleanup(func() {
		http.DefaultTransport, net.DefaultResolver = oldTransport, oldResolver
		if a := r.Attempts(); len(a) > 0 {
			t.Errorf("network attempts: %v", a)
		}
	})
	return r
}
