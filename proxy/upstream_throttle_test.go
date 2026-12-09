package proxy

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chain305/chainsaw-core/httpclient"
)

func captureThrottles(t *testing.T) func() []string {
	t.Helper()
	prev := upstreamThrottledRecorder
	t.Cleanup(func() { upstreamThrottledRecorder = prev })
	var mu sync.Mutex
	var seen []string
	SetUpstreamThrottledRecorder(func(ecosystem, result string) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, ecosystem+"/"+result)
	})
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// F7 (qa/real-client-e2e-2026-12): one 429 with a long Retry-After made the
// client sleep the whole wait. The client now gets a 429 whose Retry-After is
// capped, the real wait in X-Chainsaw-Upstream-Throttled, and its retries
// never reach the upstream while it is parked.
func TestThrottledFetchCapsClientRetryAfterAndParksUpstream(t *testing.T) {
	metrics := captureThrottles(t)
	var hits atomic.Int32
	f, _ := newRevalidationFacet(t, &freshStorage{}, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "1556")
		w.WriteHeader(http.StatusTooManyRequests)
	})

	for i, path := range []string{"left-pad", "left-pad", "is-odd"} {
		resp, err := f.Get(context.Background(), &Request{LogicalPath: path, Method: http.MethodGet})
		if err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("Get %d: status = %d, want 429", i, resp.StatusCode)
		}
		if got := resp.Headers.Get("Retry-After"); got != "5" {
			t.Errorf("Get %d: client Retry-After = %q, want the 5s cap, not the upstream's 1556", i, got)
		}
		got := resp.Headers.Get(UpstreamThrottledHeader)
		if i == 0 && got != "429; retry-in=1556" {
			t.Errorf("Get 0: %s = %q, want %q", UpstreamThrottledHeader, got, "429; retry-in=1556")
		}
		if i > 0 && !strings.HasPrefix(got, "429; retry-in=") {
			t.Errorf("Get %d (parked): %s = %q", i, UpstreamThrottledHeader, got)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("upstream asked %d times, want 1: retries during the park must not reach it", n)
	}
	if left, _ := f.parkLeft(); left <= 0 || left > upstreamParkMax {
		t.Errorf("park left %v, want (0, %v]: a Retry-After of 1556s is capped", left, upstreamParkMax)
	}
	if got := metrics(); len(got) != 3 || got[0] != "npm/refused" {
		t.Errorf("throttle metric = %v, want 3x npm/refused", got)
	}

	// A new remote is not the one that throttled us.
	f.UpdateRemote(f.currentRemote())
	if left, _ := f.parkLeft(); left != 0 {
		t.Errorf("park survived UpdateRemote: %v left", left)
	}
}

// A short wait is passed through rounded up, never "0"; no wait, no
// Retry-After and no park.
func TestThrottledShortAndUnknownWait(t *testing.T) {
	f := &facet{format: "npm", logger: discardLogger()}
	got := f.throttled(context.Background(), "x", "429", 2500*time.Millisecond)
	if ra, v := got.Headers.Get("Retry-After"), got.Headers.Get(UpstreamThrottledHeader); ra != "3" || v != "429; retry-in=3" {
		t.Errorf("2.5s wait: Retry-After %q, header %q; want 3 and \"429; retry-in=3\"", ra, v)
	}
	got = f.throttled(context.Background(), "x", "429", 0)
	if ra, v := got.Headers.Get("Retry-After"), got.Headers.Get(UpstreamThrottledHeader); ra != "" || v != "429" {
		t.Errorf("no upstream wait: Retry-After %q, header %q; want none and \"429\"", ra, v)
	}
	f.parkUpstream("429", 0)
	if left, _ := f.parkLeft(); left != 0 {
		t.Errorf("a throttle without a wait parked the upstream for %v", left)
	}
}

// Throttled with a cached copy: serve it, as for a 5xx. The served copy still
// goes through every policy gate in the server.
func TestThrottledFetchServesStaleCache(t *testing.T) {
	metrics := captureThrottles(t)
	store := &freshStorage{meta: expiredNpmEntry(), present: true}
	f, _ := newRevalidationFacet(t, store, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1556")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	resp, err := f.Get(context.Background(), &Request{LogicalPath: "undici", Method: http.MethodGet})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != http.StatusOK || resp.Headers.Get("Warning") != staleWarning {
		t.Fatalf("status %d Warning %q; want the stale copy served (200, %q)", resp.StatusCode, resp.Headers.Get("Warning"), staleWarning)
	}
	if got := metrics(); len(got) != 1 || got[0] != "npm/stale_served" {
		t.Errorf("throttle metric = %v, want [npm/stale_served]", got)
	}
}

// The Maven Central stand-off: a second repository on the same client meets
// the transport's local 503, which becomes the same bounded 429 marked
// "standoff"; the edge is asked once, and the breaker stays closed.
func TestStandoffBecomesBoundedThrottleWithoutTrippingBreaker(t *testing.T) {
	httpclient.ResetSonatypeStandoff()
	t.Cleanup(httpclient.ResetSonatypeStandoff)
	var hits atomic.Int32
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"1556"}},
			Body: http.NoBody, Request: req}, nil
	})
	client := httpclient.New(httpclient.WithTransport(func(*http.Transport) http.RoundTripper { return rt }))
	base, _ := url.Parse("https://repo.maven.apache.org/maven2/")
	newFacet := func() (*facet, *CircuitBreaker) {
		cb := NewCircuitBreaker(CircuitBreakerConfig{FailureThreshold: 1, ResetTimeout: time.Hour, HalfOpenRequests: 1})
		return &facet{format: "maven", storage: &freshStorage{}, circuitBreaker: cb,
			remote: RemoteDefinition{BaseURL: base, Client: client}, logger: discardLogger()}, cb
	}
	first, _ := newFacet()
	second, cb := newFacet()

	for i, tc := range []struct {
		f    *facet
		path string
		want string
	}{
		{first, "org/a/b/1/b-1.pom", "429; retry-in=1556"},
		{second, "org/c/d/2/d-2.pom", "standoff; retry-in="},
		{second, "org/e/f/3/f-3.jar", "standoff; retry-in="}, // parked, kind kept
	} {
		resp, err := tc.f.Get(context.Background(), &Request{LogicalPath: tc.path, Method: http.MethodGet})
		if err != nil {
			t.Fatalf("fetch %d: %v (breaker %s)", i, err, cb.State())
		}
		got := resp.Headers.Get(UpstreamThrottledHeader)
		if resp.StatusCode != http.StatusTooManyRequests || !strings.HasPrefix(got, tc.want) {
			t.Fatalf("fetch %d: status %d %s %q; want 429 and %q", i, resp.StatusCode, UpstreamThrottledHeader, got, tc.want)
		}
		if ra := resp.Headers.Get("Retry-After"); ra != "5" {
			t.Errorf("fetch %d: Retry-After %q, want 5", i, ra)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("the edge was asked %d times, want 1", n)
	}
	if s := cb.State(); s != CircuitClosed {
		t.Errorf("breaker %s after the stand-off; a throttle must not open it", s)
	}
}

func TestStandoffHeaderMatchesHTTPClient(t *testing.T) {
	if standoffHeader != httpclient.SonatypeStandoffHeader {
		t.Fatalf("standoffHeader %q != httpclient.SonatypeStandoffHeader %q", standoffHeader, httpclient.SonatypeStandoffHeader)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
