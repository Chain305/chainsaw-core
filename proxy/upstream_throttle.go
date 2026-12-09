package proxy

// An upstream that throttles us, as the client sees it.
//
// Two shapes reach the facet: a real 429 from the registry, and the 503 the
// shared transport answers locally while it stands off Maven Central
// (httpclient/sonatype_standoff.go). Sonatype blocks the egress IP for 26-30
// minutes and lengthens the block on repeat, so the stand-off itself stays as
// long as Sonatype asked: probing sooner only buys a longer block.
//
// What changes is what the CLIENT is told. The facet used to pass the
// upstream's headers through, so a developer's mvn read Retry-After: 1556,
// slept the 300 s it caps a wait at, and retried four times per artifact
// with no message (qa/real-client-e2e-2026-12 F7). Now the facet
//
//  1. parks the upstream for its Retry-After, capped at upstreamParkMax:
//     until then no request for this repository reaches it, so a client's
//     retries cost the upstream nothing, whatever host it is;
//  2. serves the copy it holds, as it already does for a 5xx — the response
//     still goes through every policy gate in the server, so nothing the
//     policy now refuses is served;
//  3. otherwise answers 429 with Retry-After capped at ClientRetryAfterMax,
//     and X-Chainsaw-Upstream-Throttled naming the cause and the real wait,
//     which the server turns into a CHW-3002 body the developer can read.
//
// The client cap is short because clients retry per artifact: with 30 s,
// mvn spent 812 s failing nine plugin POMs (three retries each). Retrying
// sooner is free once the upstream is parked.

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

const (
	// UpstreamThrottledHeader marks a response refused because the upstream
	// throttled this server. Its value is "standoff" (Maven Central stand-off,
	// answered locally) or "429" (the upstream answered 429, or is parked
	// after one), followed by "; retry-in=<seconds>" when the wait is known.
	// It never carries the upstream host: a private mirror's name is not the
	// client's business.
	UpstreamThrottledHeader = "X-Chainsaw-Upstream-Throttled"

	// ClientRetryAfterMax caps the Retry-After a client is told while the
	// upstream throttles us. The real wait is in UpstreamThrottledHeader.
	ClientRetryAfterMax = 5 * time.Second

	// upstreamParkMax caps how long one throttle parks a repository's
	// upstream: a hostile or mistaken Retry-After: 86400 must not take a
	// repository offline for a day. The next request after the park asks
	// again and re-learns the wait. Maven Central keeps its own process-wide
	// stand-off (30 min cap) underneath this.
	upstreamParkMax = 5 * time.Minute

	// standoffHeader mirrors httpclient.SonatypeStandoffHeader (pinned by
	// TestStandoffHeaderMatchesHTTPClient); importing httpclient would pull
	// policy and config into the proxy package.
	standoffHeader = "X-Chainsaw-Upstream-Standoff"
)

// upstreamThrottle classifies resp: "standoff", "429", or "" when the upstream
// did not throttle us.
func upstreamThrottle(resp *http.Response) string {
	switch {
	case resp == nil:
		return ""
	case resp.Header.Get(standoffHeader) != "":
		return "standoff"
	case resp.StatusCode == http.StatusTooManyRequests:
		return "429"
	}
	return ""
}

// parkUpstream stops this facet asking its upstream for wait, capped. A
// throttle without a usable wait does not park: fetchWithRetry has already
// retried it, and there is nothing to honour.
// ponytail: per repository, not per host; two repositories on one throttled
// host each learn the throttle once.
func (f *facet) parkUpstream(kind string, wait time.Duration) {
	if wait <= 0 {
		return
	}
	f.throttledKind.Store(kind)
	until := time.Now().Add(min(wait, upstreamParkMax)).UnixNano()
	for {
		cur := f.throttledUntil.Load()
		if cur >= until || f.throttledUntil.CompareAndSwap(cur, until) {
			return
		}
	}
}

// parkLeft is how long the park has left (0 when none) and the kind of
// throttle that set it.
func (f *facet) parkLeft() (time.Duration, string) {
	left := max(time.Until(time.Unix(0, f.throttledUntil.Load())), 0)
	kind, _ := f.throttledKind.Load().(string)
	if kind == "" {
		kind = "429"
	}
	return left, kind
}

// throttled answers a throttled fetch: the cached copy when there is one,
// otherwise the client-facing refusal. wait <= 0 means unknown.
func (f *facet) throttled(ctx context.Context, logicalPath, kind string, wait time.Duration) *Response {
	if stale := f.tryStaleCache(ctx, logicalPath); stale != nil {
		recordUpstreamThrottled(f.format, "stale_served")
		if f.logger != nil {
			f.logger.Warn("upstream throttled this server, serving stale cache", "path", logicalPath, "throttle", kind)
		}
		return stale
	}
	recordUpstreamThrottled(f.format, "refused")
	h := make(http.Header)
	value := kind
	if wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second) // round up: never "0"
		h.Set("Retry-After", strconv.Itoa(min(secs, int(ClientRetryAfterMax/time.Second))))
		value += "; retry-in=" + strconv.Itoa(secs)
	}
	h.Set(UpstreamThrottledHeader, value)
	return &Response{StatusCode: http.StatusTooManyRequests, Headers: h}
}

// upstreamThrottledRecorder feeds chainsaw_proxy_upstream_throttled_total
// (ecosystem, result = stale_served | refused). nil is a no-op.
var upstreamThrottledRecorder func(ecosystem, result string)

// SetUpstreamThrottledRecorder installs (or clears) the recorder. Called once
// at startup from cmd/chainsaw-proxy/init_server.go.
func SetUpstreamThrottledRecorder(rec func(ecosystem, result string)) {
	upstreamThrottledRecorder = rec
}

func recordUpstreamThrottled(ecosystem, result string) {
	if rec := upstreamThrottledRecorder; rec != nil {
		rec(normalizeEcosystemLabel(ecosystem), result)
	}
}
