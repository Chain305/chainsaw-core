package upstreamhttp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/chain305/chainsaw-core/httpclient"
)

// Client is an HTTP client that applies per-host rate limiting and
// 429/5xx retry with Retry-After parsing on every request. It wraps a
// standard *http.Client so callers that already have a transport with
// TLS hardening / SSRF guards (e.g. internal/httpclient) can bring
// their own — we only replace the outer Do().
//
// The zero value is not usable. Always construct with New / NewWithBase.
type Client struct {
	cfg     Config
	limiter HostLimiter
	base    *http.Client
	now     func() time.Time
	// offlineGated: Do refuses with httpclient.ErrOffline while
	// httpclient.Offline() (OfflineGated).
	offlineGated bool
}

// Option configures a Client at construction time. Options are
// additive and order-independent.
type Option func(*Client)

// WithLimiter installs a custom HostLimiter. The default is an
// InProcessHostLimiter built from the Config. Passing a Redis-backed
// or mock limiter is useful in tests and in multi-replica deployments
// that want a shared quota.
func WithLimiter(l HostLimiter) Option {
	return func(c *Client) { c.limiter = l }
}

// WithBaseClient installs a custom *http.Client to do the actual
// network I/O. Useful when the caller wants to preserve an existing
// TLS config, redirect policy, or SSRF dialer. The default is a
// client with a 30s timeout and the default transport.
func WithBaseClient(base *http.Client) Option {
	return func(c *Client) { c.base = base }
}

// OfflineGated makes Do refuse every request with httpclient.ErrOffline,
// before the limiter, while offline mode is on: for enrichment and
// telemetry clients (see core/httpclient/offline.go).
func OfflineGated() Option {
	return func(c *Client) { c.offlineGated = true }
}

// OfflineExempt records why offline mode does not stop this client (it
// reaches only operator-configured hosts, such as the proxy's upstreams).
// The source guard requires one of the two; it changes nothing at run time.
func OfflineExempt(reason string) Option {
	return func(*Client) {}
}

// WithNowFunc overrides the time source used for Retry-After HTTP-date
// parsing. Tests pin this so they can emit Retry-After headers with
// fixed dates and assert on the computed wait.
func WithNowFunc(now func() time.Time) Option {
	return func(c *Client) { c.now = now }
}

// WithMaxRetries overrides cfg.MaxRetries on a constructed Client. Pass
// 0 to disable retries entirely — useful for callers that fetch
// informational, non-security-critical data on a tight deadline (e.g.
// weekly download counts) where the 1s/2s/4s retry budget would
// guarantee deadline exhaustion against a slow upstream. Negative
// values are clamped to 0.
func WithMaxRetries(n int) Option {
	return func(c *Client) {
		if n < 0 {
			n = 0
		}
		c.cfg.MaxRetries = n
	}
}

// New returns a Client configured from cfg. Pass options to plug in
// a Redis limiter (WithLimiter), a custom base client
// (WithBaseClient), or a pinned clock for tests (WithNowFunc).
func New(cfg Config, opts ...Option) *Client {
	if cfg.HostLimits == nil {
		cfg.HostLimits = map[string]float64{}
	}
	if cfg.DefaultLimit <= 0 {
		cfg.DefaultLimit = DefaultRateLimit
	}
	if cfg.Burst <= 0 {
		cfg.Burst = DefaultBurst
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = DefaultMaxBackoff
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = DefaultRetryBaseDelay
	}
	c := &Client{
		cfg:     cfg,
		limiter: NewInProcessHostLimiter(cfg),
		base:    httpclient.New(httpclient.WithTimeout(30*time.Second), httpclient.WithSSRFGuard()),
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.limiter == nil {
		c.limiter = NewInProcessHostLimiter(cfg)
	}
	if c.base == nil {
		c.base = httpclient.New(httpclient.WithTimeout(30*time.Second), httpclient.WithSSRFGuard())
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c
}

// Prepay waits on ctx for n of host's tokens and returns a context that
// carries them (see InProcessHostLimiter.Prepay). A limiter that cannot
// prepay leaves ctx unchanged and the requests queue as before.
func (c *Client) Prepay(ctx context.Context, host string, n int, maxWait time.Duration) (context.Context, error) {
	if err := sonatypeEdge.standingOff(strings.ToLower(host)); err != nil {
		return ctx, err
	}
	if p, ok := c.limiter.(interface {
		Prepay(context.Context, string, int, time.Duration) (context.Context, error)
	}); ok {
		return p.Prepay(ctx, host, n, maxWait)
	}
	return ctx, nil
}

// HTTPClient returns a *http.Client whose Transport applies this
// Client's limiter+retry middleware. Callers that can't accept a
// *upstreamhttp.Client directly (e.g. provenance.Checker which stores
// *http.Client internally for every sub-checker) use this to get a
// drop-in replacement that still goes through the rate limiter. The
// returned *http.Client's Timeout is the base client's Timeout — the
// Transport is a RoundTripper that funnels every request through
// Do() to pick up the limit + retry.
func (c *Client) HTTPClient() *http.Client {
	return &http.Client{
		Timeout:       c.base.Timeout,
		CheckRedirect: c.base.CheckRedirect,
		Jar:           c.base.Jar,
		Transport:     &clientTransport{c: c},
	}
}

// Do performs req with per-host rate limiting and 429/5xx retry. The
// contract mirrors http.Client.Do: on success the caller owns the
// response body and must Close it; on error the response is nil.
// Context cancellation is honoured in both the rate-limiter Wait and
// the retry backoff sleep.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("upstreamhttp: nil request")
	}
	if c.offlineGated && httpclient.Offline() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, httpclient.ErrOffline
	}
	ctx := req.Context()
	host := normaliseHost(req)

	var lastResp *http.Response
	var lastErr error
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		// Checked here, not in the limiter, so it holds for every limiter
		// a Client can carry (WithLimiter), and before a prepaid credit is
		// spent on a request the edge would refuse.
		if err := sonatypeEdge.standingOff(host); err != nil {
			return nil, err
		}
		if err := c.limiter.Wait(ctx, host); err != nil {
			// Context cancelled while waiting on the bucket; surface
			// the context error so the caller can distinguish shutdown
			// from upstream failure.
			return nil, err
		}
		// Clone the request per attempt so a retry doesn't reuse a
		// drained body or stale headers added by the previous
		// RoundTripper.
		attemptReq := req.Clone(ctx)
		resp, err := c.base.Do(attemptReq)
		if err != nil {
			lastErr = err
			lastResp = nil
			// Transport errors are typically terminal (dial failure,
			// TLS error, context cancelled). We don't retry them
			// here — the rate limiter isn't going to help a DNS
			// failure, and 5xx retries are the responsibility of the
			// response-path below.
			return nil, err
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			c.pauseBackground(host, resp)
		}
		// A 429 from Maven Central starts a stand-off and is never retried:
		// asking again inside a block is what lengthens it.
		if sonatypeEdge.observe(host, resp) || !shouldRetry(resp.StatusCode) || attempt == c.cfg.MaxRetries {
			return resp, nil
		}
		// Retryable status and budget remaining: drain + close the
		// body so the connection can be reused, then back off.
		delay := computeBackoff(c.cfg, resp, attempt, c.now())
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		lastResp = nil
		lastErr = nil
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, err
		}
	}
	// Loop exits only when attempt > MaxRetries, which the inner
	// branch already returns from. This is unreachable but keeps the
	// compiler happy.
	if lastResp != nil {
		return lastResp, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("upstreamhttp: retry loop exhausted without response")
}

// pauseBackground stops background requests to host for the 429's
// Retry-After (30s when absent, at most 5m), on limiters that support it.
// Foreground requests keep their own retry handling.
func (c *Client) pauseBackground(host string, resp *http.Response) {
	p, ok := c.limiter.(interface{ PauseBackground(string, time.Time) })
	if !ok {
		return
	}
	now := c.now()
	d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), now)
	if !ok || d <= 0 {
		d = defaultBackgroundPause
	}
	if d > maxBackgroundPause {
		d = maxBackgroundPause
	}
	p.PauseBackground(host, now.Add(d))
}

// normaliseHost extracts the lowercased hostname from a request URL.
// An empty URL (shouldn't happen on a well-formed request) yields
// "" — the limiter treats that as a distinct bucket, so a malformed
// caller still gets some limiting rather than unbounded traffic.
func normaliseHost(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return strings.ToLower(req.URL.Hostname())
}

// clientTransport is the RoundTripper adapter exposed by
// Client.HTTPClient — it routes every request through Client.Do so
// legacy code that holds an *http.Client reference still picks up
// the limiter + retry behaviour transparently.
type clientTransport struct {
	c *Client
}

// RoundTrip satisfies http.RoundTripper. http.Client's Do will call
// this exactly once per outbound request; our retry loop inside
// Client.Do produces one aggregate "response" that we return here.
func (t *clientTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.c.Do(req)
}
