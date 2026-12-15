package httpclient

// offline.go: the outbound half of the CHAINSAW_OFFLINE / runtime.offline
// umbrella flag (state in core/offline). Every client built by New (and
// upstreamhttp.New) states at its construction site whether offline mode
// stops it:
//
//   - OfflineGated(): enrichment and telemetry (registry metadata,
//     deps.dev, download counts, public intelligence feeds, analytics).
//     While Offline() is true every request fails with ErrOffline before
//     it reaches the network.
//   - OfflineExempt(reason): the proxy's own upstream fetches and
//     operator-configured destinations (webhooks, SIEM, SSO, CI issuers).
//     An air-gapped install points those at internal mirrors and services,
//     so offline mode leaves them alone.
//
// The source guard TestSecurityGuard_WPCIO_OutboundClientsConsultOfflineGate
// fails a construction site that says neither.

import (
	"net/http"

	"github.com/chain305/chainsaw-core/offline"
)

// ErrOffline is the error a gated client returns while offline mode is on.
var ErrOffline = offline.ErrOffline

// SetOffline records the server's resolved offline state; see offline.Set.
func SetOffline(on bool) { offline.Set(on) }

// Offline reports whether gated clients refuse every request; see
// offline.Enabled.
func Offline() bool { return offline.Enabled() }

// OfflineGated makes the client refuse every request with ErrOffline while
// Offline() is true.
func OfflineGated() DefaultOption {
	return func(c *defaultClientConfig) { c.offlineGated = true }
}

// OfflineExempt records why offline mode does not stop this client: it
// reaches only operator-configured hosts (the proxy's upstreams, which an
// air-gapped install points at internal mirrors, or a destination an admin
// configured). reason is the audit trail the source guard requires; it
// changes nothing at run time.
func OfflineExempt(reason string) DefaultOption {
	return func(*defaultClientConfig) {}
}

// OfflineGate wraps rt so that it refuses every request while Offline() is
// true, for clients not built by New (a third-party SDK's transport).
func OfflineGate(rt http.RoundTripper) http.RoundTripper { return offline.Gate(rt) }
