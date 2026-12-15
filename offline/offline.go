// Package offline holds the process-wide offline-mode state (the
// CHAINSAW_OFFLINE / runtime.offline umbrella flag) for outbound clients.
// It imports nothing from the module, so any package can consult it;
// core/httpclient builds its OfflineGated clients on it.
package offline

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
)

// ErrOffline is the error a gated client returns while offline mode is on.
var ErrOffline = errors.New("offline mode (CHAINSAW_OFFLINE / runtime.offline): outbound enrichment and telemetry requests are disabled")

// state: 0 = not set by the server (read CHAINSAW_OFFLINE), 1 = off, 2 = on.
var state atomic.Int32

// Set records the server's resolved offline state (config.IsOffline, which
// also reads runtime.offline in YAML). Before it is called, and in
// processes that never call it, Enabled reads CHAINSAW_OFFLINE.
func Set(on bool) {
	if on {
		state.Store(2)
		return
	}
	state.Store(1)
}

// ResetForTest returns Enabled to reading the environment.
func ResetForTest() { state.Store(0) }

// Enabled reports whether gated clients refuse every request. Checked per
// request, so a client built at package init follows a later Set.
func Enabled() bool {
	switch state.Load() {
	case 1:
		return false
	case 2:
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CHAINSAW_OFFLINE"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Gate wraps rt so that it refuses every request with ErrOffline while
// Enabled() is true.
func Gate(rt http.RoundTripper) http.RoundTripper {
	return transport{next: rt}
}

type transport struct{ next http.RoundTripper }

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if Enabled() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrOffline
	}
	return t.next.RoundTrip(req)
}

func (t transport) Unwrap() http.RoundTripper { return t.next }
