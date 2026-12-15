package intelligence

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/chain305/chainsaw-core/httpclient"
	"github.com/chain305/chainsaw-core/offline"
)

// TestSecurityGuard_WPCIO_OfflineScanMakesNoEgress (WP-CIO): with offline
// mode on, a scan through the full core provider set (registry metadata,
// deps.dev, download counts, dependency resolution, ...) makes no outbound
// request. The egress recorder sees every request any httpclient-built
// client attempts; the positive control proves it sees this provider's.
func TestSecurityGuard_WPCIO_OfflineScanMakesNoEgress(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	httpclient.SetEgressRecorder(func(host, _ string, _ httpclient.EgressOutcome) {
		mu.Lock()
		hosts = append(hosts, host)
		mu.Unlock()
	})
	t.Cleanup(func() { httpclient.SetEgressRecorder(nil); offline.ResetForTest() })
	seen := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), hosts...)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)

	p := newRegistryMetadataProvider()
	p.endpoints.npm, p.endpoints.depsdev = srv.URL, srv.URL
	req := Request{Key: Key{Ecosystem: "npm", Package: "left-pad", Version: "1.3.0"}}

	// Positive control: online, the production client attempts the fake
	// registry and the recorder sees it (the SSRF guard then refuses the
	// loopback dial, so the server itself may count nothing).
	httpclient.SetOffline(false)
	_, _ = p.Run(context.Background(), req, nil)
	if len(seen()) == 0 {
		t.Fatal("positive control: the registry-metadata client made no recorded attempt online; the recorder is not wired to it")
	}

	mu.Lock()
	hosts = nil
	mu.Unlock()
	hits.Store(0)
	httpclient.SetOffline(true)
	_, _ = p.Run(context.Background(), req, nil)
	svc := Bootstrap(BootstrapConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, k := range []Key{
		{Ecosystem: "npm", Package: "left-pad", Version: "1.3.0"},
		{Ecosystem: "pypi", Package: "requests", Version: "2.31.0"},
		{Ecosystem: "maven", Package: "org.apache.commons:commons-lang3", Version: "3.14.0"},
		{Ecosystem: "cargo", Package: "serde", Version: "1.0.200"},
		{Ecosystem: "go", Package: "github.com/google/uuid", Version: "v1.6.0"},
	} {
		_, _ = svc.Scan(context.Background(), Request{Key: k})
	}
	if got := seen(); len(got) != 0 || hits.Load() != 0 {
		t.Fatalf("offline scan made outbound requests to %v (%d fake-network hits)", got, hits.Load())
	}
}
