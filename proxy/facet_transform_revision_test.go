package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chain305/chainsaw-core/storage"
)

// revTransformer rewrites p2 documents (as is) and names revision "2".
type revTransformer struct{}

func (revTransformer) ShouldTransform(p string, _ *http.Response) bool {
	return strings.HasPrefix(p, "p2/")
}
func (revTransformer) Transform(_ context.Context, _ string, b []byte) ([]byte, error) {
	return b, nil
}
func (revTransformer) Revision() string { return "2" }

// A document stored by an older transformer revision is fetched whole once
// and stamped; the next request is a plain hit. The composer transformer
// used to strip vulnerable versions from the stored p2 document, and that
// copy sat under upstream's ETag: a conditional revalidation answers 304
// and would serve the trimmed copy for ever.
//
// Verified red: without staleRevision in tryCacheHit the fresh entry is
// served trimmed; without it in addRevalidationHeaders upstream sees
// If-None-Match and the 304 serves it trimmed; without the stamp in
// storeUpstream the second request refetches (a storm, one per hit).
func TestOlderTransformRevisionIsRefetchedOnce(t *testing.T) {
	const doc = "p2/guzzlehttp/guzzle.json"
	var hits, conditional atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("ETag", `"e1"`)
		if r.Header.Get("If-None-Match") == `"e1"` {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "full")
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL + "/")
	ls := newFileStorage(t)
	ctx := context.Background()
	put := func(path, body, rev string, uploaded bool) {
		t.Helper()
		if _, err := ls.Put(ctx, path, strings.NewReader(body), storage.ContentMetadata{
			ContentType: "application/json", ETag: `"e1"`, CachedAt: time.Now().UTC(),
			TransformRevision: rev, Uploaded: uploaded,
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(doc, "trimmed", "", false)                        // stored before revisions existed
	put("p2/acme/current.json", "current", "2", false)    // already this revision
	put("p2/acme/internal.json", "internal", "", true)    // an upload: no upstream copy
	put("dists/acme/lib/1.0.0/x.zip", "bytes", "", false) // not a transformed path
	f := NewFacet(FacetConfig{RepoName: "r", Format: "composer", Storage: ls, Rewrite: revTransformer{},
		Remote:      RemoteDefinition{BaseURL: base, Client: srv.Client()},
		MetadataTTL: 600 * time.Second, Logger: discardLogger()})
	get := func(path string) string {
		t.Helper()
		resp, err := f.Get(ctx, &Request{LogicalPath: path, Method: http.MethodGet, Header: http.Header{}})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return readResp(t, resp)
	}

	if got := get(doc); got != "full" {
		t.Fatalf("first request served %q, want the refetched document", got)
	}
	if conditional.Load() != 0 {
		t.Fatal("the refetch was conditional: upstream's 304 confirms the old revision's output")
	}
	if c, err := ls.Get(ctx, doc); err != nil || c.Metadata.TransformRevision != "2" {
		t.Fatalf("refetched entry not stamped with the current revision: %+v %v", c, err)
	}
	if got := get(doc); got != "full" || hits.Load() != 1 {
		t.Fatalf("second request served %q after %d upstream hits, want a cache hit (1 hit)", got, hits.Load())
	}
	for path, want := range map[string]string{
		"p2/acme/current.json": "current", "p2/acme/internal.json": "internal", "dists/acme/lib/1.0.0/x.zip": "bytes",
	} {
		if got := get(path); got != want {
			t.Errorf("%s served %q, want the cached %q", path, got, want)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1: only the older revision's document is refetched", hits.Load())
	}
}
