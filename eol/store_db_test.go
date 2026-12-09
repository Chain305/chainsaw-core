package eol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chain305/chainsaw-core/pgstore"
)

func eolTestStore(t *testing.T) *PGStore {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("CHAINSAW_DATABASE_URL"))
	if dsn == "" {
		if os.Getenv("CHAINSAW_TEST_REQUIRE_DB") != "" {
			t.Fatal("CHAINSAW_TEST_REQUIRE_DB is set but CHAINSAW_DATABASE_URL is empty")
		}
		t.Skip("CHAINSAW_DATABASE_URL not set; skipping integration test")
	}
	store, err := pgstore.Open(dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &PGStore{DB: store.DB()}
}

// TestPGStoreRoundTrip (Postgres): what Save stores, Load returns, and an
// index built from it answers exactly as one built from the file.
func TestPGStoreRoundTrip(t *testing.T) {
	s := eolTestStore(t)
	ds, err := LoadFile("testdata/products-full.json")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.Save(ctx, ds); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, ds); err != nil { // a second refresh replaces, not duplicates
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil || got == nil || len(got.Products) != len(ds.Products) {
		t.Fatalf("Load: %d products err=%v, want %d", len(got.Products), err, len(ds.Products))
	}
	fromDB, fromFile := NewIndex(got), NewIndex(ds)
	for _, c := range [][3]string{
		{"pypi", "django", "4.2.11"}, {"docker", "debian", "bookworm"}, {"npm", "@angular/core", "17.0.0"},
		{"nuget", "Microsoft.NETCore.App", "8.0.1"}, {"apt", "php", "7.4.33-1"},
	} {
		a, okA := fromDB.Lookup(c[0], c[1], c[2], fixtureNow)
		b, okB := fromFile.Lookup(c[0], c[1], c[2], fixtureNow)
		if okA != okB || a != b {
			t.Errorf("%v: postgres copy %+v/%v, file %+v/%v", c, a, okA, b, okB)
		}
	}
}

// TestRefresherSourcesAndFailure (Postgres): boot takes the bundle; a
// replica with no bundle and no network boots from the stored copy; a
// failing feed keeps the last good data and reports no success.
func TestRefresherSourcesAndFailure(t *testing.T) {
	s := eolTestStore(t)
	ctx := context.Background()
	successes := 0
	r := &Refresher{Index: &Index{}, Store: s, BundlePath: "testdata/products-full.json", Offline: true, OnSuccess: func(_ time.Time) { successes++ }}
	if err := r.Bootstrap(ctx); err != nil || r.Index.Len() != 12 || successes != 1 {
		t.Fatalf("bundle boot: err=%v products=%d successes=%d", err, r.Index.Len(), successes)
	}
	if err := r.RefreshOnce(ctx); err != nil || successes != 2 {
		t.Fatalf("bundle tick: err=%v successes=%d", err, successes)
	}
	if err := s.Save(ctx, mustLoad(t)); err != nil {
		t.Fatal(err)
	}

	offline := &Refresher{Index: &Index{}, Store: s, Offline: true}
	if err := offline.Bootstrap(ctx); err != nil || offline.Index.Len() != 12 {
		t.Fatalf("offline boot from postgres: err=%v products=%d", err, offline.Index.Len())
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	}))
	defer down.Close()
	failing := &Refresher{Index: NewIndex(mustLoad(t)), FeedURL: down.URL, HTTPClient: down.Client(), OnSuccess: func(time.Time) { t.Error("success reported on a failed fetch") }}
	if err := failing.RefreshOnce(ctx); err == nil || failing.Index.Len() != 12 {
		t.Fatalf("failed fetch: err=%v products=%d (must keep the last dataset)", err, failing.Index.Len())
	}

	feed, _ := os.ReadFile("testdata/products-full.json")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(feed) }))
	defer up.Close()
	fetched := &Refresher{Index: &Index{}, Store: s, FeedURL: up.URL, HTTPClient: up.Client()}
	if err := fetched.Bootstrap(ctx); err != nil || fetched.Index.Len() != 12 {
		t.Fatalf("feed boot: err=%v products=%d", err, fetched.Index.Len())
	}
	if src, _ := fetched.Index.Source(); src != up.URL {
		t.Fatalf("source %q, want the feed URL", src)
	}
}

func mustLoad(t *testing.T) *Dataset {
	t.Helper()
	ds, err := LoadFile("testdata/products-full.json")
	if err != nil {
		t.Fatal(err)
	}
	return ds
}
