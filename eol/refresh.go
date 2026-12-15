package eol

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/chain305/chainsaw-core/httpclient"
)

// DefaultFeedURL is endoflife.date's full-dataset endpoint (API v1,
// schema 1.2.x, ~3 MB: every product with its releases and identifiers).
const DefaultFeedURL = "https://endoflife.date/api/v1/products/full"

// DefaultRefreshInterval matches the KEV and EPSS feeds.
const DefaultRefreshInterval = 24 * time.Hour

// maxFeedBytes bounds a feed or bundle read (the real document is ~3 MB).
const maxFeedBytes = 64 << 20

// Fetch downloads and parses the feed.
func Fetch(ctx context.Context, client *http.Client, url string) (*Dataset, error) {
	if url == "" {
		url = DefaultFeedURL
	}
	if client == nil {
		client = httpclient.New(httpclient.OfflineGated(), httpclient.WithTimeout(60*time.Second),
			httpclient.WithoutSSRFGuard("pinned public feed host or operator-set mirror; no tenant input"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("eol: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("eol: fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("eol: fetch status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
	if err != nil {
		return nil, fmt.Errorf("eol: read: %w", err)
	}
	ds, err := Parse(body)
	if err != nil {
		return nil, err
	}
	ds.Source = url
	return ds, nil
}

// LoadFile reads an offline bundle: the feed document saved to a file
// (`curl -o eol.json https://endoflife.date/api/v1/products/full`).
func LoadFile(path string) (*Dataset, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("eol: open bundle: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxFeedBytes))
	if err != nil {
		return nil, fmt.Errorf("eol: read bundle: %w", err)
	}
	ds, err := Parse(body)
	if err != nil {
		return nil, err
	}
	ds.Source = "file:" + path
	return ds, nil
}

// Refresher keeps an Index loaded and current.
//
// Boot (Bootstrap) takes the first source that yields a dataset: the
// offline bundle (BundlePath), then the copy stored in Postgres, then the
// feed (unless Offline). Each tick (Run, every Interval) re-reads the
// bundle when one is configured — an air-gapped operator replaces the
// file — and otherwise fetches the feed. A failed tick keeps the last good
// dataset, logs, and counts; it never empties the index. A success is
// saved to Postgres and reported to OnSuccess (the datasource
// last-success metric).
type Refresher struct {
	Index      *Index
	Store      *PGStore
	FeedURL    string
	BundlePath string
	Interval   time.Duration
	Offline    bool
	HTTPClient *http.Client
	Logger     *slog.Logger
	OnSuccess  func(at time.Time)

	failures int
}

// Bootstrap loads the first available dataset. An error only when none is.
func (r *Refresher) Bootstrap(ctx context.Context) error {
	if r.BundlePath != "" {
		if ds, err := LoadFile(r.BundlePath); err == nil {
			r.install(ctx, ds, false)
			return nil
		} else {
			r.log().Warn("eol: offline bundle unreadable; trying the stored copy", "path", r.BundlePath, "error", err)
		}
	}
	if r.Store != nil {
		if ds, err := r.Store.Load(ctx); err == nil && ds != nil {
			r.Index.Replace(ds)
			r.log().Info("eol dataset loaded from postgres", "products", len(ds.Products))
			if r.Offline || r.BundlePath != "" {
				return nil
			}
		} else if err != nil {
			r.log().Warn("eol: stored copy unreadable", "error", err)
		}
	}
	if r.Offline {
		if r.Index.Len() == 0 {
			return fmt.Errorf("eol: offline and no bundle or stored dataset: endOfLife/eolWithinDays answer unknown")
		}
		return nil
	}
	if err := r.RefreshOnce(ctx); err != nil && r.Index.Len() == 0 {
		return err
	}
	return nil
}

// RefreshOnce runs one tick.
func (r *Refresher) RefreshOnce(ctx context.Context) error {
	var ds *Dataset
	var err error
	switch {
	case r.BundlePath != "":
		ds, err = LoadFile(r.BundlePath)
	case r.Offline:
		return nil
	default:
		ds, err = Fetch(ctx, r.HTTPClient, r.FeedURL)
	}
	if err != nil {
		r.failures++
		r.log().Warn("eol: refresh failed; keeping the last dataset", "error", err, "consecutive_failures", r.failures, "products_kept", r.Index.Len())
		return err
	}
	r.install(ctx, ds, true)
	return nil
}

func (r *Refresher) install(ctx context.Context, ds *Dataset, save bool) {
	r.Index.Replace(ds)
	r.failures = 0
	if save && r.Store != nil {
		if err := r.Store.Save(ctx, ds); err != nil {
			r.log().Warn("eol: dataset loaded but not stored", "error", err)
		}
	}
	if r.OnSuccess != nil {
		r.OnSuccess(time.Now().UTC())
	}
	r.log().Info("eol dataset refreshed", "source", ds.Source, "products", len(ds.Products))
}

// Run ticks until ctx ends.
func (r *Refresher) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = DefaultRefreshInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = r.RefreshOnce(ctx)
		}
	}
}

func (r *Refresher) log() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}
