package xreplicaflight

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// A stub driver, so these tests need no Postgres. It answers the
// statements PGFlight issues and reports every claim as WON (the
// INSERT ... RETURNING yields a row; the old advisory lock's
// pg_try_advisory_xact_lock yields true), which puts every caller on the
// leader path.
//
// The point is not the SQL. It is db.Stats(): a *sql.DB hands out a
// finite number of connections, and these tests measure how long a
// leader keeps one.

type stubConnector struct{}

func (stubConnector) Connect(context.Context) (driver.Conn, error) { return &stubConn{}, nil }
func (stubConnector) Driver() driver.Driver                        { return stubDriver{} }

type stubDriver struct{}

func (stubDriver) Open(string) (driver.Conn, error) { return &stubConn{}, nil }

type stubConn struct{}

func (c *stubConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *stubConn) Close() error                        { return nil }
func (c *stubConn) Begin() (driver.Tx, error)           { return stubTx{}, nil }
func (c *stubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return stubTx{}, nil
}
func (c *stubConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (c *stubConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "RETURNING holder") {
		return &oneRow{val: "won"}, nil // claim taken: leader
	}
	return &oneRow{val: true}, nil // pg_try_advisory_xact_lock -> true
}

type stubTx struct{}

func (stubTx) Commit() error   { return nil }
func (stubTx) Rollback() error { return nil }

type oneRow struct {
	val  driver.Value
	done bool
}

func (r *oneRow) Columns() []string { return []string{"v"} }
func (r *oneRow) Close() error      { return nil }
func (r *oneRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

// TestPGFlight_LeaderDoesNotPinAConnectionAcrossFn pins the property the
// production pool depends on: a Scan's UPSTREAM work (registry HTTP, OSV,
// advisory feeds -- seconds to a minute) must not occupy a pooled database
// connection while it runs. The advisory-lock leader held its transaction,
// and so one connection, across fn (docs/PLANS_INTELLIGENCE.md M1-B); the
// claim-row leader holds none.
func TestPGFlight_LeaderDoesNotPinAConnectionAcrossFn(t *testing.T) {
	db := sql.OpenDB(stubConnector{})
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(4)

	f := NewPG(db, nil)
	running := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = f.Do(context.Background(), "poolhold", time.Second,
			func(ctx context.Context) (any, error) {
				close(running)
				<-release // stand in for the upstream fan-out
				return "ok", nil
			},
			func(ctx context.Context) (any, error) { return nil, nil },
		)
	}()
	<-running
	// Let database/sql settle the checkout accounting.
	time.Sleep(50 * time.Millisecond)
	inUse := db.Stats().InUse
	close(release)
	<-done
	if inUse != 0 {
		t.Fatalf("leader holds %d pooled connection(s) for the entire duration of fn; "+
			"fn is the upstream fan-out, so N concurrent scans pin N connections and the "+
			"pool ceiling becomes a hidden concurrency ceiling for every other caller", inUse)
	}
}

// TestPGFlight_ConcurrentLeadersDoNotExhaustPool: four scans of different
// packages on a one-connection pool. With a connection pinned per leader the
// second one waits for the first scan to finish, so the fan-outs serialize
// behind the pool (in production: queue, then shed 503s on every other
// caller of the pool). With the claim row all four run at once.
func TestPGFlight_ConcurrentLeadersDoNotExhaustPool(t *testing.T) {
	db := sql.OpenDB(stubConnector{})
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	f := NewPG(db, nil)
	const n = 4
	started := make(chan struct{}, n)
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = f.Do(context.Background(), fmt.Sprintf("pkg-%d", i), time.Second,
				func(ctx context.Context) (any, error) {
					started <- struct{}{}
					<-release
					return "ok", nil
				},
				func(ctx context.Context) (any, error) { return nil, nil },
			)
		}()
	}
	defer func() { close(release); wg.Wait() }()
	deadline := time.After(2 * time.Second)
	for got := 0; got < n; got++ {
		select {
		case <-started:
		case <-deadline:
			t.Fatalf("only %d of %d concurrent scans started on a 1-connection pool: each leader "+
				"pins its pooled connection across fn, so the pool size caps scan concurrency", got, n)
		}
	}
	if inUse := db.Stats().InUse; inUse != 0 {
		t.Fatalf("%d connection(s) checked out while every leader is inside fn", inUse)
	}
}
