package policy

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chain305/chainsaw-core/pgstore"
)

// TestUpdateTxRollsBackWhenAfterFails: the write and the after func commit
// together, so a failing audit write leaves the stored policy unchanged.
func TestUpdateTxRollsBackWhenAfterFails(t *testing.T) {
	dsn := os.Getenv("CHAINSAW_DATABASE_URL")
	if dsn == "" {
		t.Skip("CHAINSAW_DATABASE_URL not set; skipping database test")
	}
	db, err := pgstore.Open(dsn)
	if err != nil {
		t.Fatalf("open pgstore: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewStore(db)
	if err != nil {
		t.Fatalf("new policy store: %v", err)
	}
	orgID := "test-updtx-" + strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000000"), ".", "")
	t.Cleanup(func() { _, _ = db.DB().Exec(`DELETE FROM policies WHERE org_id=?`, orgID) })
	s := store.ForOrg(orgID)
	created, err := s.Create(Policy{Name: "tx", Precedence: 10, Mode: ModeBlock, Status: StatusEnabled, Conditions: Conditions{IsVulnerable: boolPtr(true)}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	next := created
	next.Mode = ModeMonitor
	boom := errors.New("audit write failed")
	if _, err := s.UpdateTx(created.ID, next, func(*sql.Tx, Policy) error { return boom }); !errors.Is(err, boom) || !errors.Is(err, ErrPolicyStoreFailure) {
		t.Fatalf("UpdateTx err = %v, want the after error wrapped as ErrPolicyStoreFailure", err)
	}
	if got, _ := s.Get(created.ID); got.Mode != ModeBlock {
		t.Fatalf("mode = %q after a failed after func; the update must roll back", got.Mode)
	}
	if _, err := s.UpdateTx(created.ID, next, func(*sql.Tx, Policy) error { return nil }); err != nil {
		t.Fatalf("UpdateTx: %v", err)
	}
	if got, _ := s.Get(created.ID); got.Mode != ModeMonitor {
		t.Fatalf("mode = %q after a committed UpdateTx, want monitor", got.Mode)
	}
}
