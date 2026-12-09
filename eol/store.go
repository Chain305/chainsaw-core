package eol

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// PGStore persists the dataset in the eol_products / eol_cycles /
// eol_dataset tables (core/pgstore migrate_eol.go), so a restart, or a
// replica that cannot reach the feed, serves the last good copy.
type PGStore struct {
	DB *sql.DB
}

// eolSaveLock serialises Save across replicas (pg_advisory_xact_lock).
const eolSaveLock = 0x656f6c00 // "eol\0"

// Save replaces the stored dataset with ds in one transaction.
func (s PGStore) Save(ctx context.Context, ds *Dataset) error {
	if s.DB == nil || ds == nil || len(ds.Products) == 0 {
		return errors.New("eol: nothing to save")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, eolSaveLock); err != nil {
		return fmt.Errorf("eol: lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM eol_products`); err != nil {
		return fmt.Errorf("eol: clear: %w", err)
	}
	for _, p := range ds.Products {
		ids, _ := json.Marshal(p.Identifiers)
		if _, err := tx.ExecContext(ctx, `INSERT INTO eol_products (name, label, identifiers) VALUES ($1, $2, $3)`,
			p.Name, p.Label, string(ids)); err != nil {
			return fmt.Errorf("eol: insert product %s: %w", p.Name, err)
		}
		for _, c := range p.Cycles {
			if _, err := tx.ExecContext(ctx, `INSERT INTO eol_cycles (product, cycle, codename, release_date, eol_date, is_eol, latest)
				VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (product, cycle) DO NOTHING`,
				p.Name, c.Name, c.Codename, nullDate(c.ReleaseDate), nullDate(c.EOLDate), c.IsEOL, c.Latest); err != nil {
				return fmt.Errorf("eol: insert cycle %s %s: %w", p.Name, c.Name, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO eol_dataset (id, source, generated_at, loaded_at) VALUES (1, $1, $2, CURRENT_TIMESTAMP)
		ON CONFLICT (id) DO UPDATE SET source = EXCLUDED.source, generated_at = EXCLUDED.generated_at, loaded_at = CURRENT_TIMESTAMP`,
		ds.Source, nullTime(ds.GeneratedAt)); err != nil {
		return fmt.Errorf("eol: dataset row: %w", err)
	}
	return tx.Commit()
}

// Load reads the stored dataset; (nil, nil) when none has been saved.
func (s PGStore) Load(ctx context.Context) (*Dataset, error) {
	if s.DB == nil {
		return nil, errors.New("eol: no database")
	}
	ds := &Dataset{Source: "postgres"}
	var generated sql.NullTime
	err := s.DB.QueryRowContext(ctx, `SELECT generated_at FROM eol_dataset WHERE id = 1`).Scan(&generated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ds.GeneratedAt = generated.Time
	rows, err := s.DB.QueryContext(ctx, `SELECT name, label, identifiers FROM eol_products ORDER BY name`)
	if err != nil {
		return nil, err
	}
	index := map[string]int{}
	for rows.Next() {
		var p Product
		var ids string
		if err := rows.Scan(&p.Name, &p.Label, &ids); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(ids), &p.Identifiers)
		index[p.Name] = len(ds.Products)
		ds.Products = append(ds.Products, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, `SELECT product, cycle, codename, release_date, eol_date, is_eol, latest FROM eol_cycles ORDER BY product, cycle`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var product string
		var c Cycle
		var rel, end sql.NullTime
		if err := rows.Scan(&product, &c.Name, &c.Codename, &rel, &end, &c.IsEOL, &c.Latest); err != nil {
			return nil, err
		}
		c.ReleaseDate, c.EOLDate = rel.Time.UTC(), end.Time.UTC()
		if !rel.Valid {
			c.ReleaseDate = time.Time{}
		}
		if !end.Valid {
			c.EOLDate = time.Time{}
		}
		if k, ok := index[product]; ok {
			ds.Products[k].Cycles = append(ds.Products[k].Cycles, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ds.Products) == 0 {
		return nil, nil
	}
	return ds, nil
}

func nullDate(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Format("2006-01-02")
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}
