package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/netquor/fleetcore/docstore"
)

// TestURLEnv names the environment variable holding the Postgres test
// server, for example postgres://postgres:secret@127.0.0.1:55433/postgres.
const TestURLEnv = "PG_TEST_URL"

// Factory is the docstore.Factory for this adapter. It connects to
// $PG_TEST_URL, makes a scratch schema named docstore_test_<random> that
// holds only the given collections, and drops it (and closes the pool) in
// t.Cleanup. It never touches another schema or database.
func Factory(t docstore.TB, specs ...docstore.CollectionSpec) docstore.Backend {
	t.Helper()
	b, _ := NewScratch(t, specs...)
	return b
}

// NewScratch is Factory returning the concrete backend and its pool, for
// adapter tests that inspect the database.
func NewScratch(t docstore.TB, specs ...docstore.CollectionSpec) (*Backend, *pgxpool.Pool) {
	t.Helper()
	raw := os.Getenv(TestURLEnv)
	if raw == "" {
		t.Fatalf("%s is not set", TestURLEnv)
		return nil, nil
	}
	if u, err := url.Parse(raw); err == nil && strings.Contains(u.Path, "fleetcore_local") {
		t.Fatalf("refusing to use database %s", u.Path)
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(raw)
	if err != nil {
		t.Fatalf("pg config: %v", err)
		return nil, nil
	}
	cfg.MaxConns = 24
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("pg connect: %v", err)
		return nil, nil
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	schema := "docstore_test_" + hex.EncodeToString(rnd[:])
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
		defer ccancel()
		if _, err := pool.Exec(cctx, "DROP SCHEMA IF EXISTS "+qident(schema)+" CASCADE"); err != nil {
			t.Logf("drop schema %s: %v", schema, err)
		}
		pool.Close()
	})
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("pg ping: %v", err)
		return nil, nil
	}
	b, err := New(ctx, pool, specs, WithSchema(schema))
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
		return nil, nil
	}
	return b, pool
}
