package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/fleetcore/vault/docstorage"
)

// openDocs makes the document backend for the chosen store. For mongo it returns nil: the server then builds the MongoDB backend itself on the database it already has, and brings earlier data along.
// The specs of every package that stores through the document port are collected here, in the composition root.
func openDocs(ctx context.Context, kind, pgURL string) (docstore.Backend, func(), error) {
	if kind != "postgres" {
		return nil, func() {}, nil
	}
	// Building a new index on a large table can take minutes: the timeout for the schema step is FLEETCORE_PG_INIT_TIMEOUT (a Go duration, default 15m).
	initTimeout := 15 * time.Minute
	if v := os.Getenv("FLEETCORE_PG_INIT_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return nil, nil, fmt.Errorf("FLEETCORE_PG_INIT_TIMEOUT %q: want a duration such as 30m", v)
		}
		initTimeout = d
	}
	cctx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()
	pool, err := pgxpool.New(cctx, pgURL)
	if err != nil {
		return nil, nil, fmt.Errorf("postgres: %w", err)
	}
	if err := pool.Ping(cctx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("postgres: %w", err)
	}
	be, err := postgres.New(cctx, pool, docstorage.Specs(), postgres.WithLogf(log.Printf))
	if err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("postgres: %w", err)
	}
	return be, pool.Close, nil
}
