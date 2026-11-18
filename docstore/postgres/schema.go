package postgres

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/netquor/fleetcore/docstore"
)

// layoutVersion is the version of the table layout this adapter writes
// (docstore_schema.version). A database written by a newer adapter is
// refused instead of misread.
const layoutVersion = 1

// lockKey is the advisory lock that serializes schema management across
// every process and every schema ("docstore" as a number).
const lockKey int64 = 0x646f6373746f7265

var schemaNameRE = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func qident(s string) string { return `"` + s + `"` }

// tsFunction converts the text of an RFC 3339 time to an instant with
// millisecond precision: fractional digits past the third are cut (the
// contract truncates, Postgres would round), a comma separator becomes a
// dot, and the zone offset is part of the text, so the result does not
// depend on the session's TimeZone. It is declared IMMUTABLE for that
// reason, which index expressions require.
const tsFunctionBody = `SELECT (regexp_replace(replace($1, ',', '.'), '(\.[0-9]{3})[0-9]+', '\1'))::timestamptz`

func (b *Backend) tsFunctionDDL() string {
	return "CREATE OR REPLACE FUNCTION " + b.fn + "(text) RETURNS timestamptz LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $fn$" + tsFunctionBody + "$fn$"
}

// ddlItem is one object the registry needs, keyed in docstore_schema.
type ddlItem struct {
	key string
	sql string
}

// ddl lists the statements that realize one collection: its table, one
// B-tree expression index per registry index on the typed non-array paths
// (tenant first), a TTL index for the sweeper, and a GIN index for
// containment and array paths.
func (b *Backend) ddl(ci *collInfo) ([]ddlItem, error) {
	t := ci.table
	items := []ddlItem{{
		key: "table",
		sql: "CREATE TABLE IF NOT EXISTS " + t + ` (
  tenant text COLLATE "C" NOT NULL,
  id text COLLATE "C" NOT NULL,
  rev bigint NOT NULL,
  doc jsonb NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant, id),
  CHECK (jsonb_typeof(doc) = 'object'))`,
	}}
	lit := newBuilder(ci.spec, b.fn, "doc")
	lit.lit = true
	needGIN := ci.spec.AllowUndeclared
	for _, ix := range ci.spec.Indexes {
		var cols []string
		cols = append(cols, "tenant")
		nonArray := 0
		idDir := ""
		for _, p := range ix.Paths {
			if p.Array {
				needGIN = true
				continue
			}
			nonArray++
			if p.Desc {
				idDir = " DESC"
			}
			dir := " NULLS FIRST"
			if p.Desc {
				dir = " DESC NULLS LAST"
			}
			cols = append(cols, lit.expr(p.Type, p.Path)+dir)
		}
		if nonArray > 0 {
			if nonArray == 1 && !ix.Unique {
				// Equality or range on the path, in (path, id) order: the id
				// makes keyset paging an index walk.
				cols = append(cols, "id"+idDir)
			}
			s := "CREATE "
			if ix.Unique {
				s += "UNIQUE "
			}
			s += "INDEX IF NOT EXISTS " + qident(ident("docs", ci.name, ix.Name)) + " ON " + t + " (" + strings.Join(cols, ", ") + ")"
			if ix.Partial != nil {
				pred, err := lit.pos(*ix.Partial)
				if err != nil {
					return nil, err
				}
				s += " WHERE " + pred
			}
			items = append(items, ddlItem{key: "index:" + ix.Name, sql: s})
		}
		if ix.TTL {
			e := lit.expr(docstore.TypeTime, ix.Paths[0].Path)
			items = append(items, ddlItem{
				key: "ttl:" + ix.Name,
				sql: "CREATE INDEX IF NOT EXISTS " + qident(ident("docs", ci.name, ix.Name, "ttl")) + " ON " + t + " (" + e + ") WHERE " + e + " IS NOT NULL",
			})
		}
	}
	if needGIN {
		cols := "doc jsonb_path_ops"
		if b.ginTenant {
			cols = "tenant, doc jsonb_path_ops"
		}
		items = append(items, ddlItem{
			key: "gin",
			sql: "CREATE INDEX IF NOT EXISTS " + qident(ident("docs", ci.name, "gin")) + " ON " + t + " USING gin (" + cols + ")",
		})
	}
	return items, nil
}

// ensureSchema creates or verifies everything the collections need, inside
// one transaction under the advisory lock. Statements are CREATE ... IF NOT
// EXISTS; docstore_schema records the layout version and the definition of
// every index, and an index whose definition changed is an error (as MongoDB
// refuses a conflicting index), never a silent rebuild.
func (b *Backend) ensureSchema(ctx context.Context) error {
	tx, err := b.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey); err != nil {
		return err
	}
	if b.schema == "" {
		if err := tx.QueryRow(ctx, "SELECT current_schema()").Scan(&b.schema); err != nil || b.schema == "" {
			return fmt.Errorf("docstore/postgres: no schema to use (set WithSchema): %v", err)
		}
	} else if _, err := tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+qident(b.schema)); err != nil {
		return err
	}
	b.fn = qident(b.schema) + ".docstore_ts"
	meta := qident(b.schema) + ".docstore_schema"
	if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS "+meta+` (
  collection text PRIMARY KEY,
  version int NOT NULL,
  defs jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	// The time function, versioned like an index.
	fnSum := sha1.Sum([]byte(tsFunctionBody))
	fnDef := hex.EncodeToString(fnSum[:])
	stored, _, err := loadMeta(ctx, tx, meta, "_core")
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT to_regprocedure($1) IS NOT NULL", b.fn+"(text)").Scan(&exists); err != nil {
		return err
	}
	if !exists || stored["ts"] != fnDef {
		if _, err := tx.Exec(ctx, b.tsFunctionDDL()); err != nil {
			return err
		}
		if err := saveMeta(ctx, tx, meta, "_core", map[string]string{"ts": fnDef}); err != nil {
			return err
		}
	}
	// btree_gin lets the containment index lead with the tenant. It is a
	// trusted extension; without it the index covers the document only.
	if err := b.detectBtreeGin(ctx, tx); err != nil {
		return err
	}
	names := make([]string, 0, len(b.colls))
	for n := range b.colls {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ci := b.colls[n]
		ci.table = qident(b.schema) + "." + qident(ident("docs", ci.name))
		items, err := b.ddl(ci)
		if err != nil {
			return fmt.Errorf("docstore/postgres: collection %s: %w", ci.name, err)
		}
		defs, ver, err := loadMeta(ctx, tx, meta, ci.name)
		if err != nil {
			return err
		}
		if ver > layoutVersion {
			return fmt.Errorf("docstore/postgres: collection %s was written by a newer adapter (layout %d, this one writes %d)", ci.name, ver, layoutVersion)
		}
		for _, it := range items {
			// Definitions are stored and compared without the schema name, so
			// a schema that was renamed or restored under another name starts.
			norm := strings.ReplaceAll(it.sql, qident(b.schema)+".", "")
			if old, ok := defs[it.key]; ok && old != norm && it.key != "gin" {
				return fmt.Errorf("docstore/postgres: collection %s: definition of %s changed (stored %q, wanted %q); migrate it by hand", ci.name, it.key, old, norm)
			}
			if b.logf != nil {
				b.logf("docstore/postgres: ensuring %s of collection %s", it.key, ci.name)
			}
			if _, err := tx.Exec(ctx, it.sql); err != nil {
				return fmt.Errorf("docstore/postgres: collection %s: %s: %w", ci.name, it.key, err)
			}
			defs[it.key] = norm
		}
		if err := saveMetaVersion(ctx, tx, meta, ci.name, defs, layoutVersion); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (b *Backend) detectBtreeGin(ctx context.Context, tx pgx.Tx) error {
	var have bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'btree_gin')").Scan(&have); err != nil {
		return err
	}
	if !have && !b.noBtreeGin {
		sp, err := tx.Begin(ctx) // a savepoint: failing to create it must not abort the transaction
		if err != nil {
			return err
		}
		if _, err := sp.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS btree_gin"); err != nil {
			_ = sp.Rollback(ctx)
		} else if err := sp.Commit(ctx); err != nil {
			return err
		} else {
			have = true
		}
	}
	b.ginTenant = have && !b.noBtreeGin
	return nil
}

func loadMeta(ctx context.Context, tx pgx.Tx, meta, name string) (map[string]string, int, error) {
	var raw []byte
	var ver int
	err := tx.QueryRow(ctx, "SELECT defs, version FROM "+meta+" WHERE collection = $1", name).Scan(&raw, &ver)
	if errors.Is(err, pgx.ErrNoRows) {
		return map[string]string{}, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defs := map[string]string{}
	if err := json.Unmarshal(raw, &defs); err != nil {
		return nil, 0, fmt.Errorf("docstore/postgres: damaged docstore_schema row for %s: %w", name, err)
	}
	return defs, ver, nil
}

func saveMeta(ctx context.Context, tx pgx.Tx, meta, name string, defs map[string]string) error {
	return saveMetaVersion(ctx, tx, meta, name, defs, layoutVersion)
}

func saveMetaVersion(ctx context.Context, tx pgx.Tx, meta, name string, defs map[string]string, ver int) error {
	raw, _ := json.Marshal(defs)
	_, err := tx.Exec(ctx, "INSERT INTO "+meta+" (collection, version, defs) VALUES ($1, $2, $3::jsonb) "+
		"ON CONFLICT (collection) DO UPDATE SET version = EXCLUDED.version, defs = EXCLUDED.defs, updated_at = now()",
		name, ver, string(raw))
	return err
}
