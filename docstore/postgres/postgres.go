// Package postgres is the PostgreSQL adapter of the docstore port (pgx v5,
// jsonb).
//
// One table per collection, docs_<name>:
//
//	tenant text COLLATE "C", id text COLLATE "C", rev bigint,
//	doc jsonb, updated_at timestamptz, PRIMARY KEY (tenant, id)
//
// The body is native jsonb. Every index the registry declares becomes a
// B-tree expression index on the typed path, tenant first, for example
//
//	((doc #>> '{profile,age}')::numeric)                    number
//	(((doc #>> '{name}') COLLATE "C"))                      string, byte order
//	((doc #>> '{active}')::boolean)                         bool
//	("schema".docstore_ts(doc #>> '{created}'))             time, millisecond instants
//
// Unique and partial indexes come from the registry (a unique index on
// expressions treats a NULL key as exempt, which is the contract). Array
// paths and contains are served by one GIN index (jsonb_path_ops, with the
// tenant in front when btree_gin is available) through the @> operator.
// Postgres has no TTL: reads and writes treat an expired document as absent
// (the time is compared in the statement), and Sweep, which the composition
// root runs on a timer (RunSweeper), deletes them.
//
// Every statement binds the tenant first. Filters become parameterized SQL:
// values and paths are bound parameters with explicit casts and are never
// concatenated; queries run in the extended protocol with an unnamed
// statement, so the planner sees the bound values as constants and matches
// the expression indexes. Schema management is CREATE ... IF NOT EXISTS
// under an advisory lock in one transaction, recorded in docstore_schema.
//
// Optimistic concurrency is one statement: UPDATE ... WHERE tenant AND id
// AND rev, INSERT ... ON CONFLICT for upserts and create-only. A unique
// violation maps to ErrDuplicate.
//
// Bodies are validated in Go (docstore.Spec.ValidateBody, including the JSON
// Schema) and numbers are rewritten to their canonical double text before
// they are stored; the adapter installs no database-side validator beyond
// jsonb_typeof(doc) = 'object'.
package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/netquor/fleetcore/docstore"
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", docstore.ErrInvalid, fmt.Sprintf(format, args...))
}

// Backend is one Postgres schema holding many tenants.
type Backend struct {
	pool       *pgxpool.Pool
	schema     string
	fn         string // qualified docstore_ts
	now        func() time.Time
	colls      map[string]*collInfo
	noBtreeGin bool
	ginTenant  bool
	logf       func(format string, args ...any)
}

type collInfo struct {
	name  string
	spec  *docstore.Spec
	table string // qualified, quoted
}

// Option configures New.
type Option func(*Backend)

// WithSchema puts the tables in the named schema, created if missing
// (default: the connection's current schema).
func WithSchema(s string) Option { return func(b *Backend) { b.schema = s } }

// WithLogf reports each object New creates or verifies, so a slow start
// (a new index on a large table) can be told from a hang.
func WithLogf(f func(format string, args ...any)) Option { return func(b *Backend) { b.logf = f } }

// WithClock replaces time.Now (TTL tests).
func WithClock(now func() time.Time) Option { return func(b *Backend) { b.now = now } }

// WithoutBtreeGin keeps the GIN index from leading with the tenant, for a
// database where the btree_gin extension cannot be installed.
func WithoutBtreeGin() Option { return func(b *Backend) { b.noBtreeGin = true } }

// New makes a backend over pool holding the given collections and creates
// their tables and indexes (idempotent; an index whose definition changed is
// an error). The caller owns pool.
func New(ctx context.Context, pool *pgxpool.Pool, specs []docstore.CollectionSpec, opts ...Option) (*Backend, error) {
	b := &Backend{pool: pool, now: time.Now, colls: map[string]*collInfo{}}
	for _, o := range opts {
		o(b)
	}
	if b.schema != "" && !schemaNameRE.MatchString(b.schema) {
		return nil, invalid("schema name %q must match %s", b.schema, schemaNameRE)
	}
	for _, cs := range specs {
		spec, err := docstore.Compile(cs)
		if err != nil {
			return nil, err
		}
		if _, dup := b.colls[cs.Name]; dup {
			return nil, invalid("collection %q declared twice", cs.Name)
		}
		for _, ix := range cs.Indexes {
			if ix.Partial != nil {
				if _, err := newBuilder(spec, "f", "doc").pos(*ix.Partial); err != nil {
					return nil, err
				}
			}
		}
		b.colls[cs.Name] = &collInfo{name: cs.Name, spec: spec}
	}
	if err := b.checkRelationNames(); err != nil {
		return nil, err
	}
	if err := b.ensureSchema(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

// checkRelationNames refuses a registry whose generated relation names
// collide (docs_a_b_c from collection a with index b_c and from collection
// a_b with index c). CREATE ... IF NOT EXISTS would skip the second object
// silently, so a unique index or the GIN index would never exist. MongoDB
// scopes index names to a collection, so a registry that works there must
// be caught here, at start.
func (b *Backend) checkRelationNames() error {
	owner := map[string]string{}
	claim := func(name, what string) error {
		if prev, ok := owner[name]; ok {
			return invalid("relation name %q is generated twice (%s and %s); rename a collection or an index", name, prev, what)
		}
		owner[name] = what
		return nil
	}
	names := make([]string, 0, len(b.colls))
	for n := range b.colls {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ci := b.colls[n]
		tbl := ident("docs", n)
		pk := tbl + "_pkey" // Postgres shortens the table part to fit "_pkey" in 63 bytes
		if len(pk) > 63 {
			pk = tbl[:58] + "_pkey"
		}
		for _, r := range []struct{ name, what string }{
			{tbl, "table of " + n}, {pk, "primary key of " + n}, {ident("docs", n, "gin"), "GIN index of " + n},
		} {
			if err := claim(r.name, r.what); err != nil {
				return err
			}
		}
		for _, ix := range ci.spec.Indexes {
			if err := claim(ident("docs", n, ix.Name), "index "+n+"."+ix.Name); err != nil {
				return err
			}
			if ix.TTL {
				if err := claim(ident("docs", n, ix.Name, "ttl"), "TTL index of "+n+"."+ix.Name); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Schema is the schema the tables live in.
func (b *Backend) Schema() string { return b.schema }

// TenantLeadsGIN reports whether the containment index leads with the tenant
// (btree_gin is installed).
func (b *Backend) TenantLeadsGIN() bool { return b.ginTenant }

// Store implements docstore.Backend.
func (b *Backend) Store(tenant string) (docstore.Store, error) {
	if err := docstore.ValidTenant(tenant); err != nil {
		return nil, err
	}
	return &store{b: b, tenant: tenant}, nil
}

type store struct {
	b      *Backend
	tenant string
}

func (s *store) Collection(name string) (docstore.Collection, error) {
	ci, ok := s.b.colls[name]
	if !ok {
		return nil, invalid("unknown collection %q", name)
	}
	return &coll{b: s.b, ci: ci, tenant: s.tenant}, nil
}

type coll struct {
	b      *Backend
	ci     *collInfo
	tenant string
}

// Statements run in the extended protocol with an unnamed statement (one
// round trip, planned with the bound values).
func (b *Backend) query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return b.pool.Query(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...)
}

func (b *Backend) queryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return b.pool.QueryRow(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...)
}

func (b *Backend) exec(ctx context.Context, sql string, args ...any) (int64, error) {
	tag, err := b.pool.Exec(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...)
	return tag.RowsAffected(), err
}

// fix maps a driver error to the port's errors.
func fix(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch {
		case pe.Code == "23505":
			return fmt.Errorf("%w: index %s", docstore.ErrDuplicate, pe.ConstraintName)
		case pe.Code == "54000": // program limit exceeded, such as an index row over the B-tree maximum
			return fmt.Errorf("%w: %s", docstore.ErrInvalid, pe.Message)
		case strings.HasPrefix(pe.Code, "22"):
			return fmt.Errorf("%w: %s", docstore.ErrInvalid, pe.Message)
		}
	}
	return err
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func timeText(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// ttlExpr is the typed TTL expression over doc, if the collection has a TTL.
func (c *coll) ttlExpr(b *builder) (string, bool) {
	p, ok := c.ci.spec.TTLPath()
	if !ok {
		return "", false
	}
	return b.expr(docstore.TypeTime, p.Path), true
}

// live is the condition "not expired at nowArg".
func (c *coll) live(b *builder, nowArg func() string) string {
	e, ok := c.ttlExpr(b)
	if !ok {
		return "TRUE"
	}
	n := nowArg()
	return "(" + e + " IS NULL OR " + e + " > " + n + ")"
}

func (c *coll) expired(b *builder, nowArg func() string) string {
	e, ok := c.ttlExpr(b)
	if !ok {
		return "FALSE"
	}
	n := nowArg()
	return "(" + e + " IS NOT NULL AND " + e + " <= " + n + ")"
}

// nowParam binds the clock's now (or a fixed instant) on first use, so a
// collection without a TTL carries no unused parameter.
func nowParam(b *builder, t time.Time) func() string {
	return func() string { return b.arg(timeText(t), "timestamptz") }
}

func (c *coll) Get(ctx context.Context, id string) (docstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Document{}, err
	}
	if err := docstore.ValidID(id); err != nil {
		return docstore.Document{}, err
	}
	b := newBuilder(c.ci.spec, c.b.fn, "doc")
	t, i := b.arg(c.tenant, "text"), b.arg(id, "text")
	var d docstore.Document
	var rev int64
	var body []byte
	err := c.b.queryRow(ctx, "SELECT rev, doc, updated_at FROM "+c.ci.table+
		" WHERE tenant = "+t+" AND id = "+i+" AND "+c.live(b, nowParam(b, c.b.now())), b.args...).Scan(&rev, &body, &d.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return docstore.Document{}, docstore.ErrNotFound
	}
	if err != nil {
		return docstore.Document{}, err
	}
	d.ID, d.Rev, d.Body, d.UpdatedAt = id, docstore.Rev(rev), body, d.UpdatedAt.UTC()
	return d, nil
}

func (c *coll) Put(ctx context.Context, id string, body json.RawMessage, ifRev *docstore.Rev) (docstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Document{}, err
	}
	if err := docstore.ValidID(id); err != nil {
		return docstore.Document{}, err
	}
	if ifRev != nil && *ifRev < 0 {
		return docstore.Document{}, invalid("negative revision")
	}
	tree, err := c.ci.spec.ValidateBody(body)
	if err != nil {
		return docstore.Document{}, err
	}
	enc, err := encodeBody(tree)
	if err != nil {
		return docstore.Document{}, err
	}
	now := c.b.now().UTC().Truncate(time.Millisecond)
	rev, err := c.write(ctx, id, enc, ifRev, now)
	if isUnique(err) {
		if _, hasTTL := c.ci.spec.TTLPath(); hasTTL {
			// An expired document that the sweeper has not removed yet still
			// holds its unique keys: drop this tenant's expired ones and try
			// once more.
			if n, derr := c.sweep(ctx, now); derr == nil && n > 0 {
				rev, err = c.write(ctx, id, enc, ifRev, now)
			}
		}
	}
	if err != nil {
		if errors.Is(err, docstore.ErrConflict) {
			return docstore.Document{}, err
		}
		return docstore.Document{}, fix(err)
	}
	return docstore.Document{ID: id, Rev: rev, UpdatedAt: now}, nil
}

func (c *coll) sweep(ctx context.Context, now time.Time) (int64, error) {
	b := newBuilder(c.ci.spec, c.b.fn, "doc")
	t := b.arg(c.tenant, "text")
	e := c.expired(b, nowParam(b, now))
	if e == "FALSE" {
		return 0, nil
	}
	return c.b.exec(ctx, "DELETE FROM "+c.ci.table+" WHERE tenant = "+t+" AND "+e, b.args...)
}

func (c *coll) write(ctx context.Context, id string, body []byte, ifRev *docstore.Rev, now time.Time) (docstore.Rev, error) {
	b := newBuilder(c.ci.spec, c.b.fn, "t.doc")
	// $1..$4 are fixed so the statements below can name them.
	b.args = []any{c.tenant, id, string(body), timeText(now)}
	nowArg := func() string { return "$4::timestamptz" }
	var sql string
	switch {
	case ifRev == nil:
		// Unconditional: bump the stored revision (an expired document counts
		// as absent and restarts at 1), or insert at 1.
		sql = "INSERT INTO " + c.ci.table + " AS t (tenant, id, rev, doc, updated_at) VALUES ($1, $2, 1, $3::jsonb, $4::timestamptz) " +
			"ON CONFLICT (tenant, id) DO UPDATE SET rev = CASE WHEN " + c.expired(b, nowArg) + " THEN 1 ELSE t.rev + 1 END, " +
			"doc = EXCLUDED.doc, updated_at = EXCLUDED.updated_at RETURNING rev"
	case *ifRev == 0:
		// Create only; an expired document counts as absent.
		sql = "INSERT INTO " + c.ci.table + " AS t (tenant, id, rev, doc, updated_at) VALUES ($1, $2, 1, $3::jsonb, $4::timestamptz) " +
			"ON CONFLICT (tenant, id) DO UPDATE SET rev = 1, doc = EXCLUDED.doc, updated_at = EXCLUDED.updated_at WHERE " + c.expired(b, nowArg) + " RETURNING rev"
	default:
		b.args = append(b.args, int64(*ifRev))
		sql = "UPDATE " + c.ci.table + " AS t SET rev = t.rev + 1, doc = $3::jsonb, updated_at = $4::timestamptz" +
			" WHERE tenant = $1 AND id = $2 AND rev = $5::bigint AND " + c.live(b, nowArg) + " RETURNING rev"
	}
	var rev int64
	err := c.b.queryRow(ctx, sql, b.args...).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, docstore.ErrConflict
	}
	if err != nil {
		return 0, err
	}
	return docstore.Rev(rev), nil
}

func (c *coll) Delete(ctx context.Context, id string, ifRev *docstore.Rev) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := docstore.ValidID(id); err != nil {
		return err
	}
	b := newBuilder(c.ci.spec, c.b.fn, "doc")
	t, i := b.arg(c.tenant, "text"), b.arg(id, "text")
	where := "tenant = " + t + " AND id = " + i + " AND " + c.live(b, nowParam(b, c.b.now()))
	if ifRev != nil {
		b.args = append(b.args, int64(*ifRev))
		where += " AND rev = $" + strconv.Itoa(len(b.args)) + "::bigint"
	}
	n, err := c.b.exec(ctx, "DELETE FROM "+c.ci.table+" WHERE "+where, b.args...)
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	if ifRev != nil {
		// Absent, or present at another revision?
		if _, err := c.Get(ctx, id); err == nil {
			return docstore.ErrConflict
		} else if !errors.Is(err, docstore.ErrNotFound) {
			return err
		}
	}
	return docstore.ErrNotFound
}

func (c *coll) Count(ctx context.Context, f docstore.Filter) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.ci.spec.CheckFilter(f); err != nil {
		return 0, err
	}
	b := newBuilder(c.ci.spec, c.b.fn, "doc")
	where, err := c.where(b, f)
	if err != nil {
		return 0, err
	}
	var n int64
	if err := c.b.queryRow(ctx, "SELECT count(*) FROM "+c.ci.table+" WHERE "+where, b.args...).Scan(&n); err != nil {
		return 0, fix(err)
	}
	return n, nil
}

// where is the tenant, the liveness test and the filter. The tenant is
// always the first bound parameter and the first condition.
func (c *coll) where(b *builder, f docstore.Filter) (string, error) {
	conds := []string{"tenant = " + b.arg(c.tenant, "text")}
	if _, ok := c.ci.spec.TTLPath(); ok {
		conds = append(conds, c.live(b, nowParam(b, c.b.now())))
	}
	if f.Op != docstore.OpAll {
		s, err := b.pos(f)
		if err != nil {
			return "", err
		}
		conds = append(conds, s)
	}
	return strings.Join(conds, " AND "), nil
}

// stmt is one SQL statement with its bound arguments.
type stmt struct {
	sql  string
	args []any
}

// findSQL builds the statements of one page: the filter, the keyset
// condition and the order, selecting the sort value of every row for the
// next cursor. A page is normally one statement. Across the boundary
// between present values and absent ones, the keyset condition would be an
// OR that no index serves, so it is split in two statements run in order
// (the second only when the first fills less than a page): the rows after
// the cursor among the present values, then the absent ones.
func (c *coll) findSQL(q docstore.Query) (stmts []stmt, limit int, ip docstore.IndexPath, err error) {
	limit, cur, err := c.ci.spec.CheckQuery(q)
	if err != nil {
		return nil, 0, ip, err
	}
	if q.Sort.Path != "" {
		ip, _ = c.ci.spec.PathInfo(q.Sort.Path)
		if cur != nil && !cur.After.Null && cur.After.Type != ip.Type {
			return nil, 0, ip, invalid("bad cursor")
		}
	}
	// conds are the extra conditions of each statement; "" is none.
	conds := []func(b *builder, e string) string{func(*builder, string) string { return "" }}
	if cur != nil {
		id := func(b *builder) string { return b.arg(cur.ID, "text") }
		switch {
		case q.Sort.Path == "" && !q.Sort.Desc:
			conds = []func(*builder, string) string{func(b *builder, _ string) string { return "id > " + id(b) }}
		case q.Sort.Path == "":
			conds = []func(*builder, string) string{func(b *builder, _ string) string { return "id < " + id(b) }}
		case cur.After.Null && !q.Sort.Desc:
			// Absent values come first: the rest of them, then every present value.
			conds = []func(*builder, string) string{
				func(b *builder, e string) string { return "(" + e + " IS NULL AND id > " + id(b) + ")" },
				func(b *builder, e string) string { return e + " IS NOT NULL" },
			}
		case cur.After.Null:
			conds = []func(*builder, string) string{func(b *builder, e string) string { return "(" + e + " IS NULL AND id < " + id(b) + ")" }}
		case !q.Sort.Desc:
			conds = []func(*builder, string) string{func(b *builder, e string) string {
				return "((" + e + ", id) > (" + b.scalar(cur.After) + ", " + id(b) + "))"
			}}
		default:
			// Absent values come last: the present values before the cursor, then all absent ones.
			conds = []func(*builder, string) string{
				func(b *builder, e string) string {
					return "((" + e + ", id) < (" + b.scalar(cur.After) + ", " + id(b) + "))"
				},
				func(b *builder, e string) string { return e + " IS NULL" },
			}
		}
	}
	for _, cond := range conds {
		b := newBuilder(c.ci.spec, c.b.fn, "doc")
		where, err := c.where(b, q.Filter)
		if err != nil {
			return nil, 0, ip, err
		}
		dir := ""
		if q.Sort.Desc {
			dir = " DESC"
		}
		sel, order, e := "NULL::text", "id"+dir, ""
		if q.Sort.Path != "" {
			e = b.expr(ip.Type, q.Sort.Path)
			sel = e
			if ip.Type == docstore.TypeNumber {
				sel = e + "::text"
			}
			if q.Sort.Desc {
				order = e + " DESC NULLS LAST, id DESC"
			} else {
				order = e + " NULLS FIRST, id"
			}
		}
		if x := cond(b, e); x != "" {
			where += " AND " + x
		}
		stmts = append(stmts, stmt{
			sql: "SELECT id, rev, doc, updated_at, " + sel + " FROM " + c.ci.table + " WHERE " + where + " ORDER BY " + order,
			// The limit is added by Find, which knows how many rows are left.
			args: b.args,
		})
	}
	return stmts, limit, ip, nil
}

func (c *coll) Find(ctx context.Context, q docstore.Query) (docstore.Page, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Page{}, err
	}
	stmts, limit, ip, err := c.findSQL(q)
	if err != nil {
		return docstore.Page{}, err
	}
	page := docstore.Page{Docs: []docstore.Document{}}
	var last docstore.Value
	more := false
	for _, st := range stmts {
		want := limit + 1 - len(page.Docs) // one extra row says there is a next page
		rows, err := c.b.query(ctx, st.sql+" LIMIT "+strconv.Itoa(want), st.args...)
		if err != nil {
			return docstore.Page{}, fix(err)
		}
		for rows.Next() {
			var d docstore.Document
			var rev int64
			var body []byte
			var upd time.Time
			var sv any
			switch {
			case q.Sort.Path == "":
				sv = new(*string)
			case ip.Type == docstore.TypeBool:
				sv = new(*bool)
			case ip.Type == docstore.TypeTime:
				sv = new(*time.Time)
			default:
				sv = new(*string)
			}
			if err := rows.Scan(&d.ID, &rev, &body, &upd, sv); err != nil {
				rows.Close()
				return docstore.Page{}, err
			}
			if len(page.Docs) == limit {
				more = true
				continue
			}
			d.Rev, d.Body, d.UpdatedAt = docstore.Rev(rev), body, upd.UTC()
			page.Docs = append(page.Docs, d)
			last = sortValue(ip, sv)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return docstore.Page{}, fix(err)
		}
		if more {
			break
		}
	}
	if more {
		page.Next = docstore.EncodeCursor(docstore.CursorData{Path: q.Sort.Path, Desc: q.Sort.Desc, After: last, ID: page.Docs[limit-1].ID})
	}
	return page, nil
}

func sortValue(ip docstore.IndexPath, sv any) docstore.Value {
	switch p := sv.(type) {
	case **string:
		if *p == nil || ip.Type == "" {
			return docstore.NullValue()
		}
		if ip.Type == docstore.TypeNumber {
			f, err := strconv.ParseFloat(**p, 64)
			if err != nil {
				return docstore.NullValue()
			}
			return docstore.Value{Type: docstore.TypeNumber, Num: f}
		}
		return docstore.Value{Type: docstore.TypeString, Str: **p}
	case **bool:
		if *p == nil {
			return docstore.NullValue()
		}
		return docstore.Value{Type: docstore.TypeBool, Bool: **p}
	case **time.Time:
		if *p == nil {
			return docstore.NullValue()
		}
		return docstore.Value{Type: docstore.TypeTime, Time: (**p).UTC().Truncate(time.Millisecond)}
	}
	return docstore.NullValue()
}

// Explain returns the plan Postgres chooses for a Find, one line per row, for
// the tenant and collection (every statement of a split keyset page, with a
// marker line). It runs the same statements Find runs, so the
// plan shows which index serves a query. Use it in tests and when tuning.
func (b *Backend) Explain(ctx context.Context, tenant, collection string, q docstore.Query) ([]string, error) {
	st, err := b.Store(tenant)
	if err != nil {
		return nil, err
	}
	cc, err := st.Collection(collection)
	if err != nil {
		return nil, err
	}
	c := cc.(*coll)
	stmts, limit, _, err := c.findSQL(q)
	if err != nil {
		return nil, err
	}
	var out []string
	for i, st := range stmts {
		rows, err := b.query(ctx, "EXPLAIN "+st.sql+" LIMIT "+strconv.Itoa(limit+1), st.args...)
		if err != nil {
			return nil, fix(err)
		}
		if len(stmts) > 1 {
			out = append(out, fmt.Sprintf("-- statement %d of %d", i+1, len(stmts)))
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Sweep deletes expired documents of every collection with a TTL index, in
// every tenant, in batches. Reads and writes already treat an expired
// document as absent; the sweep only reclaims the space (and the unique keys
// it still holds). The composition root runs it on a timer (RunSweeper).
func (b *Backend) Sweep(ctx context.Context) (int64, error) {
	const batch = 1000
	names := make([]string, 0, len(b.colls))
	for n := range b.colls {
		names = append(names, n)
	}
	sort.Strings(names)
	var total int64
	for _, n := range names {
		ci := b.colls[n]
		if _, ok := ci.spec.TTLPath(); !ok {
			continue
		}
		c := &coll{b: b, ci: ci}
		for {
			bd := newBuilder(ci.spec, b.fn, "x.doc")
			now := nowParam(bd, b.now())
			e := c.expired(bd, now)
			bd.doc = "d.doc"
			e2 := c.expired(bd, now)
			sql := "DELETE FROM " + ci.table + " AS d USING (SELECT tenant, id FROM " + ci.table + " AS x WHERE " + e +
				" LIMIT " + strconv.Itoa(batch) + ") AS s WHERE d.tenant = s.tenant AND d.id = s.id AND " + e2
			k, err := b.exec(ctx, sql, bd.args...)
			if err != nil {
				return total, err
			}
			total += k
			if k < batch {
				break
			}
		}
	}
	return total, nil
}

// Analyze runs VACUUM (ANALYZE) on every collection table. After a bulk load
// the GIN statistics are stale and the planner picks a sequential scan for
// contains and for eq and in on array paths; one pass fixes that (a 10,000
// document table of 4 KB bodies: about 60 ms a query before, 3 ms after).
// Call it after a bulk import. RunSweeper calls it once when it starts.
func (b *Backend) Analyze(ctx context.Context) error {
	names := make([]string, 0, len(b.colls))
	for n := range b.colls {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, err := b.pool.Exec(ctx, "VACUUM (ANALYZE) "+b.colls[n].table); err != nil {
			return fmt.Errorf("docstore/postgres: analyze %s: %w", n, err)
		}
	}
	return nil
}

// RunSweeper runs Analyze once, then calls Sweep every interval until ctx
// ends. Errors go to onErr (may be nil); the loop continues.
func (b *Backend) RunSweeper(ctx context.Context, interval time.Duration, onErr func(error)) {
	if err := b.Analyze(ctx); err != nil && onErr != nil && ctx.Err() == nil {
		onErr(err)
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			if _, err := b.Sweep(ctx); err != nil && onErr != nil && ctx.Err() == nil {
				onErr(err)
			}
		}
	}
}

// encodeBody renders a decoded body as the JSON that is stored: keys sorted,
// every number in its canonical double form (see canonicalNumber), strings
// escaped without HTML escaping.
func encodeBody(root map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJSON(&buf, root); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJSON(buf *bytes.Buffer, x any) error {
	switch v := x.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, k)
			buf.WriteByte(':')
			if err := writeJSON(buf, v[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJSON(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case string:
		writeString(buf, v)
	case json.Number:
		f, err := strconv.ParseFloat(string(v), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return invalid("number %s is not finite", string(v))
		}
		buf.WriteString(canonicalNumber(f))
	case bool:
		buf.WriteString(strconv.FormatBool(v))
	case nil:
		buf.WriteString("null")
	default:
		return invalid("unexpected %T in body", x)
	}
	return nil
}

func writeString(buf *bytes.Buffer, s string) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	buf.Write(bytes.TrimRight(b.Bytes(), "\n"))
}
