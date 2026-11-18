package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/docstore/memstore"
	dpg "github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/docstore/storetest"
)

func requirePG(t *testing.T) {
	t.Helper()
	if os.Getenv(dpg.TestURLEnv) == "" {
		t.Skipf("%s is not set", dpg.TestURLEnv)
	}
}

// The whole conformance suite against a real Postgres.
func TestConformance(t *testing.T) {
	requirePG(t)
	storetest.Run(t, dpg.Factory)
}

// Stored layout and indexes: tenant first everywhere, the registry applied,
// the schema recorded.
func TestLayoutAndIndexes(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	b, pool := dpg.NewScratch(t, storetest.Specs()...)
	st, _ := b.Store("acme")
	c, _ := st.Collection("items")
	if _, err := c.Put(ctx, "d1", []byte(`{"name":"a","qty":1e0,"created":"2026-01-01T02:00:00.123456789+02:00","tags":["x"]}`), nil); err != nil {
		t.Fatal(err)
	}
	var tenant, id string
	var rev int64
	var doc string
	var upd time.Time
	err := pool.QueryRow(ctx, "SELECT tenant, id, rev, doc::text, updated_at FROM "+b.Schema()+".docs_items").Scan(&tenant, &id, &rev, &doc, &upd)
	if err != nil {
		t.Fatal(err)
	}
	if tenant != "acme" || id != "d1" || rev != 1 {
		t.Errorf("row = %q %q %d", tenant, id, rev)
	}
	// Numbers are stored as doubles in their canonical text: 1e0 is 1.
	if !strings.Contains(doc, `"qty": 1,`) {
		t.Errorf("stored body %s", doc)
	}
	// The time function cuts to milliseconds the way the port does.
	var ms time.Time
	if err := pool.QueryRow(ctx, "SELECT "+b.Schema()+".docstore_ts('2026-01-01T02:00:00.123999999+02:00')").Scan(&ms); err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 1, 1, 0, 0, 0, 123000000, time.UTC); !ms.Equal(want) {
		t.Errorf("docstore_ts = %v, want %v", ms, want)
	}

	rows, err := pool.Query(ctx, "SELECT tablename, indexname, indexdef FROM pg_indexes WHERE schemaname = $1", b.Schema())
	if err != nil {
		t.Fatal(err)
	}
	defs := map[string]string{}
	for rows.Next() {
		var tn, in, def string
		if err := rows.Scan(&tn, &in, &def); err != nil {
			t.Fatal(err)
		}
		defs[in] = def
	}
	rows.Close()
	want := []string{
		"docs_items_pkey", "docs_items_by_name", "docs_items_by_qty", "docs_items_by_created", "docs_items_by_tags_unused",
		"docs_items_by_expires", "docs_items_by_expires_ttl", "docs_items_gin",
		"docs_uniq_sku", "docs_uniq_pair", "docs_partial_slug_active", "docs_partial_by_active",
	}
	for _, n := range want {
		if n == "docs_items_by_tags_unused" {
			if _, ok := defs["docs_items_by_tags"]; ok {
				t.Errorf("an array-only index %s must not get a B-tree (the GIN index serves it)", "docs_items_by_tags")
			}
			continue
		}
		if _, ok := defs[n]; !ok {
			t.Errorf("index %s missing; have %v", n, keys(defs))
		}
	}
	for n, def := range defs {
		switch {
		case strings.HasSuffix(n, "_ttl"):
			if !strings.Contains(def, "WHERE") {
				t.Errorf("%s should be partial: %s", n, def)
			}
		case strings.Contains(def, "USING gin"):
			if b.TenantLeadsGIN() && !strings.Contains(def, "(tenant, doc jsonb_path_ops)") {
				t.Errorf("GIN index does not lead with the tenant: %s", def)
			}
			if !strings.Contains(def, "jsonb_path_ops") {
				t.Errorf("GIN index is not jsonb_path_ops: %s", def)
			}
		case strings.HasPrefix(n, "docstore_schema"):
		default:
			if !strings.Contains(def, "(tenant,") {
				t.Errorf("index %s does not lead with the tenant: %s", n, def)
			}
		}
	}
	if !strings.Contains(defs["docs_uniq_sku"], "CREATE UNIQUE INDEX") || !strings.Contains(defs["docs_uniq_pair"], "CREATE UNIQUE INDEX") {
		t.Errorf("unique indexes: %s / %s", defs["docs_uniq_sku"], defs["docs_uniq_pair"])
	}
	if !strings.Contains(defs["docs_partial_slug_active"], "WHERE") || !strings.Contains(defs["docs_partial_slug_active"], "::boolean") {
		t.Errorf("partial unique index: %s", defs["docs_partial_slug_active"])
	}
	if !strings.Contains(defs["docs_items_by_name"], `COLLATE "C"`) {
		t.Errorf("string index is not byte-ordered: %s", defs["docs_items_by_name"])
	}
	if !strings.Contains(defs["docs_items_by_qty"], "::numeric") || !strings.Contains(defs["docs_items_by_created"], "docstore_ts") {
		t.Errorf("typed expressions: %s / %s", defs["docs_items_by_qty"], defs["docs_items_by_created"])
	}

	// docstore_schema records the layout version and every definition.
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+b.Schema()+".docstore_schema WHERE version = 1 AND collection IN ('items','uniq','partial','schemaed','lenient')").Scan(&n); err != nil || n != 5 {
		t.Errorf("docstore_schema rows = %d, %v", n, err)
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Schema management is idempotent, safe to run from many processes at once,
// and refuses a changed index or a newer layout instead of guessing.
func TestSchemaManagement(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	specs := storetest.Specs()
	b, pool := dpg.NewScratch(t, specs...)
	schema := b.Schema()

	// Again, and eight at once.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := dpg.New(ctx, pool, specs, dpg.WithSchema(schema)); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent New: %v", err)
	}

	// A fresh schema made by eight at once, from nothing.
	fresh := schema + "_b"
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+fresh+" CASCADE") })
	errs = make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := dpg.New(ctx, pool, specs, dpg.WithSchema(fresh)); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent first New: %v", err)
	}

	// A changed definition is an error, not a silent no-op.
	changed := storetest.Specs()
	changed[0].Indexes[0] = docstore.Index{Name: "by_name", Paths: []docstore.IndexPath{{Path: "other", Type: docstore.TypeString}}}
	if _, err := dpg.New(ctx, pool, changed, dpg.WithSchema(schema)); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("changed index: %v", err)
	}
	// Adding an index is fine and takes effect.
	added := storetest.Specs()
	added[0].Indexes = append(added[0].Indexes, docstore.Index{Name: "by_extra", Paths: []docstore.IndexPath{{Path: "extra", Type: docstore.TypeNumber}}})
	if _, err := dpg.New(ctx, pool, added, dpg.WithSchema(schema)); err != nil {
		t.Errorf("added index: %v", err)
	}
	var have bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = $1 AND indexname = 'docs_items_by_extra')", schema).Scan(&have); err != nil || !have {
		t.Errorf("added index not created: %v %v", have, err)
	}
	// A layout from the future is refused.
	if _, err := pool.Exec(ctx, "UPDATE "+schema+".docstore_schema SET version = 99 WHERE collection = 'uniq'"); err != nil {
		t.Fatal(err)
	}
	if _, err := dpg.New(ctx, pool, specs, dpg.WithSchema(schema)); err == nil || !strings.Contains(err.Error(), "newer adapter") {
		t.Errorf("newer layout: %v", err)
	}
	// Bad schema names and a collection with a long name.
	if _, err := dpg.New(ctx, pool, specs, dpg.WithSchema(`x"; drop table y; --`)); err == nil {
		t.Errorf("a schema name must be validated")
	}
	long := strings.Repeat("a", 63)
	lb, _ := dpg.NewScratch(t, docstore.CollectionSpec{Name: long, Indexes: []docstore.Index{
		{Name: strings.Repeat("i", 40), Paths: []docstore.IndexPath{{Path: "n", Type: docstore.TypeNumber}}},
		{Name: strings.Repeat("j", 40), Paths: []docstore.IndexPath{{Path: "m", Type: docstore.TypeNumber}}},
	}})
	ls, _ := lb.Store("t")
	lc, err := ls.Collection(long)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lc.Put(ctx, "x", []byte(`{"n":1,"m":2}`), nil); err != nil {
		t.Fatalf("long names: %v", err)
	}
	if n, err := lc.Count(ctx, docstore.Eq("m", 2)); err != nil || n != 1 {
		t.Fatalf("long names count: %d %v", n, err)
	}
}

// Sweep removes expired documents of every tenant, in batches, and leaves
// the live ones.
func TestSweep(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	b, pool := dpg.NewScratch(t, storetest.Specs()...)
	tbl := b.Schema() + ".docs_items"
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	for _, tn := range []string{"a", "b", "c"} {
		st, _ := b.Store(tn)
		c, _ := st.Collection("items")
		for i := 0; i < 5; i++ {
			if _, err := c.Put(ctx, fmt.Sprintf("old%d", i), []byte(`{"expires":"`+past+`"}`), nil); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Put(ctx, fmt.Sprintf("live%d", i), []byte(`{"expires":"`+future+`"}`), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.Put(ctx, "forever", []byte(`{"name":"x"}`), nil); err != nil {
			t.Fatal(err)
		}
	}
	// More than two batches, written straight into the table.
	if _, err := pool.Exec(ctx, `INSERT INTO `+tbl+` SELECT 'bulk', 'x'||i, 1, jsonb_build_object('expires', $1::text), now() FROM generate_series(1, 2500) i`, past); err != nil {
		t.Fatal(err)
	}
	physical := func() int {
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := physical(); got != 3*11+2500 {
		t.Fatalf("rows before = %d", got)
	}
	// Expired documents are already invisible.
	bs, _ := b.Store("bulk")
	bc, _ := bs.Collection("items")
	if n, _ := bc.Count(ctx, docstore.Filter{}); n != 0 {
		t.Fatalf("expired documents are visible: %d", n)
	}
	n, err := b.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3*5+2500 {
		t.Errorf("Sweep removed %d, want %d", n, 3*5+2500)
	}
	if got := physical(); got != 3*6 {
		t.Errorf("rows after = %d, want %d", got, 3*6)
	}
	if n, err := b.Sweep(ctx); err != nil || n != 0 {
		t.Errorf("second Sweep = %d, %v", n, err)
	}
	// The sweeper loop runs and stops with its context.
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { b.RunSweeper(sctx, 10*time.Millisecond, func(err error) { t.Error(err) }); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunSweeper did not stop")
	}
}

// Values that would break a hand-built jsonpath or SQL string, on array
// paths (jsonpath) and scalar paths (bound parameters), checked against the
// reference evaluator.
func TestHostileValues(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	specs := []docstore.CollectionSpec{{Name: "h", Indexes: []docstore.Index{
		{Name: "by_tags", Paths: []docstore.IndexPath{{Path: "tags", Type: docstore.TypeString, Array: true}}},
		{Name: "by_nums", Paths: []docstore.IndexPath{{Path: "nums", Type: docstore.TypeNumber, Array: true}}},
		{Name: "by_flags", Paths: []docstore.IndexPath{{Path: "flags", Type: docstore.TypeBool, Array: true}}},
		{Name: "by_s", Paths: []docstore.IndexPath{{Path: "s", Type: docstore.TypeString}}},
		{Name: "by_n", Paths: []docstore.IndexPath{{Path: "n", Type: docstore.TypeNumber}}},
	}}}
	b := dpg.Factory(t, specs...)
	ref, _ := memstore.New(specs)
	bs, _ := b.Store("t")
	rs, _ := ref.Store("t")
	c, _ := bs.Collection("h")
	r, _ := rs.Collection("h")
	nasty := []string{
		`a"b`, `a\b`, `it's`, `$.x`, `" || @ == "z`, "line\nbreak", "tab\t", "é", "é", "🙂", " ", "", " ", "%", "_", `A`, `\"`, "'; DROP TABLE x; --", `{"a":1}`, `[1]`, "null", "true", "1",
	}
	for i, s := range nasty {
		sj, _ := json.Marshal(s)
		body := fmt.Sprintf(`{"tags":[%s,"plain"],"s":%s,"n":%d,"nums":[%d,0.1,-0.5],"flags":[%v]}`, sj, sj, i, i, i%2 == 0)
		id := fmt.Sprintf("d%02d", i)
		if _, err := c.Put(ctx, id, []byte(body), nil); err != nil {
			t.Fatalf("Put %s: %v", body, err)
		}
		if _, err := r.Put(ctx, id, []byte(body), nil); err != nil {
			t.Fatal(err)
		}
	}
	var filters []docstore.Filter
	for _, s := range nasty {
		filters = append(filters,
			docstore.Eq("tags", s), docstore.Ne("tags", s), docstore.Contains("tags", s),
			docstore.Eq("s", s), docstore.Gt("s", s), docstore.Lte("s", s),
			docstore.In("tags", s, "plain", `x"y`), docstore.In("s", s, "zzz"),
			docstore.Not(docstore.Eq("tags", s)),
		)
	}
	for i := range nasty {
		filters = append(filters,
			docstore.Eq("nums", i), docstore.Contains("nums", i), docstore.Gt("nums", i), docstore.Eq("nums", 0.1), docstore.Eq("nums", -0.5),
			docstore.In("nums", i, i+1, 0.1), docstore.Eq("n", i), docstore.Lt("n", i), docstore.In("n", i, 3, 4),
			docstore.Eq("flags", true), docstore.Eq("flags", false), docstore.Contains("flags", true),
		)
	}
	ids := func(c docstore.Collection, f docstore.Filter) []string {
		pg, err := c.Find(ctx, docstore.Query{Filter: f, Limit: docstore.MaxLimit})
		if err != nil {
			t.Fatalf("Find %v: %v", f, err)
		}
		var out []string
		for _, d := range pg.Docs {
			out = append(out, d.ID)
		}
		return out
	}
	for _, f := range filters {
		if got, want := ids(c, f), ids(r, f); !reflect.DeepEqual(got, want) {
			t.Errorf("filter %v: postgres %v, reference %v", f, got, want)
		}
	}
}

// Shapes the shared suite does not generate, checked against the reference
// evaluator: arrays inside array elements, time arrays, absent and null at
// every position, and a unique key held by an expired but unswept document.
func TestEdgesAgainstReference(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	specs := []docstore.CollectionSpec{
		{Name: "edge", Indexes: []docstore.Index{
			{Name: "by_scope_type", Paths: []docstore.IndexPath{{Path: "scope.type", Type: docstore.TypeString, Array: true}}},
			{Name: "by_scope_id", Paths: []docstore.IndexPath{{Path: "scope.id", Type: docstore.TypeString, Array: true}}},
			{Name: "by_scope_meta", Paths: []docstore.IndexPath{{Path: "scope.meta.k", Type: docstore.TypeString, Array: true}}},
			{Name: "by_seen", Paths: []docstore.IndexPath{{Path: "seen", Type: docstore.TypeTime, Array: true}}},
			{Name: "by_tags", Paths: []docstore.IndexPath{{Path: "tags", Type: docstore.TypeString, Array: true}}},
		}},
	}
	b := dpg.Factory(t, specs...)
	ref, err := memstore.New(specs)
	if err != nil {
		t.Fatal(err)
	}
	bs, _ := b.Store("t1")
	rs, _ := ref.Store("t1")
	c, _ := bs.Collection("edge")
	r, _ := rs.Collection("edge")
	bodies := []string{
		`{"scope":[{"type":"group","id":"g1"},{"type":["group"],"id":"g2"}]}`,
		`{"scope":[{"type":["group","device"]},{"id":"g1","meta":{"k":"v"}}]}`,
		`{"scope":[{"meta":{"k":["v"]}},{"meta":[{"k":"v"}]}]}`,
		`{"scope":[{"meta":"scalar"}],"tags":"solo"}`,
		`{"scope":[],"tags":["a","b"],"seen":["2026-01-01T00:00:00Z","2026-03-01T00:00:00+01:00"]}`,
		`{"scope":null,"seen":"2026-02-01T00:00:00Z","tags":null}`,
		`{"scope":{"type":"group","id":["g1"],"meta":{"k":"v"}}}`,
		`{"scope":{"type":["group"],"meta":[{"k":["v","w"]}]}}`,
		`{}`,
	}
	for i, body := range bodies {
		id := string(rune('a' + i))
		if _, err := c.Put(ctx, id, []byte(body), nil); err != nil {
			t.Fatalf("Put %s: %v", body, err)
		}
		if _, err := r.Put(ctx, id, []byte(body), nil); err != nil {
			t.Fatalf("reference Put %s: %v", body, err)
		}
	}
	ts := func(s string) time.Time { tm, _ := time.Parse(time.RFC3339, s); return tm }
	filters := []docstore.Filter{
		docstore.Contains("scope", map[string]any{"type": "group"}),
		docstore.Contains("scope", map[string]any{"type": "device"}),
		docstore.Contains("scope", map[string]any{"id": "g1"}),
		docstore.Contains("scope", map[string]any{"meta": map[string]any{"k": "v"}}),
		docstore.Contains("scope", map[string]any{"type": "group", "id": "g2"}),
		docstore.Contains("tags", "solo"),
		docstore.Contains("tags", "a"),
		docstore.Contains("scope.type", "group"),
		docstore.Contains("scope.id", "g1"),
		docstore.Contains("scope.meta.k", "v"),
		docstore.Contains("scope.meta.k", "w"),
		docstore.Eq("scope.type", "device"),
		docstore.Eq("scope.type", "group"),
		docstore.Eq("scope.id", "g1"),
		docstore.Eq("scope.meta.k", "v"),
		docstore.In("scope.meta.k", "v", "w"),
		docstore.Ne("scope.type", "group"),
		docstore.Gt("scope.type", "f"),
		docstore.Lte("scope.id", "g1"),
		docstore.Gt("seen", ts("2026-01-15T00:00:00Z")),
		docstore.Lt("seen", ts("2026-01-15T00:00:00Z")),
		docstore.Eq("seen", ts("2026-02-28T23:00:00Z")),
		docstore.In("seen", ts("2026-02-01T00:00:00Z"), ts("2026-01-01T00:00:00Z")),
		docstore.Not(docstore.Contains("tags", "a")),
		docstore.Not(docstore.Eq("scope.id", "g1")),
		docstore.Exists("seen", true),
		docstore.Exists("seen", false),
		docstore.Exists("scope.id", true),
		docstore.Exists("scope.meta.k", false),
		docstore.And(docstore.Eq("scope.type", "group"), docstore.Not(docstore.Eq("scope.id", "g2"))),
		docstore.Or(docstore.Contains("tags", "a"), docstore.Eq("scope.meta.k", "w")),
	}
	ids := func(c docstore.Collection, f docstore.Filter) []string {
		pg, err := c.Find(ctx, docstore.Query{Filter: f})
		if err != nil {
			t.Fatalf("Find %v: %v", f, err)
		}
		var out []string
		for _, d := range pg.Docs {
			out = append(out, d.ID)
		}
		return out
	}
	for _, f := range filters {
		if got, want := ids(c, f), ids(r, f); !reflect.DeepEqual(got, want) {
			t.Errorf("filter %v: postgres %v, reference %v", f, got, want)
		}
	}

	// A unique key held by an expired document that nothing has swept.
	now := time.Now()
	uspecs := []docstore.CollectionSpec{{Name: "u", Indexes: []docstore.Index{
		{Name: "sku", Paths: []docstore.IndexPath{{Path: "sku", Type: docstore.TypeString}}, Unique: true},
		{Name: "exp", Paths: []docstore.IndexPath{{Path: "exp", Type: docstore.TypeTime}}, TTL: true},
	}}}
	ub := dpg.Factory(t, uspecs...)
	us, _ := ub.Store("t1")
	uc, _ := us.Collection("u")
	past := now.Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, err := uc.Put(ctx, "old", []byte(`{"sku":"s","exp":"`+past+`"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Put(ctx, "new", []byte(`{"sku":"s"}`), nil); err != nil {
		t.Fatalf("a live document could not take the key of an expired one: %v", err)
	}
	if _, err := uc.Put(ctx, "dup", []byte(`{"sku":"s"}`), nil); !errors.Is(err, docstore.ErrDuplicate) {
		t.Fatalf("live duplicate: %v", err)
	}
}

// A hand-picked clock: expiry is decided by the backend's clock, not the
// database's.
func TestClock(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	specs := []docstore.CollectionSpec{{Name: "k", Indexes: []docstore.Index{
		{Name: "exp", Paths: []docstore.IndexPath{{Path: "exp", Type: docstore.TypeTime}}, TTL: true},
	}}}
	base, pool := dpg.NewScratch(t, specs...)
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	b, err := dpg.New(ctx, pool, specs, dpg.WithSchema(base.Schema()), dpg.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := b.Store("t")
	c, _ := st.Collection("k")
	if _, err := c.Put(ctx, "x", []byte(`{"exp":"2030-01-01T00:00:10Z"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "x"); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	now = now.Add(10 * time.Second) // exactly the expiry instant: expired
	if _, err := c.Get(ctx, "x"); !errors.Is(err, docstore.ErrNotFound) {
		t.Fatalf("at expiry: %v", err)
	}
}
