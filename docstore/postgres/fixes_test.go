package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/netquor/fleetcore/docstore"
	dpg "github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/docstore/storetest"
)

func str(name string) docstore.IndexPath {
	return docstore.IndexPath{Path: name, Type: docstore.TypeString}
}

// Generated relation names must not collide: CREATE ... IF NOT EXISTS would
// skip the second object silently and a unique index would never exist.
func TestRelationNamesDoNotCollide(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	_, pool := dpg.NewScratch(t, storetest.Specs()[:1]...)
	uniq := func(name string, paths ...docstore.IndexPath) docstore.Index {
		return docstore.Index{Name: name, Paths: paths, Unique: true}
	}
	cases := map[string][]docstore.CollectionSpec{
		"collection and index names run together": {
			{Name: "a", Indexes: []docstore.Index{uniq("b_c", str("x"))}},
			{Name: "a_b", Indexes: []docstore.Index{uniq("c", str("x"))}},
		},
		"an index named gin shadows the GIN index": {
			{Name: "g", Indexes: []docstore.Index{
				{Name: "gin", Paths: []docstore.IndexPath{{Path: "t", Type: docstore.TypeString, Array: true}}},
			}},
		},
		"a TTL index and a unique index named x_ttl": {
			{Name: "tt", Indexes: []docstore.Index{
				{Name: "x", Paths: []docstore.IndexPath{{Path: "e", Type: docstore.TypeTime}}, TTL: true},
				uniq("x_ttl", str("k")),
			}},
		},
		"an index named pkey": {
			{Name: "pk", Indexes: []docstore.Index{uniq("pkey", str("k"))}},
		},
		"an index named like another collection's table": {
			{Name: "a", Indexes: []docstore.Index{uniq("x", str("k"))}},
			{Name: "a_x"},
		},
	}
	for name, specs := range cases {
		_, err := dpg.New(ctx, pool, specs, dpg.WithSchema("docstore_collide_never_made"))
		if !errors.Is(err, docstore.ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
	// Distinct names pass, and both unique indexes exist.
	b, _ := dpg.NewScratch(t,
		docstore.CollectionSpec{Name: "a", Indexes: []docstore.Index{uniq("k", str("x"))}},
		docstore.CollectionSpec{Name: "a_b", Indexes: []docstore.Index{uniq("c", str("x"))}},
	)
	st, _ := b.Store("t")
	for _, n := range []string{"a", "a_b"} {
		c, _ := st.Collection(n)
		if _, err := c.Put(ctx, "1", []byte(`{"x":"v"}`), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Put(ctx, "2", []byte(`{"x":"v"}`), nil); !errors.Is(err, docstore.ErrDuplicate) {
			t.Errorf("%s: second document with the same key: %v", n, err)
		}
	}
}

// The stored index definitions carry no schema name: a schema that was renamed
// (or restored under another name) starts.
func TestSchemaRenamed(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	specs := storetest.Specs()
	b, pool := dpg.NewScratch(t, specs...)
	old := b.Schema()
	renamed := old + "_r"
	if _, err := pool.Exec(ctx, `ALTER SCHEMA "`+old+`" RENAME TO "`+renamed+`"`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS "`+renamed+`" CASCADE`) })
	b2, err := dpg.New(ctx, pool, specs, dpg.WithSchema(renamed))
	if err != nil {
		t.Fatalf("start on a renamed schema: %v", err)
	}
	st, _ := b2.Store("t")
	c, _ := st.Collection("items")
	if _, err := c.Put(ctx, "x", []byte(`{"name":"n"}`), nil); err != nil {
		t.Fatal(err)
	}
}

// After a bulk load of large (TOASTed, incompressible) documents and
// Analyze, contains and eq on array paths use the GIN index: before VACUUM the
// planner chose a sequential scan that detoasted every row.
func TestExplainToastedBodiesAfterAnalyze(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	b, _ := dpg.NewScratch(t, storetest.Specs()...)
	st, _ := b.Store("big")
	items, _ := st.Collection("items")
	loadParallel(t, items, docsN, func(i int) (string, string) {
		rng := rand.New(rand.NewPCG(uint64(i), 3))
		var blob strings.Builder
		const al = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		for k := 0; k < 4096; k++ {
			blob.WriteByte(al[rng.IntN(len(al))])
		}
		return fmt.Sprintf("d%05d", i), fmt.Sprintf(`{"name":"n%d","qty":%d,"tags":["tag%d","grp%d"],"scope":[{"type":"group","id":"g%d"}],"blob":%q}`,
			i%1000, i, i%500, i%20, i%2500, blob.String())
	})
	if err := b.Analyze(ctx); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]docstore.Query{
		"contains scalar": {Filter: docstore.Contains("tags", "tag7")},
		"contains object": {Filter: docstore.Contains("scope", map[string]any{"type": "group", "id": "g5"})},
		"eq array path":   {Filter: docstore.Eq("tags", "tag7")},
		"in array path":   {Filter: docstore.In("tags", "tag7", "tag8")},
		"contains limit":  {Filter: docstore.Contains("tags", "tag7"), Limit: 1},
	} {
		plan, err := b.Explain(ctx, "big", "items", q)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(plan, "\n")
		if strings.Contains(text, "Seq Scan") || !strings.Contains(text, "docs_items_gin") {
			t.Errorf("%s: not served by the GIN index after Analyze:\n%s", name, text)
		}
	}
}
