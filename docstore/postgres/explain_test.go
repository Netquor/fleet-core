package postgres_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netquor/fleetcore/docstore"
	dpg "github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/docstore/storetest"
)

const docsN = 10000

func loadParallel(t *testing.T, c docstore.Collection, n int, body func(i int) (string, string)) {
	t.Helper()
	ctx := context.Background()
	var wg sync.WaitGroup
	errc := make(chan error, 16)
	const workers = 16
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < n; i += workers {
				id, js := body(i)
				if _, err := c.Put(ctx, id, []byte(js), nil); err != nil {
					errc <- fmt.Errorf("put %s: %w", id, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	select {
	case err := <-errc:
		t.Fatal(err)
	default:
	}
}

// At 10,000 documents every declared-path query of the suite's collections
// is served by the index the registry created for it: no sequential scan,
// no sort node where an index gives the order.
func TestExplainUsesIndexes(t *testing.T) {
	requirePG(t)
	ctx := context.Background()
	b, pool := dpg.NewScratch(t, storetest.Specs()...)
	st, _ := b.Store("big")
	other, _ := b.Store("other")
	items, _ := st.Collection("items")
	oitems, _ := other.Collection("items")
	uniq, _ := st.Collection("uniq")
	part, _ := st.Collection("partial")

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	loadParallel(t, items, docsN, func(i int) (string, string) {
		id := fmt.Sprintf("d%05d", i)
		js := fmt.Sprintf(`{"name":"n%d","qty":%d,"price":%d.5,"active":%v,"created":%q,"tags":["tag%d","grp%d"],`+
			`"scope":[{"type":"group","id":"g%d"},{"type":"device","id":"v%d"}],`+
			`"profile":{"address":{"city":"c%d"},"age":%d},"num":%d}`,
			i%1000, i, i, i%2 == 0, base.Add(time.Duration(i)*time.Minute).Format(time.RFC3339), i%500, i%20, i%1000, i%2500, i%200, i%90, i)
		return id, js
	})
	loadParallel(t, oitems, 500, func(i int) (string, string) {
		return fmt.Sprintf("o%d", i), fmt.Sprintf(`{"name":"n%d","qty":%d}`, i%100, i)
	})
	loadParallel(t, uniq, docsN, func(i int) (string, string) {
		return fmt.Sprintf("u%05d", i), fmt.Sprintf(`{"sku":"s%d","grp":"g%d","name":"n%d"}`, i, i%100, i)
	})
	loadParallel(t, part, docsN, func(i int) (string, string) {
		return fmt.Sprintf("p%05d", i), fmt.Sprintf(`{"slug":"slug%d","active":%v}`, i, i%2 == 0)
	})
	for _, tb := range []string{"items", "uniq", "partial"} {
		if _, err := pool.Exec(ctx, "ANALYZE "+b.Schema()+".docs_"+tb); err != nil {
			t.Fatal(err)
		}
	}

	cursor := func(c docstore.Collection, q docstore.Query) docstore.Cursor {
		t.Helper()
		q.Limit = 3
		pg, err := c.Find(ctx, q)
		if err != nil || pg.Next == "" {
			t.Fatalf("cursor query %v: %v %q", q, err, pg.Next)
		}
		return pg.Next
	}
	ts := func(i int) time.Time { return base.Add(time.Duration(i) * time.Minute) }
	tag7 := map[string]any{"type": "group", "id": "g5"}

	type probe struct {
		name  string
		coll  string
		q     docstore.Query
		index string // substring of the index that must appear in the plan
		noSrt bool   // the index must also give the order (no Sort node)
	}
	probes := []probe{
		{"eq string", "items", docstore.Query{Filter: docstore.Eq("name", "n7")}, "docs_items_by_name", false},
		{"eq number", "items", docstore.Query{Filter: docstore.Eq("qty", 4242)}, "docs_items_by_qty", false},
		{"eq float", "items", docstore.Query{Filter: docstore.Eq("price", 4242.5)}, "docs_items_by_price", false},
		{"gt number", "items", docstore.Query{Filter: docstore.Gt("qty", 9900)}, "docs_items_by_qty", false},
		{"lte number", "items", docstore.Query{Filter: docstore.Lte("qty", 30)}, "docs_items_by_qty", false},
		{"range number", "items", docstore.Query{Filter: docstore.And(docstore.Gte("qty", 100), docstore.Lt("qty", 120))}, "docs_items_by_qty", false},
		{"in strings", "items", docstore.Query{Filter: docstore.In("name", "n1", "n2", "n3")}, "docs_items_by_name", false},
		{"in numbers", "items", docstore.Query{Filter: docstore.In("qty", 5, 6, 7)}, "docs_items_by_qty", false},
		{"or of eq", "items", docstore.Query{Filter: docstore.Or(docstore.Eq("name", "n1"), docstore.Eq("name", "n2"))}, "docs_items_by_name", false},
		{"and eq + range", "items", docstore.Query{Filter: docstore.And(docstore.Eq("name", "n7"), docstore.Gt("qty", 5000))}, "docs_items_by_", false},
		{"nested string", "items", docstore.Query{Filter: docstore.Eq("profile.address.city", "c7")}, "docs_items_by_city", false},
		{"nested number", "items", docstore.Query{Filter: docstore.Eq("profile.age", 5)}, "docs_items_by_age", false},
		{"time range", "items", docstore.Query{Filter: docstore.Gt("created", ts(9900))}, "docs_items_by_created", false},
		{"time eq", "items", docstore.Query{Filter: docstore.Eq("created", ts(4242))}, "docs_items_by_created", false},
		{"time in", "items", docstore.Query{Filter: docstore.In("created", ts(1), ts(2))}, "docs_items_by_created", false},
		{"sort number asc", "items", docstore.Query{Sort: docstore.Sort{Path: "qty"}, Limit: 20}, "docs_items_by_qty", true},
		{"sort number desc", "items", docstore.Query{Sort: docstore.Sort{Path: "qty", Desc: true}, Limit: 20}, "docs_items_by_qty", true},
		{"sort string asc", "items", docstore.Query{Sort: docstore.Sort{Path: "name"}, Limit: 20}, "docs_items_by_name", true},
		{"sort string desc", "items", docstore.Query{Sort: docstore.Sort{Path: "name", Desc: true}, Limit: 20}, "docs_items_by_name", true},
		{"sort time asc", "items", docstore.Query{Sort: docstore.Sort{Path: "created"}, Limit: 20}, "docs_items_by_created", true},
		{"sort by id", "items", docstore.Query{Limit: 20}, "docs_items_pkey", true},
		{"sort by id desc", "items", docstore.Query{Sort: docstore.Sort{Desc: true}, Limit: 20}, "docs_items_pkey", true},
		{"keyset by id", "items", docstore.Query{Limit: 20, After: cursor(items, docstore.Query{})}, "docs_items_pkey", true},
		{"keyset number asc", "items", docstore.Query{Sort: docstore.Sort{Path: "qty"}, Limit: 20, After: cursor(items, docstore.Query{Sort: docstore.Sort{Path: "qty"}})}, "docs_items_by_qty", true},
		{"keyset number desc", "items", docstore.Query{Sort: docstore.Sort{Path: "qty", Desc: true}, Limit: 20, After: cursor(items, docstore.Query{Sort: docstore.Sort{Path: "qty", Desc: true}})}, "docs_items_by_qty", true},
		{"keyset string asc", "items", docstore.Query{Sort: docstore.Sort{Path: "name"}, Limit: 20, After: cursor(items, docstore.Query{Sort: docstore.Sort{Path: "name"}})}, "docs_items_by_name", true},
		{"keyset time asc", "items", docstore.Query{Sort: docstore.Sort{Path: "created"}, Limit: 20, After: cursor(items, docstore.Query{Sort: docstore.Sort{Path: "created"}})}, "docs_items_by_created", true},
		{"filter + sort + keyset", "items", docstore.Query{Filter: docstore.Eq("name", "n7"), Sort: docstore.Sort{Path: "name"}, Limit: 3, After: cursor(items, docstore.Query{Filter: docstore.Eq("name", "n7"), Sort: docstore.Sort{Path: "name"}})}, "docs_items_by_name", true},
		{"contains scalar", "items", docstore.Query{Filter: docstore.Contains("tags", "tag7")}, "docs_items_gin", false},
		{"contains object", "items", docstore.Query{Filter: docstore.Contains("scope", tag7)}, "docs_items_gin", false},
		{"contains nested scalar", "items", docstore.Query{Filter: docstore.Contains("scope.id", "g5")}, "docs_items_gin", false},
		{"eq on array path", "items", docstore.Query{Filter: docstore.Eq("tags", "tag7")}, "docs_items_gin", false},
		{"eq on nested array path", "items", docstore.Query{Filter: docstore.Eq("scope.id", "g5")}, "docs_items_gin", false},
		{"in on array path", "items", docstore.Query{Filter: docstore.In("tags", "tag7", "tag8")}, "docs_items_gin", false},
		{"unique one key", "uniq", docstore.Query{Filter: docstore.Eq("sku", "s1234")}, "docs_uniq_sku", false},
		{"unique pair", "uniq", docstore.Query{Filter: docstore.And(docstore.Eq("grp", "g7"), docstore.Eq("name", "n107"))}, "docs_uniq_pair", false},
		{"partial unique", "partial", docstore.Query{Filter: docstore.And(docstore.Eq("active", true), docstore.Eq("slug", "slug42"))}, "docs_partial_slug_active", false},
	}
	for _, p := range probes {
		p := p
		t.Run(p.name, func(t *testing.T) {
			plan, err := b.Explain(ctx, "big", p.coll, p.q)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(plan, "\n")
			t.Logf("plan:\n%s", text)
			if strings.Contains(text, "Seq Scan") {
				t.Errorf("sequential scan:\n%s", text)
			}
			if !strings.Contains(text, p.index) {
				t.Errorf("plan does not use %s:\n%s", p.index, text)
			}
			if p.noSrt && strings.Contains(text, "Sort") {
				t.Errorf("the index should give the order:\n%s", text)
			}
			// The tenant must lead every index condition.
			if !strings.Contains(text, "tenant = ") {
				t.Errorf("plan has no tenant condition:\n%s", text)
			}
		})
	}
}
