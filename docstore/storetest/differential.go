package storetest

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"time"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/docstore/memstore"
)

// testDifferential loads the same random documents into the adapter under
// test and into the in-memory reference, then runs random filters against
// both. It finds divergences the hand-written rows did not think of.
func testDifferential(e *env) {
	oracleBackend, err := memstore.New(Specs())
	if err != nil {
		e.t.Fatal(err)
	}
	oracleStore, _ := oracleBackend.Store("oracle")
	oracle, _ := oracleStore.Collection("items")
	c := e.col("items")
	rng := rand.New(rand.NewPCG(42, 4242))
	pick := func(vs ...any) any { return vs[rng.IntN(len(vs))] }

	for i := 0; i < 160; i++ {
		doc := m{}
		if v := pick("alpha", "beta", "gamma", "Alpha", "", nil, missing{}); v != (missing{}) {
			doc["name"] = v
		}
		if v := pick(-1, 0, 1, 2, 2.5, 3, nil, missing{}); v != (missing{}) {
			doc["qty"] = v
		}
		if v := pick(true, false, nil, missing{}); v != (missing{}) {
			doc["active"] = v
		}
		if v := pick("", "x", "y", nil, missing{}); v != (missing{}) {
			doc["opt"] = v
		}
		if rng.IntN(4) > 0 {
			var tags []any
			for _, t := range []string{"red", "green", "blue"} {
				if rng.IntN(2) == 0 {
					tags = append(tags, t)
				}
			}
			if tags == nil {
				tags = []any{}
			}
			doc["tags"] = tags
		}
		if rng.IntN(3) > 0 {
			scope := []any{}
			for j := rng.IntN(3); j > 0; j-- {
				el := m{}
				if rng.IntN(5) > 0 {
					el["type"] = pick("group", "device")
				}
				if rng.IntN(5) > 0 {
					el["id"] = pick("g1", "g2", "d1")
				}
				scope = append(scope, el)
			}
			doc["scope"] = scope
		}
		if rng.IntN(3) > 0 {
			prof := m{}
			if rng.IntN(3) > 0 {
				prof["address"] = m{"city": pick("Paris", "Berlin", "Rome")}
			}
			if rng.IntN(3) > 0 {
				prof["age"] = pick(20, 30, 40)
			}
			doc["profile"] = prof
		}
		if v := pick("2026-01-01T00:00:00Z", "2026-03-01T12:00:00.250Z", "2026-03-01T14:00:00.250+02:00", "2027-01-01T00:00:00Z", missing{}); v != (missing{}) {
			doc["created"] = v
		}
		id := fmt.Sprintf("r%03d", i)
		e.put(c, id, doc)
		if _, err := oracle.Put(e.ctx, id, jb(doc), nil); err != nil {
			e.t.Fatalf("oracle Put: %v", err)
		}
	}

	var gen func(depth int) docstore.Filter
	gen = func(depth int) docstore.Filter {
		if depth > 0 && rng.IntN(3) == 0 {
			switch rng.IntN(3) {
			case 0:
				return docstore.And(gen(depth-1), gen(depth-1), gen(depth-1))
			case 1:
				return docstore.Or(gen(depth-1), gen(depth-1))
			default:
				return docstore.Not(gen(depth - 1))
			}
		}
		t := func(s string) time.Time { return ts(s) }
		leaves := []docstore.Filter{
			docstore.Eq("name", pick("alpha", "Alpha", "", "zeta", nil)),
			docstore.Ne("name", pick("alpha", "beta", nil)),
			docstore.In("name", "alpha", "gamma"),
			docstore.Gt("name", pick("a", "alpha", "B")),
			docstore.Lte("name", pick("beta", "")),
			docstore.Eq("qty", pick(0, 1, 2.5, nil, 7)),
			docstore.Ne("qty", pick(0, 1, nil)),
			docstore.Gt("qty", pick(-1, 0, 2)),
			docstore.Gte("qty", pick(1, 2.5)),
			docstore.Lt("qty", pick(0, 3)),
			docstore.Lte("qty", pick(-1, 2)),
			docstore.In("qty", 0, 2, 3),
			docstore.Eq("active", pick(true, false, nil)),
			docstore.Ne("active", true),
			docstore.Exists("active", true),
			docstore.Exists("opt", false),
			docstore.Eq("opt", pick("", "x", nil)),
			docstore.Ne("opt", pick("x", nil)),
			docstore.Eq("profile.address.city", pick("Paris", "Rome", nil)),
			docstore.Gt("profile.age", pick(20, 30)),
			docstore.Exists("profile.age", pick(true, false).(bool)),
			docstore.Contains("tags", pick("red", "green", "blue", "pink")),
			docstore.Eq("tags", pick("red", "blue")),
			docstore.Ne("tags", pick("green")),
			docstore.In("tags", "red", "green"),
			docstore.Exists("tags", pick(true, false).(bool)),
			docstore.Contains("scope", m{"type": pick("group", "device")}),
			docstore.Contains("scope", m{"type": pick("group", "device"), "id": pick("g1", "d1")}),
			docstore.Eq("scope.id", pick("g1", "g2", "d1")),
			docstore.Exists("scope.id", pick(true, false).(bool)),
			docstore.Gt("created", t(pick("2026-02-01T00:00:00Z", "2026-03-01T12:00:00.250Z").(string))),
			docstore.Lte("created", t("2026-03-01T12:00:00.250Z")),
			docstore.Eq("created", t("2026-03-01T12:00:00.250Z")),
			docstore.Exists("created", false),
		}
		return leaves[rng.IntN(len(leaves))]
	}

	for i := 0; i < 200; i++ {
		f := gen(2)
		want := e.ids(oracle, f)
		got := e.ids(c, f)
		if !reflect.DeepEqual(got, want) {
			e.t.Fatalf("filter %v: adapter returned %v, reference %v", f, got, want)
		}
		n, err := c.Count(e.ctx, f)
		if err != nil || n != int64(len(want)) {
			e.t.Fatalf("Count %v = %d, %v; reference %d", f, n, err, len(want))
		}
		q := docstore.Query{Filter: f, Sort: docstore.Sort{Path: "qty", Desc: i%2 == 0}, Limit: 7}
		if g, w := e.allPages(c, q), e.allPages(oracle, q); !reflect.DeepEqual(g, w) {
			e.t.Fatalf("sorted paging %v: adapter %v, reference %v", f, g, w)
		}
	}
}

type missing struct{}
