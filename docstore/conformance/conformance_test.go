// Package conformance runs the one conformance suite against every adapter
// in one go, and compares the adapters with each other on a larger random
// corpus, so a behavior that the suite does not pin down but two adapters
// disagree on shows up here.
//
//	MONGO_TEST_URI=... PG_TEST_URL=... go test ./docstore/conformance/
package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/docstore/memstore"
	dmongo "github.com/netquor/fleetcore/docstore/mongo"
	dpg "github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/docstore/storetest"
)

type adapter struct {
	name    string
	env     string
	factory docstore.Factory
}

func adapters() []adapter {
	return []adapter{
		{"memstore", "", memstore.Factory},
		{"mongo", dmongo.TestURIEnv, dmongo.Factory},
		{"postgres", dpg.TestURLEnv, dpg.Factory},
	}
}

func need(t *testing.T, a adapter) {
	t.Helper()
	if a.env != "" && os.Getenv(a.env) == "" {
		t.Skipf("%s is not set", a.env)
	}
}

// The suite, once per adapter.
func TestSuiteOnEveryAdapter(t *testing.T) {
	for _, a := range adapters() {
		a := a
		t.Run(a.name, func(t *testing.T) {
			need(t, a)
			storetest.Run(t, a.factory)
		})
	}
}

type m = map[string]any

func jb(x any) []byte {
	b, err := json.Marshal(x)
	if err != nil {
		panic(err)
	}
	return b
}

// corpus is a deterministic set of documents that leans on the places where
// engines differ: null and missing at every depth, empty strings and arrays,
// byte-order and Unicode strings, numbers with and without a fraction, times
// with offsets and fractions, arrays of objects with arrays inside.
func corpus(n int) map[string][]byte {
	rng := rand.New(rand.NewPCG(7, 77))
	pick := func(vs ...any) any { return vs[rng.IntN(len(vs))] }
	type missing struct{}
	out := map[string][]byte{}
	for i := 0; i < n; i++ {
		d := m{}
		set := func(k string, vs ...any) {
			if v := pick(vs...); v != (missing{}) {
				d[k] = v
			}
		}
		set("name", "alpha", "Alpha", "ALPHA", "beta", "álpha", "é", "Z", "z", "~", "_", "10", "9", "", " ", nil, missing{}, missing{})
		set("qty", -1, 0, 1, 1.0, 2, 2.5, 3, 10, 9, 1e2, 0.1, 0.2, 0.30000000000000004, 9007199254740991, -9007199254740992, nil, missing{})
		set("price", 0.1, 0.2, 1.005, 1e-7, 123456.789, 3.14159265358979, nil, missing{})
		set("active", true, false, nil, missing{})
		set("opt", "", "x", "y", nil, missing{}, missing{})
		set("num", 0, -0.0, 5, 5.0, 1e15, nil, missing{})
		set("created", "2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00", "2026-03-01T12:00:00.250Z", "2026-03-01T14:00:00.250+02:00",
			"2026-03-01T12:00:00.123456789Z", "2026-03-01T12:00:00.1239Z", "2027-01-01T00:00:00Z", "1999-12-31T23:59:59.999Z", nil, missing{})
		if rng.IntN(4) > 0 {
			tags := []any{}
			for _, t := range []string{"red", "green", "blue", "", "Red"} {
				if rng.IntN(3) == 0 {
					tags = append(tags, t)
				}
			}
			d["tags"] = tags
		} else if rng.IntN(2) == 0 {
			d["tags"] = pick("red", nil)
		}
		if rng.IntN(3) > 0 {
			scope := []any{}
			for j := rng.IntN(4); j > 0; j-- {
				el := m{}
				if rng.IntN(5) > 0 {
					el["type"] = pick("group", "device", nil)
				}
				if rng.IntN(5) > 0 {
					el["id"] = pick("g1", "g2", "d1", "")
				}
				scope = append(scope, el)
			}
			d["scope"] = scope
		}
		if rng.IntN(3) > 0 {
			prof := m{}
			if rng.IntN(3) > 0 {
				prof["address"] = pick(m{"city": pick("Paris", "Berlin", "Rome", nil)}, m{}, nil)
			}
			if rng.IntN(3) > 0 {
				prof["age"] = pick(20, 30, 40, 40.5, nil)
			}
			d["profile"] = prof
		}
		out[fmt.Sprintf("c%04d", i)] = jb(d)
	}
	return out
}

func ts(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return t
}

func filters(rng *rand.Rand, n int) []docstore.Filter {
	pick := func(vs ...any) any { return vs[rng.IntN(len(vs))] }
	var gen func(depth int) docstore.Filter
	gen = func(depth int) docstore.Filter {
		if depth > 0 && rng.IntN(3) == 0 {
			switch rng.IntN(3) {
			case 0:
				return docstore.And(gen(depth-1), gen(depth-1))
			case 1:
				return docstore.Or(gen(depth-1), gen(depth-1))
			default:
				return docstore.Not(gen(depth - 1))
			}
		}
		t := func(s ...string) time.Time { return ts(s[rng.IntN(len(s))]) }
		leaves := []docstore.Filter{
			docstore.Eq("name", pick("alpha", "Alpha", "", "zeta", "álpha", "é", "é", nil)),
			docstore.Ne("name", pick("alpha", "beta", "", nil)),
			docstore.In("name", pick("alpha", "Z"), pick("z", "10", "~")),
			docstore.Gt("name", pick("a", "alpha", "B", "Z", "~", "é")),
			docstore.Gte("name", pick("Z", "_", "9", "")),
			docstore.Lt("name", pick("beta", "a", "é", "z")),
			docstore.Lte("name", pick("ALPHA", "")),
			docstore.Eq("qty", pick(0, 1, 2.5, nil, 7, 0.1, 100, 9007199254740991)),
			docstore.Ne("qty", pick(0, 1, nil)),
			docstore.Gt("qty", pick(-1, 0, 2, 0.1, 9)),
			docstore.Gte("qty", pick(1, 2.5, 0.30000000000000004)),
			docstore.Lt("qty", pick(0, 3, 10, 0.3)),
			docstore.Lte("qty", pick(-1, 2, 1e2)),
			docstore.In("qty", 0, 2, pick(3, 9, 10)),
			docstore.Eq("price", pick(0.1, 1.005, 1e-7, 3.14159265358979)),
			docstore.Lt("price", pick(0.2, 1.0, 1e-6)),
			docstore.Eq("num", pick(0, 5, 1e15)),
			docstore.Eq("active", pick(true, false, nil)),
			docstore.Ne("active", pick(true, false)),
			docstore.Exists("active", pick(true, false).(bool)),
			docstore.Exists("opt", pick(true, false).(bool)),
			docstore.Eq("opt", pick("", "x", nil)),
			docstore.Ne("opt", pick("x", nil)),
			docstore.Eq("profile.address.city", pick("Paris", "Rome", nil)),
			docstore.Gt("profile.age", pick(20, 30, 40.25)),
			docstore.Exists("profile.age", pick(true, false).(bool)),
			docstore.Exists("profile.address.city", pick(true, false).(bool)),
			docstore.Contains("tags", pick("red", "green", "blue", "pink", "", "Red")),
			docstore.Eq("tags", pick("red", "blue", "", "Red")),
			docstore.Ne("tags", pick("green", "red")),
			docstore.In("tags", pick("red", "pink"), pick("green", "")),
			docstore.Exists("tags", pick(true, false).(bool)),
			docstore.Contains("scope", m{"type": pick("group", "device")}),
			docstore.Contains("scope", m{"type": pick("group", "device"), "id": pick("g1", "d1", "")}),
			docstore.Contains("scope.id", pick("g1", "d1")),
			docstore.Eq("scope.id", pick("g1", "g2", "d1", "")),
			docstore.Ne("scope.type", pick("group", "device")),
			docstore.Exists("scope.id", pick(true, false).(bool)),
			docstore.Gt("created", t("2026-02-01T00:00:00Z", "2026-03-01T12:00:00.250Z", "2026-03-01T12:00:00.123Z", "2026-03-01T12:00:00.124Z")),
			docstore.Lte("created", t("2026-03-01T12:00:00.250Z", "2026-01-01T00:00:00Z")),
			docstore.Eq("created", t("2026-03-01T12:00:00.250Z", "2026-01-01T00:00:00Z", "2026-03-01T12:00:00.123Z", "2026-03-01T12:00:00.1239Z")),
			docstore.In("created", t("2026-03-01T12:00:00.250Z"), t("1999-12-31T23:59:59.999Z", "2027-01-01T00:00:00Z")),
			docstore.Exists("created", pick(true, false).(bool)),
		}
		return leaves[rng.IntN(len(leaves))]
	}
	out := make([]docstore.Filter, n)
	for i := range out {
		out[i] = gen(2)
	}
	return out
}

func allIDs(ctx context.Context, t *testing.T, c docstore.Collection, q docstore.Query) []string {
	t.Helper()
	var out []string
	q.Limit = 11
	for pages := 0; pages < 500; pages++ {
		pg, err := c.Find(ctx, q)
		if err != nil {
			t.Fatalf("Find %v: %v", q.Filter, err)
		}
		for _, d := range pg.Docs {
			out = append(out, d.ID)
		}
		if pg.Next == "" {
			return out
		}
		q.After = pg.Next
	}
	t.Fatalf("paging did not end")
	return nil
}

func semantic(b []byte) any {
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		return err.Error()
	}
	return x
}

// Every adapter returns the same documents, the same filter results, the same
// orders and the same counts for the same data.
func TestAdaptersAgree(t *testing.T) {
	ctx := context.Background()
	var live []adapter
	for _, a := range adapters() {
		if a.env != "" && os.Getenv(a.env) == "" {
			t.Logf("%s skipped: %s is not set", a.name, a.env)
			continue
		}
		live = append(live, a)
	}
	if len(live) < 2 {
		t.Skip("need at least two adapters")
	}
	docs := corpus(300)
	cols := map[string]docstore.Collection{}
	for _, a := range live {
		b := a.factory(t, storetest.Specs()...)
		st, err := b.Store("agree")
		if err != nil {
			t.Fatal(err)
		}
		c, err := st.Collection("items")
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, 0, len(docs))
		for id := range docs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if _, err := c.Put(ctx, id, docs[id], nil); err != nil {
				t.Fatalf("%s: Put %s %s: %v", a.name, id, docs[id], err)
			}
		}
		cols[a.name] = c
	}
	ref := live[0]
	// Bodies: semantically equal everywhere.
	for id := range docs {
		var want any
		for i, a := range live {
			d, err := cols[a.name].Get(ctx, id)
			if err != nil {
				t.Fatalf("%s: Get %s: %v", a.name, id, err)
			}
			got := semantic(d.Body)
			if i == 0 {
				want = got
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("body %s differs: %s %s, %s %s", id, ref.name, d.Body, a.name, d.Body)
			}
		}
	}
	rng := rand.New(rand.NewPCG(99, 999))
	sorts := []docstore.Sort{{}, {Desc: true}, {Path: "name"}, {Path: "name", Desc: true}, {Path: "qty"}, {Path: "qty", Desc: true},
		{Path: "created"}, {Path: "created", Desc: true}, {Path: "opt"}, {Path: "active", Desc: true}, {Path: "profile.age"}, {Path: "price", Desc: true}}
	disagreements := 0
	for i, f := range filters(rng, 700) {
		var wantIDs []string
		var wantN int64
		for j, a := range live {
			c := cols[a.name]
			ids := allIDs(ctx, t, c, docstore.Query{Filter: f, Sort: sorts[i%len(sorts)]})
			n, err := c.Count(ctx, f)
			if err != nil {
				t.Fatalf("%s: Count %v: %v", a.name, f, err)
			}
			if int(n) != len(ids) {
				t.Errorf("%s: Count %v = %d but Find returns %d", a.name, f, n, len(ids))
			}
			if j == 0 {
				wantIDs, wantN = ids, n
				continue
			}
			if !reflect.DeepEqual(ids, wantIDs) || n != wantN {
				disagreements++
				if disagreements <= 10 {
					t.Errorf("filter %v sort %v: %s %v (%d) vs %s %v (%d)", f, sorts[i%len(sorts)], ref.name, wantIDs, wantN, a.name, ids, n)
				}
			}
		}
	}
	if disagreements > 0 {
		t.Errorf("%d disagreements", disagreements)
	}
	if testing.Verbose() {
		var names []string
		for _, a := range live {
			names = append(names, a.name)
		}
		t.Logf("compared %s on %d documents and 700 filters with paged sorts", strings.Join(names, ", "), len(docs))
	}
}
