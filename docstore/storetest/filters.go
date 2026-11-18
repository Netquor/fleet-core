package storetest

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/netquor/fleetcore/docstore"
)

type m = map[string]any

func (e *env) fixture() docstore.Collection {
	c := e.col("items")
	e.put(c, "d1", m{"name": "alpha", "qty": 1, "price": 1.5, "active": true, "created": "2026-01-01T00:00:00.000Z",
		"tags": []any{"red", "blue"}, "opt": "x",
		"scope":   []any{m{"type": "group", "id": "g1"}, m{"type": "device", "id": "d1"}},
		"profile": m{"address": m{"city": "Paris"}, "age": 30}})
	e.put(c, "d2", m{"name": "beta", "qty": 2, "price": 2.5, "active": false, "created": "2026-02-01T00:00:00Z",
		"tags": []any{"blue"}, "opt": nil,
		"scope":   []any{m{"type": "group", "id": "g2"}},
		"profile": m{"address": m{"city": "Berlin"}, "age": 25}})
	e.put(c, "d3", m{"name": "gamma", "qty": 3, "price": 10, "active": true, "created": "2026-03-01T00:00:00Z",
		"tags": []any{}, "scope": []any{}, "profile": m{"address": m{"city": "Paris"}}})
	e.put(c, "d4", m{"name": "delta", "qty": 3, "price": 0, "tags": []any{"green", "red"}, "opt": "",
		"scope":   []any{m{"type": "device", "id": "g1"}},
		"profile": m{"age": 40}})
	e.put(c, "d5", m{"name": "Alpha", "qty": -4, "price": -1.25, "active": true})
	return c
}

func testOperatorsNested(e *env) {
	c := e.fixture()
	e.expect(c, docstore.Filter{}, "d1", "d2", "d3", "d4", "d5")
	e.expect(c, docstore.Eq("name", "alpha"), "d1")
	e.expect(c, docstore.Eq("name", "Alpha"), "d5")
	e.expect(c, docstore.Ne("name", "alpha"), "d2", "d3", "d4", "d5")
	e.expect(c, docstore.Eq("qty", 3), "d3", "d4")
	e.expect(c, docstore.Ne("qty", 3), "d1", "d2", "d5")
	e.expect(c, docstore.Gt("qty", 2), "d3", "d4")
	e.expect(c, docstore.Gte("qty", 2), "d2", "d3", "d4")
	e.expect(c, docstore.Lt("qty", 2), "d1", "d5")
	e.expect(c, docstore.Lte("qty", 1), "d1", "d5")
	e.expect(c, docstore.Gt("price", 1.5), "d2", "d3")
	e.expect(c, docstore.Lte("price", 0), "d4", "d5")
	e.expect(c, docstore.Gt("name", "beta"), "d3", "d4") // gamma, delta
	e.expect(c, docstore.Lt("name", "b"), "d1", "d5")    // alpha, Alpha
	// Nested paths, three deep.
	e.expect(c, docstore.Eq("profile.address.city", "Paris"), "d1", "d3")
	e.expect(c, docstore.Ne("profile.address.city", "Paris"), "d2", "d4", "d5")
	e.expect(c, docstore.Exists("profile.address.city", true), "d1", "d2", "d3")
	e.expect(c, docstore.Exists("profile.address.city", false), "d4", "d5")
	e.expect(c, docstore.Gt("profile.age", 26), "d1", "d4")
	e.expect(c, docstore.Lte("profile.age", 25), "d2")
	// in
	e.expect(c, docstore.In("name", "alpha", "gamma", "nope"), "d1", "d3")
	e.expect(c, docstore.In("qty", 1, 3), "d1", "d3", "d4")
	e.expect(c, docstore.In("qty", 99))
	e.expect(c, docstore.In("name"))
	// bool
	e.expect(c, docstore.Eq("active", true), "d1", "d3", "d5")
	e.expect(c, docstore.Eq("active", false), "d2")
	e.expect(c, docstore.Ne("active", true), "d2", "d4")
	e.expect(c, docstore.Eq("active", nil), "d4")
	// combinators
	e.expect(c, docstore.And(docstore.Eq("active", true), docstore.Gt("qty", 0)), "d1", "d3")
	e.expect(c, docstore.And(), "d1", "d2", "d3", "d4", "d5")
	e.expect(c, docstore.Or(docstore.Eq("name", "alpha"), docstore.Eq("name", "beta")), "d1", "d2")
	e.expect(c, docstore.Not(docstore.Eq("active", true)), "d2", "d4")
	e.expect(c, docstore.Not(docstore.Not(docstore.Eq("name", "beta"))), "d2")
	e.expect(c, docstore.And(
		docstore.Or(docstore.Eq("name", "alpha"), docstore.Eq("name", "gamma"), docstore.Eq("name", "delta")),
		docstore.Not(docstore.Eq("profile.address.city", "Paris"))), "d4")
	e.expect(c, docstore.Not(docstore.Or(docstore.Gt("qty", 0), docstore.Exists("opt", true))), "d5")
	e.expect(c, docstore.Not(docstore.And(docstore.Eq("active", true), docstore.Lt("qty", 3))), "d2", "d3", "d4")
}

func testArrays(e *env) {
	c := e.fixture()
	// contains a scalar
	e.expect(c, docstore.Contains("tags", "blue"), "d1", "d2")
	e.expect(c, docstore.Contains("tags", "green"), "d4")
	e.expect(c, docstore.Contains("tags", "nope"))
	e.expect(c, docstore.Contains("tags", ""))
	e.expect(c, docstore.Not(docstore.Contains("tags", "blue")), "d3", "d4", "d5")
	// contains a partial object: the keys must match in the same element
	e.expect(c, docstore.Contains("scope", m{"type": "group"}), "d1", "d2")
	e.expect(c, docstore.Contains("scope", m{"type": "group", "id": "g1"}), "d1")
	e.expect(c, docstore.Contains("scope", m{"id": "g1"}), "d1", "d4")
	e.expect(c, docstore.Contains("scope", m{"type": "group", "id": "d1"})) // d1 holds those in different elements
	e.expect(c, docstore.Contains("scope", m{"type": "device", "id": "d1"}), "d1")
	e.expect(c, docstore.Contains("scope", m{"type": "other"}))
	// eq and in on an array path match any element
	e.expect(c, docstore.Eq("tags", "red"), "d1", "d4")
	e.expect(c, docstore.Ne("tags", "red"), "d2", "d3", "d5")
	e.expect(c, docstore.In("tags", "green", "blue"), "d1", "d2", "d4")
	e.expect(c, docstore.Eq("scope.id", "g1"), "d1", "d4")
	e.expect(c, docstore.In("scope.type", "device"), "d1", "d4")
	e.expect(c, docstore.Gt("scope.id", "g1"), "d2") // any element greater
	// exists: an empty array is present
	e.expect(c, docstore.Exists("tags", true), "d1", "d2", "d3", "d4")
	e.expect(c, docstore.Exists("tags", false), "d5")
	e.expect(c, docstore.Exists("scope.id", true), "d1", "d2", "d4")
	// contains is false when the value is not an array
	c2 := e.col("lenient")
	e.put(c2, "s", m{"a": "x", "b": m{"c": "x"}, "d": []any{"x"}})
	e.expect(c2, docstore.Contains("a", "x"))
	e.expect(c2, docstore.Contains("b", m{"c": "x"}))
	e.expect(c2, docstore.Contains("d", "x"), "s")
}

func testNullMissingEmpty(e *env) {
	c := e.col("items")
	e.putRaw(c, "n1", json.RawMessage(`{"opt":"x","num":0,"tags":[],"active":false,"profile":{}}`))
	e.putRaw(c, "n2", json.RawMessage(`{"opt":null,"num":null,"tags":null,"active":null}`))
	e.putRaw(c, "n3", json.RawMessage(`{}`))
	e.putRaw(c, "n4", json.RawMessage(`{"opt":"","num":5,"profile":{"address":{}}}`))
	e.expect(c, docstore.Eq("opt", nil), "n2", "n3")
	e.expect(c, docstore.Ne("opt", nil), "n1", "n4")
	e.expect(c, docstore.Exists("opt", true), "n1", "n2", "n4")
	e.expect(c, docstore.Exists("opt", false), "n3")
	e.expect(c, docstore.Eq("opt", ""), "n4")
	e.expect(c, docstore.Ne("opt", "x"), "n2", "n3", "n4")
	e.expect(c, docstore.Ne("opt", ""), "n1", "n2", "n3")
	e.expect(c, docstore.Eq("num", 0), "n1")
	e.expect(c, docstore.Eq("num", nil), "n2", "n3")
	e.expect(c, docstore.Ne("num", 0), "n2", "n3", "n4")
	e.expect(c, docstore.Gt("num", -1), "n1", "n4")
	e.expect(c, docstore.Lt("num", 100), "n1", "n4")
	e.expect(c, docstore.Not(docstore.Gt("num", -1)), "n2", "n3")
	e.expect(c, docstore.Eq("active", false), "n1")
	e.expect(c, docstore.Eq("active", nil), "n2", "n3", "n4")
	e.expect(c, docstore.Exists("active", true), "n1", "n2")
	e.expect(c, docstore.Exists("tags", true), "n1", "n2")
	e.expect(c, docstore.Exists("profile.address.city", true))
	e.expect(c, docstore.Eq("profile.address.city", nil), "n1", "n2", "n3", "n4")
	e.expect(c, docstore.Lte("opt", ""), "n4") // the empty string is a value that sorts first
	// Null and missing are one thing to a unique-style reader, but a
	// stored null survives a round trip.
	got, _ := c.Get(e.ctx, "n2")
	if !semEqual(got.Body, []byte(`{"opt":null,"num":null,"tags":null,"active":null}`)) {
		e.t.Fatalf("nulls changed: %s", got.Body)
	}
}

func testNumbers(e *env) {
	c := e.col("items")
	raw := map[string]string{
		"i1": `1`, "i1f": `1.0`, "i1e": `1e0`, "i1x": `10e-1`,
		"neg": `-3`, "negf": `-3.5`, "zero": `0`, "negzero": `-0.0`, "z2": `0.0`,
		"p1": `0.1`, "p2": `0.2`, "big": `2.5e3`,
		"max":  `9007199254740992`,
		"max1": `9007199254740991`,
		"min":  `-9007199254740992`,
	}
	for id, v := range raw {
		e.putRaw(c, id, json.RawMessage(`{"num":`+v+`}`))
	}
	e.expect(c, docstore.Eq("num", 1), "i1", "i1e", "i1f", "i1x")
	e.expect(c, docstore.Eq("num", 1.0), "i1", "i1e", "i1f", "i1x")
	e.expect(c, docstore.Eq("num", int8(1)), "i1", "i1e", "i1f", "i1x")
	e.expect(c, docstore.Eq("num", uint16(1)), "i1", "i1e", "i1f", "i1x")
	e.expect(c, docstore.Eq("num", json.Number("1")), "i1", "i1e", "i1f", "i1x")
	e.expect(c, docstore.Eq("num", 0), "negzero", "z2", "zero")
	e.expect(c, docstore.Eq("num", 0.1), "p1")
	e.expect(c, docstore.Eq("num", 0.2), "p2")
	e.expect(c, docstore.Eq("num", -3.5), "negf")
	e.expect(c, docstore.Eq("num", 2500), "big")
	e.expect(c, docstore.Eq("num", float32(0.5)))
	e.expect(c, docstore.Gt("num", 0.1), "big", "i1", "i1e", "i1f", "i1x", "max", "max1", "p2")
	e.expect(c, docstore.Gte("num", 0.1), "big", "i1", "i1e", "i1f", "i1x", "max", "max1", "p1", "p2")
	e.expect(c, docstore.Lt("num", 0), "min", "neg", "negf")
	e.expect(c, docstore.Lte("num", -3), "min", "neg", "negf")
	e.expect(c, docstore.Gt("num", -3.25), "big", "i1", "i1e", "i1f", "i1x", "max", "max1", "neg", "negzero", "p1", "p2", "z2", "zero")
	// Integers are exact up to 2^53.
	e.expect(c, docstore.Eq("num", int64(1)<<53), "max")
	e.expect(c, docstore.Eq("num", int64(1)<<53-1), "max1")
	e.expect(c, docstore.Eq("num", -(int64(1)<<53)), "min")
	e.expect(c, docstore.Gt("num", int64(1)<<53-1), "max")
	e.expect(c, docstore.Lt("num", -(int64(1)<<53)+1), "min")
	// Beyond 2^53 a filter is refused instead of silently inexact.
	for _, v := range []any{int64(1)<<53 + 1, -(int64(1) << 60), uint64(1) << 63, 1e300} {
		_, err := c.Count(e.ctx, docstore.Eq("num", v))
		e.wantErr(err, docstore.ErrInvalid, "filter number beyond 2^53")
	}
	// Types are strict: a string is not a number.
	_, err := c.Count(e.ctx, docstore.Eq("num", "1"))
	e.wantErr(err, docstore.ErrInvalid, "string operand on a number path")
	_, err = c.Count(e.ctx, docstore.Eq("name", 1))
	e.wantErr(err, docstore.ErrInvalid, "number operand on a string path")
	_, err = c.Count(e.ctx, docstore.Eq("active", "true"))
	e.wantErr(err, docstore.ErrInvalid, "string operand on a bool path")
	// Sorting numbers numerically: 1e1 after 9, not lexical.
	c2 := e.col("lenient")
	for i, v := range []int{100, 9, 10, -1, 2} {
		e.put(c2, "x"+string(rune('a'+i)), m{"n": v})
	}
	pg, err := c2.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "n"}})
	if err != nil {
		e.t.Fatal(err)
	}
	var got []float64
	for _, d := range pg.Docs {
		var x struct{ N float64 }
		_ = json.Unmarshal(d.Body, &x)
		got = append(got, x.N)
	}
	if !sort.Float64sAreSorted(got) || len(got) != 5 {
		e.t.Fatalf("numeric sort order = %v", got)
	}
}

func testStringsExact(e *env) {
	c := e.col("items")
	names := map[string]string{
		"s1": "alpha", "s2": "Alpha", "s3": "ALPHA", "s4": "alpha ", "s5": "álpha",
		"s6": "álpha", "s7": "", "s8": "10", "s9": "9", "s10": "alpha\n", "s11": "%", "s12": "al_ha", "s13": "alpha*",
	}
	for id, n := range names {
		e.put(c, id, m{"name": n})
	}
	e.expect(c, docstore.Eq("name", "alpha"), "s1")
	e.expect(c, docstore.Eq("name", "Alpha"), "s2")
	e.expect(c, docstore.Eq("name", "ALPHA"), "s3")
	e.expect(c, docstore.Eq("name", "alpha "), "s4")
	e.expect(c, docstore.Eq("name", "álpha"), "s5")  // composed form only
	e.expect(c, docstore.Eq("name", "álpha"), "s6") // decomposed form only
	e.expect(c, docstore.Eq("name", ""), "s7")
	e.expect(c, docstore.Eq("name", "alpha\n"), "s10")
	e.expect(c, docstore.Eq("name", "%"), "s11")
	e.expect(c, docstore.Eq("name", "al_ha"), "s12")
	e.expect(c, docstore.Eq("name", "alp%"))
	e.expect(c, docstore.Eq("name", "alpha*"), "s13")
	e.expect(c, docstore.In("name", "alpha", "ALPHA"), "s1", "s3")
	// Ordering is by UTF-8 byte order, not by locale.
	type kv struct{ id, n string }
	var all []kv
	for id, n := range names {
		all = append(all, kv{id, n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].n != all[j].n {
			return all[i].n < all[j].n
		}
		return all[i].id < all[j].id
	})
	pg, err := c.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "name"}, Limit: 100})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(pg.Docs) != len(all) {
		e.t.Fatalf("got %d docs, want %d", len(pg.Docs), len(all))
	}
	for i, d := range pg.Docs {
		if d.ID != all[i].id {
			var got []string
			for _, d := range pg.Docs {
				got = append(got, d.ID)
			}
			e.t.Fatalf("sort by name = %v, want byte order starting %q", got, all[i].id)
		}
	}
	e.expect(c, docstore.Gt("name", "Z"), "s1", "s10", "s12", "s13", "s4", "s5", "s6")
	e.expect(c, docstore.Lt("name", "A"), "s11", "s7", "s8", "s9")
	e.expect(c, docstore.Gte("name", "alpha"), "s1", "s10", "s13", "s4", "s5", "s6")
	e.expect(c, docstore.Lte("name", "10"), "s11", "s7", "s8")
}

func testTimes(e *env) {
	c := e.col("items")
	e.putRaw(c, "t1", json.RawMessage(`{"created":"2026-01-01T00:00:00Z"}`))
	e.putRaw(c, "t2", json.RawMessage(`{"created":"2026-01-01T02:00:00.500+02:00"}`)) // 00:00:00.500Z
	e.putRaw(c, "t3", json.RawMessage(`{"created":"2026-06-15T12:30:45.123Z"}`))
	e.putRaw(c, "t4", json.RawMessage(`{"created":"2025-12-31T23:59:59.999Z"}`))
	e.putRaw(c, "t5", json.RawMessage(`{}`))
	e.expect(c, docstore.Eq("created", ts("2026-01-01T00:00:00Z")), "t1")
	e.expect(c, docstore.Eq("created", ts("2026-01-01T01:00:00+01:00")), "t1")
	e.expect(c, docstore.Eq("created", ts("2026-01-01T00:00:00.5Z")), "t2")
	e.expect(c, docstore.Gt("created", ts("2026-01-01T00:00:00Z")), "t2", "t3")
	e.expect(c, docstore.Gte("created", ts("2026-01-01T00:00:00Z")), "t1", "t2", "t3")
	e.expect(c, docstore.Lt("created", ts("2026-01-01T00:00:00Z")), "t4")
	e.expect(c, docstore.Lte("created", ts("2026-01-01T00:00:00.5Z")), "t1", "t2", "t4")
	e.expect(c, docstore.And(docstore.Gte("created", ts("2026-01-01T00:00:00Z")), docstore.Lt("created", ts("2026-02-01T00:00:00Z"))), "t1", "t2")
	e.expect(c, docstore.Exists("created", false), "t5")
	// A string operand on a time path is refused (use time.Time).
	_, err := c.Count(e.ctx, docstore.Eq("created", "2026-01-01T00:00:00Z"))
	e.wantErr(err, docstore.ErrInvalid, "string operand on a time path")
	// Sorting by time is chronological, not lexical (t2 has a +02:00 offset).
	pg, err := c.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "created"}})
	if err != nil {
		e.t.Fatal(err)
	}
	var got []string
	for _, d := range pg.Docs {
		got = append(got, d.ID)
	}
	if strings.Join(got, ",") != "t5,t4,t1,t2,t3" {
		e.t.Fatalf("time sort = %v, want t5,t4,t1,t2,t3", got)
	}
}

func testInvalidFilters(e *env) {
	c := e.fixture()
	bad := []docstore.Filter{
		docstore.Eq("", 1),
		docstore.Eq("a..b", "x"),
		docstore.Eq(".name", "x"),
		docstore.Eq("name.", "x"),
		docstore.Eq("na me", "x"),
		docstore.Eq("name;", "x"),
		docstore.Eq("name'", "x"),
		docstore.Eq(`name"`, "x"),
		docstore.Eq("name-x", "x"),
		docstore.Eq("name)--", "x"),
		docstore.Eq("$where", "x"),
		docstore.Eq("name$ne", "x"),
		docstore.Eq("name->>'x'", "x"),
		docstore.Eq("name\x00", "x"),
		docstore.Exists("a b", true),
		docstore.Eq(strings.Repeat("a", 300), "x"),
		docstore.Or(),
		{Op: docstore.OpNot},
		{Op: "regex", Path: "name", Value: "x"},
		{Op: "$where", Path: "name", Value: "x"},
		docstore.Gt("active", true),
		docstore.Gt("qty", nil),
		docstore.In("name", nil),
		docstore.In("name", "a", 1),
		docstore.Eq("name", []any{"a"}),
		docstore.Eq("name", m{"a": 1}),
		docstore.Contains("tags", nil),
		docstore.Contains("tags", 5),
		docstore.Contains("tags", m{}),
		docstore.Contains("scope", m{}),
		docstore.Contains("scope", m{"id": nil}),
		docstore.Contains("scope", m{"id": []any{"a"}}),
		docstore.Contains("scope", m{"a.b": "x"}),
		docstore.Contains("scope", m{"$gt": "x"}),
		docstore.Contains("name", "alpha"), // not an array path
		docstore.And(docstore.Filter{}),
	}
	for _, f := range bad {
		_, err := c.Find(e.ctx, docstore.Query{Filter: f})
		if !errors.Is(err, docstore.ErrInvalid) {
			e.t.Fatalf("Find %v = %v, want ErrInvalid", f, err)
		}
		if _, err := c.Count(e.ctx, f); !errors.Is(err, docstore.ErrInvalid) {
			e.t.Fatalf("Count %v = %v, want ErrInvalid", f, err)
		}
	}
	deep := docstore.Eq("name", "alpha")
	for i := 0; i < docstore.MaxFilterDepth+4; i++ {
		deep = docstore.Not(deep)
	}
	_, err := c.Count(e.ctx, deep)
	e.wantErr(err, docstore.ErrInvalid, "filter nested too deeply")
	many := make([]any, docstore.MaxInValues+1)
	for i := range many {
		many[i] = "v"
	}
	_, err = c.Count(e.ctx, docstore.In("name", many...))
	e.wantErr(err, docstore.ErrInvalid, "in with too many values")
	// Values are data, never syntax.
	e.put(c, "dollar", m{"name": "$gt"})
	e.put(c, "inj", m{"name": `x' OR '1'='1`})
	e.put(c, "inj2", m{"name": `{"$ne": null}`})
	for _, v := range []string{`'; DROP TABLE x; --`, `" OR 1=1`, `{"$ne": 1}`, `$ne`, `\`, `%`, `_`, "a b"} {
		e.expect(c, docstore.Eq("name", v))
	}
	e.expect(c, docstore.Eq("name", "$gt"), "dollar")
	e.expect(c, docstore.Eq("name", `x' OR '1'='1`), "inj")
	e.expect(c, docstore.Eq("name", `{"$ne": null}`), "inj2")
	e.expect(c, docstore.Contains("tags", `$ne`))
	e.expect(c, docstore.Contains("scope", m{"id": `" or 1=1 --`}))
}

func testUndeclared(e *env) {
	c := e.fixture()
	undeclared := []docstore.Filter{
		docstore.Eq("nickname", "x"),
		docstore.Ne("nickname", "x"),
		docstore.Gt("nickname", "x"),
		docstore.In("nickname", "x"),
		docstore.Exists("nickname", true),
		docstore.Contains("nickname", "x"),
		docstore.Contains("scope", m{"nickname": "x"}),
		docstore.Eq("profile.address.zip", "x"),
		docstore.Eq("profile", "x"),
		docstore.And(docstore.Eq("name", "alpha"), docstore.Eq("nickname", "x")),
		docstore.Not(docstore.Eq("nickname", "x")),
	}
	for _, f := range undeclared {
		_, err := c.Find(e.ctx, docstore.Query{Filter: f})
		if !errors.Is(err, docstore.ErrUndeclaredPath) {
			e.t.Fatalf("Find %v = %v, want ErrUndeclaredPath", f, err)
		}
		if _, err := c.Count(e.ctx, f); !errors.Is(err, docstore.ErrUndeclaredPath) {
			e.t.Fatalf("Count %v = %v, want ErrUndeclaredPath", f, err)
		}
	}
	// Sorting needs a declared path in every mode.
	_, err := c.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "nickname"}})
	e.wantErr(err, docstore.ErrUndeclaredPath, "sort on undeclared path")
	l := e.col("lenient")
	e.put(l, "a", m{"n": 1, "x": m{"y": "v"}, "list": []any{"p", "q"}, "when": "2026-01-01T00:00:00Z"})
	e.put(l, "b", m{"n": 2, "x": m{"y": "w"}, "list": []any{"q"}})
	e.put(l, "c", m{"n": 3})
	e.expect(l, docstore.Eq("x.y", "v"), "a")
	e.expect(l, docstore.Ne("x.y", "v"), "b", "c")
	e.expect(l, docstore.Gt("x.y", "v"), "b")
	e.expect(l, docstore.In("x.y", "v", "w"), "a", "b")
	e.expect(l, docstore.Exists("x.y", false), "c")
	e.expect(l, docstore.Contains("list", "q"), "a", "b")
	e.expect(l, docstore.Eq("list", "p"), "a")
	e.expect(l, docstore.Eq("n", 2), "b")
	e.expect(l, docstore.And(docstore.Eq("list", "q"), docstore.Gt("n", 1)), "b")
	_, err = l.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "x.y"}})
	e.wantErr(err, docstore.ErrUndeclaredPath, "sort on undeclared path in a lenient collection")
	// Time comparisons need a declared time path, even when lenient.
	_, err = l.Count(e.ctx, docstore.Gt("when", ts("2025-01-01T00:00:00Z")))
	e.wantErr(err, docstore.ErrUndeclaredPath, "time operand on an undeclared path")
	var _ = time.Second
}
