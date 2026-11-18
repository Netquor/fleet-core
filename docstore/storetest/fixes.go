package storetest

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"

	"github.com/netquor/fleetcore/docstore"
)

// Rows added after the adversarial review; each pins a case on which the
// adapters once disagreed or one refused with a raw engine error.

// Path segments made only of digits are array positions in MongoDB and object
// keys elsewhere, so none is accepted, in a filter or in a contains probe.
func testNumericPathSegments(e *env) {
	l := e.col("lenient")
	e.put(l, "a", m{"ui": []any{m{"k": "", "n": 0}}, "ua": []any{"é", nil}, "0": "zero", "o": m{"0": "key"}})
	bad := []docstore.Filter{
		docstore.Exists("ui.0", true),
		docstore.Eq("ui.0.k", ""),
		docstore.Eq("ua.0", "é"),
		docstore.Eq("0", "zero"),
		docstore.Eq("o.0", "key"),
		docstore.Eq("a.12.b", "x"),
		docstore.Contains("ui", m{"0": 1}),
		docstore.Contains("ui", m{"k": m{"7": "x"}}),
	}
	for _, f := range bad {
		_, err := l.Find(e.ctx, docstore.Query{Filter: f})
		e.wantErr(err, docstore.ErrInvalid, "Find "+f.String())
		_, err = l.Count(e.ctx, f)
		e.wantErr(err, docstore.ErrInvalid, "Count "+f.String())
	}
	// A segment with a digit and a letter is an ordinary key.
	e.put(l, "b", m{"x1": m{"0a": "v"}, "_0": 1})
	e.expect(l, docstore.Eq("x1.0a", "v"), "b")
	e.expect(l, docstore.Eq("_0", 1), "b")
}

// randText is incompressible printable text, so an index row really is that
// large.
func randText(rng *rand.Rand, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[rng.IntN(len(alphabet))])
	}
	return b.String()
}

// A declared string path is at most MaxIndexedStringBytes and the strings of
// one index total at most MaxIndexKeyBytes, so a B-tree row (Postgres: about
// 2.7 KB with the tenant and the id) always fits. The limits are ErrInvalid on
// every adapter, never a raw engine error.
func testIndexedStringLimits(e *env) {
	rng := rand.New(rand.NewPCG(7, 11))
	items := e.col("items")
	long := randText(rng, docstore.MaxIndexedStringBytes)
	e.put(items, "ok", m{"name": long, "opt": long})
	got, err := items.Get(e.ctx, "ok")
	if err != nil || !strings.Contains(string(got.Body), long) {
		e.t.Fatalf("a string at the limit did not round trip: %v", err)
	}
	for _, n := range []int{docstore.MaxIndexedStringBytes + 1, 2800, 4000, 100000} {
		_, err := items.Put(e.ctx, "toolong", jb(m{"name": randText(rng, n)}), nil)
		e.wantErr(err, docstore.ErrInvalid, fmt.Sprintf("a %d byte indexed string", n))
	}
	// An undeclared path may hold any size.
	e.put(items, "free", m{"note": randText(rng, 50000)})
	// An array path is held to the same per-string limit.
	_, err = items.Put(e.ctx, "tagslong", jb(m{"tags": []any{"a", randText(rng, docstore.MaxIndexedStringBytes+1)}}), nil)
	e.wantErr(err, docstore.ErrInvalid, "a long string in an indexed array")
	// Multi-byte text counts in bytes.
	_, err = items.Put(e.ctx, "multibyte", jb(m{"name": strings.Repeat("é", docstore.MaxIndexedStringBytes/2+1)}), nil)
	e.wantErr(err, docstore.ErrInvalid, "a multi-byte string over the byte limit")

	// One unique index over four paths: three long strings fit, four do not,
	// even on a tenant and an id of the largest size.
	tenant := "w" + strings.Repeat("t", 500)
	w := e.colIn(tenant, "wide")
	id := strings.Repeat("i", 500)
	three := m{"a": randText(rng, 512), "b": randText(rng, 512), "c": randText(rng, 512), "d": ""} // a document missing a path is exempt from a unique index, so d is set (empty is a value)
	if _, err := w.Put(e.ctx, id, jb(three), nil); err != nil {
		e.t.Fatalf("three strings of %d bytes at the largest tenant and id: %v", docstore.MaxIndexedStringBytes, err)
	}
	_, err = w.Put(e.ctx, "dup", jb(three), nil)
	e.wantErr(err, docstore.ErrDuplicate, "the unique index over long strings is enforced")
	four := m{"a": randText(rng, 512), "b": randText(rng, 512), "c": randText(rng, 512), "d": randText(rng, 512)}
	_, err = w.Put(e.ctx, "four", jb(four), nil)
	e.wantErr(err, docstore.ErrInvalid, "four long strings in one index")
	four["d"] = ""
	if _, err := w.Put(e.ctx, "four", jb(four), nil); err != nil {
		e.t.Fatalf("three long strings and a short one: %v", err)
	}
}

// A body holds at most MaxBodyValues values: BSON writes a small number in
// up to 17 bytes, so the count (not only the byte size) bounds what MongoDB
// can store. Over the cap is ErrInvalid everywhere; just under it is stored.
func testBodyValueLimit(e *env) {
	c := e.col("lenient")
	arr := func(n int) json.RawMessage {
		var b strings.Builder
		b.WriteString(`{"m":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("7")
		}
		b.WriteString("]}")
		return json.RawMessage(b.String())
	}
	// 1.3 million small numbers: 2.6 MB of JSON, about 21 MB of BSON.
	_, err := c.Put(e.ctx, "huge", arr(1_300_000), nil)
	e.wantErr(err, docstore.ErrInvalid, "1.3 million values")
	_, err = c.Put(e.ctx, "edge", arr(docstore.MaxBodyValues), nil)
	e.wantErr(err, docstore.ErrInvalid, "the array plus the object over the value cap")
	if _, err := c.Put(e.ctx, "big", arr(docstore.MaxBodyValues-2), nil); err != nil {
		e.t.Fatalf("a body at the value cap: %v", err)
	}
	got, err := c.Get(e.ctx, "big")
	if err != nil || len(got.Body) < docstore.MaxBodyValues {
		e.t.Fatalf("a body at the value cap did not round trip: %v", err)
	}
	if _, err := c.Get(e.ctx, "huge"); err == nil {
		e.t.Fatal("a rejected Put left a document")
	}
}

// eq and ne with a null operand are defined only on a declared non-array
// path. On an array path, or on an undeclared path (which may hold arrays),
// engines disagree about null elements and about keys missing inside
// elements, so the port refuses the filter; exists says what is meant.
func testNullOperandsNeedScalarPath(e *env) {
	items := e.col("items")
	e.putRaw(items, "a", json.RawMessage(`{"tags":["日本",null],"scope":[{"id":"x"},{"type":"t"}]}`))
	l := e.col("lenient")
	e.put(l, "a", m{"ui": []any{m{"k": "b", "sub": m{}}, m{"k": "ab", "n": 3}}, "plain": "p"})
	e.put(l, "b", m{"ui": []any{}})
	for _, f := range []docstore.Filter{
		docstore.Eq("tags", nil),
		docstore.Ne("tags", nil),
		docstore.Eq("scope.id", nil),
		docstore.Ne("scope.type", nil),
	} {
		_, err := items.Find(e.ctx, docstore.Query{Filter: f})
		e.wantErr(err, docstore.ErrInvalid, "Find "+f.String())
		_, err = items.Count(e.ctx, f)
		e.wantErr(err, docstore.ErrInvalid, "Count "+f.String())
	}
	for _, f := range []docstore.Filter{
		docstore.Eq("ui.sub.x", nil),
		docstore.Eq("ui.n", nil),
		docstore.Eq("ui.k", nil),
		docstore.Ne("ui.k", nil),
		docstore.Eq("plain", nil),
		docstore.Ne("missing", nil),
		docstore.Not(docstore.Eq("ui.tags", nil)),
		docstore.And(docstore.Eq("n", nil), docstore.Eq("ui.k", nil)),
	} {
		_, err := l.Find(e.ctx, docstore.Query{Filter: f})
		e.wantErr(err, docstore.ErrInvalid, "Find "+f.String())
	}
	// A strict collection still reports the undeclared path first.
	_, err := items.Find(e.ctx, docstore.Query{Filter: docstore.Eq("nickname", nil)})
	e.wantErr(err, docstore.ErrUndeclaredPath, "null on an undeclared path in a strict collection")
	// A declared non-array path, even in a lenient collection, keeps null.
	e.expect(l, docstore.Eq("n", nil), "a", "b")
	e.expect(l, docstore.Ne("n", nil))
	// exists is the portable way to ask about arrays and nested keys.
	e.expect(items, docstore.Exists("tags", true), "a")
	e.expect(l, docstore.Exists("ui.sub", true), "a")
	e.expect(l, docstore.Exists("ui.sub", false), "b")
}

// contains has caps every adapter shares: at most 7 path segments, and at
// most MaxContainsLeaves probe leaves in one filter (Postgres binds a
// parameter per leaf and per path variant).
func testContainsLimits(e *env) {
	l := e.col("lenient")
	e.put(l, "a", m{"a": m{"b": m{"c": m{"d": m{"e": m{"f": []any{"x"}}}}}}, "o": []any{m{"k0": "v", "k1": "w"}}})
	e.expect(l, docstore.Contains("a.b.c.d.e.f", "x"), "a") // 6 segments
	e.expect(l, docstore.Contains("a.b.c.d.e.f.g", "x"))    // 7 segments
	_, err := l.Count(e.ctx, docstore.Contains("a.b.c.d.e.f.g.h", "x"))
	e.wantErr(err, docstore.ErrInvalid, "contains on an 8 segment path")

	probe := func(n int) map[string]any {
		out := map[string]any{}
		for i := 0; i < n; i++ {
			out[fmt.Sprintf("k%d", i)] = "v"
		}
		return out
	}
	e.expect(l, docstore.Contains("o", probe(2)))
	e.expect(l, docstore.Contains("o", probe(docstore.MaxContainsLeaves)))
	_, err = l.Count(e.ctx, docstore.Contains("o", probe(docstore.MaxContainsLeaves+1)))
	e.wantErr(err, docstore.ErrInvalid, "one probe over the leaf cap")
	_, err = l.Count(e.ctx, docstore.Or(docstore.Contains("o", probe(200)), docstore.Contains("o", probe(100))))
	e.wantErr(err, docstore.ErrInvalid, "two probes over the leaf cap together")
	var many []docstore.Filter
	for i := 0; i < 64; i++ {
		many = append(many, docstore.Contains("o", probe(4))) // 256 leaves, 65 nodes
	}
	e.expect(l, docstore.Or(many...))
	many = append(many, docstore.Contains("o", m{"k0": "v"}))
	_, err = l.Count(e.ctx, docstore.Or(many...))
	e.wantErr(err, docstore.ErrInvalid, "257 leaves in one filter")
	// The reviewer's case: 200 contains nodes with 400 keys each.
	var big []docstore.Filter
	for i := 0; i < 200; i++ {
		big = append(big, docstore.Contains("o", probe(400)))
	}
	_, err = l.Count(e.ctx, docstore.And(big...))
	e.wantErr(err, docstore.ErrInvalid, "200 large contains nodes")
}
