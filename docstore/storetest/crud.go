package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/netquor/fleetcore/docstore"
)

func testRoundtripUnicode(e *env) {
	c := e.col("items")
	body := map[string]any{
		"name":   "héllo 世界 🙂 ",
		"note":   "line1\nline2\t\"quoted\" \\ back/slash </script>",
		"k世界":    []any{"ä", "日本語", "🧑‍💻", ""},
		"nested": map[string]any{"emoji": "😀", "n": 1.5, "t": true, "z": nil},
		"qty":    42,
	}
	d := e.put(c, "uni-1", body)
	if d.Rev != 1 || d.ID != "uni-1" {
		e.t.Fatalf("Put = %+v, want id uni-1 rev 1", d)
	}
	got, err := c.Get(e.ctx, "uni-1")
	if err != nil {
		e.t.Fatal(err)
	}
	if got.ID != "uni-1" || got.Rev != 1 {
		e.t.Fatalf("Get = %+v", got)
	}
	if !semEqual(got.Body, jb(body)) {
		e.t.Fatalf("body changed:\n got %s\nwant %s", got.Body, jb(body))
	}
	// Unicode ids too.
	e.put(c, "ключ/文档:1", map[string]any{"name": "x"})
	if _, err := c.Get(e.ctx, "ключ/文档:1"); err != nil {
		e.t.Fatalf("unicode id: %v", err)
	}
}

func testRoundtrip500KB(e *env) {
	c := e.col("items")
	big := strings.Repeat("0123456789abcdef", 500*1024/16)
	arr := make([]any, 200)
	for i := range arr {
		arr[i] = map[string]any{"i": i, "s": strings.Repeat("x", 100)}
	}
	body := map[string]any{"name": "big", "blob": big, "arr": arr}
	e.put(c, "big", body)
	got, err := c.Get(e.ctx, "big")
	if err != nil {
		e.t.Fatal(err)
	}
	if len(got.Body) < 500*1024 || !semEqual(got.Body, jb(body)) {
		e.t.Fatalf("500 KB body did not round trip (got %d bytes)", len(got.Body))
	}
	e.expect(c, docstore.Eq("name", "big"), "big")
	// Replace it with a different big body.
	body["blob"] = strings.Repeat("fedcba98", 500*1024/8)
	d, err := c.Put(e.ctx, "big", jb(body), rev(1))
	if err != nil || d.Rev != 2 {
		e.t.Fatalf("replace big: %+v, %v", d, err)
	}
}

func testRevisionIncrements(e *env) {
	c := e.col("items")
	for want := docstore.Rev(1); want <= 4; want++ {
		d := e.put(c, "r", map[string]any{"name": "r", "qty": int(want)})
		if d.Rev != want {
			e.t.Fatalf("revision %d, want %d", d.Rev, want)
		}
	}
	got, _ := c.Get(e.ctx, "r")
	if got.Rev != 4 || !semEqual(got.Body, jb(map[string]any{"name": "r", "qty": 4})) {
		e.t.Fatalf("Get = %+v %s", got, got.Body)
	}
	// Another id has its own counter.
	if d := e.put(c, "r2", map[string]any{"name": "r2"}); d.Rev != 1 {
		e.t.Fatalf("other id rev %d", d.Rev)
	}
}

func testGetNotFound(e *env) {
	_, err := e.col("items").Get(e.ctx, "nope")
	e.wantErr(err, docstore.ErrNotFound, "Get missing")
}

func testIfRev(e *env) {
	c := e.col("items")
	// Create only: ifRev 0.
	d, err := c.Put(e.ctx, "a", jb(map[string]any{"name": "v1"}), rev(0))
	if err != nil || d.Rev != 1 {
		e.t.Fatalf("create-only on new id: %+v, %v", d, err)
	}
	_, err = c.Put(e.ctx, "a", jb(map[string]any{"name": "dup"}), rev(0))
	e.wantErr(err, docstore.ErrConflict, "create-only on existing id")
	// Matching revision.
	d, err = c.Put(e.ctx, "a", jb(map[string]any{"name": "v2"}), rev(1))
	if err != nil || d.Rev != 2 {
		e.t.Fatalf("ifRev 1: %+v, %v", d, err)
	}
	// Stale and future revisions.
	for _, r := range []int64{1, 3, 99} {
		_, err = c.Put(e.ctx, "a", jb(map[string]any{"name": "stale"}), rev(r))
		e.wantErr(err, docstore.ErrConflict, "ifRev mismatch")
	}
	// A positive ifRev on a missing document is a conflict.
	_, err = c.Put(e.ctx, "missing", jb(map[string]any{"name": "x"}), rev(1))
	e.wantErr(err, docstore.ErrConflict, "ifRev on missing")
	if _, err := c.Get(e.ctx, "missing"); !errors.Is(err, docstore.ErrNotFound) {
		e.t.Fatalf("conflicting Put created a document: %v", err)
	}
	// Failed writes changed nothing.
	got, _ := c.Get(e.ctx, "a")
	if got.Rev != 2 || !semEqual(got.Body, jb(map[string]any{"name": "v2"})) {
		e.t.Fatalf("document changed by failed Puts: %+v %s", got, got.Body)
	}
	// nil ifRev is an upsert.
	d, err = c.Put(e.ctx, "a", jb(map[string]any{"name": "v3"}), nil)
	if err != nil || d.Rev != 3 {
		e.t.Fatalf("upsert: %+v, %v", d, err)
	}
	_, err = c.Put(e.ctx, "a", jb(map[string]any{"name": "neg"}), rev(-1))
	e.wantErr(err, docstore.ErrInvalid, "negative ifRev")
}

func testDelete(e *env) {
	c := e.col("items")
	e.wantErr(c.Delete(e.ctx, "ghost", nil), docstore.ErrNotFound, "Delete missing")
	e.wantErr(c.Delete(e.ctx, "ghost", rev(1)), docstore.ErrNotFound, "Delete missing with ifRev")
	e.put(c, "d", map[string]any{"name": "d"})
	e.put(c, "d", map[string]any{"name": "d2"})
	e.wantErr(c.Delete(e.ctx, "d", rev(1)), docstore.ErrConflict, "Delete stale ifRev")
	if _, err := c.Get(e.ctx, "d"); err != nil {
		e.t.Fatalf("conflicting Delete removed the document: %v", err)
	}
	if err := c.Delete(e.ctx, "d", rev(2)); err != nil {
		e.t.Fatalf("Delete ifRev 2: %v", err)
	}
	_, err := c.Get(e.ctx, "d")
	e.wantErr(err, docstore.ErrNotFound, "Get after delete")
	e.wantErr(c.Delete(e.ctx, "d", nil), docstore.ErrNotFound, "second Delete")
	e.expect(c, docstore.Eq("name", "d2"))
	// The id starts over at revision 1.
	if d := e.put(c, "d", map[string]any{"name": "again"}); d.Rev != 1 {
		e.t.Fatalf("re-created document has rev %d, want 1", d.Rev)
	}
	if err := c.Delete(e.ctx, "d", nil); err != nil {
		e.t.Fatal(err)
	}
}

func testUpdatedAt(e *env) {
	c := e.col("items")
	before := time.Now().Add(-time.Minute)
	d1 := e.put(c, "u", map[string]any{"name": "u"})
	time.Sleep(5 * time.Millisecond)
	d2 := e.put(c, "u", map[string]any{"name": "u2"})
	after := time.Now().Add(time.Minute)
	for _, d := range []docstore.Document{d1, d2} {
		if d.UpdatedAt.Before(before) || d.UpdatedAt.After(after) {
			e.t.Fatalf("UpdatedAt %v is not near now", d.UpdatedAt)
		}
	}
	if d2.UpdatedAt.Before(d1.UpdatedAt) {
		e.t.Fatalf("UpdatedAt went backwards: %v then %v", d1.UpdatedAt, d2.UpdatedAt)
	}
	got, _ := c.Get(e.ctx, "u")
	if got.UpdatedAt.Sub(d2.UpdatedAt).Abs() > time.Second {
		e.t.Fatalf("Get UpdatedAt %v differs from Put %v", got.UpdatedAt, d2.UpdatedAt)
	}
}

func testContextCancelled(e *env) {
	c := e.col("items")
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := c.Get(ctx, "x"); err == nil {
		e.t.Fatalf("Get with a cancelled context succeeded")
	}
	if _, err := c.Put(ctx, "x", jb(map[string]any{"name": "x"}), nil); err == nil {
		e.t.Fatalf("Put with a cancelled context succeeded")
	}
	if _, err := c.Get(e.ctx, "x"); !errors.Is(err, docstore.ErrNotFound) {
		e.t.Fatalf("cancelled Put wrote a document: %v", err)
	}
}

func testUnknownAndBadTenant(e *env) {
	_, err := e.store(e.tenant).Collection("not_declared")
	e.wantErr(err, docstore.ErrInvalid, "unknown collection")
	for _, bad := range []string{"", "a\x1fb", "a\x00b", string([]byte{0xff, 0xfe}), strings.Repeat("t", 600)} {
		_, err := e.h.b.Store(bad)
		e.wantErr(err, docstore.ErrInvalid, "tenant "+docstoreQuote(bad))
	}
}

func docstoreQuote(s string) string {
	if len(s) > 20 {
		s = s[:20]
	}
	return strings.ToValidUTF8(s, "?")
}

func testInvalidInputs(e *env) {
	c := e.col("items")
	good := json.RawMessage(`{"name":"ok"}`)
	for _, id := range []string{"", "a\x1fb", "a\x00b", string([]byte{0xff, 'x'}), strings.Repeat("i", 513)} {
		_, err := c.Put(e.ctx, id, good, nil)
		e.wantErr(err, docstore.ErrInvalid, "Put id "+docstoreQuote(id))
		_, err = c.Get(e.ctx, id)
		e.wantErr(err, docstore.ErrInvalid, "Get id "+docstoreQuote(id))
	}
	deep := strings.Repeat(`{"a":`, docstore.MaxDepth+2) + "1" + strings.Repeat("}", docstore.MaxDepth+2)
	bodies := map[string]string{
		"empty":             ``,
		"not json":          `{"name":`,
		"array":             `[1,2]`,
		"scalar":            `"x"`,
		"null":              `null`,
		"trailing":          `{"name":"x"} {"name":"y"}`,
		"trailing garbage":  `{"name":"x"} x`,
		"nul in string":     `{"name":"a\u0000b"}`,
		"nul in key":        `{"a\u0000b":1}`,
		"dotted key":        `{"a.b":1}`,
		"dollar key":        `{"$set":{"a":1}}`,
		"nested dollar key": `{"x":{"$gt":1}}`,
		"empty key":         `{"":1}`,
		"duplicate key":     `{"name":"a","name":"b"}`,
		"array in array":    `{"m":[[1],[2]]}`,
		"too deep":          deep,
		"huge exponent":     `{"x":1e999}`,
		"invalid utf8":      "{\"name\":\"\xff\"}",
		"too large":         `{"name":"` + strings.Repeat("x", docstore.MaxBodyBytes) + `"}`,
	}
	for name, b := range bodies {
		_, err := c.Put(e.ctx, "bad", json.RawMessage(b), nil)
		if !errors.Is(err, docstore.ErrInvalid) {
			e.t.Fatalf("body %q: got %v, want ErrInvalid", name, err)
		}
	}
	if _, err := c.Get(e.ctx, "bad"); !errors.Is(err, docstore.ErrNotFound) {
		e.t.Fatalf("an invalid Put left a document behind: %v", err)
	}
	// Edge values that are valid: empty object, empty containers, keys that
	// look like operators inside strings, deep but legal nesting.
	e.putRaw(c, "ok1", json.RawMessage(`{}`))
	e.putRaw(c, "ok2", json.RawMessage(`{"a":{},"b":[],"c":"","d":"$set","e":"a.b"}`))
	legal := strings.Repeat(`{"a":`, docstore.MaxDepth/2) + "1" + strings.Repeat("}", docstore.MaxDepth/2)
	e.putRaw(c, "ok3", json.RawMessage(legal))
	got, err := c.Get(e.ctx, "ok2")
	if err != nil || !semEqual(got.Body, []byte(`{"a":{},"b":[],"c":"","d":"$set","e":"a.b"}`)) {
		e.t.Fatalf("empty containers did not round trip: %s %v", got.Body, err)
	}
}

func testDeclaredPathTypes(e *env) {
	c := e.col("items")
	bad := map[string]string{
		"string path holds number":    `{"name":5}`,
		"number path holds string":    `{"qty":"5"}`,
		"bool path holds string":      `{"active":"true"}`,
		"time path holds junk":        `{"created":"yesterday"}`,
		"time path holds number":      `{"created":1700000000}`,
		"scalar path holds array":     `{"name":["a"]}`,
		"scalar path crosses array":   `{"profile":[{"age":3}]}`,
		"array element wrong type":    `{"tags":["red",3]}`,
		"scope id wrong type":         `{"scope":[{"id":7}]}`,
		"number beyond 2^53":          `{"qty":9007199254740994}`,
		"negative number beyond 2^53": `{"qty":-9007199254740994}`,
		"huge float":                  `{"price":1e300}`,
	}
	for name, b := range bad {
		_, err := c.Put(e.ctx, "t", json.RawMessage(b), nil)
		if !errors.Is(err, docstore.ErrInvalid) {
			e.t.Fatalf("%s: %s: got %v, want ErrInvalid", name, b, err)
		}
	}
	good := []string{
		`{"name":null,"qty":null,"tags":null,"scope":null}`,
		`{"created":"2026-01-02T03:04:05.123456789+02:00"}`,
		`{"scope":[{"id":"a"},{"type":"t"},{}],"tags":[]}`,
		`{"qty":9007199254740992,"price":-9007199254740992}`,
		`{"unrelated":{"deep":[1,"a",{"x":null}]},"profile":{"address":null}}`,
	}
	for _, b := range good {
		if _, err := c.Put(e.ctx, "t", json.RawMessage(b), nil); err != nil {
			e.t.Fatalf("%s: %v", b, err)
		}
	}
	// Beyond 2^53 outside a declared path: stored, though possibly rounded
	// to the nearest double (the documented limit).
	e.putRaw(c, "big", json.RawMessage(`{"name":"big","other":9007199254740993}`))
	got, err := c.Get(e.ctx, "big")
	if err != nil {
		e.t.Fatal(err)
	}
	var m struct{ Other float64 }
	if err := json.Unmarshal(got.Body, &m); err != nil || math.Abs(m.Other-9007199254740993) > 2 {
		e.t.Fatalf("big undeclared number = %v, %v", m.Other, err)
	}
}

// concurrently runs n functions at once and returns their errors.
func concurrently(n int, f func(i int) error) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = f(i)
		}(i)
	}
	close(start)
	wg.Wait()
	return errs
}

func testConcurrentIfRev(e *env) {
	c := e.col("items")
	e.put(c, "race", map[string]any{"name": "start", "qty": 0})
	errs := concurrently(20, func(i int) error {
		_, err := c.Put(e.ctx, "race", jb(map[string]any{"name": "w", "qty": i}), rev(1))
		return err
	})
	wins, conflicts := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, docstore.ErrConflict):
			conflicts++
		default:
			e.t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 || conflicts != 19 {
		e.t.Fatalf("%d winners, %d conflicts; want 1 and 19", wins, conflicts)
	}
	got, _ := c.Get(e.ctx, "race")
	if got.Rev != 2 {
		e.t.Fatalf("final rev %d, want 2", got.Rev)
	}
	// Create-only from 20 goroutines: one creator.
	errs = concurrently(20, func(i int) error {
		_, err := c.Put(e.ctx, "fresh", jb(map[string]any{"name": "c", "qty": i}), rev(0))
		return err
	})
	wins = 0
	for _, err := range errs {
		if err == nil {
			wins++
		} else if !errors.Is(err, docstore.ErrConflict) {
			e.t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		e.t.Fatalf("%d creators won, want 1", wins)
	}
	// Delete with ifRev from 20 goroutines: one deleter.
	e.put(c, "gone", map[string]any{"name": "g"})
	errs = concurrently(20, func(i int) error { return c.Delete(e.ctx, "gone", rev(1)) })
	wins = 0
	for _, err := range errs {
		if err == nil {
			wins++
		} else if !errors.Is(err, docstore.ErrConflict) && !errors.Is(err, docstore.ErrNotFound) {
			e.t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		e.t.Fatalf("%d deleters won, want 1", wins)
	}
}

func testConcurrentUpserts(e *env) {
	c := e.col("items")
	errs := concurrently(20, func(i int) error {
		_, err := c.Put(e.ctx, "hot", jb(map[string]any{"name": "hot", "qty": i}), nil)
		return err
	})
	for _, err := range errs {
		if err != nil {
			e.t.Fatal(err)
		}
	}
	got, _ := c.Get(e.ctx, "hot")
	if got.Rev != 20 {
		e.t.Fatalf("after 20 upserts rev is %d, want 20", got.Rev)
	}
}
