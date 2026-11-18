package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/netquor/fleetcore/docstore"
)

func testUnique(e *env) {
	c := e.col("uniq")
	e.put(c, "u1", m{"sku": "a", "grp": "g1", "name": "n1"})
	_, err := c.Put(e.ctx, "u2", jb(m{"sku": "a", "grp": "g2", "name": "n2"}), nil)
	e.wantErr(err, docstore.ErrDuplicate, "second document with the same sku")
	if _, err := c.Get(e.ctx, "u2"); !errors.Is(err, docstore.ErrNotFound) {
		e.t.Fatalf("a rejected Put left a document: %v", err)
	}
	// Re-putting the same document keeps its own key.
	if d, err := c.Put(e.ctx, "u1", jb(m{"sku": "a", "grp": "g1", "name": "n1", "more": 1}), nil); err != nil || d.Rev != 2 {
		e.t.Fatalf("update with unchanged key: %+v, %v", d, err)
	}
	// Case sensitive keys differ.
	e.put(c, "u2", m{"sku": "A", "grp": "g2", "name": "n2"})
	// Moving onto another document's key fails and changes nothing.
	_, err = c.Put(e.ctx, "u2", jb(m{"sku": "a", "grp": "g2", "name": "n2"}), rev(1))
	e.wantErr(err, docstore.ErrDuplicate, "update onto an existing key")
	got, _ := c.Get(e.ctx, "u2")
	if got.Rev != 1 || !semEqual(got.Body, jb(m{"sku": "A", "grp": "g2", "name": "n2"})) {
		e.t.Fatalf("failed update changed the document: %+v %s", got, got.Body)
	}
	// Freeing a key (by edit or by delete) lets another document take it.
	e.put(c, "u1", m{"sku": "z", "grp": "g1", "name": "n1"})
	e.put(c, "u2", m{"sku": "a", "grp": "g2", "name": "n2"})
	if err := c.Delete(e.ctx, "u2", nil); err != nil {
		e.t.Fatal(err)
	}
	e.put(c, "u3", m{"sku": "a", "grp": "g3", "name": "n3"})
	// Compound unique index (grp, name).
	_, err = c.Put(e.ctx, "u4", jb(m{"sku": "q", "grp": "g1", "name": "n1"}), nil)
	e.wantErr(err, docstore.ErrDuplicate, "compound key")
	e.put(c, "u4", m{"sku": "q", "grp": "g1", "name": "n9"})
	e.put(c, "u5", m{"sku": "r", "grp": "g9", "name": "n1"})
	// Documents missing a key path, or null there, are exempt.
	e.put(c, "m1", m{"grp": "g1"})
	e.put(c, "m2", m{"grp": "g1"})
	e.put(c, "m3", m{"sku": nil, "grp": nil, "name": nil})
	e.put(c, "m4", m{"sku": nil, "grp": nil, "name": nil})
	e.put(c, "m5", m{"name": "only name"})
	e.put(c, "m6", m{"name": "only name"})
	// The empty string is a value.
	e.put(c, "e1", m{"sku": ""})
	_, err = c.Put(e.ctx, "e2", jb(m{"sku": ""}), nil)
	e.wantErr(err, docstore.ErrDuplicate, "empty string key")
	// Unicode keys are exact.
	e.put(c, "x1", m{"sku": "é"})
	e.put(c, "x2", m{"sku": "é"})
}

func testPartialUnique(e *env) {
	c := e.col("partial")
	e.put(c, "p1", m{"slug": "x", "active": true})
	e.put(c, "p2", m{"slug": "x", "active": false})
	e.put(c, "p4", m{"slug": "x"})
	e.put(c, "p5", m{"slug": "x", "active": nil})
	_, err := c.Put(e.ctx, "p3", jb(m{"slug": "x", "active": true}), nil)
	e.wantErr(err, docstore.ErrDuplicate, "second active slug")
	e.put(c, "p3", m{"slug": "y", "active": true}) // another slug is fine
	e.put(c, "p6", m{"slug": "x", "active": false})
	// Deactivate p1: the slug is free for another active document.
	e.put(c, "p1", m{"slug": "x", "active": false})
	e.put(c, "p7", m{"slug": "x", "active": true})
	// Reactivating p1 now collides with p7.
	_, err = c.Put(e.ctx, "p1", jb(m{"slug": "x", "active": true}), nil)
	e.wantErr(err, docstore.ErrDuplicate, "reactivation")
	// An active document may change slug to a free one.
	e.put(c, "p7", m{"slug": "w", "active": true})
	e.put(c, "p1", m{"slug": "x", "active": true})
	// The partial index does not hide documents from Find.
	e.expect(c, docstore.Eq("slug", "x"), "p1", "p2", "p4", "p5", "p6")
}

func testUniqueConcurrent(e *env) {
	c := e.col("uniq")
	errs := concurrently(12, func(i int) error {
		_, err := c.Put(e.ctx, fmt.Sprintf("c%02d", i), jb(m{"sku": "same", "grp": fmt.Sprintf("g%d", i), "name": "n"}), nil)
		return err
	})
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, docstore.ErrDuplicate):
		default:
			e.t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		e.t.Fatalf("%d documents took a unique key, want 1", wins)
	}
	if n, _ := c.Count(e.ctx, docstore.Eq("sku", "same")); n != 1 {
		e.t.Fatalf("%d documents hold the unique key", n)
	}
}

func testTenantIsolation(e *env) {
	tenants := []string{e.tenant, e.tenant + "2", e.tenant + "-2", strings.ToUpper(e.tenant)}
	items := map[string]docstore.Collection{}
	uniq := map[string]docstore.Collection{}
	for _, tn := range tenants {
		items[tn] = e.colIn(tn, "items")
		uniq[tn] = e.colIn(tn, "uniq")
		// The same id and the same unique key in every tenant.
		e.put(items[tn], "same", m{"name": tn, "qty": 1})
		e.put(items[tn], "only-"+tn, m{"name": tn, "qty": 2, "tags": []any{"t-" + tn}})
		e.put(uniq[tn], "u", m{"sku": "shared-sku", "grp": "g", "name": "n"})
	}
	for _, tn := range tenants {
		c := items[tn]
		got, err := c.Get(e.ctx, "same")
		if err != nil || got.Rev != 1 || !semEqual(got.Body, jb(m{"name": tn, "qty": 1})) {
			e.t.Fatalf("tenant %s sees %+v %s, %v", tn, got, got.Body, err)
		}
		e.expect(c, docstore.Filter{}, "only-"+tn, "same")
		e.expect(c, docstore.Eq("name", tn), "only-"+tn, "same")
		e.expect(c, docstore.Contains("tags", "t-"+tn), "only-"+tn)
		for _, other := range tenants {
			if other != tn {
				e.expect(c, docstore.Eq("name", other))
				e.expect(c, docstore.Contains("tags", "t-"+other))
				if _, err := c.Get(e.ctx, "only-"+other); !errors.Is(err, docstore.ErrNotFound) {
					e.t.Fatalf("tenant %s read %s's document: %v", tn, other, err)
				}
				e.wantErr(c.Delete(e.ctx, "only-"+other, nil), docstore.ErrNotFound, "cross-tenant Delete")
			}
		}
		if n, _ := c.Count(e.ctx, docstore.Filter{}); n != 2 {
			e.t.Fatalf("tenant %s counts %d documents, want 2", tn, n)
		}
		if n, _ := uniq[tn].Count(e.ctx, docstore.Eq("sku", "shared-sku")); n != 1 {
			e.t.Fatalf("tenant %s counts %d shared-sku documents", tn, n)
		}
	}
	// Writes and deletes in one tenant leave the others alone.
	a, b := items[tenants[0]], items[tenants[1]]
	e.put(a, "same", m{"name": "changed", "qty": 5})
	if got, _ := b.Get(e.ctx, "same"); got.Rev != 1 || !semEqual(got.Body, jb(m{"name": tenants[1], "qty": 1})) {
		e.t.Fatalf("a write leaked into another tenant: %+v %s", got, got.Body)
	}
	if err := a.Delete(e.ctx, "same", nil); err != nil {
		e.t.Fatal(err)
	}
	if _, err := b.Get(e.ctx, "same"); err != nil {
		e.t.Fatalf("a delete leaked into another tenant: %v", err)
	}
	// Revisions are per tenant.
	if _, err := b.Put(e.ctx, "same", jb(m{"name": "b2"}), rev(1)); err != nil {
		e.t.Fatalf("ifRev 1 in the second tenant: %v", err)
	}
	// Paging stays inside the tenant.
	pg := e.page(a, docstore.Query{Sort: docstore.Sort{Path: "qty"}, Limit: 1})
	if len(pg.Docs) != 1 || pg.Docs[0].ID != "only-"+tenants[0] {
		e.t.Fatalf("tenant page: %v", pageIDs(pg))
	}
}

func testSchema(e *env) {
	c := e.col("schemaed")
	good := []m{
		{"name": "abc", "qty": 5},
		{"name": "z", "qty": 0, "kind": "a", "tags": []any{"x", "y", "z"}},
		{"name": "abcdefghijklmnopqrst", "qty": 1000, "kind": "b"},
	}
	for i, g := range good {
		e.put(c, fmt.Sprintf("g%d", i), g)
	}
	bad := map[string]string{
		"missing qty":       `{"name":"abc"}`,
		"missing name":      `{"qty":1}`,
		"name pattern":      `{"name":"ABC","qty":1}`,
		"name digits":       `{"name":"a1","qty":1}`,
		"name empty":        `{"name":"","qty":1}`,
		"name too long":     `{"name":"abcdefghijklmnopqrstu","qty":1}`,
		"name null":         `{"name":null,"qty":1}`,
		"name number":       `{"name":5,"qty":1}`,
		"qty string":        `{"name":"abc","qty":"5"}`,
		"qty fraction":      `{"name":"abc","qty":1.5}`,
		"qty negative":      `{"name":"abc","qty":-1}`,
		"qty too big":       `{"name":"abc","qty":1001}`,
		"kind not in enum":  `{"name":"abc","qty":1,"kind":"c"}`,
		"extra property":    `{"name":"abc","qty":1,"zzz":1}`,
		"too many tags":     `{"name":"abc","qty":1,"tags":["a","b","c","d"]}`,
		"tag wrong type":    `{"name":"abc","qty":1,"tags":[1]}`,
		"tags not an array": `{"name":"abc","qty":1,"tags":"a"}`,
		"empty object":      `{}`,
	}
	for name, b := range bad {
		_, err := c.Put(e.ctx, "bad", json.RawMessage(b), nil)
		if !errors.Is(err, docstore.ErrInvalid) {
			e.t.Fatalf("%s: got %v, want ErrInvalid", name, err)
		}
	}
	if _, err := c.Get(e.ctx, "bad"); !errors.Is(err, docstore.ErrNotFound) {
		e.t.Fatalf("a schema failure created a document: %v", err)
	}
	// A failing update leaves the previous revision in place.
	_, err := c.Put(e.ctx, "g0", json.RawMessage(`{"name":"abc","qty":-5}`), rev(1))
	e.wantErr(err, docstore.ErrInvalid, "failing update")
	if got, _ := c.Get(e.ctx, "g0"); got.Rev != 1 || !semEqual(got.Body, jb(good[0])) {
		e.t.Fatalf("failed update changed the document: %+v %s", got, got.Body)
	}
	e.expect(c, docstore.Eq("name", "abc"), "g0")
	// The schema belongs to its collection only.
	e.put(e.col("items"), "free", m{"anything": "goes", "qty": -5})
}

func testTTL(e *env) {
	c := e.col("items")
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	e.put(c, "gone", m{"name": "ttl", "expires": past})
	e.put(c, "live", m{"name": "ttl", "expires": future})
	e.put(c, "none", m{"name": "ttl"})
	_, err := c.Get(e.ctx, "gone")
	e.wantErr(err, docstore.ErrNotFound, "Get of an expired document")
	if got, err := c.Get(e.ctx, "live"); err != nil || got.Rev != 1 {
		e.t.Fatalf("Get live: %+v, %v", got, err)
	}
	e.expect(c, docstore.Eq("name", "ttl"), "live", "none")
	e.expect(c, docstore.Filter{}, "live", "none")
	e.expect(c, docstore.Exists("expires", true), "live")
	e.wantErr(c.Delete(e.ctx, "gone", nil), docstore.ErrNotFound, "Delete of an expired document")
	_, err = c.Put(e.ctx, "gone", jb(m{"name": "again"}), rev(1))
	e.wantErr(err, docstore.ErrConflict, "ifRev on an expired document")
	// Create-only works on an expired id and starts at revision 1.
	e.put(c, "gone2", m{"name": "x", "expires": past})
	d, err := c.Put(e.ctx, "gone2", jb(m{"name": "fresh", "expires": future}), rev(0))
	if err != nil || d.Rev != 1 {
		e.t.Fatalf("create-only over an expired document: %+v, %v", d, err)
	}
	// So does a plain upsert.
	e.put(c, "gone3", m{"name": "x", "expires": past})
	e.put(c, "gone3", m{"name": "x2", "expires": past})
	e.put(c, "gone3", m{"name": "x3", "expires": future})
	if got, _ := c.Get(e.ctx, "gone3"); got.Rev != 1 {
		e.t.Fatalf("upsert over an expired document has rev %d, want 1", got.Rev)
	}
	// A document that expires while stored disappears too.
	soon := time.Now().UTC().Add(1500 * time.Millisecond).Format(time.RFC3339Nano)
	e.put(c, "soon", m{"name": "soon", "expires": soon})
	if _, err := c.Get(e.ctx, "soon"); err != nil {
		e.t.Fatalf("not yet expired: %v", err)
	}
	time.Sleep(2 * time.Second)
	_, err = c.Get(e.ctx, "soon")
	e.wantErr(err, docstore.ErrNotFound, "Get after expiry")
	e.expect(c, docstore.Eq("name", "soon"))
}

func testThroughput(e *env) {
	c := e.col("items")
	const writes, workers = 800, 8
	payload := strings.Repeat("p", 300)
	start := time.Now()
	var wg sync.WaitGroup
	errc := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < writes; i += workers {
				_, err := c.Put(e.ctx, fmt.Sprintf("doc-%04d", i), jb(m{"name": fmt.Sprintf("n%d", i%50), "qty": i, "pad": payload}), nil)
				if err != nil {
					errc <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	select {
	case err := <-errc:
		e.t.Fatal(err)
	default:
	}
	wdur := time.Since(start)
	start = time.Now()
	const reads = 400
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < reads; i += workers {
				if _, err := c.Get(e.ctx, fmt.Sprintf("doc-%04d", (i*7)%writes)); err != nil {
					errc <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	select {
	case err := <-errc:
		e.t.Fatal(err)
	default:
	}
	rdur := time.Since(start)
	start = time.Now()
	const finds = 100
	for i := 0; i < finds; i++ {
		pg, err := c.Find(e.ctx, docstore.Query{Filter: docstore.Eq("name", fmt.Sprintf("n%d", i%50)), Sort: docstore.Sort{Path: "qty", Desc: true}, Limit: 10})
		if err != nil || len(pg.Docs) != 10 {
			e.t.Fatalf("Find %d: %d docs, %v", i, len(pg.Docs), err)
		}
	}
	fdur := time.Since(start)
	if n, _ := c.Count(e.ctx, docstore.Filter{}); n != writes {
		e.t.Fatalf("Count = %d, want %d", n, writes)
	}
	wr, rr, fr := float64(writes)/wdur.Seconds(), float64(reads)/rdur.Seconds(), float64(finds)/fdur.Seconds()
	e.t.Logf("throughput: %.0f puts/s, %.0f gets/s, %.0f finds/s", wr, rr, fr)
	// A sanity floor, not a benchmark: a backend slower than this is broken
	// (a missing index, a connection per call).
	if wr < 100 || rr < 200 || fr < 20 {
		e.t.Fatalf("throughput below the sanity floor (100 puts/s, 200 gets/s, 20 finds/s): %.0f, %.0f, %.0f", wr, rr, fr)
	}
}
