// Package storetest is the conformance suite of the docstore port: one table
// of behaviours run against any adapter. An adapter is correct when Run
// passes; a behavior that cannot be expressed as a row here is not part of
// the contract (see the docstore package documentation).
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netquor/fleetcore/docstore"
)

type harness struct {
	b   docstore.Backend
	mu  sync.Mutex
	seq int
}

// env is what one behaviour gets: a fresh tenant on the shared backend.
type env struct {
	t      *testing.T
	h      *harness
	tenant string
	ctx    context.Context
}

func (e *env) store(tenant string) docstore.Store {
	e.t.Helper()
	s, err := e.h.b.Store(tenant)
	if err != nil {
		e.t.Fatalf("Backend.Store(%q): %v", tenant, err)
	}
	return s
}

func (e *env) colIn(tenant, name string) docstore.Collection {
	e.t.Helper()
	c, err := e.store(tenant).Collection(name)
	if err != nil {
		e.t.Fatalf("Collection(%q): %v", name, err)
	}
	return c
}

// sub returns an env on a second tenant, for rows that need two fixtures.
func (e *env) sub(name string) *env {
	c := *e
	c.tenant = e.tenant + "-" + name
	return &c
}

func (e *env) col(name string) docstore.Collection { return e.colIn(e.tenant, name) }

type behaviour struct {
	name string
	run  func(e *env)
}

// Run executes every behaviour against the backend the factory makes.
func Run(t *testing.T, factory docstore.Factory) {
	t.Helper()
	b := factory(t, Specs()...)
	if b == nil {
		t.Fatalf("factory returned no backend")
	}
	h := &harness{b: b}
	for _, bh := range behaviours {
		bh := bh
		t.Run(bh.name, func(t *testing.T) {
			h.mu.Lock()
			h.seq++
			n := h.seq
			h.mu.Unlock()
			bh.run(&env{t: t, h: h, tenant: fmt.Sprintf("tenant-%03d", n), ctx: context.Background()})
		})
	}
}

// ---- helpers ----

func jb(m map[string]any) json.RawMessage {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func (e *env) put(c docstore.Collection, id string, m map[string]any) docstore.Document {
	e.t.Helper()
	return e.putRaw(c, id, jb(m))
}

func (e *env) putRaw(c docstore.Collection, id string, raw json.RawMessage) docstore.Document {
	e.t.Helper()
	d, err := c.Put(e.ctx, id, raw, nil)
	if err != nil {
		e.t.Fatalf("Put %s: %v", id, err)
	}
	return d
}

func (e *env) wantErr(err, want error, what string) {
	e.t.Helper()
	if !errors.Is(err, want) {
		e.t.Fatalf("%s: got error %v, want %v", what, err, want)
	}
}

func semEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// ids returns the ids of every document matching f, in id order.
func (e *env) ids(c docstore.Collection, f docstore.Filter) []string {
	e.t.Helper()
	pg, err := c.Find(e.ctx, docstore.Query{Filter: f, Limit: docstore.MaxLimit})
	if err != nil {
		e.t.Fatalf("Find %s: %v", f, err)
	}
	out := make([]string, 0, len(pg.Docs))
	for _, d := range pg.Docs {
		out = append(out, d.ID)
	}
	return out
}

func (e *env) expect(c docstore.Collection, f docstore.Filter, want ...string) {
	e.t.Helper()
	got := e.ids(c, f)
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		e.t.Fatalf("Find %s = %v, want %v", f, got, want)
	}
	n, err := c.Count(e.ctx, f)
	if err != nil || n != int64(len(want)) {
		e.t.Fatalf("Count %s = %d, %v, want %d", f, n, err, len(want))
	}
}

func rev(n int64) *docstore.Rev { return docstore.PtrRev(docstore.Rev(n)) }

func ts(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return t
}

func sortedCopy(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

var _ = strings.Compare
