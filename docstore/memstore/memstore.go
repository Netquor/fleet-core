// Package memstore is the in-memory reference adapter of the docstore port:
// simple, correct and slow (every query scans). The conformance suite runs
// against it first, so the suite is proven before the real adapters exist,
// and it serves as the oracle for differential tests.
package memstore

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/netquor/fleetcore/docstore"
)

type record struct {
	rev     docstore.Rev
	body    []byte
	tree    map[string]any
	updated time.Time
}

type collection struct {
	spec *docstore.Spec
	docs map[string]*record
}

// Backend holds every tenant in memory.
type Backend struct {
	mu      sync.Mutex
	specs   map[string]*docstore.Spec
	tenants map[string]map[string]*collection
	now     func() time.Time
}

// Option configures New.
type Option func(*Backend)

// WithClock replaces time.Now (for TTL tests).
func WithClock(now func() time.Time) Option { return func(b *Backend) { b.now = now } }

// New makes a backend holding the given collections.
func New(specs []docstore.CollectionSpec, opts ...Option) (*Backend, error) {
	b := &Backend{
		specs:   map[string]*docstore.Spec{},
		tenants: map[string]map[string]*collection{},
		now:     time.Now,
	}
	for _, o := range opts {
		o(b)
	}
	for _, cs := range specs {
		s, err := docstore.Compile(cs)
		if err != nil {
			return nil, err
		}
		if _, dup := b.specs[cs.Name]; dup {
			return nil, fmt.Errorf("%w: collection %q declared twice", docstore.ErrInvalid, cs.Name)
		}
		b.specs[cs.Name] = s
	}
	return b, nil
}

// Factory is the docstore.Factory for the in-memory adapter.
func Factory(t docstore.TB, specs ...docstore.CollectionSpec) docstore.Backend {
	t.Helper()
	b, err := New(specs)
	if err != nil {
		t.Fatalf("memstore.New: %v", err)
	}
	return b
}

// Store implements docstore.Backend.
func (b *Backend) Store(tenant string) (docstore.Store, error) {
	if err := docstore.ValidTenant(tenant); err != nil {
		return nil, err
	}
	return &store{b: b, tenant: tenant}, nil
}

type store struct {
	b      *Backend
	tenant string
}

func (s *store) Collection(name string) (docstore.Collection, error) {
	spec, ok := s.b.specs[name]
	if !ok {
		return nil, fmt.Errorf("%w: unknown collection %q", docstore.ErrInvalid, name)
	}
	return &coll{b: s.b, tenant: s.tenant, spec: spec}, nil
}

type coll struct {
	b      *Backend
	tenant string
	spec   *docstore.Spec
}

// data returns this tenant's collection, creating it. Caller holds b.mu.
func (c *coll) data() *collection {
	t := c.b.tenants[c.tenant]
	if t == nil {
		t = map[string]*collection{}
		c.b.tenants[c.tenant] = t
	}
	d := t[c.spec.Name]
	if d == nil {
		d = &collection{spec: c.spec, docs: map[string]*record{}}
		t[c.spec.Name] = d
	}
	return d
}

// live returns the record unless it is absent or expired.
func (c *coll) live(d *collection, id string) *record {
	r := d.docs[id]
	if r == nil {
		return nil
	}
	if c.spec.Expired(r.tree, c.b.now()) {
		delete(d.docs, id)
		return nil
	}
	return r
}

func (r *record) document(withBody bool) docstore.Document {
	doc := docstore.Document{ID: "", Rev: r.rev, UpdatedAt: r.updated}
	if withBody {
		doc.Body = append(json.RawMessage(nil), r.body...)
	}
	return doc
}

func (c *coll) Get(ctx context.Context, id string) (docstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Document{}, err
	}
	if err := docstore.ValidID(id); err != nil {
		return docstore.Document{}, err
	}
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	r := c.live(c.data(), id)
	if r == nil {
		return docstore.Document{}, docstore.ErrNotFound
	}
	doc := r.document(true)
	doc.ID = id
	return doc, nil
}

func (c *coll) Put(ctx context.Context, id string, body json.RawMessage, ifRev *docstore.Rev) (docstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Document{}, err
	}
	if err := docstore.ValidID(id); err != nil {
		return docstore.Document{}, err
	}
	if ifRev != nil && *ifRev < 0 {
		return docstore.Document{}, fmt.Errorf("%w: negative revision", docstore.ErrInvalid)
	}
	tree, err := c.spec.ValidateBody(body)
	if err != nil {
		return docstore.Document{}, err
	}
	canon, err := docstore.Marshal(tree)
	if err != nil {
		return docstore.Document{}, err
	}
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	d := c.data()
	old := c.live(d, id)
	switch {
	case ifRev != nil && old == nil && *ifRev != 0:
		return docstore.Document{}, docstore.ErrConflict
	case ifRev != nil && old != nil && old.rev != *ifRev:
		return docstore.Document{}, docstore.ErrConflict
	}
	if err := c.checkUnique(d, id, tree); err != nil {
		return docstore.Document{}, err
	}
	rev := docstore.Rev(1)
	if old != nil {
		rev = old.rev + 1
	}
	now := c.b.now().UTC().Truncate(time.Millisecond)
	d.docs[id] = &record{rev: rev, body: canon, tree: tree, updated: now}
	return docstore.Document{ID: id, Rev: rev, UpdatedAt: now}, nil
}

func (c *coll) Delete(ctx context.Context, id string, ifRev *docstore.Rev) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := docstore.ValidID(id); err != nil {
		return err
	}
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	d := c.data()
	old := c.live(d, id)
	if old == nil {
		return docstore.ErrNotFound
	}
	if ifRev != nil && old.rev != *ifRev {
		return docstore.ErrConflict
	}
	delete(d.docs, id)
	return nil
}

// checkUnique scans for another live document holding the same key under any
// unique index that applies to tree.
func (c *coll) checkUnique(d *collection, id string, tree map[string]any) error {
	now := c.b.now()
	for _, ix := range c.spec.Indexes {
		if !ix.Unique {
			continue
		}
		key, ok := c.uniqueKey(ix, tree)
		if !ok {
			continue
		}
		for oid, o := range d.docs {
			if oid == id || c.spec.Expired(o.tree, now) {
				continue
			}
			if okey, ok := c.uniqueKey(ix, o.tree); ok && okey == key {
				return fmt.Errorf("%w: index %s", docstore.ErrDuplicate, ix.Name)
			}
		}
	}
	return nil
}

func (c *coll) uniqueKey(ix docstore.Index, tree map[string]any) (string, bool) {
	if ix.Partial != nil && !docstore.Match(*ix.Partial, tree) {
		return "", false
	}
	var sb strings.Builder
	for _, p := range ix.Paths {
		ip, _ := c.spec.PathInfo(p.Path)
		found, _ := docstore.Lookup(tree, p.Path)
		if len(found) != 1 || found[0] == nil {
			return "", false
		}
		v := c.spec.SortValue(tree, p.Path)
		if v.Null {
			return "", false
		}
		fmt.Fprintf(&sb, "%s|%q;", ip.Type, fmt.Sprint(v.Any()))
	}
	return sb.String(), true
}

func (c *coll) matching(d *collection, f docstore.Filter) []string {
	now := c.b.now()
	var ids []string
	for id, r := range d.docs {
		if c.spec.Expired(r.tree, now) {
			continue
		}
		if docstore.Match(f, r.tree) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (c *coll) Count(ctx context.Context, f docstore.Filter) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.spec.CheckFilter(f); err != nil {
		return 0, err
	}
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	return int64(len(c.matching(c.data(), f))), nil
}

func (c *coll) Find(ctx context.Context, q docstore.Query) (docstore.Page, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Page{}, err
	}
	limit, cur, err := c.spec.CheckQuery(q)
	if err != nil {
		return docstore.Page{}, err
	}
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	d := c.data()
	type row struct {
		id string
		v  docstore.Value
		r  *record
	}
	var rows []row
	for _, id := range c.matching(d, q.Filter) {
		r := d.docs[id]
		v := docstore.NullValue()
		if q.Sort.Path != "" {
			v = c.spec.SortValue(r.tree, q.Sort.Path)
		}
		rows = append(rows, row{id, v, r})
	}
	cmp := func(av docstore.Value, aid string, bv docstore.Value, bid string) int {
		x := docstore.CompareValues(av, bv)
		if x == 0 {
			x = strings.Compare(aid, bid)
		}
		if q.Sort.Desc {
			x = -x
		}
		return x
	}
	sort.Slice(rows, func(i, j int) bool { return cmp(rows[i].v, rows[i].id, rows[j].v, rows[j].id) < 0 })
	if cur != nil {
		i := sort.Search(len(rows), func(i int) bool {
			return cmp(rows[i].v, rows[i].id, cur.After, cur.ID) > 0
		})
		rows = rows[i:]
	}
	var page docstore.Page
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	for _, r := range rows {
		doc := r.r.document(true)
		doc.ID = r.id
		page.Docs = append(page.Docs, doc)
	}
	if more {
		last := rows[len(rows)-1]
		page.Next = docstore.EncodeCursor(docstore.CursorData{
			Path: q.Sort.Path, Desc: q.Sort.Desc, After: last.v, ID: last.id,
		})
	}
	return page, nil
}
