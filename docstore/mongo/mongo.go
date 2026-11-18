// Package mongo is the MongoDB adapter of the docstore port.
//
// One MongoDB collection per document type, named Prefix + the spec name.
// Every document is stored as
//
//	{_id: tenant+"\x1f"+id, t: tenant, id, rev, doc: <body>, updatedAt,
//	 k: <time shadows>, exp: <ttl instant>}
//
// The body is native BSON under doc, so every declared path is indexed as
// doc.<path>; times (RFC 3339 strings in the body, any offset) are also kept
// as dates under k so they compare as instants. Every index leads with t and
// every query carries t: a Store is bound to one tenant when it is made and
// no method can reach another.
//
// Optimistic concurrency is one atomic server operation per Put:
// findOneAndUpdate with an upsert pipeline for an unconditional Put, an
// insert for create-only, and a replace on {_id, rev} for ifRev > 0. Unique
// indexes are native unique indexes with a partial filter that exempts
// documents missing a key path. TTL is a native TTL index on exp plus a read
// filter, so an expired document is absent before the server sweeps it.
//
// Bodies are validated in Go (docstore.Spec.ValidateBody, including the
// JSON Schema) before they are written; the adapter installs no $jsonSchema
// validator, so the one schema file stays the single source of truth.
// Sealed fields stay above this layer: a body is stored as given.
package mongo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	mgo "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/netquor/fleetcore/docstore"
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", docstore.ErrInvalid, fmt.Sprintf(format, args...))
}

// Backend is one MongoDB database holding many tenants.
type Backend struct {
	db     *mgo.Database
	prefix string
	now    func() time.Time
	colls  map[string]*collInfo
}

type collInfo struct {
	info
	coll *mgo.Collection
}

// Option configures New.
type Option func(*Backend)

// WithPrefix prefixes every collection name (default: none).
func WithPrefix(p string) Option { return func(b *Backend) { b.prefix = p } }

// WithClock replaces time.Now (TTL tests).
func WithClock(now func() time.Time) Option { return func(b *Backend) { b.now = now } }

// New makes a backend over db holding the given collections and creates
// their indexes (idempotent; an existing index with a different definition
// is an error from the server).
func New(ctx context.Context, db *mgo.Database, specs []docstore.CollectionSpec, opts ...Option) (*Backend, error) {
	b := &Backend{db: db, now: time.Now, colls: map[string]*collInfo{}}
	for _, o := range opts {
		o(b)
	}
	for _, cs := range specs {
		spec, err := docstore.Compile(cs)
		if err != nil {
			return nil, err
		}
		if _, dup := b.colls[cs.Name]; dup {
			return nil, invalid("collection %q declared twice", cs.Name)
		}
		ci := &collInfo{info: info{spec: spec}, coll: db.Collection(b.prefix + cs.Name)}
		models, err := ci.indexModels()
		if err != nil {
			return nil, fmt.Errorf("docstore/mongo: collection %s: %w", cs.Name, err)
		}
		if _, err := ci.coll.Indexes().CreateMany(ctx, models); err != nil {
			return nil, fmt.Errorf("docstore/mongo: collection %s: indexes: %w", cs.Name, err)
		}
		b.colls[cs.Name] = ci
	}
	return b, nil
}

// indexModels turns the registry into MongoDB indexes. Every one leads with
// the tenant, except the TTL index (MongoDB requires a single field there).
func (ci *collInfo) indexModels() ([]mgo.IndexModel, error) {
	t := bson.E{Key: "t", Value: 1}
	models := []mgo.IndexModel{
		// Id order within a tenant (default sort, keyset paging).
		{Keys: bson.D{t, {Key: "id", Value: 1}}, Options: options.Index().SetName("_t_id")},
	}
	for _, ix := range ci.spec.Indexes {
		keys := bson.D{t}
		arrays := 0
		var typeConds bson.A
		for _, p := range ix.Paths {
			dir := 1
			if p.Desc {
				dir = -1
			}
			f := ci.field(p.Path)
			keys = append(keys, bson.E{Key: f, Value: dir})
			if p.Array {
				arrays++
			}
			typeConds = append(typeConds, bson.D{{Key: f, Value: bson.D{{Key: "$type", Value: typeName(p.Type)}}}})
		}
		if arrays > 1 {
			return nil, invalid("index %s has more than one array path (MongoDB cannot index parallel arrays)", ix.Name)
		}
		o := options.Index().SetName(ix.Name)
		var partial bson.A
		if ix.Partial != nil {
			var ok bool
			partial, ok = ci.partial(*ix.Partial)
			if !ok && ix.Unique {
				return nil, invalid("unique index %s: MongoDB partial indexes support only eq, exists(true) and and", ix.Name)
			}
		}
		if ix.Unique {
			// A document missing a key path (or null there) is exempt: only
			// documents holding a value of the declared type at every path
			// are in the index.
			o.SetUnique(true).SetPartialFilterExpression(bson.D{{Key: "$and", Value: append(typeConds, partial...)}})
		} else if len(partial) > 0 {
			o.SetPartialFilterExpression(bson.D{{Key: "$and", Value: partial}})
		}
		if !ix.Unique && len(partial) == 0 && len(ix.Paths) == 1 && !ix.Paths[0].Array && !ix.TTL {
			// Equality or range on the path, sorted by (path, id): the id
			// makes keyset paging an index walk.
			keys = append(keys, bson.E{Key: "id", Value: keys[1].Value})
		}
		if ix.TTL {
			continue // the TTL index is the exp one below
		}
		models = append(models, mgo.IndexModel{Keys: keys, Options: o})
	}
	if _, ok := ci.spec.TTLPath(); ok {
		models = append(models, mgo.IndexModel{
			Keys:    bson.D{{Key: "exp", Value: 1}},
			Options: options.Index().SetName("_ttl_exp").SetExpireAfterSeconds(0),
		})
	}
	// A TTL path is also queried like any declared path.
	for _, ix := range ci.spec.Indexes {
		if ix.TTL {
			models = append(models, mgo.IndexModel{
				Keys:    bson.D{{Key: "t", Value: 1}, {Key: ci.field(ix.Paths[0].Path), Value: 1}, {Key: "id", Value: 1}},
				Options: options.Index().SetName(ix.Name),
			})
		}
	}
	return models, nil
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
	ci, ok := s.b.colls[name]
	if !ok {
		return nil, invalid("unknown collection %q", name)
	}
	return &coll{b: s.b, ci: ci, tenant: s.tenant}, nil
}

type coll struct {
	b      *Backend
	ci     *collInfo
	tenant string
}

// pk is the _id of a document: the tenant is part of the key.
func (c *coll) pk(id string) string { return c.tenant + "\x1f" + id }

// scope puts the tenant (and, with a TTL index, "not expired") in front of a
// filter. Every read goes through it.
func (c *coll) scope(now time.Time, extra ...bson.D) bson.D {
	conds := bson.A{}
	if _, ok := c.ci.spec.TTLPath(); ok {
		conds = append(conds, bson.D{{Key: "exp", Value: bson.D{{Key: "$not", Value: bson.D{{Key: "$lte", Value: now}}}}}})
	}
	for _, e := range extra {
		if len(e) > 0 {
			conds = append(conds, e)
		}
	}
	d := bson.D{{Key: "t", Value: c.tenant}}
	if len(conds) > 0 {
		d = append(d, bson.E{Key: "$and", Value: conds})
	}
	return d
}

type row struct {
	ID        string    `bson:"id"`
	Rev       int64     `bson:"rev"`
	Doc       bson.Raw  `bson:"doc"`
	K         bson.Raw  `bson:"k"`
	UpdatedAt time.Time `bson:"updatedAt"`
}

func (r row) document() (docstore.Document, error) {
	body, err := bodyJSON(r.Doc)
	if err != nil {
		return docstore.Document{}, err
	}
	return docstore.Document{ID: r.ID, Rev: docstore.Rev(r.Rev), Body: body, UpdatedAt: r.UpdatedAt.UTC()}, nil
}

func (c *coll) Get(ctx context.Context, id string) (docstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Document{}, err
	}
	if err := docstore.ValidID(id); err != nil {
		return docstore.Document{}, err
	}
	filter := c.scope(c.b.now(), bson.D{{Key: "_id", Value: c.pk(id)}})
	var r row
	if err := c.ci.coll.FindOne(ctx, filter).Decode(&r); err != nil {
		if errors.Is(err, mgo.ErrNoDocuments) {
			return docstore.Document{}, docstore.ErrNotFound
		}
		return docstore.Document{}, err
	}
	return r.document()
}

// encoded is a validated body ready to store.
type encoded struct {
	doc bson.D
	k   bson.D
	exp *time.Time
}

func (c *coll) encode(body json.RawMessage) (encoded, error) {
	tree, err := c.ci.spec.ValidateBody(body)
	if err != nil {
		return encoded{}, err
	}
	e := encoded{doc: toBSON(tree).(bson.D)}
	if len(body) >= 1<<20 { // BSON is at most about 12 times the JSON for small numbers; under 1 MiB cannot reach the limit
		raw, err := bson.Marshal(e.doc)
		if err != nil {
			return encoded{}, fmt.Errorf("%w: %v", docstore.ErrInvalid, err)
		}
		if len(raw) > docstore.MaxBSONBytes {
			return encoded{}, fmt.Errorf("%w: stored form of %d bytes exceeds the %d byte limit", docstore.ErrInvalid, len(raw), docstore.MaxBSONBytes)
		}
	}
	ttl, hasTTL := c.ci.spec.TTLPath()
	for _, ip := range c.ci.spec.DeclaredPaths() {
		if ip.Type != docstore.TypeTime {
			continue
		}
		found, _ := docstore.Lookup(tree, ip.Path)
		var times []time.Time
		for _, x := range found {
			elems := []any{x}
			if arr, ok := x.([]any); ok {
				elems = arr
			}
			for _, el := range elems {
				if str, ok := el.(string); ok {
					if t, err := time.Parse(time.RFC3339Nano, str); err == nil {
						times = append(times, t.UTC().Truncate(time.Millisecond))
					}
				}
			}
		}
		if len(times) == 0 {
			continue
		}
		if ip.Array {
			a := make(bson.A, len(times))
			for i, t := range times {
				a[i] = t
			}
			e.k = append(e.k, bson.E{Key: tkey(ip.Path), Value: a})
		} else {
			e.k = append(e.k, bson.E{Key: tkey(ip.Path), Value: times[0]})
		}
		if hasTTL && ip.Path == ttl.Path {
			t := times[0]
			e.exp = &t
		}
	}
	return e, nil
}

// full is the stored form of a document at a known revision.
func (c *coll) full(id string, rev int64, e encoded, now time.Time) bson.D {
	d := bson.D{
		{Key: "_id", Value: c.pk(id)},
		{Key: "t", Value: c.tenant},
		{Key: "id", Value: id},
		{Key: "rev", Value: rev},
		{Key: "doc", Value: e.doc},
		{Key: "updatedAt", Value: now},
	}
	if len(e.k) > 0 {
		d = append(d, bson.E{Key: "k", Value: e.k})
	}
	if e.exp != nil {
		d = append(d, bson.E{Key: "exp", Value: *e.exp})
	}
	return d
}

func lit(v any) bson.D { return bson.D{{Key: "$literal", Value: v}} }

// upsertStage rewrites the document in place: the revision is the stored one
// plus one (or 1 over an expired document, which counts as absent).
func (c *coll) upsertStage(id string, e encoded, now time.Time) mgo.Pipeline {
	expired := bson.D{{Key: "$and", Value: bson.A{
		bson.D{{Key: "$ne", Value: bson.A{bson.D{{Key: "$type", Value: "$exp"}}, "missing"}}},
		bson.D{{Key: "$lte", Value: bson.A{"$exp", now}}},
	}}}
	rev := bson.D{{Key: "$cond", Value: bson.A{
		expired,
		int64(1),
		bson.D{{Key: "$add", Value: bson.A{bson.D{{Key: "$ifNull", Value: bson.A{"$rev", int64(0)}}}, int64(1)}}},
	}}}
	repl := bson.D{
		{Key: "_id", Value: "$_id"},
		{Key: "t", Value: lit(c.tenant)},
		{Key: "id", Value: lit(id)},
		{Key: "rev", Value: rev},
		{Key: "doc", Value: lit(e.doc)},
		{Key: "updatedAt", Value: lit(now)},
	}
	if len(e.k) > 0 {
		repl = append(repl, bson.E{Key: "k", Value: lit(e.k)})
	}
	if e.exp != nil {
		repl = append(repl, bson.E{Key: "exp", Value: lit(*e.exp)})
	}
	return mgo.Pipeline{{{Key: "$replaceWith", Value: repl}}}
}

var dupIndexRE = regexp.MustCompile(`index: (\S+) dup key`)

// duplicate reports whether err is a duplicate key error and on which index.
func duplicate(err error) (index string, ok bool) {
	if err == nil || !mgo.IsDuplicateKeyError(err) {
		return "", false
	}
	if m := dupIndexRE.FindStringSubmatch(err.Error()); m != nil {
		return m[1], true
	}
	return "", true
}

func (c *coll) Put(ctx context.Context, id string, body json.RawMessage, ifRev *docstore.Rev) (docstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Document{}, err
	}
	if err := docstore.ValidID(id); err != nil {
		return docstore.Document{}, err
	}
	if ifRev != nil && *ifRev < 0 {
		return docstore.Document{}, invalid("negative revision")
	}
	e, err := c.encode(body)
	if err != nil {
		return docstore.Document{}, err
	}
	now := c.b.now().UTC().Truncate(time.Millisecond)
	rev, err := c.write(ctx, id, e, ifRev, now)
	if idx, dup := duplicate(err); dup && idx != "_id_" {
		// An expired document that the server has not swept yet still holds
		// its unique keys: drop the expired ones and try once more.
		if n, derr := c.sweep(ctx, now); derr == nil && n > 0 {
			rev, err = c.write(ctx, id, e, ifRev, now)
		}
		if idx, dup = duplicate(err); dup && idx != "_id_" {
			return docstore.Document{}, fmt.Errorf("%w: index %s", docstore.ErrDuplicate, idx)
		}
	}
	if err != nil {
		var se mgo.ServerError
		if errors.As(err, &se) && se.HasErrorCode(10334) { // BSONObjectTooLarge
			return docstore.Document{}, fmt.Errorf("%w: document too large for MongoDB", docstore.ErrInvalid)
		}
		return docstore.Document{}, err
	}
	return docstore.Document{ID: id, Rev: rev, UpdatedAt: now}, nil
}

// sweep deletes this tenant's expired documents.
func (c *coll) sweep(ctx context.Context, now time.Time) (int64, error) {
	if _, ok := c.ci.spec.TTLPath(); !ok {
		return 0, nil
	}
	res, err := c.ci.coll.DeleteMany(ctx, bson.D{{Key: "t", Value: c.tenant}, {Key: "exp", Value: bson.D{{Key: "$lte", Value: now}}}})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (c *coll) write(ctx context.Context, id string, e encoded, ifRev *docstore.Rev, now time.Time) (docstore.Rev, error) {
	_, hasTTL := c.ci.spec.TTLPath()
	pk := c.pk(id)
	switch {
	case ifRev == nil:
		// Unconditional: bump the stored revision, or start at 1. Two
		// writers racing to create the same _id make one of them fail on
		// _id; it simply goes again and finds the document.
		opts := options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After).SetProjection(bson.D{{Key: "rev", Value: 1}})
		var lastErr error
		for attempt := 0; attempt < 10; attempt++ {
			var out struct {
				Rev int64 `bson:"rev"`
			}
			err := c.ci.coll.FindOneAndUpdate(ctx, bson.D{{Key: "_id", Value: pk}}, c.upsertStage(id, e, now), opts).Decode(&out)
			if err == nil {
				return docstore.Rev(out.Rev), nil
			}
			if idx, dup := duplicate(err); dup && idx == "_id_" {
				lastErr = err
				continue
			}
			return 0, err
		}
		return 0, lastErr
	case *ifRev == 0:
		// Create only. An expired document counts as absent: replace it.
		for attempt := 0; attempt < 3; attempt++ {
			_, err := c.ci.coll.InsertOne(ctx, c.full(id, 1, e, now))
			if err == nil {
				return 1, nil
			}
			if idx, dup := duplicate(err); !dup || idx != "_id_" {
				return 0, err
			}
			if !hasTTL {
				return 0, docstore.ErrConflict
			}
			res, err := c.ci.coll.ReplaceOne(ctx, bson.D{{Key: "_id", Value: pk}, {Key: "exp", Value: bson.D{{Key: "$lte", Value: now}}}}, c.full(id, 1, e, now))
			if err != nil {
				return 0, err
			}
			if res.MatchedCount == 1 {
				return 1, nil
			}
			// The document vanished or was refreshed in between: look again.
		}
		return 0, docstore.ErrConflict
	default:
		// Replace exactly the revision the caller saw.
		res, err := c.ci.coll.ReplaceOne(ctx, c.scope(now, bson.D{{Key: "_id", Value: pk}, {Key: "rev", Value: int64(*ifRev)}}), c.full(id, int64(*ifRev)+1, e, now))
		if err != nil {
			return 0, err
		}
		if res.MatchedCount == 0 {
			return 0, docstore.ErrConflict
		}
		return *ifRev + 1, nil
	}
}

func (c *coll) Delete(ctx context.Context, id string, ifRev *docstore.Rev) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := docstore.ValidID(id); err != nil {
		return err
	}
	now := c.b.now()
	f := bson.D{{Key: "_id", Value: c.pk(id)}}
	if ifRev != nil {
		f = append(f, bson.E{Key: "rev", Value: int64(*ifRev)})
	}
	res, err := c.ci.coll.DeleteOne(ctx, c.scope(now, f))
	if err != nil {
		return err
	}
	if res.DeletedCount == 1 {
		return nil
	}
	if ifRev != nil {
		// Absent, or present at another revision?
		if _, err := c.Get(ctx, id); err == nil {
			return docstore.ErrConflict
		} else if !errors.Is(err, docstore.ErrNotFound) {
			return err
		}
	}
	return docstore.ErrNotFound
}

func (c *coll) Count(ctx context.Context, f docstore.Filter) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.ci.spec.CheckFilter(f); err != nil {
		return 0, err
	}
	q, err := c.ci.filter(f)
	if err != nil {
		return 0, err
	}
	return c.ci.coll.CountDocuments(ctx, c.scope(c.b.now(), q))
}

func (c *coll) Find(ctx context.Context, q docstore.Query) (docstore.Page, error) {
	if err := ctx.Err(); err != nil {
		return docstore.Page{}, err
	}
	limit, cur, err := c.ci.spec.CheckQuery(q)
	if err != nil {
		return docstore.Page{}, err
	}
	filter, err := c.ci.filter(q.Filter)
	if err != nil {
		return docstore.Page{}, err
	}
	dir := 1
	if q.Sort.Desc {
		dir = -1
	}
	sortSpec := bson.D{{Key: "id", Value: dir}}
	var after bson.D
	if q.Sort.Path != "" {
		sortSpec = bson.D{{Key: c.ci.field(q.Sort.Path), Value: dir}, {Key: "id", Value: dir}}
	}
	if cur != nil {
		if !cur.After.Null {
			ip, _ := c.ci.spec.PathInfo(q.Sort.Path)
			if cur.After.Type != ip.Type {
				return docstore.Page{}, invalid("bad cursor")
			}
		}
		after = c.ci.cursorCond(q.Sort, *cur)
	}
	cs, err := c.ci.coll.Find(ctx, c.scope(c.b.now(), filter, after),
		options.Find().SetSort(sortSpec).SetLimit(int64(limit)+1))
	if err != nil {
		return docstore.Page{}, err
	}
	var rows []row
	if err := cs.All(ctx, &rows); err != nil {
		return docstore.Page{}, err
	}
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	page := docstore.Page{Docs: make([]docstore.Document, 0, len(rows))}
	for _, r := range rows {
		d, err := r.document()
		if err != nil {
			return docstore.Page{}, err
		}
		page.Docs = append(page.Docs, d)
	}
	if more {
		last := rows[len(rows)-1]
		page.Next = docstore.EncodeCursor(docstore.CursorData{
			Path: q.Sort.Path, Desc: q.Sort.Desc, After: c.sortValue(last, q.Sort.Path), ID: last.ID,
		})
	}
	return page, nil
}

// sortValue reads the sort value of a stored document (Null when absent).
func (c *coll) sortValue(r row, path string) docstore.Value {
	if path == "" {
		return docstore.NullValue()
	}
	ip, ok := c.ci.spec.PathInfo(path)
	if !ok {
		return docstore.NullValue()
	}
	var rv bson.RawValue
	var err error
	if ip.Type == docstore.TypeTime {
		rv, err = r.K.LookupErr(tkey(path))
	} else {
		rv, err = r.Doc.LookupErr(strings.Split(path, ".")...)
	}
	if err != nil {
		return docstore.NullValue()
	}
	switch rv.Type {
	case bson.TypeString:
		return docstore.Value{Type: docstore.TypeString, Str: rv.StringValue()}
	case bson.TypeBoolean:
		return docstore.Value{Type: docstore.TypeBool, Bool: rv.Boolean()}
	case bson.TypeInt32:
		return docstore.Value{Type: docstore.TypeNumber, Num: float64(rv.Int32())}
	case bson.TypeInt64:
		return docstore.Value{Type: docstore.TypeNumber, Num: float64(rv.Int64())}
	case bson.TypeDouble:
		return docstore.Value{Type: docstore.TypeNumber, Num: rv.Double()}
	case bson.TypeDateTime:
		return docstore.Value{Type: docstore.TypeTime, Time: rv.Time().UTC()}
	}
	return docstore.NullValue()
}
