package mongo_test

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	mgo "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/docstore/memstore"
	dmongo "github.com/netquor/fleetcore/docstore/mongo"
	"github.com/netquor/fleetcore/docstore/storetest"
)

func requireMongo(t *testing.T) {
	t.Helper()
	if os.Getenv(dmongo.TestURIEnv) == "" {
		t.Skipf("%s is not set", dmongo.TestURIEnv)
	}
}

// The whole conformance suite against a real MongoDB.
func TestConformance(t *testing.T) {
	requireMongo(t)
	storetest.Run(t, dmongo.Factory)
}

// Stored layout and indexes: tenant first everywhere, the registry applied.
func TestLayoutAndIndexes(t *testing.T) {
	requireMongo(t)
	ctx := context.Background()
	b := dmongo.Factory(t, storetest.Specs()...)
	st, err := b.Store("acme")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := st.Collection("items")
	if _, err := c.Put(ctx, "d1", []byte(`{"name":"a","created":"2026-01-01T02:00:00+02:00","tags":["x"]}`), nil); err != nil {
		t.Fatal(err)
	}

	client, err := mgo.Connect(options.Client().ApplyURI(os.Getenv(dmongo.TestURIEnv)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(ctx)
	// Find the scratch database of this backend: the only docstore_test_ one
	// holding an "items" collection with our document.
	names, err := client.ListDatabaseNames(ctx, bson.D{{Key: "name", Value: bson.D{{Key: "$regex", Value: "^docstore_test_"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var raw bson.Raw
	var db *mgo.Database
	for _, n := range names {
		r, err := client.Database(n).Collection("items").FindOne(ctx, bson.D{{Key: "_id", Value: "acme\x1fd1"}}).Raw()
		if err == nil {
			raw, db = r, client.Database(n)
			break
		}
	}
	if db == nil {
		t.Fatalf("stored document not found")
	}
	for _, k := range []string{"t", "id", "rev", "doc", "updatedAt", "k"} {
		if _, err := raw.LookupErr(k); err != nil {
			t.Errorf("stored document lacks %q: %v", k, err)
		}
	}
	if v, _ := raw.LookupErr("t"); v.StringValue() != "acme" {
		t.Errorf("t = %v", v)
	}
	if v, err := raw.LookupErr("k", "created"); err != nil || v.Type != bson.TypeDateTime {
		t.Errorf("time shadow = %v, %v", v, err)
	}
	cur, err := db.Collection("items").Indexes().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var idx []bson.D
	if err := cur.All(ctx, &idx); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ix := range idx {
		m := map[string]any{}
		for _, e := range ix {
			m[e.Key] = e.Value
		}
		name := m["name"].(string)
		seen[name] = true
		key := m["key"].(bson.D)
		if name == "_id_" || name == "_ttl_exp" {
			continue
		}
		if len(key) == 0 || key[0].Key != "t" {
			t.Errorf("index %s does not lead with the tenant: %v", name, key)
		}
	}
	for _, want := range []string{"by_name", "by_qty", "by_created", "by_tags", "by_scope_id", "by_expires", "_ttl_exp", "_t_id"} {
		if !seen[want] {
			t.Errorf("index %s missing; have %v", want, seen)
		}
	}
	var _ docstore.Backend = b
}

// Shapes the shared suite does not generate, checked against the reference
// evaluator: arrays inside array elements, time arrays, and a unique key
// held by an expired but unswept document.
func TestEdgesAgainstReference(t *testing.T) {
	requireMongo(t)
	ctx := context.Background()
	specs := []docstore.CollectionSpec{
		{Name: "edge", Indexes: []docstore.Index{
			{Name: "by_scope_type", Paths: []docstore.IndexPath{{Path: "scope.type", Type: docstore.TypeString, Array: true}}},
			{Name: "by_scope_id", Paths: []docstore.IndexPath{{Path: "scope.id", Type: docstore.TypeString, Array: true}}},
			{Name: "by_scope_meta", Paths: []docstore.IndexPath{{Path: "scope.meta.k", Type: docstore.TypeString, Array: true}}},
			{Name: "by_seen", Paths: []docstore.IndexPath{{Path: "seen", Type: docstore.TypeTime, Array: true}}},
			{Name: "by_tags", Paths: []docstore.IndexPath{{Path: "tags", Type: docstore.TypeString, Array: true}}},
		}},
	}
	b := dmongo.Factory(t, specs...)
	ref, err := memstore.New(specs)
	if err != nil {
		t.Fatal(err)
	}
	bs, _ := b.Store("t1")
	rs, _ := ref.Store("t1")
	c, _ := bs.Collection("edge")
	r, _ := rs.Collection("edge")
	bodies := []string{
		`{"scope":[{"type":"group","id":"g1"},{"type":["group"],"id":"g2"}]}`,
		`{"scope":[{"type":["group","device"]},{"id":"g1","meta":{"k":"v"}}]}`,
		`{"scope":[{"meta":{"k":["v"]}},{"meta":[{"k":"v"}]}]}`,
		`{"scope":[{"meta":"scalar"}],"tags":"solo"}`,
		`{"scope":[],"tags":["a","b"],"seen":["2026-01-01T00:00:00Z","2026-03-01T00:00:00+01:00"]}`,
		`{"scope":null,"seen":"2026-02-01T00:00:00Z","tags":null}`,
		`{}`,
	}
	for i, body := range bodies {
		id := string(rune('a' + i))
		if _, err := c.Put(ctx, id, []byte(body), nil); err != nil {
			t.Fatalf("Put %s: %v", body, err)
		}
		if _, err := r.Put(ctx, id, []byte(body), nil); err != nil {
			t.Fatalf("reference Put %s: %v", body, err)
		}
	}
	ts := func(s string) time.Time { tm, _ := time.Parse(time.RFC3339, s); return tm }
	filters := []docstore.Filter{
		docstore.Contains("scope", map[string]any{"type": "group"}),
		docstore.Contains("scope", map[string]any{"type": "device"}),
		docstore.Contains("scope", map[string]any{"id": "g1"}),
		docstore.Contains("scope", map[string]any{"meta": map[string]any{"k": "v"}}),
		docstore.Contains("scope", map[string]any{"type": "group", "id": "g2"}),
		docstore.Contains("tags", "solo"),
		docstore.Contains("tags", "a"),
		docstore.Contains("scope.type", "group"),
		docstore.Contains("scope.id", "g1"),
		docstore.Eq("scope.type", "device"),
		docstore.Ne("scope.type", "group"),
		docstore.Gt("seen", ts("2026-01-15T00:00:00Z")),
		docstore.Lt("seen", ts("2026-01-15T00:00:00Z")),
		docstore.Eq("seen", ts("2026-02-28T23:00:00Z")),
		docstore.In("seen", ts("2026-02-01T00:00:00Z"), ts("2026-01-01T00:00:00Z")),
		docstore.Not(docstore.Contains("tags", "a")),
		docstore.Exists("seen", true),
		docstore.Exists("scope.meta.k", false),
	}
	ids := func(c docstore.Collection, f docstore.Filter) []string {
		pg, err := c.Find(ctx, docstore.Query{Filter: f})
		if err != nil {
			t.Fatalf("Find %v: %v", f, err)
		}
		var out []string
		for _, d := range pg.Docs {
			out = append(out, d.ID)
		}
		return out
	}
	for _, f := range filters {
		if got, want := ids(c, f), ids(r, f); !reflect.DeepEqual(got, want) {
			t.Errorf("filter %v: mongo %v, reference %v", f, got, want)
		}
	}

	// A unique key held by an expired document that the server has not swept.
	now := time.Now()
	uspecs := []docstore.CollectionSpec{{Name: "u", Indexes: []docstore.Index{
		{Name: "sku", Paths: []docstore.IndexPath{{Path: "sku", Type: docstore.TypeString}}, Unique: true},
		{Name: "exp", Paths: []docstore.IndexPath{{Path: "exp", Type: docstore.TypeTime}}, TTL: true},
	}}}
	ub := dmongo.Factory(t, uspecs...)
	us, _ := ub.Store("t1")
	uc, _ := us.Collection("u")
	past := now.Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, err := uc.Put(ctx, "old", []byte(`{"sku":"s","exp":"`+past+`"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Put(ctx, "new", []byte(`{"sku":"s"}`), nil); err != nil {
		t.Fatalf("a live document could not take the key of an expired one: %v", err)
	}
	if _, err := uc.Put(ctx, "dup", []byte(`{"sku":"s"}`), nil); !errors.Is(err, docstore.ErrDuplicate) {
		t.Fatalf("live duplicate: %v", err)
	}
}
