package storetest

import "github.com/netquor/fleetcore/docstore"

// SchemaDoc is the JSON Schema of the "schemaed" collection. It is one file's
// worth of schema: the same bytes serve every adapter.
const SchemaDoc = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "schemaed document",
  "type": "object",
  "required": ["name", "qty"],
  "additionalProperties": false,
  "properties": {
    "name": {"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^[a-z]+$"},
    "qty":  {"type": "integer", "minimum": 0, "maximum": 1000},
    "kind": {"enum": ["a", "b"]},
    "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 3}
  }
}`

func p(path string, t docstore.Type) docstore.IndexPath {
	return docstore.IndexPath{Path: path, Type: t}
}

func pa(path string, t docstore.Type) docstore.IndexPath {
	return docstore.IndexPath{Path: path, Type: t, Array: true}
}

func one(name string, ip docstore.IndexPath) docstore.Index {
	return docstore.Index{Name: name, Paths: []docstore.IndexPath{ip}}
}

// Specs returns the collections the suite uses. A factory must create all of
// them.
func Specs() []docstore.CollectionSpec {
	partial := docstore.Eq("active", true)
	return []docstore.CollectionSpec{
		{Name: "items", Indexes: []docstore.Index{
			one("by_name", p("name", docstore.TypeString)),
			one("by_qty", p("qty", docstore.TypeNumber)),
			one("by_price", p("price", docstore.TypeNumber)),
			one("by_active", p("active", docstore.TypeBool)),
			one("by_created", p("created", docstore.TypeTime)),
			one("by_tags", pa("tags", docstore.TypeString)),
			one("by_scope_id", pa("scope.id", docstore.TypeString)),
			one("by_scope_type", pa("scope.type", docstore.TypeString)),
			one("by_city", p("profile.address.city", docstore.TypeString)),
			one("by_age", p("profile.age", docstore.TypeNumber)),
			one("by_opt", p("opt", docstore.TypeString)),
			one("by_num", p("num", docstore.TypeNumber)),
			{Name: "by_expires", Paths: []docstore.IndexPath{p("expires", docstore.TypeTime)}, TTL: true},
		}},
		{Name: "uniq", Indexes: []docstore.Index{
			{Name: "sku", Paths: []docstore.IndexPath{p("sku", docstore.TypeString)}, Unique: true},
			{Name: "pair", Paths: []docstore.IndexPath{p("grp", docstore.TypeString), p("name", docstore.TypeString)}, Unique: true},
		}},
		{Name: "partial", Indexes: []docstore.Index{
			one("by_active", p("active", docstore.TypeBool)),
			{Name: "slug_active", Paths: []docstore.IndexPath{p("slug", docstore.TypeString)}, Unique: true, Partial: &partial},
		}},
		{Name: "schemaed", Schema: []byte(SchemaDoc), Indexes: []docstore.Index{
			one("by_name", p("name", docstore.TypeString)),
		}},
		{Name: "wide", Indexes: []docstore.Index{
			{Name: "four", Paths: []docstore.IndexPath{p("a", docstore.TypeString), p("b", docstore.TypeString), p("c", docstore.TypeString), p("d", docstore.TypeString)}, Unique: true},
		}},
		{Name: "lenient", AllowUndeclared: true, Indexes: []docstore.Index{
			one("by_n", p("n", docstore.TypeNumber)),
		}},
	}
}
