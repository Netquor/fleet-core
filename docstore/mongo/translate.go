package mongo

import (
	"sort"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/netquor/fleetcore/docstore"
)

// Stored layout of one document (one MongoDB document per docstore document):
//
//	_id        tenant + "\x1f" + id
//	t          tenant (leads every index and every query)
//	id         document id
//	rev        revision
//	doc        the body, as native BSON
//	updatedAt  date
//	k          shadow dates for the declared time paths (a time in a body is an
//	           RFC 3339 string with any offset; k holds the instant)
//	exp        the TTL instant, when the collection has a TTL index
//
// Filters run against doc.<path>, and against k.<key> for time paths.

// tkey is the name of a time path inside k: dots are not allowed in a
// single field name, and '-' cannot occur in a path.
func tkey(path string) string { return strings.ReplaceAll(path, ".", "-") }

// info translates paths and filters for one collection.
type info struct{ spec *docstore.Spec }

// field is the stored field a comparison on path reads.
func (i info) field(path string) string {
	if ip, ok := i.spec.PathInfo(path); ok && ip.Type == docstore.TypeTime {
		return "k." + tkey(path)
	}
	return "doc." + path
}

// typeName is the $type alias of a declared type, for partial index filters.
func typeName(t docstore.Type) string {
	switch t {
	case docstore.TypeString:
		return "string"
	case docstore.TypeNumber:
		return "number"
	case docstore.TypeBool:
		return "bool"
	}
	return "date"
}

func operand(v any) (docstore.Value, error) { return docstore.ScalarValue(v) }

// filter translates a validated portable filter (Spec.CheckFilter) to a
// MongoDB query document.
func (i info) filter(f docstore.Filter) (bson.D, error) {
	switch f.Op {
	case docstore.OpAll:
		return bson.D{}, nil
	case docstore.OpAnd, docstore.OpOr, docstore.OpNot:
		args := make(bson.A, 0, len(f.Args))
		for _, a := range f.Args {
			d, err := i.filter(a)
			if err != nil {
				return nil, err
			}
			args = append(args, d)
		}
		switch f.Op {
		case docstore.OpAnd:
			if len(args) == 0 {
				return bson.D{}, nil
			}
			return bson.D{{Key: "$and", Value: args}}, nil
		case docstore.OpOr:
			return bson.D{{Key: "$or", Value: args}}, nil
		}
		return bson.D{{Key: "$nor", Value: args}}, nil
	case docstore.OpExists:
		return bson.D{{Key: "doc." + f.Path, Value: bson.D{{Key: "$exists", Value: f.Present}}}}, nil
	case docstore.OpEq:
		return i.eq(f.Path, f.Value)
	case docstore.OpNe:
		d, err := i.eq(f.Path, f.Value)
		if err != nil {
			return nil, err
		}
		return bson.D{{Key: "$nor", Value: bson.A{d}}}, nil
	case docstore.OpIn:
		vals := make(bson.A, 0, len(f.Values))
		for _, x := range f.Values {
			v, err := operand(x)
			if err != nil {
				return nil, err
			}
			vals = append(vals, v.Any())
		}
		return bson.D{{Key: i.field(f.Path), Value: bson.D{{Key: "$in", Value: vals}}}}, nil
	case docstore.OpGt, docstore.OpGte, docstore.OpLt, docstore.OpLte:
		v, err := operand(f.Value)
		if err != nil {
			return nil, err
		}
		return bson.D{{Key: i.field(f.Path), Value: bson.D{{Key: "$" + string(f.Op), Value: v.Any()}}}}, nil
	case docstore.OpContains:
		return i.contains(f)
	}
	return nil, invalid("unknown operator %q", f.Op)
}

func (i info) eq(path string, operandValue any) (bson.D, error) {
	v, err := operand(operandValue)
	if err != nil {
		return nil, err
	}
	if v.Null {
		// null matches both a null and a missing key, as in the contract.
		return bson.D{{Key: "doc." + path, Value: nil}}, nil
	}
	return bson.D{{Key: i.field(path), Value: v.Any()}}, nil
}

// contains: the value at path is an array holding the scalar, or an object
// element holding every key of the probe. $elemMatch only looks at arrays, so
// a scalar at the path never matches; the $not $type guards keep an array
// inside an element from matching a scalar leaf the way plain equality would.
func (i info) contains(f docstore.Filter) (bson.D, error) {
	path := "doc." + f.Path
	if m, ok := f.Value.(map[string]any); ok {
		conds, err := probeConds("", m)
		if err != nil {
			return nil, err
		}
		return bson.D{{Key: path, Value: bson.D{{Key: "$elemMatch", Value: bson.D{{Key: "$and", Value: conds}}}}}}, nil
	}
	v, err := operand(f.Value)
	if err != nil {
		return nil, err
	}
	return bson.D{{Key: path, Value: bson.D{{Key: "$elemMatch", Value: bson.D{{Key: "$eq", Value: v.Any()}}}}}}, nil
}

var notArray = bson.E{Key: "$not", Value: bson.D{{Key: "$type", Value: "array"}}}

func probeConds(prefix string, m map[string]any) (bson.A, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var conds bson.A
	for _, k := range keys {
		p := prefix + k
		switch x := m[k].(type) {
		case map[string]any:
			conds = append(conds, bson.D{{Key: p, Value: bson.D{{Key: "$type", Value: "object"}, notArray}}})
			sub, err := probeConds(p+".", x)
			if err != nil {
				return nil, err
			}
			conds = append(conds, sub...)
		default:
			v, err := operand(x)
			if err != nil {
				return nil, err
			}
			conds = append(conds, bson.D{{Key: p, Value: bson.D{{Key: "$eq", Value: v.Any()}, notArray}}})
		}
	}
	return conds, nil
}

// partial translates an index Partial filter to a partialFilterExpression.
// MongoDB supports only equality, $exists: true and $and there; ok is false
// for anything else.
func (i info) partial(f docstore.Filter) (conds bson.A, ok bool) {
	switch f.Op {
	case docstore.OpEq:
		v, err := operand(f.Value)
		if err != nil || v.Null {
			return nil, false
		}
		return bson.A{bson.D{{Key: i.field(f.Path), Value: v.Any()}}}, true
	case docstore.OpExists:
		if !f.Present {
			return nil, false
		}
		return bson.A{bson.D{{Key: "doc." + f.Path, Value: bson.D{{Key: "$exists", Value: true}}}}}, true
	case docstore.OpAnd:
		for _, a := range f.Args {
			c, ok := i.partial(a)
			if !ok {
				return nil, false
			}
			conds = append(conds, c...)
		}
		return conds, true
	}
	return nil, false
}

// cursorCond selects the documents after the cursor in the given order: the
// keyset condition on (sort field, id). Absent values sort first ascending
// and last descending, exactly as the sort does.
func (i info) cursorCond(s docstore.Sort, cur docstore.CursorData) bson.D {
	idOp := "$gt"
	if s.Desc {
		idOp = "$lt"
	}
	idCond := bson.D{{Key: "id", Value: bson.D{{Key: idOp, Value: cur.ID}}}}
	if s.Path == "" {
		return idCond
	}
	f := i.field(s.Path)
	isNull := bson.D{{Key: f, Value: nil}}
	notNull := bson.D{{Key: f, Value: bson.D{{Key: "$ne", Value: nil}}}}
	if cur.After.Null {
		if s.Desc {
			return bson.D{{Key: "$and", Value: bson.A{isNull, idCond}}}
		}
		return bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "$and", Value: bson.A{isNull, idCond}}}, notNull}}}
	}
	x := cur.After.Any()
	cmp := "$gt"
	if s.Desc {
		cmp = "$lt"
	}
	beyond := bson.D{{Key: f, Value: bson.D{{Key: cmp, Value: x}}}}
	same := bson.D{{Key: "$and", Value: bson.A{bson.D{{Key: f, Value: x}}, idCond}}}
	if s.Desc {
		return bson.D{{Key: "$or", Value: bson.A{beyond, same, isNull}}}
	}
	return bson.D{{Key: "$or", Value: bson.A{beyond, same}}}
}
