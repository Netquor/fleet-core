package postgres

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/netquor/fleetcore/docstore"
)

// builder turns portable filters into parameterized SQL for one collection.
//
// Every value reaches the server as a bound parameter with an explicit cast
// ($3::numeric), and so does every path: a path is validated by
// docstore.ValidPath and then bound as a text[] ($2::text[]) or a jsonpath
// ($2::jsonpath), never concatenated into the statement text. Queries run in
// pgx's QueryExecModeExec (extended protocol, unnamed statement), so the
// planner sees the bound values as constants and matches
// (doc #>> '{a,b}'::text[])::numeric against the expression index.
//
// In literal mode (DDL: index expressions and partial-index predicates, where
// bind parameters are not allowed) the same code renders escaped literals.
type builder struct {
	spec  *docstore.Spec
	fn    string // schema-qualified docstore_ts
	doc   string // the jsonb column reference: "doc" or "t.doc"
	lit   bool
	args  []any
	cache map[string]int
}

func newBuilder(spec *docstore.Spec, fn, doc string) *builder {
	return &builder{spec: spec, fn: fn, doc: doc, cache: map[string]int{}}
}

// quoteLit renders s as an escaped string literal that is independent of
// standard_conforming_strings.
func quoteLit(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `''`)
	return "E'" + s + "'"
}

// arg binds v (a string or a []string path) with the given cast, or renders
// it as a literal in literal mode. Equal values share one parameter.
func (b *builder) arg(v any, cast string) string {
	if b.lit {
		switch x := v.(type) {
		case string:
			return quoteLit(x) + "::" + cast
		case []string:
			return quoteLit("{"+strings.Join(x, ",")+"}") + "::" + cast
		}
		panic(fmt.Sprintf("postgres: cannot render literal %T", v))
	}
	key := cast + "\x00" + fmt.Sprint(v)
	n, ok := b.cache[key]
	if !ok {
		b.args = append(b.args, v)
		n = len(b.args)
		b.cache[key] = n
	}
	return "$" + strconv.Itoa(n) + "::" + cast
}

func (b *builder) pathArg(path string) string {
	return b.arg(strings.Split(path, "."), "text[]")
}

// jsonPath renders a validated dotted path as a lax jsonpath ($."a"."b") and,
// with wild, one that yields the final value or, when it is an array, each
// of its elements ($."a"."b"[*]).
func jsonPath(path string, wild bool) string {
	segs := strings.Split(path, ".")
	var sb strings.Builder
	sb.WriteString("$")
	for _, s := range segs {
		sb.WriteString(`."` + s + `"`)
	}
	if wild {
		sb.WriteString("[*]")
	}
	return sb.String()
}

// expr is the typed expression of a non-array declared path: the one the
// expression indexes are built on, and the one every comparison, sort and
// cursor uses. Strings compare by byte order (COLLATE "C"), numbers as
// numeric, times as instants with millisecond precision.
func (b *builder) expr(t docstore.Type, path string) string {
	x := "(" + b.doc + " #>> " + b.pathArg(path) + ")"
	switch t {
	case docstore.TypeString:
		return "(" + x + ` COLLATE "C")`
	case docstore.TypeNumber:
		return "(" + x + "::numeric)"
	case docstore.TypeBool:
		return "(" + x + "::boolean)"
	}
	return "(" + b.fn + "(" + x + "))"
}

func castOf(t docstore.Type) string {
	switch t {
	case docstore.TypeString:
		return "text"
	case docstore.TypeNumber:
		return "numeric"
	case docstore.TypeBool:
		return "boolean"
	}
	return "timestamptz"
}

// text is the parameter text of a typed scalar.
func text(v docstore.Value) string {
	switch v.Type {
	case docstore.TypeString:
		return v.Str
	case docstore.TypeNumber:
		return strconv.FormatFloat(v.Num, 'f', -1, 64)
	case docstore.TypeBool:
		return strconv.FormatBool(v.Bool)
	}
	return v.Time.UTC().Format(time.RFC3339Nano)
}

func (b *builder) scalar(v docstore.Value) string {
	return b.arg(text(v), castOf(v.Type))
}

// pgArray renders a Postgres array literal.
func pgArray(vals []string) string {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, v := range vals {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('"')
		sb.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v))
		sb.WriteByte('"')
	}
	sb.WriteByte('}')
	return sb.String()
}

// info classifies a path: declared and indexable as a scalar (a typed
// expression index), declared as an array path, or undeclared (lenient
// collections only).
type pathKind int

const (
	kindUndeclared pathKind = iota
	kindScalar
	kindArray
)

func (b *builder) kind(path string) (docstore.IndexPath, pathKind) {
	ip, ok := b.spec.PathInfo(path)
	switch {
	case !ok:
		return docstore.IndexPath{}, kindUndeclared
	case ip.Array:
		return ip, kindArray
	}
	return ip, kindScalar
}

// pos translates f to a SQL condition that is TRUE exactly when the document
// matches. It may be NULL (never TRUE) when it does not; Not wraps its
// argument so NULL counts as "not matched", which makes Not the exact
// complement of its argument.
func (b *builder) pos(f docstore.Filter) (string, error) {
	switch f.Op {
	case docstore.OpAll:
		return "TRUE", nil
	case docstore.OpAnd, docstore.OpOr:
		if len(f.Args) == 0 {
			return "TRUE", nil
		}
		parts := make([]string, len(f.Args))
		for i, a := range f.Args {
			s, err := b.pos(a)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		sep := " AND "
		if f.Op == docstore.OpOr {
			sep = " OR "
		}
		return "(" + strings.Join(parts, sep) + ")", nil
	case docstore.OpNot:
		s, err := b.pos(f.Args[0])
		if err != nil {
			return "", err
		}
		return "(NOT COALESCE(" + s + ", FALSE))", nil
	case docstore.OpExists:
		return b.exists(f), nil
	case docstore.OpEq:
		return b.eq(f)
	case docstore.OpNe:
		return b.ne(f)
	case docstore.OpIn:
		return b.in(f)
	case docstore.OpGt, docstore.OpGte, docstore.OpLt, docstore.OpLte:
		return b.cmp(f)
	case docstore.OpContains:
		return b.contains(f)
	}
	return "", fmt.Errorf("%w: unknown operator %q", docstore.ErrInvalid, f.Op)
}

func (b *builder) exists(f docstore.Filter) string {
	if _, k := b.kind(f.Path); k == kindScalar {
		if f.Present {
			return "((" + b.doc + " #> " + b.pathArg(f.Path) + ") IS NOT NULL)"
		}
		return "((" + b.doc + " #> " + b.pathArg(f.Path) + ") IS NULL)"
	}
	s := "jsonb_path_exists(" + b.doc + ", " + b.arg(jsonPath(f.Path, false), "jsonpath") + ")"
	if f.Present {
		return s
	}
	return "(NOT " + s + ")"
}

// anyElem is true when some value at path (the final array flattened one
// level, arrays crossed on the way) satisfies cond, a condition on the
// jsonb value c.v.
func (b *builder) anyElem(path string, cond string) string {
	return "EXISTS (SELECT 1 FROM jsonb_path_query(" + b.doc + ", " + b.arg(jsonPath(path, true), "jsonpath") + ") AS c(v) WHERE " + cond + ")"
}

// typedCond compares the jsonb scalar c.v, of the operand's type only.
// CASE keeps the cast from running on a value of another type.
func (b *builder) typedCond(v docstore.Value, op, rhs string) string {
	var typ, x string
	switch v.Type {
	case docstore.TypeString:
		typ, x = "string", `((c.v #>> '{}') COLLATE "C")`
	case docstore.TypeNumber:
		typ, x = "number", "((c.v #>> '{}')::numeric)"
	case docstore.TypeBool:
		typ, x = "boolean", "((c.v #>> '{}')::boolean)"
	default:
		typ, x = "string", "("+b.fn+"(c.v #>> '{}'))"
	}
	return "CASE WHEN jsonb_typeof(c.v) = '" + typ + "' THEN " + x + " " + op + " " + rhs + " ELSE FALSE END"
}

// normNumber renders a number the way the stored body carries it, for
// containment probes.
func normNumber(f float64) json.Number { return json.Number(canonicalNumber(f)) }

// probeScalar is a typed scalar as a JSON value for a containment probe.
func probeScalar(v docstore.Value) any {
	switch v.Type {
	case docstore.TypeString:
		return v.Str
	case docstore.TypeNumber:
		return normNumber(v.Num)
	}
	return v.Bool
}

// probeTree converts a contains operand (scalar or nested map) to JSON form.
func probeTree(x any) (any, error) {
	if m, ok := x.(map[string]any); ok {
		out := make(map[string]any, len(m))
		for k, e := range m {
			t, err := probeTree(e)
			if err != nil {
				return nil, err
			}
			out[k] = t
		}
		return out, nil
	}
	v, err := docstore.ScalarValue(x)
	if err != nil {
		return nil, err
	}
	return probeScalar(v), nil
}

// variants builds every document shape, down to leafs, in which a value can
// sit at path: each segment but the last may hold an object or an array of
// objects (a path walks through arrays implicitly). Each result is the
// operand of one @> containment test, which the GIN index serves.
func variants(path string, leafs []any) []any {
	segs := strings.Split(path, ".")
	cur := leafs
	for i := len(segs) - 1; i >= 0; i-- {
		next := make([]any, 0, len(cur)*2)
		for _, c := range cur {
			obj := map[string]any{segs[i]: c}
			next = append(next, obj)
			if i > 0 {
				next = append(next, []any{obj})
			}
		}
		cur = next
	}
	return cur
}

const maxVariants = 64

func (b *builder) containment(vs []any) (string, error) {
	parts := make([]string, len(vs))
	for i, v := range vs {
		j, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		parts[i] = b.doc + " @> " + b.arg(string(j), "jsonb")
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", nil
}

func (b *builder) eq(f docstore.Filter) (string, error) {
	v, err := docstore.ScalarValue(f.Value)
	if err != nil {
		return "", err
	}
	ip, k := b.kind(f.Path)
	if v.Null {
		if k == kindScalar {
			return b.expr(ip.Type, f.Path) + " IS NULL", nil
		}
		return "(NOT jsonb_path_exists(" + b.doc + ", " + b.arg(jsonPath(f.Path, false), "jsonpath") + ") OR " +
			b.anyElem(f.Path, "jsonb_typeof(c.v) = 'null'") + ")", nil
	}
	switch {
	case k == kindScalar:
		return b.expr(ip.Type, f.Path) + " = " + b.scalar(v), nil
	case v.Type != docstore.TypeTime:
		return b.pathMatch(f.Path, v), nil
	}
	return b.anyElem(f.Path, b.typedCond(v, "=", b.scalar(v))), nil
}

func (b *builder) ne(f docstore.Filter) (string, error) {
	v, err := docstore.ScalarValue(f.Value)
	if err != nil {
		return "", err
	}
	ip, k := b.kind(f.Path)
	if k == kindScalar {
		if v.Null {
			return b.expr(ip.Type, f.Path) + " IS NOT NULL", nil
		}
		return b.expr(ip.Type, f.Path) + " IS DISTINCT FROM " + b.scalar(v), nil
	}
	s, err := b.eq(f)
	if err != nil {
		return "", err
	}
	return "(NOT COALESCE(" + s + ", FALSE))", nil
}

func (b *builder) cmp(f docstore.Filter) (string, error) {
	v, err := docstore.ScalarValue(f.Value)
	if err != nil {
		return "", err
	}
	op := map[docstore.Op]string{docstore.OpGt: ">", docstore.OpGte: ">=", docstore.OpLt: "<", docstore.OpLte: "<="}[f.Op]
	ip, k := b.kind(f.Path)
	if k == kindScalar {
		return b.expr(ip.Type, f.Path) + " " + op + " " + b.scalar(v), nil
	}
	return b.anyElem(f.Path, b.typedCond(v, op, b.scalar(v))), nil
}

func (b *builder) in(f docstore.Filter) (string, error) {
	if len(f.Values) == 0 {
		return "FALSE", nil
	}
	vals := make([]docstore.Value, len(f.Values))
	texts := make([]string, len(f.Values))
	for i, x := range f.Values {
		v, err := docstore.ScalarValue(x)
		if err != nil {
			return "", err
		}
		vals[i], texts[i] = v, text(v)
	}
	typ := vals[0].Type
	arr := func() string { return b.arg(pgArray(texts), castOf(typ)+"[]") }
	ip, k := b.kind(f.Path)
	switch {
	case k == kindScalar:
		return b.expr(ip.Type, f.Path) + " = ANY(" + arr() + ")", nil
	case typ != docstore.TypeTime:
		return b.pathMatch(f.Path, vals...), nil
	}
	return b.anyElem(f.Path, b.typedCond(vals[0], "= ANY", "("+arr()+")")), nil
}

func (b *builder) contains(f docstore.Filter) (string, error) {
	probe, err := probeTree(f.Value)
	if err != nil {
		return "", err
	}
	vs := variants(f.Path, []any{[]any{probe}})
	if len(vs) > maxVariants {
		return "", fmt.Errorf("%w: contains path %q is nested too deeply for this adapter", docstore.ErrInvalid, f.Path)
	}
	exact, err := b.containment(vs)
	if err != nil {
		return "", err
	}
	// The @> tests are exact but depend on the shape of every segment, so
	// the GIN index is asked a shape-free question first: every leaf of the
	// probe must occur at its path (jsonb_path_ops hashes the keys and the
	// value, not the array nesting), and the exact test runs on the few rows
	// that remain.
	leaves, err := docstore.ContainsLeaves(f)
	if err != nil {
		return "", err
	}
	conds := make([]string, 0, len(leaves)+1)
	for _, l := range leaves {
		conds = append(conds, b.pathMatch(l.Path, l.Value))
	}
	conds = append(conds, exact)
	return "(" + strings.Join(conds, " AND ") + ")", nil
}

// jpLit renders a scalar as a jsonpath literal.
func jpLit(v docstore.Value) string {
	switch v.Type {
	case docstore.TypeString:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v.Str)
		return strings.TrimRight(buf.String(), "\n")
	case docstore.TypeNumber:
		return strconv.FormatFloat(v.Num, 'f', -1, 64)
	}
	return strconv.FormatBool(v.Bool)
}

// pathMatch is true when some value at path (arrays crossed on the way, a
// final array flattened one level) equals one of vals, of one type that is
// not time. It is one doc @? jsonpath test, which the GIN index serves and
// which is exact: lax-mode == compares strings byte for byte, numbers as
// numerics and never across types. The values travel inside a bound
// jsonpath parameter as escaped literals, never in the statement text.
func (b *builder) pathMatch(path string, vals ...docstore.Value) string {
	alts := make([]string, len(vals))
	for i, v := range vals {
		alts[i] = "@ == " + jpLit(v)
	}
	jp := jsonPath(path, true) + " ? (" + strings.Join(alts, " || ") + ")"
	return b.doc + " @? " + b.arg(jp, "jsonpath")
}

// canonicalNumber is the one text a number takes in a stored body: the
// shortest decimal that round-trips the double, integers without an
// exponent. 1, 1.0, 1e0 and 10e-1 all become 1, so jsonb (which keeps
// arbitrary-precision numerics) and the filter parameters agree with the
// contract's "numbers are IEEE doubles".
func canonicalNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if f == float64(int64(f)) && f < 1e18 && f > -1e18 {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// ident shortens a generated identifier to Postgres's 63 bytes, keeping it
// unique with a hash of the full name.
func ident(parts ...string) string {
	s := strings.Join(parts, "_")
	if len(s) <= 63 {
		return s
	}
	h := sha1.Sum([]byte(s))
	return s[:54] + "_" + hex.EncodeToString(h[:])[:8]
}
