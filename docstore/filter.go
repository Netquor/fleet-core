package docstore

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Op is a filter operator. The set is deliberately small: every operator
// added needs two adapter implementations and a conformance row.
type Op string

const (
	OpAll      Op = ""
	OpEq       Op = "eq"
	OpNe       Op = "ne"
	OpGt       Op = "gt"
	OpGte      Op = "gte"
	OpLt       Op = "lt"
	OpLte      Op = "lte"
	OpIn       Op = "in"
	OpExists   Op = "exists"
	OpContains Op = "contains"
	OpAnd      Op = "and"
	OpOr       Op = "or"
	OpNot      Op = "not"
)

// Filter limits.
const (
	MaxFilterDepth = 16
	MaxFilterNodes = 256
	MaxInValues    = 1000
)

// segRE is one path segment: word characters with at least one non-digit
// (an all-digit segment is a positional array index in MongoDB only).
const segRE = `[A-Za-z0-9_]*[A-Za-z_][A-Za-z0-9_]*`

var (
	pathRE = regexp.MustCompile(`^` + segRE + `(\.` + segRE + `)*$`)
	keyRE  = regexp.MustCompile(`^` + segRE + `$`)
)

// ValidPath reports whether p is a legal dotted path. Paths are the only
// caller-controlled text that reaches an adapter's query language, and this
// pattern is why none can be injected through one.
func ValidPath(p string) error {
	if len(p) > 256 || !pathRE.MatchString(p) {
		return invalidf("bad path %q", p)
	}
	return nil
}

// Filter is the portable filter AST. Build it with the constructors; the zero
// Filter matches every document. A Filter is a plain value: validate it with
// Spec.CheckFilter (adapters do this before translating).
type Filter struct {
	Op      Op
	Path    string
	Value   any   // eq, ne, gt, gte, lt, lte, contains: scalar (contains also map[string]any)
	Values  []any // in
	Present bool  // exists
	Args    []Filter
}

// Eq matches documents where an element at path equals v (nil matches absent).
func Eq(path string, v any) Filter { return Filter{Op: OpEq, Path: path, Value: v} }

// Ne is the exact complement of Eq.
func Ne(path string, v any) Filter { return Filter{Op: OpNe, Path: path, Value: v} }

// Gt, Gte, Lt and Lte compare strings, numbers and times.
func Gt(path string, v any) Filter  { return Filter{Op: OpGt, Path: path, Value: v} }
func Gte(path string, v any) Filter { return Filter{Op: OpGte, Path: path, Value: v} }
func Lt(path string, v any) Filter  { return Filter{Op: OpLt, Path: path, Value: v} }
func Lte(path string, v any) Filter { return Filter{Op: OpLte, Path: path, Value: v} }

// In matches when an element at path equals any of vs (no nil).
func In(path string, vs ...any) Filter { return Filter{Op: OpIn, Path: path, Values: vs} }

// Exists(path, true) matches a present key (null counts); false a missing one.
func Exists(path string, present bool) Filter {
	return Filter{Op: OpExists, Path: path, Present: present}
}

// Contains matches an array at path holding a scalar equal to v, or an
// object containing the partial object v (a map[string]any of scalars and
// nested maps).
func Contains(path string, v any) Filter { return Filter{Op: OpContains, Path: path, Value: v} }

// And matches when all args match (no args: everything).
func And(fs ...Filter) Filter { return Filter{Op: OpAnd, Args: fs} }

// Or matches when any arg matches (at least one arg).
func Or(fs ...Filter) Filter { return Filter{Op: OpOr, Args: fs} }

// Not is the exact complement of f.
func Not(f Filter) Filter { return Filter{Op: OpNot, Args: []Filter{f}} }

// ContainsLeaf is one scalar leaf of a partial-object contains probe.
type ContainsLeaf struct {
	Path  string // full dotted path: the contains path plus the keys down to the leaf
	Value Value
}

// ContainsLeaves flattens a validated contains probe into its leaves, sorted
// by path. For a scalar probe it returns the single leaf at f.Path.
func ContainsLeaves(f Filter) ([]ContainsLeaf, error) {
	if m, ok := f.Value.(map[string]any); ok {
		var out []ContainsLeaf
		if err := flattenProbe(f.Path, m, 0, &out); err != nil {
			return nil, err
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
		return out, nil
	}
	v, err := ScalarValue(f.Value)
	if err != nil {
		return nil, err
	}
	return []ContainsLeaf{{Path: f.Path, Value: v}}, nil
}

func flattenProbe(prefix string, m map[string]any, depth int, out *[]ContainsLeaf) error {
	if depth > 8 {
		return invalidf("contains probe nested too deeply")
	}
	if len(m) == 0 {
		return invalidf("contains probe object is empty")
	}
	for k, v := range m {
		if !keyRE.MatchString(k) {
			return invalidf("bad key %q in contains probe", k)
		}
		p := prefix + "." + k
		switch x := v.(type) {
		case map[string]any:
			if err := flattenProbe(p, x, depth+1, out); err != nil {
				return err
			}
		default:
			sv, err := ScalarValue(x)
			if err != nil {
				return err
			}
			if sv.Null || sv.Type == TypeTime {
				return invalidf("contains probe leaf %s must be a string, number or bool", p)
			}
			*out = append(*out, ContainsLeaf{Path: p, Value: sv})
		}
	}
	return nil
}

// String renders a filter for logs and failure messages.
func (f Filter) String() string {
	switch f.Op {
	case OpAll:
		return "all"
	case OpExists:
		return fmt.Sprintf("exists(%s,%v)", f.Path, f.Present)
	case OpIn:
		return fmt.Sprintf("in(%s,%v)", f.Path, f.Values)
	case OpAnd, OpOr, OpNot:
		parts := make([]string, len(f.Args))
		for i, a := range f.Args {
			parts[i] = a.String()
		}
		return fmt.Sprintf("%s(%s)", f.Op, strings.Join(parts, ","))
	default:
		if t, ok := f.Value.(time.Time); ok {
			return fmt.Sprintf("%s(%s,%s)", f.Op, f.Path, t.Format(time.RFC3339Nano))
		}
		return fmt.Sprintf("%s(%s,%v)", f.Op, f.Path, f.Value)
	}
}
