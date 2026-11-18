package docstore

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// IndexPath is one declared path of an index.
type IndexPath struct {
	Path string
	Type Type
	Desc bool
	// Array declares that the path may cross or end at an array (any
	// element matches), for multikey indexes and contains.
	Array bool
}

// Index is one entry of the index registry. Every adapter must create an
// equivalent index; paths of all indexes together are the "declared paths".
type Index struct {
	Name  string
	Paths []IndexPath
	// Unique: no two documents may hold the same values at Paths. Documents
	// missing any of the paths (or null there) are exempt.
	Unique bool
	// Partial limits the index (and uniqueness) to documents matching the
	// filter. Allowed operators: eq, exists, and, or, not.
	Partial *Filter
	// TTL expires a document when the time at its single time path is
	// reached.
	TTL bool
}

// CollectionSpec declares a collection: its indexes and optional schema.
type CollectionSpec struct {
	Name    string
	Indexes []Index
	// Schema is optional JSON Schema bytes (see Schema for the subset),
	// validated in Go on every Put. Keep it in one file shared by every
	// adapter.
	Schema []byte
	// AllowUndeclared lets filters use paths that are not declared (the
	// adapter may scan). The default, strict, rejects them with
	// ErrUndeclaredPath. Sorting always needs a declared path.
	AllowUndeclared bool
}

var (
	collNameRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	indexNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)
)

// Spec is a compiled CollectionSpec. Adapters build one per collection with
// Compile and use it to validate every write and query.
type Spec struct {
	CollectionSpec
	paths  map[string]IndexPath
	schema *Schema
	ttl    *IndexPath
}

// Compile validates a CollectionSpec and compiles its schema.
func Compile(cs CollectionSpec) (*Spec, error) {
	if !collNameRE.MatchString(cs.Name) {
		return nil, invalidf("collection name %q must match %s", cs.Name, collNameRE)
	}
	s := &Spec{CollectionSpec: cs, paths: map[string]IndexPath{}}
	names := map[string]bool{}
	for _, ix := range cs.Indexes {
		if !indexNameRE.MatchString(ix.Name) {
			return nil, invalidf("%s: index name %q must match %s", cs.Name, ix.Name, indexNameRE)
		}
		if names[ix.Name] {
			return nil, invalidf("%s: duplicate index %q", cs.Name, ix.Name)
		}
		names[ix.Name] = true
		if len(ix.Paths) == 0 || len(ix.Paths) > 8 {
			return nil, invalidf("%s.%s: an index has 1 to 8 paths", cs.Name, ix.Name)
		}
		seen := map[string]bool{}
		for _, p := range ix.Paths {
			if err := ValidPath(p.Path); err != nil {
				return nil, fmt.Errorf("%s.%s: %w", cs.Name, ix.Name, err)
			}
			if !p.Type.valid() {
				return nil, invalidf("%s.%s: path %s has bad type %q", cs.Name, ix.Name, p.Path, p.Type)
			}
			if seen[p.Path] {
				return nil, invalidf("%s.%s: path %s repeated", cs.Name, ix.Name, p.Path)
			}
			seen[p.Path] = true
			if ix.Unique && p.Array {
				return nil, invalidf("%s.%s: a unique index cannot use an array path (%s)", cs.Name, ix.Name, p.Path)
			}
			if old, ok := s.paths[p.Path]; ok {
				if old.Type != p.Type || old.Array != p.Array {
					return nil, invalidf("%s: path %s declared with two different types", cs.Name, p.Path)
				}
			}
			s.paths[p.Path] = IndexPath{Path: p.Path, Type: p.Type, Array: p.Array}
		}
		// A path may not be a strict prefix of another declared path.
		if ix.TTL {
			if len(ix.Paths) != 1 || ix.Paths[0].Type != TypeTime || ix.Paths[0].Array || ix.Unique || s.ttl != nil {
				return nil, invalidf("%s.%s: a TTL index is one non-array time path, not unique, one per collection", cs.Name, ix.Name)
			}
			p := ix.Paths[0]
			s.ttl = &p
		}
	}
	for p := range s.paths {
		for q := range s.paths {
			if p != q && len(q) > len(p) && q[:len(p)] == p && q[len(p)] == '.' {
				return nil, invalidf("%s: declared path %s is a prefix of declared path %s", cs.Name, p, q)
			}
		}
	}
	for _, ix := range cs.Indexes {
		if ix.Partial != nil {
			if err := s.checkPartial(*ix.Partial, 0); err != nil {
				return nil, fmt.Errorf("%s.%s partial: %w", cs.Name, ix.Name, err)
			}
		}
	}
	if len(cs.Schema) > 0 {
		sc, err := ParseSchema(cs.Schema)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cs.Name, err)
		}
		s.schema = sc
	}
	return s, nil
}

func (s *Spec) checkPartial(f Filter, depth int) error {
	if depth > 4 {
		return invalidf("partial filter nested too deeply")
	}
	switch f.Op {
	case OpAnd, OpOr, OpNot:
		for _, a := range f.Args {
			if err := s.checkPartial(a, depth+1); err != nil {
				return err
			}
		}
		if f.Op == OpNot && len(f.Args) != 1 || f.Op == OpOr && len(f.Args) == 0 {
			return invalidf("bad %s in partial filter", f.Op)
		}
		return nil
	case OpEq, OpExists:
		ip, ok := s.paths[f.Path]
		if !ok || ip.Array {
			return invalidf("partial filter path %q must be a declared non-array path", f.Path)
		}
		if f.Op == OpEq {
			v, err := ScalarValue(f.Value)
			if err != nil {
				return err
			}
			if v.Null || v.Type != ip.Type {
				return invalidf("partial filter value at %q must be a non-null %s", f.Path, ip.Type)
			}
		}
		return nil
	}
	return invalidf("partial filter may only use eq, exists, and, or, not (got %q)", f.Op)
}

// PathInfo returns the declared type of a path.
func (s *Spec) PathInfo(path string) (IndexPath, bool) {
	ip, ok := s.paths[path]
	return ip, ok
}

// DeclaredPaths lists the declared paths, sorted.
func (s *Spec) DeclaredPaths() []IndexPath {
	out := make([]IndexPath, 0, len(s.paths))
	for _, p := range s.paths {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// TTLPath returns the TTL index path, if the collection has one.
func (s *Spec) TTLPath() (IndexPath, bool) {
	if s.ttl == nil {
		return IndexPath{}, false
	}
	return s.paths[s.ttl.Path], true
}

// ValidateBody decodes a body, applies the schema and checks every declared
// path holds absent, null or the declared type (and meets an array only if
// declared Array). It returns the decoded tree.
func (s *Spec) ValidateBody(body []byte) (map[string]any, error) {
	root, err := DecodeBody(body)
	if err != nil {
		return nil, err
	}
	if s.schema != nil {
		if err := s.schema.Validate(root); err != nil {
			return nil, err
		}
	}
	longest := map[string]int{} // longest string at each declared non-array string path
	for _, ip := range s.DeclaredPaths() {
		found, via := Lookup(root, ip.Path)
		if via && !ip.Array {
			return nil, invalidf("path %s crosses an array but is not declared Array", ip.Path)
		}
		for _, x := range found {
			if arr, ok := x.([]any); ok {
				if !ip.Array {
					return nil, invalidf("path %s holds an array but is not declared Array", ip.Path)
				}
				for _, e := range arr {
					if err := checkElem(ip, e); err != nil {
						return nil, err
					}
				}
				continue
			}
			if err := checkElem(ip, x); err != nil {
				return nil, err
			}
			if str, ok := x.(string); ok && ip.Type == TypeString && len(str) > longest[ip.Path] {
				longest[ip.Path] = len(str)
			}
		}
	}
	for _, ix := range s.Indexes {
		total := 0
		for _, p := range ix.Paths {
			if !p.Array {
				total += longest[p.Path]
			}
		}
		if total > MaxIndexKeyBytes {
			return nil, invalidf("index %s: the indexed strings of one document total %d bytes, at most %d", ix.Name, total, MaxIndexKeyBytes)
		}
	}
	return root, nil
}

func checkElem(ip IndexPath, x any) error {
	if x == nil {
		return nil
	}
	v, ok := jsonValue(x, ip.Type)
	if !ok {
		return invalidf("path %s must hold a %s, got %v", ip.Path, ip.Type, x)
	}
	if v.Type == TypeString && len(v.Str) > MaxIndexedStringBytes {
		return invalidf("path %s: an indexed string is at most %d bytes", ip.Path, MaxIndexedStringBytes)
	}
	if v.Type == TypeNumber {
		if err := checkNumber(v.Num); err != nil {
			return fmt.Errorf("path %s: %w", ip.Path, err)
		}
	}
	return nil
}

// SortValue extracts the sort value of a decoded body at a declared,
// non-array path; absent is Null.
func (s *Spec) SortValue(root map[string]any, path string) Value {
	ip, ok := s.paths[path]
	if !ok {
		return NullValue()
	}
	found, _ := Lookup(root, path)
	if len(found) == 0 {
		return NullValue()
	}
	v, ok := jsonValue(found[0], ip.Type)
	if !ok {
		return NullValue()
	}
	return v
}

// Expired reports whether the TTL time of a decoded body has been reached.
func (s *Spec) Expired(root map[string]any, now time.Time) bool {
	if s.ttl == nil {
		return false
	}
	found, _ := Lookup(root, s.ttl.Path)
	if len(found) == 0 {
		return false
	}
	v, ok := jsonValue(found[0], TypeTime)
	if !ok || v.Null {
		return false
	}
	return !v.Time.After(now)
}

// CheckQuery validates a Query (filter, sort, limit, cursor) against the
// spec and returns the effective limit. It is the one gate every adapter
// passes a Find through. Failures wrap ErrInvalid or ErrUndeclaredPath.
func (s *Spec) CheckQuery(q Query) (limit int, cur *CursorData, err error) {
	if err := s.CheckFilter(q.Filter); err != nil {
		return 0, nil, err
	}
	if q.Sort.Path != "" {
		if err := ValidPath(q.Sort.Path); err != nil {
			return 0, nil, err
		}
		ip, ok := s.paths[q.Sort.Path]
		if !ok {
			return 0, nil, fmt.Errorf("%w: sort on %q", ErrUndeclaredPath, q.Sort.Path)
		}
		if ip.Array {
			return 0, nil, invalidf("cannot sort on array path %q", q.Sort.Path)
		}
	}
	switch {
	case q.Limit < 0 || q.Limit > MaxLimit:
		return 0, nil, invalidf("limit must be 0..%d", MaxLimit)
	case q.Limit == 0:
		limit = DefaultLimit
	default:
		limit = q.Limit
	}
	if q.After != "" {
		c, err := DecodeCursor(q.After)
		if err != nil {
			return 0, nil, err
		}
		if c.Path != q.Sort.Path || c.Desc != q.Sort.Desc {
			return 0, nil, invalidf("cursor belongs to a different sort")
		}
		cur = &c
	}
	return limit, cur, nil
}

// CheckFilter validates a filter against the spec: structure, path syntax,
// operand types, and (in strict collections) declared paths.
func (s *Spec) CheckFilter(f Filter) error {
	st := &filterState{}
	return s.checkFilter(f, 0, st, true)
}

// filterState counts what one filter has used of the shared limits.
type filterState struct{ nodes, leaves int }

func (s *Spec) checkFilter(f Filter, depth int, st *filterState, root bool) error {
	if depth > MaxFilterDepth {
		return invalidf("filter nested deeper than %d", MaxFilterDepth)
	}
	if st.nodes++; st.nodes > MaxFilterNodes {
		return invalidf("filter has more than %d nodes", MaxFilterNodes)
	}
	switch f.Op {
	case OpAll:
		if !root {
			return invalidf("empty filter inside a combinator")
		}
		return nil
	case OpAnd, OpOr, OpNot:
		if f.Op == OpNot && len(f.Args) != 1 {
			return invalidf("not takes exactly one filter")
		}
		if f.Op == OpOr && len(f.Args) == 0 {
			return invalidf("or needs at least one filter")
		}
		for _, a := range f.Args {
			if err := s.checkFilter(a, depth+1, st, false); err != nil {
				return err
			}
		}
		return nil
	}
	if err := ValidPath(f.Path); err != nil {
		return err
	}
	switch f.Op {
	case OpExists:
		return s.declared(f.Path, "", false)
	case OpEq, OpNe:
		v, err := ScalarValue(f.Value)
		if err != nil {
			return err
		}
		if err := s.declared(f.Path, v.Type, false); err != nil {
			return err
		}
		if v.Null {
			// Whether a null element of an array, or a missing key inside one,
			// counts as null differs between engines. Use exists instead.
			if ip, ok := s.paths[f.Path]; !ok || ip.Array {
				return invalidf("%s with null on %q: use exists (null operands need a declared non-array path)", f.Op, f.Path)
			}
		}
		return nil
	case OpGt, OpGte, OpLt, OpLte:
		v, err := ScalarValue(f.Value)
		if err != nil {
			return err
		}
		if v.Null || v.Type == TypeBool {
			return invalidf("%s needs a string, number or time operand", f.Op)
		}
		return s.declared(f.Path, v.Type, false)
	case OpIn:
		if len(f.Values) > MaxInValues {
			return invalidf("in has more than %d values", MaxInValues)
		}
		var typ Type
		for _, x := range f.Values {
			v, err := ScalarValue(x)
			if err != nil {
				return err
			}
			if v.Null {
				return invalidf("in does not accept null; use eq")
			}
			if typ != "" && v.Type != typ {
				return invalidf("in values must share one type")
			}
			typ = v.Type
		}
		return s.declared(f.Path, typ, false)
	case OpContains:
		if n := strings.Count(f.Path, ".") + 1; n > MaxContainsPathSegments {
			return invalidf("contains path %q has %d segments, at most %d", f.Path, n, MaxContainsPathSegments)
		}
		leaves, err := ContainsLeaves(f)
		if err != nil {
			return err
		}
		if st.leaves += len(leaves); st.leaves > MaxContainsLeaves {
			return invalidf("filter has more than %d contains probe leaves", MaxContainsLeaves)
		}
		_, isObj := f.Value.(map[string]any)
		for _, l := range leaves {
			if l.Value.Null || l.Value.Type == TypeTime {
				return invalidf("contains needs a string, number or bool probe")
			}
			if err := s.declared(l.Path, l.Value.Type, !isObj); err != nil {
				return err
			}
		}
		return nil
	}
	return invalidf("unknown operator %q", f.Op)
}

// declared checks one queried path. A scalar contains needs an Array path.
func (s *Spec) declared(path string, t Type, needArray bool) error {
	ip, ok := s.paths[path]
	if !ok {
		if !s.AllowUndeclared {
			return fmt.Errorf("%w: %q in collection %q", ErrUndeclaredPath, path, s.Name)
		}
		if t == TypeTime {
			return fmt.Errorf("%w: time comparisons need %q declared as a time path", ErrUndeclaredPath, path)
		}
		return nil
	}
	if t != "" && ip.Type != t {
		return invalidf("path %q is %s, operand is %s", path, ip.Type, t)
	}
	if needArray && !ip.Array {
		return invalidf("contains needs path %q declared Array", path)
	}
	return nil
}
