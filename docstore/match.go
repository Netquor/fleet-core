package docstore

// Match is the reference evaluator of the filter language over a decoded
// body (see DecodeBody). It defines the semantics every adapter must
// reproduce, serves the in-memory adapter and the differential test, and may
// be used by callers that must filter in memory (a rule compiler that has no
// database translation). f must have passed Spec.CheckFilter.
func Match(f Filter, root map[string]any) bool {
	switch f.Op {
	case OpAll:
		return true
	case OpAnd:
		for _, a := range f.Args {
			if !Match(a, root) {
				return false
			}
		}
		return true
	case OpOr:
		for _, a := range f.Args {
			if Match(a, root) {
				return true
			}
		}
		return false
	case OpNot:
		return !Match(f.Args[0], root)
	case OpExists:
		found, _ := Lookup(root, f.Path)
		return (len(found) > 0) == f.Present
	case OpEq:
		return matchEq(root, f.Path, f.Value)
	case OpNe:
		return !matchEq(root, f.Path, f.Value)
	case OpIn:
		for _, v := range f.Values {
			if matchEq(root, f.Path, v) {
				return true
			}
		}
		return false
	case OpGt, OpGte, OpLt, OpLte:
		want, err := ScalarValue(f.Value)
		if err != nil || want.Null {
			return false
		}
		for _, c := range candidates(root, f.Path) {
			got, ok := jsonValue(c, want.Type)
			if !ok || got.Null {
				continue
			}
			cmp := CompareValues(got, want)
			switch f.Op {
			case OpGt:
				if cmp > 0 {
					return true
				}
			case OpGte:
				if cmp >= 0 {
					return true
				}
			case OpLt:
				if cmp < 0 {
					return true
				}
			case OpLte:
				if cmp <= 0 {
					return true
				}
			}
		}
		return false
	case OpContains:
		found, _ := Lookup(root, f.Path)
		for _, x := range found {
			arr, ok := x.([]any)
			if !ok {
				continue
			}
			for _, e := range arr {
				if containsMatch(e, f.Value) {
					return true
				}
			}
		}
		return false
	}
	return false
}

// candidates are the values at path with a final array flattened one level.
func candidates(root map[string]any, path string) []any {
	found, _ := Lookup(root, path)
	out := make([]any, 0, len(found))
	for _, x := range found {
		if arr, ok := x.([]any); ok {
			out = append(out, arr...)
			continue
		}
		out = append(out, x)
	}
	return out
}

func matchEq(root map[string]any, path string, operand any) bool {
	want, err := ScalarValue(operand)
	if err != nil {
		return false
	}
	if want.Null {
		found, _ := Lookup(root, path)
		if len(found) == 0 {
			return true
		}
		for _, x := range found {
			if x == nil {
				return true
			}
		}
		return false
	}
	for _, c := range candidates(root, path) {
		got, ok := jsonValue(c, want.Type)
		if ok && !got.Null && got.Equal(want) {
			return true
		}
	}
	return false
}

// containsMatch: elem contains probe, where probe is a scalar or a map of
// scalars and nested maps.
func containsMatch(elem any, probe any) bool {
	if pm, ok := probe.(map[string]any); ok {
		em, ok := elem.(map[string]any)
		if !ok {
			return false
		}
		for k, pv := range pm {
			ev, ok := em[k]
			if !ok || !containsMatch(ev, pv) {
				return false
			}
		}
		return true
	}
	if _, isMap := elem.(map[string]any); isMap {
		return false
	}
	if _, isArr := elem.([]any); isArr {
		return false
	}
	want, err := ScalarValue(probe)
	if err != nil || want.Null {
		return false
	}
	got, ok := jsonValue(elem, want.Type)
	return ok && !got.Null && got.Equal(want)
}
