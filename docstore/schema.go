package docstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Schema is a compiled JSON Schema, validated in Go on every Put so the one
// schema file serves every adapter. It supports the subset that MongoDB's
// $jsonSchema can also express (so an adapter may derive a validator from
// the same file): type (string, number, integer, boolean, object, array,
// null; one or a list), required, properties, additionalProperties (boolean
// or schema), enum, items (one schema), minimum, maximum, exclusiveMinimum,
// exclusiveMaximum (numbers), minLength, maxLength, pattern (RE2 syntax that
// is also valid PCRE), minItems, maxItems, uniqueItems, minProperties,
// maxProperties. Annotations ($schema, $id, $comment, title, description,
// default, examples) are accepted and ignored. Any other keyword ($ref,
// format, oneOf, anyOf, allOf, not, if, patternProperties, const, ...) makes
// ParseSchema fail, so a schema never silently promises more than the
// engines enforce.
type Schema struct {
	root *schemaNode
}

type schemaNode struct {
	types      []string
	required   []string
	props      map[string]*schemaNode
	addlBool   *bool
	addlSchema *schemaNode
	enum       []any
	items      *schemaNode
	min, max   *float64
	exMin      *float64
	exMax      *float64
	minLen     *int
	maxLen     *int
	pattern    *regexp.Regexp
	minItems   *int
	maxItems   *int
	unique     bool
	minProps   *int
	maxProps   *int
}

var annotationKeys = map[string]bool{
	"$schema": true, "$id": true, "$comment": true, "title": true,
	"description": true, "default": true, "examples": true,
}

var schemaTypes = map[string]bool{
	"string": true, "number": true, "integer": true, "boolean": true,
	"object": true, "array": true, "null": true,
}

// ParseSchema compiles schema bytes. Errors wrap ErrInvalid.
func ParseSchema(b []byte) (*Schema, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, invalidf("schema is not JSON: %v", err)
	}
	n, err := parseNode(raw, "#")
	if err != nil {
		return nil, err
	}
	return &Schema{root: n}, nil
}

func parseNode(raw any, at string) (*schemaNode, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, invalidf("schema at %s must be an object", at)
	}
	n := &schemaNode{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := m[k]
		var err error
		switch k {
		case "type":
			switch t := v.(type) {
			case string:
				n.types = []string{t}
			case []any:
				for _, e := range t {
					s, _ := e.(string)
					n.types = append(n.types, s)
				}
			default:
				err = invalidf("type at %s must be a string or list", at)
			}
			for _, t := range n.types {
				if !schemaTypes[t] {
					err = invalidf("unknown type %q at %s", t, at)
				}
			}
		case "required":
			arr, _ := v.([]any)
			if arr == nil {
				return nil, invalidf("required at %s must be a list", at)
			}
			for _, e := range arr {
				s, ok := e.(string)
				if !ok {
					return nil, invalidf("required at %s must list strings", at)
				}
				n.required = append(n.required, s)
			}
		case "properties":
			pm, ok := v.(map[string]any)
			if !ok {
				return nil, invalidf("properties at %s must be an object", at)
			}
			n.props = map[string]*schemaNode{}
			for pk, pv := range pm {
				c, e := parseNode(pv, at+"/properties/"+pk)
				if e != nil {
					return nil, e
				}
				n.props[pk] = c
			}
		case "additionalProperties":
			if b, ok := v.(bool); ok {
				n.addlBool = &b
			} else {
				c, e := parseNode(v, at+"/additionalProperties")
				if e != nil {
					return nil, e
				}
				n.addlSchema = c
			}
		case "enum":
			arr, _ := v.([]any)
			if len(arr) == 0 {
				return nil, invalidf("enum at %s must be a non-empty list", at)
			}
			n.enum = arr
		case "items":
			c, e := parseNode(v, at+"/items")
			if e != nil {
				return nil, e
			}
			n.items = c
		case "minimum":
			n.min, err = schemaFloat(v, k, at)
		case "maximum":
			n.max, err = schemaFloat(v, k, at)
		case "exclusiveMinimum":
			n.exMin, err = schemaFloat(v, k, at)
		case "exclusiveMaximum":
			n.exMax, err = schemaFloat(v, k, at)
		case "minLength":
			n.minLen, err = schemaInt(v, k, at)
		case "maxLength":
			n.maxLen, err = schemaInt(v, k, at)
		case "minItems":
			n.minItems, err = schemaInt(v, k, at)
		case "maxItems":
			n.maxItems, err = schemaInt(v, k, at)
		case "minProperties":
			n.minProps, err = schemaInt(v, k, at)
		case "maxProperties":
			n.maxProps, err = schemaInt(v, k, at)
		case "uniqueItems":
			b, ok := v.(bool)
			if !ok {
				return nil, invalidf("uniqueItems at %s must be a boolean", at)
			}
			n.unique = b
		case "pattern":
			s, ok := v.(string)
			if !ok {
				return nil, invalidf("pattern at %s must be a string", at)
			}
			re, e := regexp.Compile(s)
			if e != nil {
				return nil, invalidf("pattern at %s: %v", at, e)
			}
			n.pattern = re
		default:
			if annotationKeys[k] {
				continue
			}
			return nil, invalidf("schema keyword %q at %s is not supported (MongoDB cannot express it portably)", k, at)
		}
		if err != nil {
			return nil, err
		}
	}
	return n, nil
}

func schemaFloat(v any, k, at string) (*float64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return nil, invalidf("%s at %s must be a number", k, at)
	}
	f, err := strconv.ParseFloat(string(num), 64)
	if err != nil {
		return nil, invalidf("%s at %s must be a number", k, at)
	}
	return &f, nil
}

func schemaInt(v any, k, at string) (*int, error) {
	f, err := schemaFloat(v, k, at)
	if err != nil {
		return nil, err
	}
	if *f < 0 || *f != math.Trunc(*f) {
		return nil, invalidf("%s at %s must be a non-negative integer", k, at)
	}
	i := int(*f)
	return &i, nil
}

// ValidationError lists why a body failed its schema. It matches ErrInvalid.
type ValidationError struct {
	Violations []string
}

func (e *ValidationError) Error() string {
	return "docstore: invalid: schema: " + strings.Join(e.Violations, "; ")
}
func (e *ValidationError) Unwrap() error { return ErrInvalid }

// Validate checks a decoded body (as returned by DecodeBody).
func (s *Schema) Validate(body map[string]any) error {
	var v []string
	validateNode(s.root, body, "", &v)
	if len(v) == 0 {
		return nil
	}
	if len(v) > 5 {
		v = v[:5]
	}
	return &ValidationError{Violations: v}
}

func typeOf(x any) []string {
	switch t := x.(type) {
	case nil:
		return []string{"null"}
	case bool:
		return []string{"boolean"}
	case string:
		return []string{"string"}
	case json.Number:
		f, _ := strconv.ParseFloat(string(t), 64)
		if f == math.Trunc(f) {
			return []string{"number", "integer"}
		}
		return []string{"number"}
	case []any:
		return []string{"array"}
	case map[string]any:
		return []string{"object"}
	}
	return nil
}

func validateNode(n *schemaNode, x any, at string, out *[]string) {
	add := func(format string, args ...any) {
		p := at
		if p == "" {
			p = "/"
		}
		*out = append(*out, p+": "+fmt.Sprintf(format, args...))
	}
	if len(n.types) > 0 {
		have := typeOf(x)
		ok := false
		for _, want := range n.types {
			for _, h := range have {
				if h == want {
					ok = true
				}
			}
		}
		if !ok {
			add("expected %s, got %s", strings.Join(n.types, " or "), have[0])
			return
		}
	}
	if n.enum != nil {
		ok := false
		for _, e := range n.enum {
			if jsonEqual(e, x) {
				ok = true
				break
			}
		}
		if !ok {
			add("not one of the allowed values")
		}
	}
	switch t := x.(type) {
	case json.Number:
		f, _ := strconv.ParseFloat(string(t), 64)
		if n.min != nil && f < *n.min {
			add("%v is below minimum %v", f, *n.min)
		}
		if n.max != nil && f > *n.max {
			add("%v is above maximum %v", f, *n.max)
		}
		if n.exMin != nil && f <= *n.exMin {
			add("%v is not above %v", f, *n.exMin)
		}
		if n.exMax != nil && f >= *n.exMax {
			add("%v is not below %v", f, *n.exMax)
		}
	case string:
		l := utf8.RuneCountInString(t)
		if n.minLen != nil && l < *n.minLen {
			add("shorter than %d", *n.minLen)
		}
		if n.maxLen != nil && l > *n.maxLen {
			add("longer than %d", *n.maxLen)
		}
		if n.pattern != nil && !n.pattern.MatchString(t) {
			add("does not match pattern %s", n.pattern)
		}
	case []any:
		if n.minItems != nil && len(t) < *n.minItems {
			add("fewer than %d items", *n.minItems)
		}
		if n.maxItems != nil && len(t) > *n.maxItems {
			add("more than %d items", *n.maxItems)
		}
		if n.unique {
			for i := range t {
				for j := i + 1; j < len(t); j++ {
					if jsonEqual(t[i], t[j]) {
						add("items %d and %d are equal", i, j)
					}
				}
			}
		}
		if n.items != nil {
			for i, e := range t {
				validateNode(n.items, e, at+"/"+strconv.Itoa(i), out)
			}
		}
	case map[string]any:
		if n.minProps != nil && len(t) < *n.minProps {
			add("fewer than %d properties", *n.minProps)
		}
		if n.maxProps != nil && len(t) > *n.maxProps {
			add("more than %d properties", *n.maxProps)
		}
		for _, r := range n.required {
			if _, ok := t[r]; !ok {
				add("missing required property %q", r)
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := t[k]
			if c, ok := n.props[k]; ok {
				validateNode(c, v, at+"/"+k, out)
				continue
			}
			switch {
			case n.addlBool != nil && !*n.addlBool:
				add("unexpected property %q", k)
			case n.addlSchema != nil:
				validateNode(n.addlSchema, v, at+"/"+k, out)
			}
		}
	}
}

func jsonEqual(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		fx, _ := strconv.ParseFloat(string(x), 64)
		fy, _ := strconv.ParseFloat(string(y), 64)
		return fx == fy
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !jsonEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok || !jsonEqual(v, w) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}
