package docstore

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

func validName(what, s string) error {
	switch {
	case s == "":
		return invalidf("empty %s", what)
	case len(s) > MaxIDBytes:
		return invalidf("%s longer than %d bytes", what, MaxIDBytes)
	case !utf8.ValidString(s):
		return invalidf("%s is not valid UTF-8", what)
	case strings.ContainsAny(s, "\x00\x1f"):
		return invalidf("%s contains a control separator", what)
	}
	return nil
}

// ValidTenant reports whether s may be a tenant id.
func ValidTenant(s string) error { return validName("tenant", s) }

// DecodeBody parses and structurally validates a document body (see the
// package contract) and returns it as a tree of map[string]any, []any,
// string, json.Number, bool and nil. Adapters call it (usually through
// Spec.ValidateBody) before every write.
func DecodeBody(body []byte) (map[string]any, error) {
	if len(body) > MaxBodyBytes {
		return nil, invalidf("body larger than %d bytes", MaxBodyBytes)
	}
	if !utf8.Valid(body) {
		return nil, invalidf("body is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil {
		return nil, invalidf("body is not JSON: %v", err)
	}
	if d, ok := first.(json.Delim); !ok || d != '{' {
		return nil, invalidf("body must be a JSON object")
	}
	n := 0
	obj, err := readObject(dec, 1, &n)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalidf("trailing data after the JSON object")
	}
	return obj, nil
}

func readValue(dec *json.Decoder, depth int, inArray bool, n *int) (any, error) {
	if *n++; *n > MaxBodyValues {
		return nil, invalidf("body holds more than %d values", MaxBodyValues)
	}
	if depth > MaxDepth {
		return nil, invalidf("body nested deeper than %d", MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, invalidf("body is not JSON: %v", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return readObject(dec, depth+1, n)
		case '[':
			if inArray {
				return nil, invalidf("arrays may not directly contain arrays")
			}
			return readArray(dec, depth+1, n)
		}
		return nil, invalidf("unexpected %q", rune(t))
	case string:
		if strings.IndexByte(t, 0) >= 0 {
			return nil, invalidf("string contains NUL")
		}
		return t, nil
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return nil, invalidf("number %s is not finite", string(t))
		}
		_ = f
		return t, nil
	default: // bool, nil
		return t, nil
	}
}

func readObject(dec *json.Decoder, depth int, n *int) (map[string]any, error) {
	obj := map[string]any{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, invalidf("body is not JSON: %v", err)
		}
		k, _ := kt.(string)
		switch {
		case k == "":
			return nil, invalidf("empty object key")
		case strings.ContainsAny(k, ".\x00"):
			return nil, invalidf("object key %q contains '.' or NUL", k)
		case k[0] == '$':
			return nil, invalidf("object key %q starts with '$'", k)
		}
		if _, dup := obj[k]; dup {
			return nil, invalidf("duplicate object key %q", k)
		}
		v, err := readValue(dec, depth, false, n)
		if err != nil {
			return nil, err
		}
		obj[k] = v
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return nil, invalidf("body is not JSON: %v", err)
	}
	return obj, nil
}

func readArray(dec *json.Decoder, depth int, n *int) ([]any, error) {
	arr := []any{}
	for dec.More() {
		v, err := readValue(dec, depth, true, n)
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalidf("body is not JSON: %v", err)
	}
	return arr, nil
}

// Lookup resolves a dotted path in a decoded body. It walks through arrays
// implicitly (every element) and returns every value reached, including nil
// for a null. An empty result means the path is missing. viaArray is true if
// an array was crossed on the way (an array that is itself the final value
// does not count).
func Lookup(root map[string]any, path string) (found []any, viaArray bool) {
	segs := strings.Split(path, ".")
	var walk func(cur any, i int)
	walk = func(cur any, i int) {
		if i == len(segs) {
			found = append(found, cur)
			return
		}
		switch c := cur.(type) {
		case map[string]any:
			if v, ok := c[segs[i]]; ok {
				walk(v, i+1)
			}
		case []any:
			viaArray = true
			for _, e := range c {
				walk(e, i)
			}
		}
	}
	walk(root, 0)
	return found, viaArray
}

// Marshal re-encodes a decoded body (sorted keys, numbers verbatim).
func Marshal(root map[string]any) ([]byte, error) {
	return json.Marshal(root)
}
