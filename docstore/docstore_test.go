package docstore

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestValidPath(t *testing.T) {
	good := []string{"a", "a.b", "A_1.b2.c_", "scope.id", "0a", "a.b0", "_0"}
	bad := []string{"0", "a.0", "0.a", "ui.0.k", "007", "a.12.b", "", ".", "a.", ".a", "a..b", "a b", "a-b", "a$", "$a", "a'", `a"`, "a;b", "a/b", "a[0]", "a\x00", "é", strings.Repeat("a", 257)}
	for _, p := range good {
		if err := ValidPath(p); err != nil {
			t.Errorf("ValidPath(%q) = %v", p, err)
		}
	}
	for _, p := range bad {
		if err := ValidPath(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("ValidPath(%q) = %v, want ErrInvalid", p, err)
		}
	}
}

func TestScalarValue(t *testing.T) {
	for _, v := range []any{nil, "x", true, 1, int64(1) << 53, -(int64(1) << 53), 1.5, float32(2), uint8(3), time.Now()} {
		if _, err := ScalarValue(v); err != nil {
			t.Errorf("ScalarValue(%v) = %v", v, err)
		}
	}
	for _, v := range []any{int64(1)<<53 + 1, uint64(1) << 60, math.Inf(1), math.NaN(), 1e300, []any{1}, map[string]any{}, "a\x00b", string([]byte{0xff})} {
		if _, err := ScalarValue(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("ScalarValue(%v) = %v, want ErrInvalid", v, err)
		}
	}
	v, _ := ScalarValue(time.Date(2026, 1, 1, 2, 0, 0, 123456789, time.FixedZone("x", 7200)))
	if v.Time.Location() != time.UTC || v.Time.Nanosecond() != 123000000 {
		t.Errorf("time not normalized to UTC milliseconds: %v", v.Time)
	}
}

func TestCursorRoundTrip(t *testing.T) {
	tm := time.Date(2026, 5, 6, 7, 8, 9, 123000000, time.UTC)
	for _, c := range []CursorData{
		{ID: "id1"},
		{Path: "qty", Desc: true, After: Value{Type: TypeNumber, Num: -2.5}, ID: "x"},
		{Path: "name", After: Value{Type: TypeString, Str: "a é"}, ID: "y"},
		{Path: "ok", After: Value{Type: TypeBool, Bool: false}, ID: "z"},
		{Path: "at", After: Value{Type: TypeTime, Time: tm}, ID: "w"},
		{Path: "qty", After: NullValue(), ID: "n"},
	} {
		if c.After.Type == "" && !c.After.Null {
			c.After = NullValue()
		}
		got, err := DecodeCursor(EncodeCursor(c))
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if got.Path != c.Path || got.Desc != c.Desc || got.ID != c.ID || !got.After.Equal(c.After) {
			t.Errorf("round trip %+v -> %+v", c, got)
		}
	}
	for _, bad := range []Cursor{"", "!", "e30", "eyJpIjoiIn0"} {
		if _, err := DecodeCursor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecodeCursor(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestDecodeBody(t *testing.T) {
	if _, err := DecodeBody([]byte(`{"a":[1,{"b":null}],"c":"d"}`)); err != nil {
		t.Fatal(err)
	}
	bad := []string{``, `[]`, `{"a":1,"a":2}`, `{"a.b":1}`, `{"$a":1}`, `{"a":[[1]]}`, `{"a":"\u0000"}`, `{"a":1} {}`, `{"a":1e999}`, `{"a":`, `{"a":1,}`}
	for _, b := range bad {
		if _, err := DecodeBody([]byte(b)); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecodeBody(%s) = %v, want ErrInvalid", b, err)
		}
	}
}

func TestLookup(t *testing.T) {
	root, _ := DecodeBody([]byte(`{"s":[{"id":"a"},{"id":"b"},{}],"o":{"p":{"q":1}},"n":null,"l":[1,2]}`))
	if f, via := Lookup(root, "s.id"); len(f) != 2 || !via {
		t.Errorf("s.id = %v %v", f, via)
	}
	if f, via := Lookup(root, "o.p.q"); len(f) != 1 || via {
		t.Errorf("o.p.q = %v %v", f, via)
	}
	if f, _ := Lookup(root, "n"); len(f) != 1 || f[0] != nil {
		t.Errorf("n = %v", f)
	}
	if f, via := Lookup(root, "l"); len(f) != 1 || via {
		t.Errorf("l = %v %v", f, via)
	}
	if f, _ := Lookup(root, "o.x.y"); len(f) != 0 {
		t.Errorf("missing = %v", f)
	}
}

func TestSchemaSubset(t *testing.T) {
	good := `{"$schema":"x","title":"t","type":"object","required":["a"],"properties":{"a":{"type":["string","null"],"pattern":"^a"},"n":{"type":"number","minimum":0,"exclusiveMaximum":5}},"additionalProperties":false}`
	s, err := ParseSchema([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	ok := func(body string) error {
		root, err := DecodeBody([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return s.Validate(root)
	}
	if err := ok(`{"a":"abc","n":4.9}`); err != nil {
		t.Errorf("valid body rejected: %v", err)
	}
	if err := ok(`{"a":null}`); err != nil {
		t.Errorf("null allowed by type list: %v", err)
	}
	for _, b := range []string{`{}`, `{"a":"b"}`, `{"a":"a","n":5}`, `{"a":"a","n":-1}`, `{"a":"a","x":1}`} {
		err := ok(b)
		var ve *ValidationError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &ve) || len(ve.Violations) == 0 {
			t.Errorf("%s: got %v, want a ValidationError", b, err)
		}
	}
	for _, kw := range []string{`"$ref":"#/x"`, `"format":"date"`, `"oneOf":[{}]`, `"anyOf":[{}]`, `"allOf":[{}]`, `"not":{}`, `"const":1`, `"patternProperties":{}`, `"if":{}`, `"dependentRequired":{}`, `"contains":{}`} {
		if _, err := ParseSchema([]byte(`{"type":"object",` + kw + `}`)); !errors.Is(err, ErrInvalid) {
			t.Errorf("keyword %s accepted", kw)
		}
		if _, err := ParseSchema([]byte(`{"properties":{"a":{` + kw + `}}}`)); !errors.Is(err, ErrInvalid) {
			t.Errorf("nested keyword %s accepted", kw)
		}
	}
	for _, bad := range []string{`[]`, `{"type":"nope"}`, `{"pattern":"("}`, `{"minLength":-1}`, `{"required":"a"}`, `{"enum":[]}`, `not json`} {
		if _, err := ParseSchema([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("schema %s accepted", bad)
		}
	}
}

func TestCompileRejectsBadSpecs(t *testing.T) {
	str := func(p string) IndexPath { return IndexPath{Path: p, Type: TypeString} }
	eq := Eq("zz", "x")
	bad := map[string]CollectionSpec{
		"bad name":           {Name: "Bad-Name"},
		"index name":         {Name: "c", Indexes: []Index{{Name: "X", Paths: []IndexPath{str("a")}}}},
		"duplicate index":    {Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a")}}, {Name: "i", Paths: []IndexPath{str("b")}}}},
		"no paths":           {Name: "c", Indexes: []Index{{Name: "i"}}},
		"bad path":           {Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a b")}}}},
		"bad type":           {Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{{Path: "a", Type: "int"}}}}},
		"type clash":         {Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a")}}, {Name: "j", Paths: []IndexPath{{Path: "a", Type: TypeNumber}}}}},
		"unique array":       {Name: "c", Indexes: []Index{{Name: "i", Unique: true, Paths: []IndexPath{{Path: "a", Type: TypeString, Array: true}}}}},
		"prefix paths":       {Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a"), str("a.b")}}}},
		"ttl not time":       {Name: "c", Indexes: []Index{{Name: "i", TTL: true, Paths: []IndexPath{str("a")}}}},
		"two ttl":            {Name: "c", Indexes: []Index{{Name: "i", TTL: true, Paths: []IndexPath{{Path: "a", Type: TypeTime}}}, {Name: "j", TTL: true, Paths: []IndexPath{{Path: "b", Type: TypeTime}}}}},
		"partial undeclared": {Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a")}, Partial: &eq}}},
		"bad schema":         {Name: "c", Schema: []byte(`{"$ref":"x"}`)},
	}
	for name, cs := range bad {
		if _, err := Compile(cs); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Compile = %v, want ErrInvalid", name, err)
		}
	}
	okPartial := Not(Eq("a", "x"))
	if _, err := Compile(CollectionSpec{Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a")}, Unique: true, Partial: &okPartial}}}); err != nil {
		t.Errorf("good spec rejected: %v", err)
	}
	bad2 := Gt("a", "x")
	if _, err := Compile(CollectionSpec{Name: "c", Indexes: []Index{{Name: "i", Paths: []IndexPath{str("a")}, Partial: &bad2}}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("partial gt accepted: %v", err)
	}
}

func TestCheckQuery(t *testing.T) {
	s, err := Compile(CollectionSpec{Name: "c", Indexes: []Index{
		{Name: "a", Paths: []IndexPath{{Path: "a", Type: TypeString}}},
		{Name: "t", Paths: []IndexPath{{Path: "t", Type: TypeTime, Array: true}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if lim, cur, err := s.CheckQuery(Query{Filter: Eq("a", "x")}); err != nil || lim != DefaultLimit || cur != nil {
		t.Errorf("good query: %d %v %v", lim, cur, err)
	}
	cases := []struct {
		q    Query
		want error
	}{
		{Query{Filter: Eq("b", "x")}, ErrUndeclaredPath},
		{Query{Sort: Sort{Path: "b"}}, ErrUndeclaredPath},
		{Query{Sort: Sort{Path: "t"}}, ErrInvalid},
		{Query{Filter: Eq("a", 1)}, ErrInvalid},
		{Query{Filter: Gt("t", "2026")}, ErrInvalid},
		{Query{Limit: MaxLimit + 1}, ErrInvalid},
		{Query{After: "zz"}, ErrInvalid},
		{Query{Filter: Eq("a b", "x")}, ErrInvalid},
	}
	for i, tc := range cases {
		if _, _, err := s.CheckQuery(tc.q); !errors.Is(err, tc.want) {
			t.Errorf("case %d: got %v, want %v", i, err, tc.want)
		}
	}
}

func TestMatchSemantics(t *testing.T) {
	root, _ := DecodeBody([]byte(`{"a":"x","n":null,"e":"","z":0,"tags":["p","q"],"s":[{"t":"g","i":"1"},{"t":"d","i":"2"}]}`))
	cases := []struct {
		f    Filter
		want bool
	}{
		{Eq("n", nil), true}, {Eq("missing", nil), true}, {Eq("a", nil), false}, {Ne("a", nil), true}, {Ne("n", nil), false},
		{Eq("e", ""), true}, {Eq("e", nil), false}, {Eq("z", 0), true}, {Eq("z", nil), false},
		{Exists("n", true), true}, {Exists("missing", true), false}, {Exists("missing", false), true},
		{Eq("tags", "p"), true}, {Ne("tags", "p"), false}, {Ne("tags", "r"), true},
		{Contains("tags", "q"), true}, {Contains("a", "x"), false}, {Contains("tags", "x"), false},
		{Contains("s", map[string]any{"t": "g", "i": "1"}), true},
		{Contains("s", map[string]any{"t": "g", "i": "2"}), false},
		{Eq("s.t", "d"), true}, {Gt("s.i", "1"), true}, {Gt("z", -1), true}, {Gt("n", -1), false}, {Gt("a", 1), false},
		{Not(Gt("n", -1)), true}, {And(), true}, {Or(Eq("a", "y"), Eq("e", "")), true},
	}
	for i, tc := range cases {
		if got := Match(tc.f, root); got != tc.want {
			t.Errorf("case %d %v = %v, want %v", i, tc.f, got, tc.want)
		}
	}
}
