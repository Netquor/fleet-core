package docstore

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Type is the declared type of an indexed path.
type Type string

const (
	TypeString Type = "string"
	TypeNumber Type = "number"
	TypeBool   Type = "bool"
	TypeTime   Type = "time"
)

func (t Type) valid() bool {
	switch t {
	case TypeString, TypeNumber, TypeBool, TypeTime:
		return true
	}
	return false
}

// Value is a typed scalar, the unit adapters compare and index.
type Value struct {
	Type Type // empty when Null
	Null bool
	Str  string
	Num  float64
	Bool bool
	Time time.Time // UTC, millisecond precision
}

// NullValue is the absent value (JSON null or a missing key).
func NullValue() Value { return Value{Null: true} }

// Any returns nil, string, float64, bool or time.Time.
func (v Value) Any() any {
	switch {
	case v.Null:
		return nil
	case v.Type == TypeString:
		return v.Str
	case v.Type == TypeNumber:
		return v.Num
	case v.Type == TypeBool:
		return v.Bool
	default:
		return v.Time
	}
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func checkString(s string) error {
	if !utf8.ValidString(s) {
		return invalidf("string is not valid UTF-8")
	}
	if strings.IndexByte(s, 0) >= 0 {
		return invalidf("string contains NUL")
	}
	return nil
}

func checkNumber(f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return invalidf("number is not finite")
	}
	if math.Abs(f) > MaxExactInt {
		return invalidf("number %v exceeds 2^53; use a string", f)
	}
	return nil
}

// ScalarValue normalizes a Go scalar (nil, string, bool, any int or float,
// json.Number, time.Time) into a Value. Numbers beyond 2^53 are ErrInvalid.
func ScalarValue(v any) (Value, error) {
	switch x := v.(type) {
	case nil:
		return NullValue(), nil
	case string:
		if err := checkString(x); err != nil {
			return Value{}, err
		}
		return Value{Type: TypeString, Str: x}, nil
	case bool:
		return Value{Type: TypeBool, Bool: x}, nil
	case time.Time:
		return Value{Type: TypeTime, Time: x.UTC().Truncate(time.Millisecond)}, nil
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		if err != nil {
			return Value{}, invalidf("bad number %q", string(x))
		}
		return numberValue(f)
	case float64:
		return numberValue(x)
	case float32:
		return numberValue(float64(x))
	case int:
		return numberValue(float64(x))
	case int8:
		return numberValue(float64(x))
	case int16:
		return numberValue(float64(x))
	case int32:
		return numberValue(float64(x))
	case int64:
		if x > MaxExactInt || x < -MaxExactInt {
			return Value{}, invalidf("integer %d exceeds 2^53; use a string", x)
		}
		return numberValue(float64(x))
	case uint:
		return uintValue(uint64(x))
	case uint8:
		return numberValue(float64(x))
	case uint16:
		return numberValue(float64(x))
	case uint32:
		return numberValue(float64(x))
	case uint64:
		return uintValue(x)
	}
	return Value{}, invalidf("unsupported value type %T", v)
}

func uintValue(x uint64) (Value, error) {
	if x > MaxExactInt {
		return Value{}, invalidf("integer %d exceeds 2^53; use a string", x)
	}
	return numberValue(float64(x))
}

func numberValue(f float64) (Value, error) {
	if err := checkNumber(f); err != nil {
		return Value{}, err
	}
	if f == 0 {
		f = 0 // fold -0
	}
	return Value{Type: TypeNumber, Num: f}, nil
}

// jsonValue converts a decoded JSON scalar to a Value of the wanted type.
// ok is false when x is not a scalar of that type (an unparseable time, a
// string where a number is wanted, and so on).
func jsonValue(x any, want Type) (Value, bool) {
	if x == nil {
		return NullValue(), true
	}
	switch want {
	case TypeString:
		if s, ok := x.(string); ok {
			return Value{Type: TypeString, Str: s}, true
		}
	case TypeNumber:
		if n, ok := x.(json.Number); ok {
			f, err := strconv.ParseFloat(string(n), 64)
			if err == nil {
				if f == 0 {
					f = 0
				}
				return Value{Type: TypeNumber, Num: f}, true
			}
		}
	case TypeBool:
		if b, ok := x.(bool); ok {
			return Value{Type: TypeBool, Bool: b}, true
		}
	case TypeTime:
		if s, ok := x.(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return Value{Type: TypeTime, Time: t.UTC().Truncate(time.Millisecond)}, true
			}
		}
	}
	return Value{}, false
}

// Equal reports whether two values are the same type and value. Two nulls
// are equal.
func (v Value) Equal(o Value) bool { return CompareValues(v, o) == 0 }

// CompareValues orders values: null first, then by type name, then by value
// (strings by byte order). Values of one type compare naturally; mixed types
// never occur at one declared path.
func CompareValues(a, b Value) int {
	switch {
	case a.Null && b.Null:
		return 0
	case a.Null:
		return -1
	case b.Null:
		return 1
	}
	if a.Type != b.Type {
		return strings.Compare(string(a.Type), string(b.Type))
	}
	switch a.Type {
	case TypeString:
		return strings.Compare(a.Str, b.Str)
	case TypeNumber:
		switch {
		case a.Num < b.Num:
			return -1
		case a.Num > b.Num:
			return 1
		}
		return 0
	case TypeBool:
		switch {
		case a.Bool == b.Bool:
			return 0
		case !a.Bool:
			return -1
		}
		return 1
	default:
		return a.Time.Compare(b.Time)
	}
}

// CursorData is the decoded content of a Cursor: the sort position of the
// last document returned.
type CursorData struct {
	Path  string // sort path ("" for id order)
	Desc  bool
	After Value  // sort value of the last document (Null if absent)
	ID    string // id of the last document
}

type cursorWire struct {
	P string `json:"p"`
	D bool   `json:"d,omitempty"`
	T Type   `json:"t,omitempty"`
	V any    `json:"v,omitempty"`
	I string `json:"i"`
}

// EncodeCursor builds the opaque cursor all adapters share.
func EncodeCursor(c CursorData) Cursor {
	w := cursorWire{P: c.Path, D: c.Desc, I: c.ID}
	if !c.After.Null {
		w.T = c.After.Type
		switch c.After.Type {
		case TypeTime:
			w.V = c.After.Time.Format(time.RFC3339Nano)
		default:
			w.V = c.After.Any()
		}
	}
	b, _ := json.Marshal(w)
	return Cursor(base64.RawURLEncoding.EncodeToString(b))
}

// DecodeCursor parses a cursor; any damage is ErrInvalid.
func DecodeCursor(c Cursor) (CursorData, error) {
	raw, err := base64.RawURLEncoding.DecodeString(string(c))
	if err != nil {
		return CursorData{}, invalidf("bad cursor")
	}
	var w struct {
		P string          `json:"p"`
		D bool            `json:"d"`
		T Type            `json:"t"`
		V json.RawMessage `json:"v"`
		I string          `json:"i"`
	}
	if err := json.Unmarshal(raw, &w); err != nil || w.I == "" {
		return CursorData{}, invalidf("bad cursor")
	}
	out := CursorData{Path: w.P, Desc: w.D, ID: w.I, After: NullValue()}
	if w.T == "" {
		return out, nil
	}
	if !w.T.valid() {
		return CursorData{}, invalidf("bad cursor")
	}
	dec := json.NewDecoder(strings.NewReader(string(w.V)))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil || x == nil {
		return CursorData{}, invalidf("bad cursor")
	}
	v, ok := jsonValue(x, w.T)
	if !ok || v.Null {
		return CursorData{}, invalidf("bad cursor")
	}
	out.After = v
	return out, nil
}
