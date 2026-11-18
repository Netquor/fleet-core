package mongo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/netquor/fleetcore/docstore"
)

// toBSON converts a decoded body (docstore.DecodeBody: maps, slices, strings,
// json.Number, bool, nil) to its native BSON form. Integers become int64 and
// everything else a double; BSON compares the two by value, so 1, 1.0 and 1e0
// are one number, as the contract requires.
func toBSON(x any) any {
	switch v := x.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		d := make(bson.D, 0, len(keys))
		for _, k := range keys {
			d = append(d, bson.E{Key: k, Value: toBSON(v[k])})
		}
		return d
	case []any:
		a := make(bson.A, len(v))
		for i, e := range v {
			a[i] = toBSON(e)
		}
		return a
	case json.Number:
		return numberBSON(string(v))
	}
	return x // string, bool, nil
}

func numberBSON(s string) any {
	if !strings.ContainsAny(s, ".eE") {
		if i, err := strconv.ParseInt(s, 10, 64); err == nil && i <= docstore.MaxExactInt && i >= -docstore.MaxExactInt {
			return i
		}
	}
	f, _ := strconv.ParseFloat(s, 64)
	if f == 0 {
		f = 0 // fold -0
	}
	return f
}

// bodyJSON renders a stored "doc" subdocument as JSON.
func bodyJSON(raw bson.Raw) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := writeDoc(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeDoc(buf *bytes.Buffer, raw bson.Raw) error {
	elems, err := raw.Elements()
	if err != nil {
		return err
	}
	buf.WriteByte('{')
	for i, el := range elems {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeString(buf, el.Key())
		buf.WriteByte(':')
		if err := writeValue(buf, el.Value()); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func writeValue(buf *bytes.Buffer, rv bson.RawValue) error {
	switch rv.Type {
	case bson.TypeNull:
		buf.WriteString("null")
	case bson.TypeBoolean:
		if rv.Boolean() {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case bson.TypeString:
		writeString(buf, rv.StringValue())
	case bson.TypeInt32:
		buf.WriteString(strconv.FormatInt(int64(rv.Int32()), 10))
	case bson.TypeInt64:
		buf.WriteString(strconv.FormatInt(rv.Int64(), 10))
	case bson.TypeDouble:
		f := rv.Double()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("docstore/mongo: stored number is not finite")
		}
		b, _ := json.Marshal(f)
		buf.Write(b)
	case bson.TypeEmbeddedDocument:
		return writeDoc(buf, rv.Document())
	case bson.TypeArray:
		vals, err := rv.Array().Values()
		if err != nil {
			return err
		}
		buf.WriteByte('[')
		for i, v := range vals {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeValue(buf, v); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		return fmt.Errorf("docstore/mongo: stored value of unexpected BSON type %s", rv.Type)
	}
	return nil
}

const hexDigits = "0123456789abcdef"

// writeString writes s as a JSON string without HTML escaping.
func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				buf.WriteByte('\\')
				buf.WriteByte(c)
			case c == '\n':
				buf.WriteString(`\n`)
			case c == '\r':
				buf.WriteString(`\r`)
			case c == '\t':
				buf.WriteString(`\t`)
			case c < 0x20:
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0xf])
			default:
				buf.WriteByte(c)
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		buf.WriteString(s[i : i+size])
		i += size
	}
	buf.WriteByte('"')
}
