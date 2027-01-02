package coz

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"reflect"
	"slices"
)

// Canon returns the canon (top-level field names) of raw JSON.
//
// It returns only top level fields with no recursion or promotion of embedded
// fields. Errors if raw is not a JSON object.
func Canon(raw jsontext.Value) (can []string, err error) {
	can, err = checkJSON(raw)
	if err != nil {
		return nil, err
	}
	if raw.Kind() != '{' {
		return nil, errorf(ErrNotObject, "Canon: JSON value is not an object")
	}
	if can == nil {
		can = []string{}
	}
	return can, nil
}

// Canonical returns the canonical form of raw JSON.
//
// canon may be a []string, a struct, a non-nil pointer, or nil. If canon is a
// []string or struct, it must be properly ordered. If canon is nil, raw JSON
// is only compactified. Canonical errors if canon is any other type.
//
// In the Go version of Coz, the canonical form of a struct is (currently)
// achieved by unmarshalling and remarshalling.
func Canonical(raw jsontext.Value, canon any) (b []byte, err error) {
	if canon == nil {
		return compact(raw, true)
	}

	s, ok := canon.([]string)
	if ok {
		// Unmarshal into a map to get all values, then marshal in canon order.
		// Values are kept as given, other than whitespace.
		m := make(map[string]jsontext.Value)
		err = json.Unmarshal(raw, &m)
		if err != nil {
			return nil, jsonErr(err)
		}

		// Keep field names as written, such as `\u0061` and `\/`.
		// Input was validated above, so this scan only reads known-good JSON.
		names := make(map[string]jsontext.Value, len(m))
		d := jsontext.NewDecoder(bytes.NewBuffer(raw))
		d.ReadToken() // '{'
		for d.PeekKind() == '"' {
			start := d.InputOffset()
			t, _ := d.ReadToken()
			// InputOffset before a name includes the preceding '{' or ','.
			names[t.String()] = bytes.TrimLeft(raw[start:d.InputOffset()], " \t\r\n,")
			d.SkipValue()
		}

		var o orderedObject
		// Performance: a set of seen field names skips repeats in canon in
		// constant time, so Canonical stays linear in the number of names.
		// Scanning o.keys for each name would be quadratic.
		seen := make(map[string]struct{}, len(s))
		for _, k := range s {
			if _, ok := m[k]; !ok {
				continue
			}
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				o = append(o, [2]jsontext.Value{names[k], m[k]})
			}
		}
		return Marshal(o)
	}

	// Unmarshal the given bytes into the given canonical format.
	v := reflect.ValueOf(canon)
	switch {
	case v.Kind() == reflect.Struct:
		// Unmarshal needs a pointer, so unmarshal into a pointer to a copy.
		canon = reflect.New(v.Type()).Interface()
	case v.Kind() == reflect.Ptr && !v.IsNil():
	default:
		return nil, errorf(ErrType,
			"Canonical: canon must be a []string, struct, or non-nil pointer; given %T",
			canon)
	}
	err = json.Unmarshal(raw, canon)
	if err != nil {
		return nil, jsonErr(err)
	}

	return Marshal(canon)
}

// orderedObject marshals field name and value pairs as a JSON object. It replaces
// Coz's former orderedMap, now at https://github.com/Cyphrme/OrderedMap.
type orderedObject [][2]jsontext.Value // [field name as written, value]

// MarshalJSONTo implements [json.MarshalerTo].
func (o orderedObject) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	for _, f := range o {
		if err := enc.WriteValue(f[0]); err != nil {
			return err
		}
		if err := json.MarshalEncode(enc, f[1]); err != nil {
			return err
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

// CanonicalHash returns the digest of raw canonicalized by canon.
//
// If raw is already in canonical form, Hash() may also be called instead.
func CanonicalHash(raw jsontext.Value, canon any, hash HshAlg) (digest B64, err error) {
	raw, err = Canonical(raw, canon)
	if err != nil {
		return nil, err
	}
	return Hash(hash, raw)
}

// compact compactifies JSON. If check is true, it errors on duplicates and
// invalid UTF-8. If false, `msg` was already checked, e.g. by [Pay.unmarshal].
func compact(msg jsontext.Value, check bool) ([]byte, error) {
	v := slices.Clone(msg)
	err := v.Compact(jsontext.AllowDuplicateNames(!check), jsontext.AllowInvalidUTF8(!check))
	if err != nil {
		return nil, jsonErr(err)
	}
	return v, nil
}
