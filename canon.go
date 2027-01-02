package coz

import (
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

// Canonical returns the canonical form of raw, which must be a JSON object.
//
// canon may be a non-nil []string (selects exactly those fields), a struct, a
// non-nil pointer to a struct, or nil (only compactifies raw). A []string or
// struct must be properly ordered. Any other canon returns [ErrType].
//
// In the Go version of Coz, the canonical form of a struct is (currently)
// achieved by unmarshalling and remarshalling.
func Canonical(raw jsontext.Value, canon any) (b []byte, err error) {
	if raw.Kind() != '{' {
		_, err := Canon(raw) // Reports invalid JSON or ErrNotObject.
		return nil, err
	}
	if canon == nil {
		return compact(raw, true)
	}

	if s, ok := canon.([]string); ok && s != nil {
		// Unmarshal into a map to get all values, then marshal in canon order.
		// Values are kept as given, other than whitespace.
		m := make(map[string]jsontext.Value)
		err = json.Unmarshal(raw, &m)
		if err != nil {
			return nil, jsonErr(err)
		}

		o := orderedObject{m: m}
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
				o.keys = append(o.keys, k)
			}
		}
		return Marshal(o)
	}

	v := reflect.ValueOf(canon)
	switch {
	case v.Kind() == reflect.Struct:
		// Unmarshal needs a pointer, so unmarshal into a pointer to a copy.
		canon = reflect.New(v.Type()).Interface()
	case v.Kind() == reflect.Ptr && !v.IsNil() && v.Elem().Kind() == reflect.Struct:
	default:
		return nil, errorf(ErrType,
			"Canonical: canon must be a []string, struct, or non-nil pointer to a struct; given %T",
			canon)
	}
	err = json.Unmarshal(raw, canon)
	if err != nil {
		return nil, jsonErr(err)
	}

	return Marshal(canon)
}

// orderedObject marshals m as a JSON object in the order of keys.  It replaces
// Coz's former orderedMap, now at https://github.com/Cyphrme/OrderedMap.
type orderedObject struct {
	keys []string
	m    map[string]jsontext.Value
}

// MarshalJSONTo implements [json.MarshalerTo].
func (o orderedObject) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	for _, k := range o.keys {
		if err := enc.WriteToken(jsontext.String(k)); err != nil {
			return err
		}
		if err := json.MarshalEncode(enc, o.m[k]); err != nil {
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
