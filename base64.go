package coz

import (
	"encoding/base64"
	"errors"
)

// b64ut is the canonical b64ut encoding: base64 URL, strict, no padding.
var b64ut = base64.RawURLEncoding.Strict()

// errSkippedB64 is returned when encoding/base64 skipped bytes while decoding.
var errSkippedB64 = errors.New("skipped bytes")

// decodeB64ut decodes canonical `b64ut` src. Unlike [encoding/base64], it
// rejects input containing bytes that encoding/base64 skips, such as CR or LF.
func decodeB64ut(src []byte) ([]byte, error) {
	out := make([]byte, b64ut.DecodedLen(len(src)))
	n, err := b64ut.Decode(out, src)
	if err != nil {
		return nil, err
	}
	// encoding/base64 skips some bytes, so a decoded length that does not
	// re-encode to len(src) means src had skipped bytes.
	if b64ut.EncodedLen(n) != len(src) {
		return nil, errSkippedB64
	}
	return out[:n], nil
}

// B64 is a Coz wrapper for [encoding/base64]. B64 is useful for marshaling and
// unmarshalling structs. B64's underlying type is []byte and is represented in
// JSON as "RFC 4648 base 64 URI canonical with padding truncated" (b64ut).
//
// When converting integers or other types to B64, nil is encoded as "" and
// zero is encoded as "AA".
type B64 []byte

// UnmarshalJSON implements [json.Unmarshaler].
func (t *B64) UnmarshalJSON(b []byte) error {
	// Only a JSON string is b64ut; e.g. true or null would otherwise decode as base64.
	// A lone quote would otherwise be trimmed to an empty B64.
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return errorf(ErrType, "must be a string")
	}
	// JSON.Unmarshal returns b encapsulated in quotes which is invalid base64 characters.
	b = b[1 : len(b)-1]
	out, err := decodeB64ut(b)
	if err != nil {
		return errorf(ErrType, "invalid b64ut: %w", err)
	}
	*t = B64(out)
	return nil
}

// MarshalJSON implements [json.Marshaler]. Error is always nil.
func (t B64) MarshalJSON() ([]byte, error) {
	out := make([]byte, 0, b64ut.EncodedLen(len(t))+2)
	out = append(out, '"')
	out = b64ut.AppendEncode(out, t)
	return append(out, '"'), nil
}

// String implements [fmt.Stringer]. Use with %s, %v, %+v.
func (t B64) String() string {
	return b64ut.EncodeToString([]byte(t))
}

// GoString implements [fmt.GoStringer]. Use with %#v (not %s or %+v).
func (t B64) GoString() string {
	return b64ut.EncodeToString([]byte(t))
}

// Decode decodes a b64ut string. Invalid b64ut errors with [ErrType], like
// unmarshalling a B64.
func Decode(b64 string) (B64, error) {
	b, err := decodeB64ut([]byte(b64))
	if err != nil {
		return nil, errorf(ErrType, "Decode: invalid b64ut: %w", err)
	}
	return b, nil
}

// MustDecode decodes b64ut and panics on error.
func MustDecode(b64 string) B64 {
	b, err := Decode(b64)
	if err != nil {
		panic(err)
	}
	return b
}

// B64s is useful for B64 map keys. Idiomatically, map key type should be B64,
// but currently in Go map keys are only type string, not []byte.  Since
// B64's underlying type is []byte it cannot be used as a map key. See
// https://github.com/golang/go/issues/283 and
// https://github.com/google/go-cmp/issues/67.  B64s will be deprecated if/when
// Go supports []byte keys.
//
// This is an acceptable hack because (from https://go.dev/blog/strings)
//
//	>[A] string holds arbitrary bytes. It is not required to hold Unicode text,
//	> UTF-8 text, or any other predefined format. As far as the content of a
//	> string is concerned, it is exactly equivalent to a slice of bytes.
//
// Also, it's important that this package exports this type, because Coz
// requires canonical base64, which type B64s enforces.  If packages were to
// implement this on their own, they may forget to have this enforcement.
type B64s string

// String implements [fmt.Stringer].
func (b B64s) String() string {
	return B64(b).String()
}

// GoString implements [fmt.GoStringer].
func (b B64s) GoString() string {
	return b.String()
}

// MarshalText implements [encoding.TextMarshaler]. It returns b as canonical
// b64ut, so a map[B64s] key marshals as b64ut in encoding/json/v2. encoding/json
// (v1), and encoding/json/v2 with v1 options, write string-kind map keys as they are.
func (b B64s) MarshalText() ([]byte, error) {
	return b64ut.AppendEncode(nil, []byte(b)), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler]. It decodes canonical
// b64ut text, so a map[B64s] key unmarshals from b64ut in encoding/json and
// encoding/json/v2. Invalid or non-canonical b64ut errors with [ErrType].
func (b *B64s) UnmarshalText(text []byte) error {
	out, err := decodeB64ut(text)
	if err != nil {
		return errorf(ErrType, "B64s: invalid b64ut: %w", err)
	}
	*b = B64s(out)
	return nil
}
