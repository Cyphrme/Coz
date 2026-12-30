/*
Package coz, see the README at https://github.com/Cyphrme/Coz

This library exports some functions that may be helpful for other applications,
but should not be considered part of the Coz specification API.

  - [ECDSAToLowSSig]
  - [IsLowS]
  - [ToLowS]
  - [Marshal]
  - [MarshalPretty]
  - [PadInts]

Other auxiliary types and functions, like [B64], are reasonable exports for
package coz, especially since compatible implementations are absent from the Go
standard library.
*/
package coz

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Coz is for signed Coz objects (cozies).
//
//	Pay: The raw Payload.  The payload can contain any arbitrary fields,
//	  not just Coz fields.
//	Key: Key used to sign the message. Must be a pointer, otherwise
//	  json.Marshal will not marshal on zero type.
//	  See: https://github.com/golang/go/issues/11939.
//	Can: "Canon" Pay's fields in order of appearance.
//	Cad: "Canonical Digest" Pay's compactified form digest.
//	Sig: Signature over `cad`.
//	Czd: "Coz digest" with canon ["cad","sig"].
//	Parsed: The standard Coz pay fields ["alg","now","tmb","typ"] parsed
//	  from Pay.  Parsed is populated by Meta() and is JSON ignored.
type Coz struct {
	Pay jsontext.Value `json:"pay,omitempty"`
	Key *Key           `json:"key,omitempty"`
	Can []string       `json:"can,omitempty"`
	Cad B64            `json:"cad,omitempty"`
	Sig B64            `json:"sig,omitempty"`
	Czd B64            `json:"czd,omitempty"`

	Parsed *Pay `json:"-"`
}

// String implements [fmt.Stringer].  Without this method [Coz.Pay] prints as bytes.
// On error, returns the error as a string.
func (cz Coz) String() string {
	b, err := Marshal(cz)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// Meta calculates [Coz.Can], [Coz.Cad], and [Coz.Czd] and sets Coz.Parsed
// ["alg","now","tmb","typ"] from Pay. Coz.Pay and Coz.Pay.Alg must be set. If
// [Coz.Sig] is not set, [Coz.Czd] is not calculated. Meta resets Parsed to zero
// before populating it from Pay. For contextual cozies, use "MetaWithAlg".
//
// Meta does no cryptographic verification.
func (cz *Coz) Meta() (err error) {
	if cz.Pay == nil {
		return errorf(ErrMissingPay, "Meta: missing pay")
	}
	// Reset coz.parsed to zero.
	cz.Parsed = new(Pay)
	return cz.MetaWithAlg("")
}

// MetaWithAlg is for contextual cozies that may be lacking [Pay.Alg] in
// [Coz.Pay], but [Pay.Alg] is otherwise known.  MetaWithAlg recalculates
// [Coz.Can], [Coz.Cad], and [Coz.Czd] and sets Coz.Parsed (`alg`, `now`, `tmb`,
// `typ`) from Pay.  Does not calculate [Coz.Czd] if Coz.Sig is empty.
//
// MetaWithAlg does not fill custom fields in Parsed.Struct, because Meta only
// needs the standard Coz fields.
//
// Errors on
// 1. Invalid JSON.
// 2. No `alg` is given. (both `coz.pay.alg` and `alg` are empty).
// 3. Mismatched Pay.Alg and parameter `alg` if both are set.
//
// MetaWithAlg does no cryptographic verification.
func (cz *Coz) MetaWithAlg(alg SEAlg) (err error) {
	// Ensure Parsed is allocated.
	if cz.Parsed == nil {
		cz.Parsed = new(Pay)
	}

	// Set Parsed from Pay.
	// Parsed holds only the standard fields, so custom fields are validated but not kept.
	can, err := cz.Parsed.unmarshal(cz.Pay, false)
	if err != nil {
		return err
	}
	if alg == "" {
		alg = cz.Parsed.Alg
	}
	// No `alg` given, so there is no hash to calculate `cad` with.
	if alg == "" {
		return errorf(ErrUnknownAlg, "MetaWithAlg: pay.alg or alg parameter must be set")
	}
	if cz.Parsed.Alg != "" && alg != cz.Parsed.Alg {
		return errorf(ErrAlgMismatch, "MetaWithAlg: pay.alg %q and alg parameter %q do not match", cz.Parsed.Alg, alg)
	}
	b, err := compact(cz.Pay, false)
	if err != nil {
		return err
	}
	// Alg.Hash returns a hash alg as itself, which SEAlg.Hash maps to UnknownHshAlg.
	h := Alg(alg).Hash()
	cz.Cad, err = Hash(h, b)
	if err != nil {
		return err
	}
	if can == nil {
		return errorf(ErrNotObject, "Canon: JSON value is not an object")
	}
	cz.Can = can
	cz.Czd = nil // Zero `czd` in case `sig` is not set.
	if len(cz.Sig) != 0 {
		cz.Czd, err = GenCzd(h, cz.Cad, cz.Sig)
		return err
	}
	return nil
}

// UnmarshalJSON unmarshals coz, replacing any previously set fields. Errors on
// duplicates, invalid UTF-8, and incorrectly typed standard fields. See
// notes on [Pay.UnmarshalJSON].
func (cz *Coz) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "null" { // json/v2 reads null as a no-op.
		return errorf(ErrNotObject, "must be an object")
	}
	cz2 := new(coz2) // Break infinite unmarshal loop
	// Check names first, so an escaped standard name is rejected before
	// unmarshaling, as in [Pay.unmarshal], and the first problem in document
	// order wins.
	if err := checkStdNames(b, cozStdNames[:], false); err != nil {
		return err
	}
	err := json.Unmarshal(b, cz2, cozOptions)
	if err != nil {
		return jsonErr(err)
	}
	if len(cz2.Pay) > 0 && cz2.Pay.Kind() != '{' {
		return errorf(ErrNotObject, "/pay: must be an object")
	}
	*cz = *(*Coz)(cz2)
	return nil
}

// CzdCanon is the canon for a [Coz.Czd].
var CzdCanon = []string{"cad", "sig"}

// MaxRvkSize is the maximum allowed payload size in bytes for revoke
// messages. This limit prevents denial-of-service attacks using oversized
// revoke payloads. Set to 0 to disable the limit. Default is 2048 bytes.
var MaxRvkSize = 2048

// GenCzd returns [Coz.Czd], the hash of canon {"cad": cad, "sig": sig}.
func GenCzd(hash HshAlg, cad B64, sig B64) (czd B64, err error) {
	b := make([]byte, 0, 20+b64ut.EncodedLen(len(cad))+b64ut.EncodedLen(len(sig)))
	b = append(b, `{"cad":"`...)
	b = b64ut.AppendEncode(b, cad)
	b = append(b, `","sig":"`...)
	b = b64ut.AppendEncode(b, sig)
	b = append(b, `"}`...)
	return Hash(hash, b)
}

// Pay contains the standard Coz pay fields as well as custom struct given by
// third party applications.  This allows embedding third party structs into Pay
// for creating custom cozies (see example ExampleKey_SignPay).
//
// The JSON tags on [Pay.Alg], [Pay.Now], [Pay.Tmb], [Pay.Typ], [Pay.Rvk],
// [Pay.Msg], [Pay.Dig], and [Pay.Struct] are ineffective due to the custom
// [Pay.MarshalJSON] and [Pay.MarshalJSONTo], however they are present for
// documentation completeness.
//
// Field struct must be of type struct, however this is enforced only at
// runtime.  Struct will be marshaled when not empty. The custom marshaller
// promotes fields inside Struct to be top level fields inside of [Coz.Pay]. The
// tag json:"-" is ignored by the custom marshaller, and is set to "-" so
// that the default marshaller does not include it.
type Pay struct {
	Alg SEAlg     `json:"alg,omitempty"` // e.g. "ES256"
	Now Timestamp `json:"now,omitempty"` // e.g. 1623132000
	Tmb B64       `json:"tmb,omitempty"` // e.g. "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"
	Typ string    `json:"typ,omitempty"` // e.g. "cyphr.me/msg/create"

	// Rvk is only for revoke messages.
	Rvk Timestamp `json:"rvk,omitempty"` // e.g. 1623132000

	Msg string `json:"msg,omitempty"` // e.g. "Coz is a cryptographic JSON messaging specification."
	// Dig is a bare b64ut digest of external content. Its hash algorithm must
	// align with `alg`.
	Dig B64 `json:"dig,omitempty"` // e.g. "YBG8cU5hkhPdyEJDhRB0Qk90NZuU0B34dnMQbkFMtBI"

	// Custom arbitrary struct given by application. Really wish this could be
	// type Struct, but it appears the only way in Go for this to be compile
	// time checked is generics, which pollutes the outer struct as a generic
	// (generic contagion).  The best run time check is v :=
	// reflect.ValueOf(custom) if v.Kind() != reflect.Struct
	Struct any `json:"-"`

	// Maintain round trip order for json.Unmarshal.
	can []string `json:"-"`
}

// Coz returns a new coz with only Pay populated.
func (p *Pay) Coz() (coz *Coz, err error) {
	coz = new(Coz)
	coz.Pay, err = Marshal(p)
	return coz, err
}

// String implements [fmt.Stringer].
// On error, returns the error as a string.
func (p Pay) String() string {
	b, err := Marshal(p)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// payStdNames lists the standard [Pay] JSON field names in struct order.
var payStdNames = [...]string{"alg", "now", "tmb", "typ", "rvk", "msg", "dig"}

// payStrictOptions enforces Coz's required duplicate-name and UTF-8 checks when
// a caller's encoder allows them (such as encoding/json v1).
var payStrictOptions = json.JoinOptions(
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

// MarshalJSON implements [json.Marshaler], promoting [Pay.Struct] fields to
// top-level JSON and preserving input field order for unmarshaled pays.
func (p Pay) MarshalJSON() ([]byte, error) {
	// Marshal dispatches to MarshalJSONTo (not MarshalJSON) using a pooled
	// encoder, avoiding recursion and per-call encoder allocations.
	b, err := Marshal(p)
	if err != nil {
		return nil, unwrapMarshalErr(err)
	}
	return b, nil
}

// MarshalJSONTo implements [json.MarshalerTo], promoting [Pay.Struct] fields
// to top-level JSON in a single pass. For an unmarshaled [Pay], retained fields
// keep their input order; newly set fields are appended in [Pay] field order
// followed by [Pay.Struct] order.
func (p Pay) MarshalJSONTo(enc *jsontext.Encoder) error {
	// Re-enter with strict options when the caller's encoder allows duplicate
	// names or invalid UTF-8 (as encoding/json v1 does), so Coz payloads never
	// emit duplicate names or replace invalid UTF-8 with U+FFFD.
	allowDup, _ := json.GetOption(enc.Options(), jsontext.AllowDuplicateNames)
	allowBadUTF8, _ := json.GetOption(enc.Options(), jsontext.AllowInvalidUTF8)
	if allowDup || allowBadUTF8 {
		if err := json.MarshalEncode(enc, p, payStrictOptions); err != nil {
			return unwrapMarshalErr(err)
		}
		return nil
	}
	if err := p.marshalTo(enc); err != nil {
		return jsonErr(err)
	}
	return nil
}

// unwrapMarshalErr strips a top-level json.Marshal wrapper so direct callers
// and re-entrant MarshalEncode calls do not repeat the marshaler prefix.
func unwrapMarshalErr(err error) error {
	switch e := err.(type) {
	case *json.SemanticError:
		if e.Err != nil {
			return e.Err
		}
	case *jsonv1.MarshalerError:
		if e.Err != nil {
			return e.Err
		}
	}
	return err
}

// marshalTo encodes p and [Pay.Struct] into enc as a single JSON object.
func (p *Pay) marshalTo(enc *jsontext.Encoder) error {
	if p.Struct == nil {
		return p.writePay(enc, nil, nil)
	}

	// Fast path for map[string]jsontext.Value (from [Pay.UnmarshalJSON]):
	// stream directly in order without marshaling Struct and re-parsing it.
	if m, ok := p.Struct.(map[string]jsontext.Value); ok {
		if m == nil {
			return errorf(ErrNotObject,
				"Pay.MarshalJSON: Struct must marshal to a JSON object; "+
					"given null")
		}
		return p.writePay(enc, m, nil)
	}

	// General path for caller-provided structs, maps, and custom marshalers.
	s, err := Marshal(p.Struct)
	if err != nil {
		return err
	}
	if s[0] != '{' {
		return errorf(ErrNotObject,
			"Pay.MarshalJSON: Struct must marshal to a JSON object; "+
				"given %s", s)
	}
	if len(s) == 2 { // Empty object "{}".
		return p.writePay(enc, nil, nil)
	}

	// s was validated by Marshal(p.Struct), so disable redundant checks on d.
	d := jsontext.NewDecoder(bytes.NewBuffer(s),
		jsontext.AllowDuplicateNames(true),
		jsontext.AllowInvalidUTF8(true),
	)
	if _, err := d.ReadToken(); err != nil { // '{'
		return err
	}

	// No input order recorded: write standard fields, then stream s directly.
	if len(p.can) == 0 {
		if err := enc.WriteToken(jsontext.BeginObject); err != nil {
			return err
		}
		for _, name := range payStdNames {
			if _, err := p.writeStd(enc, name); err != nil {
				return err
			}
		}
		for d.PeekKind() == '"' {
			rawName, err := d.ReadValue()
			if err != nil {
				return err
			}
			if err := enc.WriteValue(rawName); err != nil {
				return err
			}
			v, err := d.ReadValue()
			if err != nil {
				return err
			}
			if err := enc.WriteValue(v); err != nil {
				return err
			}
		}
		return enc.WriteToken(jsontext.EndObject)
	}

	// Unmarshaled Pay whose Struct was replaced: collect members in order and
	// reuse writePay to keep p.can order while appending new fields.
	m := make(map[string]jsontext.Value)
	var order []string
	for d.PeekKind() == '"' {
		t, err := d.ReadToken()
		if err != nil {
			return err
		}
		name := t.String()
		v, err := d.ReadValue()
		if err != nil {
			return err
		}
		m[name] = v.Clone()
		order = append(order, name)
	}
	return p.writePay(enc, m, order)
}

// writePay streams p's standard fields and custom fields m to enc. Retained
// field names in p.can come first, followed by newly set standard fields in
// [Pay] order, then remaining field names of m (in extraOrder if given, else
// sorted).
func (p *Pay) writePay(
	enc *jsontext.Encoder,
	m map[string]jsontext.Value,
	extraOrder []string,
) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	emittedMap := 0
	for _, name := range p.can {
		if wrote, err := p.writeStd(enc, name); err != nil {
			return err
		} else if wrote {
			if _, dup := m[name]; dup {
				return errorf(ErrDuplicate, "/%s: duplicate field", name)
			}
			continue
		}
		if v, ok := m[name]; ok {
			if err := writeRawMember(enc, name, v); err != nil {
				return err
			}
			emittedMap++
		}
	}
	for _, name := range payStdNames {
		if slices.Contains(p.can, name) {
			continue
		}
		if wrote, err := p.writeStd(enc, name); err != nil {
			return err
		} else if wrote {
			if _, dup := m[name]; dup {
				return errorf(ErrDuplicate, "/%s: duplicate field", name)
			}
		}
	}
	if emittedMap < len(m) {
		// Performance: build a lookup set only when new custom fields exist,
		// keeping large mutated pays O(N) with zero cost on the common path.
		var inCan map[string]struct{}
		if len(p.can) > 0 {
			inCan = make(map[string]struct{}, len(p.can))
			for _, name := range p.can {
				inCan[name] = struct{}{}
			}
		}
		if extraOrder != nil {
			for _, name := range extraOrder {
				if _, ok := inCan[name]; !ok {
					if err := writeRawMember(enc, name, m[name]); err != nil {
						return err
					}
				}
			}
		} else {
			extra := make([]string, 0, len(m)-emittedMap)
			for name := range m {
				if _, ok := inCan[name]; !ok {
					extra = append(extra, name)
				}
			}
			slices.Sort(extra)
			for _, name := range extra {
				if err := writeRawMember(enc, name, m[name]); err != nil {
					return err
				}
			}
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

// writeStd writes standard field name if non-empty and reports whether it did.
func (p *Pay) writeStd(enc *jsontext.Encoder, name string) (bool, error) {
	switch name {
	case "alg":
		if p.Alg != "" {
			return true, writeStringMember(enc, "alg", string(p.Alg))
		}
	case "now":
		if p.Now != 0 {
			return true, writeTimestampMember(enc, "now", p.Now)
		}
	case "tmb":
		if len(p.Tmb) != 0 {
			return true, writeB64Member(enc, "tmb", p.Tmb)
		}
	case "typ":
		if p.Typ != "" {
			return true, writeStringMember(enc, "typ", p.Typ)
		}
	case "rvk":
		if p.Rvk != 0 {
			return true, writeTimestampMember(enc, "rvk", p.Rvk)
		}
	case "msg":
		if p.Msg != "" {
			return true, writeStringMember(enc, "msg", p.Msg)
		}
	case "dig":
		if len(p.Dig) != 0 {
			return true, writeB64Member(enc, "dig", p.Dig)
		}
	}
	return false, nil
}

// writeStringMember writes a JSON string field named name with val to enc.
func writeStringMember(enc *jsontext.Encoder, name, val string) error {
	if err := enc.WriteToken(jsontext.String(name)); err != nil {
		return err
	}
	return enc.WriteToken(jsontext.String(val))
}

// writeTimestampMember validates val and writes a JSON integer field to enc.
func writeTimestampMember(
	enc *jsontext.Encoder, name string, val Timestamp,
) error {
	if err := val.Valid(); err != nil {
		return err
	}
	if err := enc.WriteToken(jsontext.String(name)); err != nil {
		return err
	}
	return enc.WriteToken(jsontext.Int(int64(val)))
}

// writeB64Member writes a b64ut JSON string field named name with val to enc.
func writeB64Member(enc *jsontext.Encoder, name string, val B64) error {
	if err := enc.WriteToken(jsontext.String(name)); err != nil {
		return err
	}
	// Performance: avoids heap allocation for typical digests and thumbprints.
	var stack [128]byte
	dst := stack[:0]
	if n := b64ut.EncodedLen(len(val)) + 2; n > len(stack) {
		dst = make([]byte, 0, n)
	}
	dst = append(dst, '"')
	dst = b64ut.AppendEncode(dst, val)
	dst = append(dst, '"')
	return enc.WriteValue(dst)
}

// writeRawMember writes a raw JSON field named name with value val to enc,
// encoding a nil value as JSON null.
func writeRawMember(
	enc *jsontext.Encoder, name string, val jsontext.Value,
) error {
	if err := enc.WriteToken(jsontext.String(name)); err != nil {
		return err
	}
	if val == nil {
		return enc.WriteToken(jsontext.Null)
	}
	return enc.WriteValue(val)
}

// UnmarshalJSON unmarshals both Pay and if given custom Pay.Struct. Errors on
// duplicates, invalid UTF-8, and standard fields that are incorrectly typed.
func (p *Pay) UnmarshalJSON(b []byte) (err error) {
	_, err = p.unmarshal(b, true)
	return err
}

// unmarshal unmarshals b into p in a single pass and returns the top level
// names of b in order. If custom is false, custom fields are validated but not
// kept, which is for callers that only need the standard Coz fields.
func (p *Pay) unmarshal(b []byte, custom bool) (names []string, err error) {
	if len(b) == 0 { // Clearer than jsontext's "unexpected EOF".
		return nil, errorf(ErrMissingPay, "Coz: missing pay")
	}
	p2 := new(pay2) // Break infinite unmarshal loop

	// If caller pre-set a typed struct, unmarshal custom fields into it.
	// Struct tag order is canonical for typed structs, so don't set `can`.
	// A map from a prior unmarshal is not a caller-provided struct.
	_, isMap := p.Struct.(map[string]jsontext.Value)
	typed := p.Struct != nil && !isMap

	d := jsontext.NewDecoder(bytes.NewBuffer(b)) // Buffer: parse b without a copy.
	// Not an object: null and other values error.
	object := d.PeekKind() == '{'
	if !object {
		if d.PeekKind() == 'n' { // json/v2 reads null as a no-op.
			return nil, errorf(ErrNotObject, "must be an object")
		}
		if err = json.Unmarshal(b, p2); err != nil {
			return nil, jsonErr(err)
		}
	}

	// A single pass over b that errors on duplicate names at any depth and on
	// invalid UTF-8.  Custom fields are captured in order of appearance.
	var m map[string]jsontext.Value
	if object {
		if _, err = d.ReadToken(); err != nil { // {
			return nil, jsonErr(err)
		}
		// Performance: capacity 8 avoids regrowth for typical pays.
		names = make([]string, 0, 8) // Not nil for objects.
		for d.PeekKind() == '"' {
			start := d.InputOffset()
			t, err := d.ReadToken()
			if err != nil {
				return nil, jsonErr(err)
			}
			name := t.String()
			names = append(names, name)
			// Standard field names must be their exact bytes, so reject an
			// escaped spelling such as "\u0061lg". The raw name is the
			// input between offsets, which may start with a comma.
			if bytes.IndexByte(b[start:d.InputOffset()], '\\') >= 0 && slices.Contains(payStdNames[:], name) {
				return nil, errorf(ErrJSON, "/%s: standard field name must be its exact bytes", name)
			}
			// Standard fields, if present, must have the type Coz specifies.
			if (name == "alg" || name == "tmb" || name == "typ" || name == "msg") && d.PeekKind() == 'n' {
				return nil, errorf(ErrType, "/%s: must be a string", name)
			}
			switch name {
			case "msg":
				err = decodeString(d, &p2.Msg)
			case "dig":
				err = json.UnmarshalDecode(d, &p2.Dig)
				if err != nil && errors.Is(err, ErrType) {
					err = fmt.Errorf("/dig: %w", err)
				}
				if err == nil && len(p2.Dig) == 0 {
					err = errorf(ErrEmpty, "/dig: must not be empty")
				}
			case "alg":
				start := d.InputOffset()
				err = decodeString(d, &p2.Alg)
				// The `alg` value must be its exact bytes too, so reject
				// escapes such as "ES\u0032\u00356".
				if err == nil && bytes.IndexByte(b[start:d.InputOffset()], '\\') >= 0 {
					err = errorf(ErrJSON, "/alg: must be its exact bytes")
				}
				if err == nil && p2.Alg == "" { // Present, so it must be a known alg.
					err = errorf(ErrEmpty, "/alg: must not be empty")
				}
			case "now":
				err = json.UnmarshalDecode(d, &p2.Now)
			case "tmb":
				err = json.UnmarshalDecode(d, &p2.Tmb)
				if err == nil && len(p2.Tmb) == 0 { // Present, so it can't be absent.
					err = errorf(ErrEmpty, "/tmb: must not be empty")
				}
			case "typ":
				err = decodeString(d, &p2.Typ)
			case "rvk":
				err = json.UnmarshalDecode(d, &p2.Rvk)
				// Enforce revoke message max size early to stop parsing oversized revokes.
				if err == nil && p2.Rvk > 0 && MaxRvkSize > 0 && len(b) > MaxRvkSize {
					return nil, errorf(ErrRevokeSize, "Pay.UnmarshalJSON: revoke message size %d exceeds MaxRvkSize %d", len(b), MaxRvkSize)
				}
			default:
				var v jsontext.Value
				v, err = d.ReadValue()
				if err == nil && custom && !typed {
					if m == nil {
						m = make(map[string]jsontext.Value)
					}
					m[name] = v.Clone()
				}
			}
			if err != nil {
				return nil, jsonErr(err)
			}
		}
		if _, err = d.ReadToken(); err != nil { // }
			return nil, jsonErr(err)
		}
		if _, err = d.ReadToken(); err != io.EOF {
			if err == nil {
				err = errorf(ErrJSON, "Coz: invalid data after top-level value")
			}
			return nil, jsonErr(err)
		}
	}
	if typed {
		if err = json.Unmarshal(b, p.Struct); err != nil {
			return nil, jsonErr(err)
		}
		p2.Struct = p.Struct
	} else if custom {
		// Preserve input JSON key order via `can` for remarshaling.
		if len(names) > 0 {
			p2.can = names
		}
		if len(m) > 0 {
			p2.Struct = m
		}
	}

	*p = *(*Pay)(p2)
	return names, nil
}

// decodeString decodes a JSON string into s.  It is equivalent to
// [json.UnmarshalDecode] for a string, but faster for a single use Decoder.
func decodeString[T ~string](d *jsontext.Decoder, s *T) error {
	if d.PeekKind() != '"' {
		switch d.PeekKind() {
		case 'n', 't', 'f', '0', '[', '{': // A value of another type.
			// Report the plain form, since the decoder's text names Go types.
			return errorf(ErrType, "%s: must be a string", d.StackPointer())
		}
		return json.UnmarshalDecode(d, s) // Syntax error.
	}
	t, err := d.ReadToken()
	if err != nil {
		return err
	}
	*s = T(t.String())
	return nil
}

// PadInts creates a big-endian byte slice with given size that is the left
// padded concatenation of two input integers. Parameter size must be even.
// From Go's packages, X, Y, R, and S are type [big.Int] of varying size. Before
// encoding to fixed size string, left padding of bytes is needed.
//
// Algorithm notes: EdDSA is little-endian while ECDSA is big-endian. EdDSA
// should not be used with this function.
//
// For ECDSA, Coz's [Key.Pub] and [Coz.Sig] is left padded concatenation of X || Y and R
// || S respectively.
func PadInts(r, s *big.Int, size int) (out B64) {
	if size <= 0 || size%2 != 0 {
		panic("PadInts: size must be positive and even")
	}
	if r == nil || s == nil {
		panic("PadInts: r and s must not be nil")
	}

	out = make([]byte, size)
	half := size / 2

	rb := r.Bytes()
	sb := s.Bytes()
	if len(rb) > half || len(sb) > half {
		panic("PadInts: r or s is too large for size")
	}
	copy(out[half-len(rb):], rb)
	copy(out[half+(half-(len(sb))):], sb)

	return out
}

// Marshaler is a UTF-8 marshaller for Go structs. Go's [jsonv1.Marshal] escapes
// the valid characters "&". "<", ">". See note on [Marshal].  (Note that
// Marshaler follows the Go "-er" convention for interfaces while marshaller is
// spelled with two l's)
type Marshaler interface {
	CozMarshal() ([]byte, error)
}

// marshalOptions are the [encoding/json/v2] options for Marshal. Coz requires
// valid UTF-8, no duplicate names, and no HTML escaping. Otherwise,
// [jsonv1.DefaultOptionsV1] keeps output identical to encoding/json (v1), e.g.
// sorted map keys, escaped U+2028 and U+2029, omitempty, and nil as null.
var marshalOptions = json.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
	jsontext.EscapeForHTML(false),
)

// Marshal is a JSON friendly marshaller.  [jsonv1.Marshal] preemptively replaces
// the valid JSON and UTF-8 characters "&". "<", ">" with the "slash u" unicode
// escapes (e.g. \u0026) in the name of HTML friendliness, for example:
// https://play.golang.org/p/o2hiX0c62oN. As JSON is not HTML, preemptive HTML
// escaping is incorrect.  (The JSON spec calls for no such measures and other
// industry encoders do no such preemptive escaping.)  Where JSON may include
// these legitimate characters, like sanitized arbitrary user data,
// [jsonv1.Marshal] should not be used.
//
// Marshal uses [encoding/json/v2], the revision of Go's JSON package that began
// as Joe Tsai's go-json-experiment package.
// https://pkg.go.dev/github.com/go-json-experiment/json.  That package also
// enumerates other JSON best practices that may be of concern for anyone
// concerned with the aforementioned issue.
// https://github.com/go-json-experiment/json#behavior-changes.  Marshal does
// not escape "&". "<", ">", errors on invalid UTF-8 and duplicate names, and is
// otherwise the same as [jsonv1.Marshal].  See
// https://github.com/Cyphrme/Coz/issues/15 for other JSON encoding concerns.
//
// Go structs and maps already require unique names, so unlike coz.UnmarshalJSON
// or pay.UnmarshalJSON, duplicates can only come from raw JSON values, e.g.
// [jsontext.Value], and Marshal rejects those too.
func Marshal(i any) ([]byte, error) {
	return json.Marshal(i, marshalOptions)
}

// MarshalPretty uses 4 spaces for each level. Spaces are used instead of tabs
// because some applications display tabs as 8 spaces, which is excessive.
func MarshalPretty(i any) ([]byte, error) {
	return json.Marshal(i, marshalOptions, jsontext.WithIndent("    "))
}

// Hash hashes `msg` and returns the digest. Returns nil on error. Errors on
// invalid HshAlg or if the resulting digest is empty (as a sanity check).
//
// For algorithms that support arbitrary sized digests, Hash only returns a
// static size.  (SHAKE128 returns 32 bytes and SHAKE256 returns 64 bytes.)
func Hash(h HshAlg, msg []byte) (digest B64, err error) {
	e, ok := lookupHshAlgEntry(h)
	if !ok {
		return nil, errorf(ErrUnknownAlg, "Hash: invalid HshAlg %q", h)
	}
	digest, err = e.impl.Hash(msg)
	if err != nil {
		return nil, err
	}

	if len(digest) == 0 { // sanity check
		return nil, fmt.Errorf("Hash: digest is empty; given HshAlg %q", h)
	}
	return digest, nil
}

// ParseDigest parses a digest serialized as bare b64ut or as `<alg>:<b64ut>`.
// An optional `coz:` prefix is accepted, as in `coz:ES256:<b64ut>`.
//
// A bare digest returns an empty `alg`. Inside [Coz.Pay], the caller uses `pay.alg` for
// that value. The returned `alg` is the label itself: "ES256" is not rewritten
// to "SHA-256". Use [Alg.Hash] for the hash that label implies.
func ParseDigest(s string) (alg Alg, digest B64, err error) {
	if s == "" {
		return "", nil, errorf(ErrEmpty, "ParseDigest: empty digest")
	}

	label, b64, labeled := strings.Cut(s, ":")
	if labeled && label == "coz" {
		label, b64, labeled = strings.Cut(b64, ":")
	}
	if !labeled {
		digest, err = Decode(s)
		if err != nil || len(digest) == 0 {
			return "", nil, errorf(ErrType, "ParseDigest: invalid digest %q", s)
		}
		return "", digest, nil
	}
	if label == "" || b64 == "" {
		return "", nil, errorf(ErrType, "ParseDigest: invalid labeled digest %q", s)
	}

	alg = Parse(label)
	if alg == UnknownAlg {
		return "", nil, errorf(ErrUnknownAlg, "ParseDigest: unknown alg %q", label)
	}
	digest, err = Decode(b64)
	if err != nil || len(digest) == 0 {
		return "", nil, errorf(ErrType, "ParseDigest: invalid digest %q", b64)
	}
	return alg, digest, nil
}

// IsRevoke returns true if the Pay is marked as revoked.
func (p *Pay) IsRevoke() bool {
	return isRevoke(p.Rvk)
}

// isRevoke reports whether `rvk` is a positive timestamp no larger than MaxSafeTimestamp.
func isRevoke(rvk Timestamp) bool {
	// `rvk` is not allowed to be larger than 2^53 -1.  This library assumes that
	// Unmarshal will error on `rvk` values that do not meet the specification
	// requirements, so no error is needed here.
	if rvk > MaxSafeTimestamp {
		return false
	}
	return rvk > 0
}

// checkJSON checks that b is a single JSON value with valid UTF-8 and no
// duplicate names at any depth. If b is an object, checkJSON returns its top
// level names in order. See notes on Marshal and the README FAQ on duplicates.
func checkJSON(b []byte) (topLevelNames []string, err error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(b)) // Buffer: parse b without a copy.
	if d.PeekKind() == '{' {
		if _, err = d.ReadToken(); err != nil {
			return nil, jsonErr(err)
		}
		for d.PeekKind() == '"' {
			t, err := d.ReadToken()
			if err != nil {
				return nil, jsonErr(err)
			}
			topLevelNames = append(topLevelNames, t.String())
			if err = d.SkipValue(); err != nil {
				return nil, jsonErr(err)
			}
		}
		if _, err = d.ReadToken(); err != nil { // consume trailing }
			return nil, jsonErr(err)
		}
	} else if err = d.SkipValue(); err != nil {
		if errors.Is(err, io.EOF) { // Empty input; jsontext reports a bare EOF.
			err = withCode(ErrJSON, err)
		}
		return nil, jsonErr(err)
	}
	if _, err = d.ReadToken(); err != io.EOF {
		if err == nil {
			err = errorf(ErrJSON, "Coz: invalid data after top-level value")
		}
		return nil, jsonErr(err)
	}
	return topLevelNames, nil
}

// jsonErr adds [ErrDuplicate] or [ErrJSON] to a JSON syntax error, and
// [ErrNotObject] or [ErrType] to a decoder type error. As with encoding/json
// (v1), errors from UnmarshalJSON methods are not wrapped. It maps the
// unexported helper type to the public type.
func jsonErr(err error) error {
	var se *jsontext.SyntacticError
	if errors.As(err, &se) && errors.Is(se.Err, jsontext.ErrDuplicateName) {
		return errorf(ErrDuplicate, "%s: duplicate field", se.JSONPointer)
	}
	if se != nil {
		return withCode(ErrJSON, err)
	}
	var me *json.SemanticError
	if errors.As(err, &me) && me.Err != nil && me.GoType != nil &&
		(reflect.PointerTo(me.GoType).Implements(reflect.TypeFor[json.Unmarshaler]()) ||
			CodeOf(me.Err) != "") {
		return ptrErr(me, jsonErr(me.Err))
	}
	if errors.As(err, &me) {
		switch me.GoType {
		case reflect.TypeFor[coz2]():
			me.GoType = reflect.TypeFor[Coz]()
		case reflect.TypeFor[pay2]():
			me.GoType = reflect.TypeFor[Pay]()
		case reflect.TypeFor[key2]():
			me.GoType = reflect.TypeFor[Key]()
		}
		if me.Err == nil { // The decoder's own error, e.g. a number for an object.
			if me.GoType != nil && me.GoType.Kind() == reflect.Struct {
				return ptrErr(me, errorf(ErrNotObject, "must be an object"))
			}
			return ptrErr(me, withCode(ErrType, err))
		}
	}
	return err
}

// ptrErr prefixes err with the JSON pointer of the value that failed, such as
// "/key/tag", so the message says where the error is. An error from a nested
// unmarshal already starts with its own pointer, so the pointers are joined.
func ptrErr(me *json.SemanticError, err error) error {
	p := me.JSONPointer
	if p == "" || err == nil {
		return err
	}
	msg := err.Error()
	msg = strings.TrimSuffix(msg, ` within "`+string(p)+"\"")
	if strings.HasPrefix(msg, string(p)+"/") {
		return err // Already prefixed with p, as for a `can` element.
	}
	if strings.HasPrefix(msg, "/") {
		msg = string(p) + msg
	} else {
		msg = string(p) + ": " + msg
	}
	return withCode(CodeOf(err), errors.New(msg))
}

// stringOnly makes a string member error on null or a non-string, which json/v2
// otherwise reads as an unchanged value, so `key.tag` and `can` elements
// are typed.
var stringOnly = json.WithUnmarshalers(stringFunc)

// cozOptions rejects incorrectly typed strings, a null `key` or `can`, and an
// empty [B64] (`cad`, `sig`, or `czd`). json/v2 otherwise reads null as
// missing.
var cozOptions = json.WithUnmarshalers(json.JoinUnmarshalers(stringFunc,
	json.UnmarshalFromFunc(unmarshalKey),
	json.UnmarshalFromFunc(unmarshalCan),
	json.UnmarshalFromFunc(unmarshalNonEmptyB64)))

// cozStdNames lists the standard [Coz] JSON field names.
var cozStdNames = [...]string{"pay", "key", "can", "cad", "sig", "czd"}

// keyStdNames lists the standard [Key] JSON field names.
var keyStdNames = [...]string{"alg", "pub", "prv", "tmb", "tag", "now", "rvk", "typ"}

// checkStdNames errors if the object b has a standard field name in std
// written with a JSON escape, such as "\u0061lg", or, if algValue is true, an
// escaped `alg` value. Standard names and `alg` must be their exact bytes,
// while custom names may use escapes. Callers run it before unmarshaling, so
// an escaped name is rejected before any other error later in b, as in
// [Pay.unmarshal]. Other errors in b are returned through [jsonErr].
//
// Performance: an escape needs a backslash, so only inputs with one are
// walked. The walk uses a decoder because json/v2 does not expose raw names.
func checkStdNames(b []byte, std []string, algValue bool) error {
	if bytes.IndexByte(b, '\\') < 0 {
		return nil
	}
	// This runs before unmarshaling, so b may be invalid JSON and the
	// decoder errors below are returned.
	d := jsontext.NewDecoder(bytes.NewBuffer(b)) // Buffer: parse b without a copy.
	if _, err := d.ReadToken(); err != nil {     // {
		return jsonErr(err)
	}
	for d.PeekKind() == '"' {
		start := d.InputOffset()
		t, err := d.ReadToken()
		if err != nil {
			return jsonErr(err)
		}
		name, raw := t.String(), b[start:d.InputOffset()]
		if bytes.IndexByte(raw, '\\') >= 0 && slices.Contains(std, name) {
			return errorf(ErrJSON, "/%s: standard field name must be its exact bytes", name)
		}
		start = d.InputOffset()
		str := d.PeekKind() == '"'
		if err := d.SkipValue(); err != nil {
			return jsonErr(err)
		}
		// Only a string `alg` is checked, so a non-string `alg` still
		// fails with TYPE, as in [Pay.unmarshal].
		if algValue && name == "alg" && str && bytes.IndexByte(b[start:d.InputOffset()], '\\') >= 0 {
			return errorf(ErrJSON, "/alg: must be its exact bytes")
		}
	}
	return nil
}

// unmarshalKey unmarshals key with [Key.UnmarshalJSON], so a non-object `key`,
// including null, which json/v2 otherwise reads as nil, errors with
// [ErrNotObject].
func unmarshalKey(d *jsontext.Decoder, key **Key) error {
	v, err := d.ReadValue()
	if err != nil {
		return err
	}
	*key = new(Key) // Key.UnmarshalJSON runs Consistent when `alg` is present.
	return (*key).UnmarshalJSON(v)
}

// unmarshalCan unmarshals `can`, erroring on null, which json/v2 otherwise
// reads as nil (missing).
func unmarshalCan(d *jsontext.Decoder, can *[]string) error {
	if d.PeekKind() == 'n' {
		return errorf(ErrType, "must not be null")
	}
	v, err := d.ReadValue()
	if err != nil {
		return err
	}
	if v[0] != '[' {
		return errorf(ErrType, "must be an array")
	}
	err = json.Unmarshal(v, can, stringOnly) // stringOnly rejects null elements.
	if err = jsonErr(err); err != nil && strings.HasPrefix(err.Error(), "/") {
		err = fmt.Errorf("/can%w", err) // Element pointers are relative to `can`.
	}
	if err != nil {
		return err
	}
	// Standard pay field names in `can` must be their exact bytes too.
	// Performance: an escape needs a backslash, so only a `can` with one is
	// walked.
	if bytes.IndexByte(v, '\\') < 0 {
		return nil
	}
	d = jsontext.NewDecoder(bytes.NewBuffer(v))
	d.ReadToken() // [
	for i := 0; d.PeekKind() == '"'; i++ {
		start := d.InputOffset()
		t, _ := d.ReadToken() // v is already validated above.
		if bytes.IndexByte(v[start:d.InputOffset()], '\\') >= 0 && slices.Contains(payStdNames[:], t.String()) {
			return errorf(ErrJSON, "/can/%d: standard field name must be its exact bytes", i)
		}
	}
	return nil
}

// stringFunc unmarshals a string, erroring on null or a non-string.
var stringFunc = json.UnmarshalFromFunc(func(d *jsontext.Decoder, s *string) error {
	if d.PeekKind() != '"' {
		return errorf(ErrType, "must be a string")
	}
	t, err := d.ReadToken()
	*s = t.String()
	return err
})

// keyOptions rejects incorrectly typed strings, a null, non-string, or empty
// `alg`, and an empty [B64] (`pub`, `prv`, or `tmb`). json/v2 otherwise reads
// null as missing.
var keyOptions = json.WithUnmarshalers(json.JoinUnmarshalers(stringFunc, json.UnmarshalFromFunc(func(d *jsontext.Decoder, a *SEAlg) error {
	if d.PeekKind() != '"' {
		return errorf(ErrType, "must be a string")
	}
	t, err := d.ReadToken()
	if err == nil && t.String() == "" {
		err = errorf(ErrEmpty, "must not be empty")
	}
	*a = SEAlg(t.String())
	return err
}), json.UnmarshalFromFunc(unmarshalNonEmptyB64)))

// unmarshalNonEmptyB64 unmarshals a standard [B64] field, erroring if it is
// present but empty. [B64] itself allows "", so user structs keep it.
func unmarshalNonEmptyB64(d *jsontext.Decoder, b *B64) error {
	v, err := d.ReadValue()
	if err != nil {
		return err
	}
	if err := b.UnmarshalJSON(v); err != nil { // Errors on null or a non-string.
		return err
	}
	if len(*b) == 0 { // "" decodes to empty but not nil, while a missing field is nil.
		return errorf(ErrEmpty, "must not be empty")
	}
	return nil
}

// Helper types without Coz's, Pay's, and Key's unmarshal methods.
type (
	coz2 Coz // Break infinite unmarshal loop
	pay2 Pay // Break infinite unmarshal loop
	key2 Key // Break infinite unmarshal loop
)

// Timestamp is non-negative UTC Unix time in seconds with a max value of 2^53 - 1,
// so it round trips in environments like JavaScript, whose numbers are IEEE 754
// doubles.
//
// Timestamp is exported for external libraries. Go's [time.Time] is more than
// Coz needs, and int64 does not say "positive, max 2^53 - 1". Timestamp is
// signed so that a negative input errors instead of wrapping to a huge
// positive number, as uint64 would.
type Timestamp int64

// Now returns the current Unix time as a Timestamp.
func Now() Timestamp {
	return Timestamp(time.Now().Unix())
}

// MaxSafeTimestamp is the value of 2^53 - 1
const MaxSafeTimestamp Timestamp = 9007199254740991

// Valid checks whether the timestamp is within the allowed range.
// Returns an error if invalid, nil if valid.
//
// This is useful for validation outside of JSON unmarshaling
// (e.g. manual construction, tests, or custom serialization).
func (t Timestamp) Valid() error {
	if t < 0 || t > MaxSafeTimestamp {
		return errorf(ErrTimestamp, "must be between 0 and %d inclusive; given %d", MaxSafeTimestamp, t)
	}
	return nil
}

// MarshalJSON implements [json.Marshaler] with range validation.
func (t Timestamp) MarshalJSON() ([]byte, error) {
	if err := t.Valid(); err != nil {
		return nil, err
	}
	return strconv.AppendInt(nil, int64(t), 10), nil
}

// UnmarshalJSON implements [json.Unmarshaler] with range validation.
func (t *Timestamp) UnmarshalJSON(data []byte) error {
	// JSON null decodes into int64 as a no-op, leaving 0.
	if string(bytes.TrimSpace(data)) == "null" {
		return errorf(ErrTimestamp, "must be an integer")
	}

	i, ok := parseInt(data)
	if !ok { // Not a plain integer, so v1 gives the error text.
		var v int64 // Declared here so only this slow path allocates.
		if err := jsonv1.Unmarshal(data, &v); err != nil {
			var ut *jsonv1.UnmarshalTypeError
			if errors.As(err, &ut) { // A non-integer, such as a string or 1.5.
				return errorf(ErrTimestamp, "must be an integer")
			}
			return errorf(ErrTimestamp, "coz.Timestamp.UnmarshalJSON: %w", err)
		}
		i = v
	}

	// "-0" decodes to 0, so it was silently accepted. It is a non-canonical
	// second spelling of 0: "now":-0 and "now":0 are different bytes and
	// give a different `cad`, signature, and `czd`, yet decode to the same value,
	// a malleable alternate form. Reject any negative token on the raw bytes,
	// since Valid sees only the decoded value.
	if b := bytes.TrimSpace(data); i == 0 && len(b) > 0 && b[0] == '-' {
		return errorf(ErrTimestamp, "must be between 0 and %d inclusive; given %s", MaxSafeTimestamp, b)
	}

	tmp := Timestamp(i)
	if err := tmp.Valid(); err != nil {
		return err
	}
	*t = tmp
	return nil
}

// parseInt parses data if it is an int64 in canonical JSON spelling, which is
// the common case and much faster than [jsonv1.Unmarshal]. Anything else, such
// as "-0" or "1e2", is for the caller to handle.
func parseInt(data []byte) (i int64, ok bool) {
	i, err := strconv.ParseInt(string(data), 10, 64)
	if err != nil {
		return 0, false
	}
	// Reject spellings that ParseInt accepts but JSON does not, like "+1".
	var buf [20]byte // Longest int64 is 20 bytes.
	if string(strconv.AppendInt(buf[:0], i, 10)) != string(data) {
		return 0, false
	}
	return i, true
}

// String implements [fmt.Stringer] so it prints the number cleanly, without needing casts.
func (t Timestamp) String() string {
	return strconv.FormatInt(int64(t), 10)
}

// Time returns Timestamp as a [time.Time] in UTC.
func (t Timestamp) Time() time.Time {
	return time.Unix(int64(t), 0).UTC()
}
