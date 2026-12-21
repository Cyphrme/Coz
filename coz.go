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
// ["alg","now","tmb","typ"] from Pay. Coz.Pay and Coz.Pay.Alg must be set.
// If [Coz.Sig] is not set, [Coz.Czd] is not calculated. Meta resets Parsed to zero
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

// MetaWithAlg is for contextual cozies that may be lacking [Pay.Alg] in [Coz.Pay], but
// [Pay.Alg] in otherwise known.  MetaWithAlg recalculates [Coz.Can], [Coz.Cad], and [Coz.Czd] and sets
// Coz.Parsed (`alg`, `now`, `tmb`, `typ`) from Pay.  Does not calculate [Coz.Czd]
// if Coz.Sig is empty.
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

// UnmarshalJSON unmarshals coz, replacing any previously set fields.
// Errors on duplicates, invalid UTF-8, and standard fields that are incorrectly
// typed. Empty is not omitted:
// "cad":"" errors, while no [Coz.Cad] is fine. See notes on [Pay.UnmarshalJSON].
func (cz *Coz) UnmarshalJSON(b []byte) error {
	cz2 := new(coz2) // Break infinite unmarshal loop
	err := json.Unmarshal(b, cz2, cozOptions)
	if err != nil {
		return jsonErr(err)
	}
	if string(cz2.Pay) == "null" {
		return errorf(ErrType, "/pay: must not be null")
	}
	if i := emptyB64(cz2.Cad, cz2.Sig, cz2.Czd); i >= 0 {
		return errorf(ErrEmpty, "/%s: must not be empty", []string{"cad", "sig", "czd"}[i])
	}
	*cz = *(*Coz)(cz2)
	return nil
}

// CzdCanon is the canon for a [Coz.Czd].
var CzdCanon = []string{"cad", "sig"}

// RVK_MAX_SIZE is the maximum allowed payload size in bytes for revoke
// messages. This limit prevents denial-of-service attacks using oversized
// revoke payloads. Set to 0 to disable the limit. Default is 2048 bytes.
var RVK_MAX_SIZE = 2048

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
// The JSON tags on [Alg, Iat, Tmb, Typ, Rvk, Struct] are ineffective due to the
// custom MarshalJSON(), however they are present for documentation
// completeness.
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
	// Dig is a bare b64ut digest of external content.
	Dig string `json:"dig,omitempty"` // e.g. "YBG8cU5hkhPdyEJDhRB0Qk90NZuU0B34dnMQbkFMtBI"

	// Custom arbitrary struct given by application. Really wish this could be
	// type Struct, but it appears the only way in Go for this to be compile
	// time checked is generics, which pollutes the outer struct as a generic
	// (generic contagion).  The best run time check is v :=
	// reflect.ValueOf(custom) if v.Kind() != reflect.Struct
	Struct any `json:"-"`

	// Maintain order from incoming bytes for json.Unmarshal.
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
	b, err := p.MarshalJSON()
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// MarshalJSON promotes the embedded field "Struct" to top level JSON.
// Solution from Jonathan Hall:
// https://jhall.io/posts/go-json-tricks-embedded-marshaler
func (p *Pay) MarshalJSON() ([]byte, error) {
	pay, err := Marshal((*pay2)(p)) // Break infinite Marshal loop
	if err != nil {
		return nil, err
	}
	if p.Struct == nil {
		// `can` keeps the input order, such as `msg` before `alg`.
		if p.can != nil {
			return Canonical(pay, p.can)
		}
		return pay, nil
	}

	s, err := Marshal(p.Struct)
	if err != nil {
		return nil, err
	}
	if s[0] != '{' {
		return nil, errorf(ErrNotObject, "Pay.MarshalJSON: Struct must marshal to a JSON object; given %s", s)
	}
	// A caller-provided struct may still carry `msg` or `dig`. Write them
	// where they appear in Struct, as before these became [Pay] fields.
	if merged, moved, err := p.moveMsgDig(pay, s); err != nil {
		return nil, err
	} else if moved && p.can != nil {
		return Canonical(merged, p.can)
	} else if moved {
		return merged, nil
	}
	// Concatenate the two, without a comma if either object is empty:
	bytes := pay[:len(pay)-1] // Remove "}"
	if len(pay) > 2 && len(s) > 2 {
		bytes = append(bytes, ',')
	}
	bytes = append(bytes, s[1:]...) // Remove "{"

	if p.can != nil {
		return Canonical(bytes, p.can)
	}
	return bytes, nil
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
	// A map from a prior, Case 2, unmarshal is not a caller-provided struct.
	_, isMap := p.Struct.(map[string]jsontext.Value)
	typed := p.Struct != nil && !isMap

	d := jsontext.NewDecoder(bytes.NewBuffer(b)) // Buffer: parse b without a copy.
	// Not an object: null is a no-op, and other values error.
	object := d.PeekKind() == '{'
	if !object {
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
			t, err := d.ReadToken()
			if err != nil {
				return nil, jsonErr(err)
			}
			name := t.String()
			names = append(names, name)
			// Standard fields, if present, must have the type Coz specifies.
			if (name == "alg" || name == "tmb" || name == "typ" || name == "msg") && d.PeekKind() == 'n' {
				return nil, errorf(ErrType, "/%s: must be a string", name)
			}
			switch name {
			case "msg":
				err = decodeString(d, &p2.Msg)
			case "dig":
				err = decodeString(d, &p2.Dig)
				if err == nil {
					err = checkDig(p2.Dig)
				}
			case "alg":
				err = decodeString(d, &p2.Alg)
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
		// Preserve input JSON key order via `can` for correct remarshal.
		if len(names) > 0 {
			p2.can = names
		}
		if len(m) > 0 {
			p2.Struct = m
		}
	}

	// Enforce revoke message max size to prevent DoS attacks.
	if p2.Rvk > 0 && RVK_MAX_SIZE > 0 && len(b) > RVK_MAX_SIZE {
		return nil, errorf(ErrRevokeSize, "Pay.UnmarshalJSON: revoke message size %d exceeds RVK_MAX_SIZE %d", len(b), RVK_MAX_SIZE)
	}

	*p = *(*Pay)(p2)
	return names, nil
}

// checkDig errors if `dig` is not a non-empty b64ut string.
func checkDig(dig string) error {
	var b B64
	// Quote dig as JSON so escapes in dig stay inside the string.
	q, _ := json.Marshal(dig)
	if err := b.UnmarshalJSON(q); err != nil {
		return fmt.Errorf("/dig: %w", err)
	}
	if len(b) == 0 {
		return errorf(ErrEmpty, "/dig: must not be empty")
	}
	return nil
}

// sameString reports whether v is the JSON string want.
func sameString(v jsontext.Value, want string) bool {
	var s string
	return json.Unmarshal(v, &s) == nil && s == want
}

// moveMsgDig merges pay, the marshaled standard fields of p, with s, the
// marshaled [Pay.Struct]. If Struct has `msg` or `dig`, as caller structs did
// before these became [Pay] fields, moveMsgDig drops them from pay so they
// stay where Struct puts them, and reports moved. If [Pay.Msg] or [Pay.Dig]
// is also set to a different value, moveMsgDig errors, since `msg` or `dig`
// would appear twice.
func (p *Pay) moveMsgDig(pay, s []byte) (out []byte, moved bool, err error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(s, &fields); err != nil {
		return nil, false, err
	}
	_, hasMsg := fields["msg"]
	_, hasDig := fields["dig"]
	if !hasMsg && !hasDig {
		return nil, false, nil
	}
	// A typed struct filled by unmarshal repeats `msg` and `dig` from [Pay].
	// Keep Struct's copy. A different value would write the field twice.
	if (hasMsg && p.Msg != "" && !sameString(fields["msg"], p.Msg)) ||
		(hasDig && p.Dig != "" && !sameString(fields["dig"], p.Dig)) {
		return nil, false, errorf(ErrJSON, "Pay.MarshalJSON: duplicate object member name")
	}
	// Remarshal the standard fields without `msg` and `dig`, keeping their
	// order.
	p2 := *p
	p2.Msg, p2.Dig = "", ""
	if pay, err = Marshal((*pay2)(&p2)); err != nil { // Break infinite Marshal loop
		return nil, false, err
	}
	// Concatenate the two, without a comma if either object is empty:
	out = pay[:len(pay)-1] // Remove "}"
	if len(pay) > 2 && len(s) > 2 {
		out = append(out, ',')
	}
	return append(out, s[1:]...), true, nil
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
	if !(size%2 == 0) {
		panic("size must be even.")
	}

	out = make([]byte, size)
	half := size / 2

	rb := r.Bytes()
	copy(out[half-len(rb):], rb)

	sb := s.Bytes()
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
	p, msg := me.JSONPointer, err.Error()
	if p == "" || err == nil {
		return err
	}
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

// cozOptions is stringOnly plus unmarshalers that error on a null key or `can`,
// which json/v2 otherwise reads as nil, like missing.
var cozOptions = json.WithUnmarshalers(json.JoinUnmarshalers(stringFunc,
	json.UnmarshalFromFunc(unmarshalKey),
	json.UnmarshalFromFunc(unmarshalCan)))

// unmarshalKey unmarshals key, erroring on null, which json/v2 otherwise reads
// as nil, like missing.
func unmarshalKey(d *jsontext.Decoder, key **Key) error {
	if d.PeekKind() == 'n' {
		return errorf(ErrType, "must not be null")
	}
	v, err := d.ReadValue()
	if err != nil {
		return err
	}
	*key = new(Key) // Key.UnmarshalJSON runs Consistent when `alg` is present.
	return (*key).UnmarshalJSON(v)
}

// unmarshalCan unmarshals `can`, erroring on null, which json/v2 otherwise reads
// as nil, like missing.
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
	return err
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

// keyOptions is stringOnly, and also errors on a null, non-string, or empty
// `alg`, since an `alg` that is present must name an algorithm.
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
})))

// emptyB64 returns the index of the first b that is present but empty, or -1.
// B64 decodes "" to empty but not nil, while a missing field is nil.
func emptyB64(bs ...B64) int {
	for i, b := range bs {
		if b != nil && len(b) == 0 {
			return i
		}
	}
	return -1
}

// Helper types without Coz's, Pay's, and Key's (un)marshal methods.
type (
	coz2 Coz // Break infinite unmarshal loop
	pay2 Pay // Break infinite (un)marshal loop
	key2 Key // Break infinite unmarshal loop
)

// Timestamp is positive UTC Unix time in seconds with a max value of 2^53 - 1,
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
