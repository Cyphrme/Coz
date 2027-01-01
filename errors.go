package coz

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
)

// Code is a Coz error code. Each Code is a sentinel, so callers check errors
// with errors.Is, e.g. errors.Is(err, coz.ErrMissingPay). For errors from
// json.Unmarshal, use [CodeOf].
type Code string

// Error returns the code, e.g. "MISSING_PAY".
func (c Code) Error() string { return string(c) }

// Error codes. A signature that fails to verify is not an error, so no code
// covers it. [CodeMessages] describes each code.
const (
	ErrJSON            Code = "JSON"
	ErrDuplicate       Code = "DUPLICATE"
	ErrNotObject       Code = "NOT_OBJECT"
	ErrMissingPay      Code = "MISSING_PAY"
	ErrType            Code = "TYPE"
	ErrEmpty           Code = "EMPTY"
	ErrTimestamp       Code = "TIMESTAMP"
	ErrUnknownAlg      Code = "UNKNOWN_ALG"
	ErrAlgMismatch     Code = "ALG_MISMATCH"
	ErrTmbMismatch     Code = "TMB_MISMATCH"
	ErrCadMismatch     Code = "CAD_MISMATCH"
	ErrCzdMismatch     Code = "CZD_MISMATCH"
	ErrKeyInconsistent Code = "KEY_INCONSISTENT"
	ErrKey             Code = "KEY"
	ErrRevokeSize      Code = "REVOKE_SIZE"
	ErrRevoked         Code = "REVOKED"
)

// Codes lists every Code in order. test/errors.json is generated from Codes and
// [CodeMessages], so other implementations can check their codes.
var Codes = []Code{
	ErrJSON, ErrDuplicate, ErrNotObject, ErrMissingPay, ErrType, ErrEmpty,
	ErrTimestamp, ErrUnknownAlg, ErrAlgMismatch, ErrTmbMismatch, ErrCadMismatch,
	ErrCzdMismatch, ErrKeyInconsistent, ErrKey, ErrRevokeSize, ErrRevoked,
}

// CodeMessages describes each Code.
var CodeMessages = map[Code]string{
	ErrJSON:            "Invalid JSON or UTF-8, or trailing data.",
	ErrDuplicate:       "Duplicate JSON name at any depth.",
	ErrNotObject:       "A value that must be a JSON object.",
	ErrMissingPay:      "No pay.",
	ErrType:            "Incorrectly typed field, or invalid b64ut.",
	ErrEmpty:           "Empty field that must not be empty.",
	ErrTimestamp:       "now or rvk is a number out of range or not an integer.",
	ErrUnknownAlg:      "Unknown, unsupported, or absent alg.",
	ErrAlgMismatch:     "Key, pay, or parameter algs differ.",
	ErrTmbMismatch:     "tmb is not the thumbprint of pub.",
	ErrCadMismatch:     "cad is not the digest of pay.",
	ErrCzdMismatch:     "czd is not the digest of cad and sig.",
	ErrKeyInconsistent: "Key fields disagree, e.g. pub is not prv's.",
	ErrKey:             "Missing or malformed key material.",
	ErrRevokeSize:      "Revoke pay larger than MaxRvkSize.",
	ErrRevoked:         "Signing with a revoked key.",
}

// codeError keeps an error's message and also matches its Code with errors.Is.
type codeError struct {
	code Code
	err  error
}

// Error returns the message.
func (e codeError) Error() string { return e.err.Error() }

// Unwrap returns the code and the error, so errors.Is and errors.As see both.
func (e codeError) Unwrap() []error { return []error{e.code, e.err} }

// errorf is fmt.Errorf with a Code, so Coz's messages stay unchanged.
func errorf(code Code, format string, a ...any) error {
	return codeError{code, fmt.Errorf(format, a...)}
}

// withCode adds code to err, keeping err's message.
func withCode(code Code, err error) error { return codeError{code, err} }

// CodeOf returns the Coz [Code] of err, or "" if err is nil or has none.
// json.Unmarshal checks syntax before calling Coz's UnmarshalJSON, so its
// syntax errors carry no code; CodeOf maps them, including encoding/json
// (v1) syntax errors, to [ErrJSON], or to [ErrDuplicate] for duplicate names.
func CodeOf(err error) Code {
	var c Code
	if errors.As(err, &c) {
		return c
	}
	var se *jsontext.SyntacticError
	if errors.As(err, &se) && errors.Is(se.Err, jsontext.ErrDuplicateName) {
		return ErrDuplicate
	}
	var sy *json.SyntaxError // encoding/json (v1) syntax error.
	if se != nil || errors.As(err, &sy) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrJSON
	}
	return ""
}
