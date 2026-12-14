package coz

import "fmt"

// Code is a Coz error code. Each Code is a sentinel, so callers check errors
// with errors.Is, e.g. errors.Is(err, coz.ErrMissingPay).
type Code string

// Error returns the code, e.g. "MISSING_PAY".
func (c Code) Error() string { return string(c) }

// Error codes. A signature that fails to verify is not an error, so no code
// covers it.
const (
	ErrJSON            Code = "JSON"             // Invalid JSON or UTF-8, or trailing data.
	ErrDuplicate       Code = "DUPLICATE"        // Duplicate JSON name at any depth.
	ErrNotObject       Code = "NOT_OBJECT"       // A value that must be a JSON object.
	ErrMissingPay      Code = "MISSING_PAY"      // No pay.
	ErrType            Code = "TYPE"             // Incorrectly typed field, or invalid b64ut.
	ErrEmpty           Code = "EMPTY"            // Empty field that must not be empty.
	ErrTimestamp       Code = "TIMESTAMP"        // now or rvk out of range or not an integer.
	ErrUnknownAlg      Code = "UNKNOWN_ALG"      // Unknown, unsupported, or absent alg.
	ErrAlgMismatch     Code = "ALG_MISMATCH"     // Key, pay, or parameter algs differ.
	ErrTmbMismatch     Code = "TMB_MISMATCH"     // tmb is not the thumbprint of pub.
	ErrCadMismatch     Code = "CAD_MISMATCH"     // cad is not the digest of pay.
	ErrCzdMismatch     Code = "CZD_MISMATCH"     // czd is not the digest of cad and sig.
	ErrKeyInconsistent Code = "KEY_INCONSISTENT" // Key fields disagree, e.g. pub is not prv's.
	ErrKey             Code = "KEY"              // Missing or malformed key material.
	ErrRevokeSize      Code = "REVOKE_SIZE"      // Revoke pay larger than RVK_MAX_SIZE.
	ErrRevoked         Code = "REVOKED"          // ErrRevoked is returned when signing with a revoked key.
)

// Codes lists every Code, so other implementations can be checked against it.
var Codes = []Code{
	ErrJSON, ErrDuplicate, ErrNotObject, ErrMissingPay, ErrType, ErrEmpty,
	ErrTimestamp, ErrUnknownAlg, ErrAlgMismatch, ErrTmbMismatch, ErrCadMismatch,
	ErrCzdMismatch, ErrKeyInconsistent, ErrKey, ErrRevokeSize, ErrRevoked,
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
