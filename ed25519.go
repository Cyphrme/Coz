package coz

import (
	"crypto/sha512"

	"filippo.io/edwards25519"
)

// ed25519Ctx is the RFC 8032 context for Ed25519ph. Coz uses an empty context
// and signs `cad` as the message, like Ed448 and Ed448ph.
const ed25519Ctx = ""

// verifyEd25519ph verifies the Ed25519ph `sig` of `msg` under `pub`, which
// signs PH(M) = SHA-512(M) with dom2's flag set. It uses the cofactored
// equation [8]R = [8]([S]B - [k]A) so that it follows the same ZIP-215 rules as
// Ed25519. It rejects S >= L, accepts S = 0, and accepts low-order and
// non-canonical A and R. crypto/ed25519 is cofactorless and rejects low-order
// R, so it is not used.
func verifyEd25519ph(pub, msg, sig B64) bool {
	if len(pub) != 32 || len(sig) != 64 {
		return false
	}
	// SetBytes accepts non-canonical encodings, as ZIP-215 requires.
	A, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return false
	}
	R, err := new(edwards25519.Point).SetBytes(sig[:32])
	if err != nil {
		return false
	}
	// Reject S >= L so signatures aren't malleable.
	S, err := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:])
	if err != nil {
		return false
	}

	// k = SHA-512(dom2(1, ctx) || R || A || PH(M)) mod L.
	ph := sha512.Sum512(msg)
	h := sha512.New()
	h.Write([]byte("SigEd25519 no Ed25519 collisions"))
	h.Write([]byte{1, byte(len(ed25519Ctx))}) // phflag = 1, then context length.
	h.Write([]byte(ed25519Ctx))
	h.Write(sig[:32])
	h.Write(pub)
	h.Write(ph[:])
	k, err := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	if err != nil {
		return false
	}

	// [8] clears torsion on both sides, so [8](([S]B - [k]A) - R) is the
	// identity exactly when the cofactored equation holds.
	lhs := new(edwards25519.Point).VarTimeDoubleScalarBaseMult(k, A.Negate(A), S)
	lhs.Subtract(lhs, R)
	lhs.MultByCofactor(lhs)
	return lhs.Equal(edwards25519.NewIdentityPoint()) == 1
}
