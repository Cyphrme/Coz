package coz

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"

	"github.com/hdevalence/ed25519consensus"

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

// signEd25519 signs digest with `prv`, using Ed25519ph if ph.
func signEd25519(prv, digest B64, ph bool) (B64, error) {
	pk := ed25519.NewKeyFromSeed(prv)
	if ph {
		sum := sha512.Sum512(digest)
		return pk.Sign(nil, sum[:], ed25519phOpts)
	}
	return ed25519.Sign(pk, digest), nil
}

// ed25519phOpts selects Ed25519ph (RFC 8032). The standard library expects the
// SHA-512 prehash PH(M), so callers pass the SHA-512 of `cad`, the message.
var ed25519phOpts = &ed25519.Options{Hash: crypto.SHA512}

// verifyEd25519 verifies the Ed25519 `sig` of `msg` under `pub`.
// ZIP-215, as required by registry.md: [8]R = [8]([S]B - [k]A),
// reject S >= L, and accept non-canonical and low-order points.
// crypto/ed25519.Verify checks the cofactorless equation instead.
func verifyEd25519(pub, msg, sig B64) bool {
	return ed25519consensus.Verify(ed25519.PublicKey(pub), msg, sig)
}

// newKeyEd25519 generates an Ed25519 `prv` (seed) and `pub`.
func newKeyEd25519() (prv, pub B64, err error) {
	p, pri, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// ed25519.GenerateKey returns "private key" that is the seed || publicKey.
	// Remove public key for 32 byte "seed", which is used as the private key.
	return []byte(pri[:32]), B64(p), nil
}

// calcPubEd25519 returns `pub` for the Ed25519 seed `prv`.
func calcPubEd25519(prv B64) B64 {
	return []byte(ed25519.NewKeyFromSeed(prv)[32:])
}

// ed25519Alg implements [SigAlgImpl] for Ed25519 and Ed25519ph.
type ed25519Alg struct {
	params Params
	ph     bool
}

// Params implements [SigAlgImpl].
func (a ed25519Alg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a ed25519Alg) Generate() (prv, pub B64, err error) { return newKeyEd25519() }

// Pub implements [SigAlgImpl], returning `pub` for the Ed25519 seed `prv`.
func (a ed25519Alg) Pub(prv B64) B64 { return calcPubEd25519(prv) }

// Sign implements [SigAlgImpl].
func (a ed25519Alg) Sign(prv, digest B64) (B64, error) { return signEd25519(prv, digest, a.ph) }

// Verify implements [SigAlgImpl].
func (a ed25519Alg) Verify(pub, digest, sig B64) bool {
	if a.ph {
		return verifyEd25519ph(pub, digest, sig)
	}
	return verifyEd25519(pub, digest, sig)
}
