package coz

import (
	"crypto/rand"
	"crypto/sha3"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/cloudflare/circl/ecc/goldilocks"
)

// ed448Ctx is the RFC 8032 context for Ed448 and Ed448ph. Coz uses an empty
// context and signs `cad` as the message, like Ed25519.
const ed448Ctx = ""

// Ed448 sizes from RFC 8032: a point encoding is 57 bytes and a signature is
// R || S, 114 bytes.
const (
	ed448PubSize = 57
	ed448SigSize = 114
)

// sLessThanL returns true if the little endian bytes s are less than the group
// order L. Verify must reject S >= L because S is reduced mod L, so S + L would
// also verify, making signatures malleable (RFC 8032 §5.2.7). S is 57 bytes,
// but L is 56 bytes, so the last byte must be zero.
func sLessThanL(s []byte) bool {
	if len(s) != ed448PubSize || s[ed448PubSize-1] != 0 {
		return false
	}
	L := goldilocks.Curve{}.Order()
	for i := len(L) - 1; i >= 0; i-- {
		if s[i] != L[i] {
			return s[i] < L[i]
		}
	}
	return false // S == L
}

// writeDomEd448 writes dom4(F, C) from RFC 8032 to h, where F is 1 if ph and
// otherwise 0, and C is the empty context. The flag keeps Ed448 and Ed448ph
// signatures from verifying as each other.
func writeDomEd448(h *sha3.SHAKE, ph bool) {
	f := byte(0)
	if ph {
		f = 1
	}
	h.Write([]byte("SigEd448"))
	h.Write([]byte{f, byte(len(ed448Ctx))})
	h.Write([]byte(ed448Ctx))
}

// verifyEd448 verifies the Ed448 `sig` of `msg` under `pub`, or Ed448ph if ph,
// which signs PH(M) = SHAKE256(M, 64) with dom4's flag set. It uses the
// cofactored equation [4]R = [4]([S]B - [k]A) from RFC 8032 section 5.2.7. It
// rejects S >= L, accepts S = 0, and accepts low-order A and R. circl's
// verify is cofactorless and rejects low-order R, so it is not used.
// Non-canonical point encodings are rejected since circl's decoder rejects
// them.
func verifyEd448(pub, msg, sig B64, ph bool) bool {
	if len(pub) != ed448PubSize || len(sig) != ed448SigSize {
		return false
	}
	// Reject S >= L so signatures aren't malleable.
	if !sLessThanL(sig[ed448PubSize:]) {
		return false
	}
	A, err := goldilocks.FromBytes(pub)
	if err != nil {
		return false
	}
	R, err := goldilocks.FromBytes(sig[:ed448PubSize])
	if err != nil {
		return false
	}

	if ph {
		msg = sha3.SumSHAKE256(msg, 64) // RFC 8032 PH(M).
	}

	// k = SHAKE256(dom4(F, ctx) || R || A || M, 114 bytes) mod L.
	h := sha3.NewSHAKE256()
	writeDomEd448(h, ph)
	h.Write(sig[:ed448PubSize])
	h.Write(pub)
	h.Write(msg)
	var hram [ed448SigSize]byte
	h.Read(hram[:])
	k := &goldilocks.Scalar{}
	k.FromBytes(hram[:]) // Reduces mod L.
	S := &goldilocks.Scalar{}
	S.FromBytes(sig[ed448PubSize:])

	// [4] clears torsion on both sides, so it doesn't matter that
	// CombinedMult drops any torsion from A.
	c := goldilocks.Curve{}
	A.Neg()
	lhs := c.CombinedMult(S, k, A) // [S]B - [k]A
	return c.Double(c.Double(lhs)).IsEqual(c.Double(c.Double(R)))
}

// signEd448 signs digest with the Ed448 seed `prv`, using Ed448ph if ph.
func signEd448(prv, digest B64, ph bool) B64 {
	if ph {
		return ed448.SignPh(ed448.NewKeyFromSeed(prv), digest, ed448Ctx)
	}
	return ed448.Sign(ed448.NewKeyFromSeed(prv), digest, ed448Ctx)
}

// newKeyEd448 generates an Ed448 `prv` (seed) and `pub`.
func newKeyEd448() (prv, pub B64, err error) {
	// circl's private key is seed || `pub`. The 57 byte seed is `prv`.
	p, pri, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return []byte(pri[:ed448.SeedSize]), B64(p), nil
}

// calcPubEd448 returns `pub` for the Ed448 seed `prv`, or nil if `prv` is
// not the seed size.
func calcPubEd448(prv B64) B64 {
	if len(prv) != ed448.SeedSize {
		return nil
	}
	return []byte(ed448.NewKeyFromSeed(prv)[ed448.SeedSize:])
}

// ed448Alg implements [SigAlgImpl] and [PubChecker] for Ed448 and Ed448ph.
type ed448Alg struct {
	params Params
	ph     bool
}

// Params implements [SigAlgImpl].
func (a ed448Alg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a ed448Alg) Generate() (prv, pub B64, err error) { return newKeyEd448() }

// Pub implements [SigAlgImpl], returning `pub` for the Ed448 seed `prv`, or nil
// if `prv` is invalid.
func (a ed448Alg) Pub(prv B64) B64 { return calcPubEd448(prv) }

// CheckPub implements [PubChecker], erroring if `pub` does not decode to a
// point on Curve448.
func (a ed448Alg) CheckPub(pub B64) error {
	_, err := goldilocks.FromBytes(pub)
	return err
}

// Sign implements [SigAlgImpl].
func (a ed448Alg) Sign(prv, digest B64) (B64, error) { return signEd448(prv, digest, a.ph), nil }

// Verify implements [SigAlgImpl].
func (a ed448Alg) Verify(pub, digest, sig B64) bool { return verifyEd448(pub, digest, sig, a.ph) }
