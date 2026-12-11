package coz

import (
	"crypto/sha3"

	"github.com/cloudflare/circl/ecc/goldilocks"
)

// ed448Ctx is the RFC 8032 context for Ed448. Coz uses pure Ed448 (not
// Ed448ph) with an empty context, and signs `cad` as the message,
// like Ed25519.
const ed448Ctx = ""

// Ed448 sizes from RFC 8032: a point encoding is 57 bytes and a signature is
// R || S, 114 bytes.
const (
	ed448PubSize = 57
	ed448SigSize = 114
)

// checkPubEd448 errors if alg is Ed448 and `pub` does not decode to a point on
// the curve.
func (c *Key) checkPubEd448() error {
	if c.Alg.SigAlg() != Ed448 {
		return nil
	}
	_, err := goldilocks.FromBytes(c.Pub)
	return err
}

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

// verifyEd448 verifies the Ed448 `sig` of `msg` under `pub` using the
// cofactored equation [4]R = [4]([S]B - [k]A) from RFC 8032 section 5.2.7. It
// rejects S >= L, accepts S = 0, and accepts low-order A and R. circl's
// verify is cofactorless and rejects low-order R, so it is not used.
// Non-canonical point encodings are rejected since circl's decoder rejects
// them.
func verifyEd448(pub, msg, sig B64) bool {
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

	// k = SHAKE256(dom4(0, ctx) || R || A || M, 114 bytes) mod L.
	h := sha3.NewSHAKE256()
	h.Write([]byte("SigEd448"))
	h.Write([]byte{0, byte(len(ed448Ctx))})
	h.Write([]byte(ed448Ctx))
	h.Write(sig[:ed448PubSize])
	h.Write(pub)
	h.Write(msg)
	var hram [ed448SigSize]byte
	h.Read(hram[:])
	k := &goldilocks.Scalar{}
	k.FromBytes(hram[:]) // Reduces mod L.
	S := &goldilocks.Scalar{}
	S.FromBytes(sig[ed448PubSize:])

	// circl's CombinedMult drops any torsion component of the point passed to
	// it. Clearing torsion from A first, with A4 = [4]A, makes
	// [k]A4 exact. Then [4]([S]B - [k]A) = [4S]B - [k]A4.
	c := goldilocks.Curve{}
	A4 := c.Double(c.Double(A))
	A4.Neg()
	S4 := &goldilocks.Scalar{}
	S4.Add(S, S)
	S4.Add(S4, S4) // 4S mod L.
	lhs := c.CombinedMult(S4, k, A4)
	return lhs.IsEqual(c.Double(c.Double(R))) // [4]R
}
