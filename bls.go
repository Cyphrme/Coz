package coz

import (
	"crypto/rand"

	"github.com/cloudflare/circl/sign/bls"
)

// blsPrv and blsPub are circl's min-signature key types, where the public key is
// a G2 point and the signature is a G1 point.
type (
	blsPrv = bls.PrivateKey[bls.KeyG2SigG1]
	blsPub = bls.PublicKey[bls.KeyG2SigG1]
)

// parsePrvBLS parses `prv`, the scalar d in [1, r-1]. circl ignores bytes past
// 32, so the length must be checked first.
func parsePrvBLS(prv B64) (*blsPrv, error) {
	if len(prv) != SEAlg(BLS12381).PrvSize() {
		return nil, errorf(ErrKey, "incorrect prv length for alg %q; expected %d, given %d", BLS12381, SEAlg(BLS12381).PrvSize(), len(prv))
	}
	k := new(blsPrv)
	if err := k.UnmarshalBinary(prv); err != nil { // Rejects d = 0 and d >= r.
		return nil, errorf(ErrKey, "prv is not in [1, r-1]")
	}
	return k, nil
}

// parsePubBLS parses `pub`, a compressed G2 point. circl rejects the identity
// and points that are not on the curve or not in the order r subgroup.
func parsePubBLS(pub B64) (*blsPub, error) {
	if len(pub) != SEAlg(BLS12381).PubSize() {
		return nil, errorf(ErrKey, "incorrect pub length for alg %q; expected %d, given %d", BLS12381, SEAlg(BLS12381).PubSize(), len(pub))
	}
	k := new(blsPub)
	if err := k.UnmarshalBinary(pub); err != nil {
		return nil, errorf(ErrKey, "pub is not a valid G2 point: %w", err)
	}
	return k, nil
}

// signBLS signs `cad` with `prv` and returns the compressed G1 signature. BLS
// hashes the message to the curve itself, so `cad` is not pre-hashed. Signing
// is deterministic.
func signBLS(prv, cad B64) (B64, error) {
	k, err := parsePrvBLS(prv)
	if err != nil {
		return nil, err
	}
	return bls.Sign(k, cad), nil
}

// verifyBLS verifies the `sig` of `cad` under `pub`. It requires an exact
// length, and circl rejects a `sig` that is the identity or not in the order r
// subgroup, which would otherwise break strong unforgeability.
func verifyBLS(pub, cad, sig B64) bool {
	if len(sig) != BLS12381.SigSize() {
		return false
	}
	k, err := parsePubBLS(pub)
	if err != nil {
		return false
	}
	return bls.Verify(k, cad, sig)
}

// calcPubBLS returns `pub` for the given `prv`, or nil if `prv` is invalid.
func calcPubBLS(prv B64) B64 {
	k, err := parsePrvBLS(prv)
	if err != nil {
		return nil
	}
	pub, err := k.PublicKey().MarshalBinary()
	if err != nil {
		return nil
	}
	return pub
}

// newKeyBLS generates a BLS12-381 `prv` and `pub`.
func newKeyBLS() (prv, pub B64, err error) {
	// KeyGen turns 32 random bytes into a uniform scalar in [1, r-1].
	ikm := make([]byte, 32)
	if _, err = rand.Read(ikm); err != nil {
		return nil, nil, err
	}
	k, err := bls.KeyGen[bls.KeyG2SigG1](ikm, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	if prv, err = k.MarshalBinary(); err != nil {
		return nil, nil, err
	}
	pub, err = k.PublicKey().MarshalBinary()
	return prv, pub, err
}

// blsAlg implements [SigAlgImpl] and [PubChecker] for BLS12-381.
type blsAlg struct {
	params Params
}

// Params implements [SigAlgImpl].
func (a blsAlg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a blsAlg) Generate() (prv, pub B64, err error) { return newKeyBLS() }

// Pub implements [SigAlgImpl], returning `pub` for `prv`, or nil if `prv` is
// invalid.
func (a blsAlg) Pub(prv B64) B64 { return calcPubBLS(prv) }

// CheckPub implements [PubChecker], erroring if `pub` is not a valid G2 point.
func (a blsAlg) CheckPub(pub B64) error {
	_, err := parsePubBLS(pub)
	return err
}

// Sign implements [SigAlgImpl].
func (a blsAlg) Sign(prv, digest B64) (B64, error) { return signBLS(prv, digest) }

// Verify implements [SigAlgImpl].
func (a blsAlg) Verify(pub, digest, sig B64) bool { return verifyBLS(pub, digest, sig) }
