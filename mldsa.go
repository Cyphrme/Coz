package coz

import (
	"crypto/mldsa"
	"crypto/sha512"
)

// MLDSA65-Ed25519 is the RFC 10073 composite id-MLDSA65-Ed25519-SHA512 with
// `cad` as the message and an empty context. `pub`, `prv` and `sig` are the
// ML-DSA-65 part followed by the Ed25519 part, at fixed offsets.
const (
	mldsaPubSize = mldsa.MLDSA65PublicKeySize // 1952
	mldsaPrvSize = mldsa.PrivateKeySize       // 32 byte seed
	mldsaSigSize = mldsa.MLDSA65SignatureSize // 3309

	// mldsaPrefix and mldsaLabel bind both halves to this composite, so neither
	// half verifies as a plain signature of `cad` or in another composite.
	mldsaPrefix = "CompositeAlgorithmSignatures2025"
	mldsaLabel  = "COMPSIG-MLDSA65-Ed25519-SHA512"
)

// mldsaOpts passes the label as the ML-DSA context, as RFC 10073 requires.
var mldsaOpts = &mldsa.Options{Context: mldsaLabel}

// mldsaMessage returns the RFC 10073 message representative M' for `cad`:
// Prefix || Label || len(ctx) || ctx || SHA-512(`cad`), with an empty ctx.
func mldsaMessage(cad B64) []byte {
	ph := sha512.Sum512(cad)
	// Performance: size m once so the appends never regrow it.
	m := make([]byte, 0, len(mldsaPrefix)+len(mldsaLabel)+1+len(ph))
	m = append(m, mldsaPrefix...)
	m = append(m, mldsaLabel...)
	m = append(m, 0) // len(ctx)
	return append(m, ph[:]...)
}

// mldsaSign signs the ML-DSA-65 half. It is hedged, FIPS 204's default, which
// mixes in randomness for side-channel resistance. Tests swap in deterministic
// signing so fixed sigs can be reproduced.
var mldsaSign = func(k *mldsa.PrivateKey, m []byte) ([]byte, error) {
	return k.Sign(nil, m, mldsaOpts)
}

// signMLDSA signs `cad` with both halves of `prv`, each over M'. ML-DSA signing
// is hedged, so signing the same `cad` twice gives different sigs.
func signMLDSA(prv, cad B64) (B64, error) {
	if len(prv) != SEAlg(MLDSA65Ed25519).PrvSize() {
		return nil, errorf(ErrKey, "incorrect prv length for alg %q; expected %d, given %d", MLDSA65Ed25519, SEAlg(MLDSA65Ed25519).PrvSize(), len(prv))
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), prv[:mldsaPrvSize])
	if err != nil {
		return nil, err
	}
	m := mldsaMessage(cad)
	pq, err := mldsaSign(k, m)
	if err != nil {
		return nil, err
	}
	ed, err := signEd25519(prv[mldsaPrvSize:], m, false)
	if err != nil {
		return nil, err
	}
	return append(pq, ed...), nil
}

// verifyMLDSA verifies both halves of `sig` over M' and requires both to pass.
// Each half is checked on its own path and neither uses the other's result.
func verifyMLDSA(pub, cad, sig B64) bool {
	if len(pub) != SEAlg(MLDSA65Ed25519).PubSize() || len(sig) != MLDSA65Ed25519.SigSize() {
		return false
	}
	m := mldsaMessage(cad)
	// Ed25519 first since it is cheaper, so a bad `sig` is rejected sooner.
	return verifyEd25519(pub[mldsaPubSize:], m, sig[mldsaSigSize:]) &&
		verifyMLDSAPart(pub[:mldsaPubSize], m, sig[:mldsaSigSize])
}

// verifyMLDSAPart verifies the ML-DSA-65 half `sig` of M' under `pub`. It is
// unexported so callers can't verify only one half.
func verifyMLDSAPart(pub, m, sig []byte) bool {
	k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	if err != nil {
		return false
	}
	return mldsa.Verify(k, m, sig, mldsaOpts) == nil
}

// calcPubMLDSA returns `pub` for the two seeds in `prv`, or nil if `prv` is
// the wrong length.
func calcPubMLDSA(prv B64) B64 {
	if len(prv) != SEAlg(MLDSA65Ed25519).PrvSize() {
		return nil
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), prv[:mldsaPrvSize])
	if err != nil {
		return nil
	}
	return append(k.PublicKey().Bytes(), calcPubEd25519(prv[mldsaPrvSize:])...)
}

// newKeyMLDSA generates independent ML-DSA-65 and Ed25519 keys and returns
// `prv` (both seeds) and `pub` (both public keys).
func newKeyMLDSA() (prv, pub B64, err error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	edPrv, edPub, err := newKeyEd25519()
	if err != nil {
		return nil, nil, err
	}
	return append(k.Bytes(), edPrv...), append(k.PublicKey().Bytes(), edPub...), nil
}

// mldsaAlg implements [SigAlgImpl] for MLDSA65-Ed25519.
type mldsaAlg struct {
	params Params
}

// Params implements [SigAlgImpl].
func (a mldsaAlg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a mldsaAlg) Generate() (prv, pub B64, err error) { return newKeyMLDSA() }

// Pub implements [SigAlgImpl], returning `pub` for `prv`, or nil if `prv` is
// invalid.
func (a mldsaAlg) Pub(prv B64) B64 { return calcPubMLDSA(prv) }

// Sign implements [SigAlgImpl].
func (a mldsaAlg) Sign(prv, digest B64) (B64, error) { return signMLDSA(prv, digest) }

// Verify implements [SigAlgImpl].
func (a mldsaAlg) Verify(pub, digest, sig B64) bool { return verifyMLDSA(pub, digest, sig) }
