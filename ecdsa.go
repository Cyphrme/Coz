package coz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// ecdsaAlg implements [SigAlgImpl], [PubChecker], and pubSigner for a stdlib
// ECDSA curve.
// For ECDSA `pub` is the concatenation of X and Y.
type ecdsaAlg struct {
	params Params
	curve  elliptic.Curve
}

// Params implements [SigAlgImpl].
func (a ecdsaAlg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a ecdsaAlg) Generate() (prv, pub B64, err error) {
	return newKeyECDSA(SEAlg(a.params.Name))
}

// Pub implements [SigAlgImpl], returning `pub` (X || Y) for `prv`, or nil if `prv`
// is invalid.
func (a ecdsaAlg) Pub(prv B64) B64 {
	return calcPubECDSA(SEAlg(a.params.Name), prv)
}

// CheckPub implements [PubChecker], erroring if `pub` is not a valid point on
// the curve.
func (a ecdsaAlg) CheckPub(pub B64) error {
	_, err := ecdsa.ParseUncompressedPublicKey(a.curve, append([]byte{4}, pub...))
	return err
}

// Sign implements [SigAlgImpl]. It hashes digest and signs it with `prv`,
// returning a low-S R || S signature.
func (a ecdsaAlg) Sign(prv, digest B64) (B64, error) {
	return a.signWithPub(prv, nil, digest)
}

// signWithPub implements pubSigner. It hashes digest and signs it with `prv`,
// reusing `pub` when provided to avoid recomputing the public key from `prv`.
func (a ecdsaAlg) signWithPub(prv, pub, digest B64) (B64, error) {
	// `cad` is the message, so ECDSA signs H(`cad`), as standard ECDSA APIs do.
	hashed, err := Hash(a.params.Hash, digest)
	if err != nil {
		return nil, err
	}
	var prk *ecdsa.PrivateKey
	if len(pub) == a.params.PubSize {
		// Performance: reuse the stored `pub`, since ecdsa.ParseRawPrivateKey
		// recomputes it. See https://github.com/Cyphrme/Coz/pull/128
		// Go 1.24+ requires PublicKey.X and PublicKey.Y to be populated.
		// Extract X and Y from existing `pub` (stored as X||Y concatenation).
		half := a.params.PubSize / 2
		prk = &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				Curve: a.curve,
				X:     new(big.Int).SetBytes(pub[:half]),
				Y:     new(big.Int).SetBytes(pub[half:]),
			},
			D: new(big.Int).SetBytes(prv),
		}
	} else {
		// No `pub`, so ParseRawPrivateKey computes it from `prv`.
		if prk, err = ecdsa.ParseRawPrivateKey(a.curve, prv); err != nil {
			return nil, withCode(ErrKey, err)
		}
	}
	r, s, err := ecdsa.Sign(rand.Reader, prk, hashed)
	if err != nil {
		return nil, withCode(ErrKey, err) // e.g. a zero or out-of-range `prv`.
	}

	// S canonicalization generates signature with low-S.
	alg := SigAlg(a.params.Name)
	if s.Cmp(curveHalfOrders[alg]) == 1 {
		s.Sub(curveOrders[alg], s)
	}

	// ECDSA Sig is R || S rounded up to byte left padded.
	return PadInts(r, s, a.params.SigSize), nil
}

// Verify implements [SigAlgImpl]. It hashes digest and verifies the low-S
// R || S signature under `pub`.
func (a ecdsaAlg) Verify(pub, digest, sig B64) bool {
	// `cad` is the message, so ECDSA verifies over H(`cad`).
	hashed, err := Hash(a.params.Hash, digest)
	if err != nil {
		return false
	}
	size := a.params.SigSize / 2
	r := big.NewInt(0).SetBytes(sig[:size])
	s := big.NewInt(0).SetBytes(sig[size:])

	// S canonicalization. Only accept low-S.
	if s.Cmp(curveHalfOrders[SigAlg(a.params.Name)]) == 1 {
		return false
	}

	pk, err := ecdsa.ParseUncompressedPublicKey(a.curve, append([]byte{4}, pub...))
	if err != nil {
		return false
	}
	return ecdsa.Verify(pk, hashed, r, s)
}

// newKeyECDSA generates a `prv` and `pub` for a stdlib ECDSA curve.
func newKeyECDSA(alg SEAlg) (prv, pub B64, err error) {
	eck, err := ecdsa.GenerateKey(alg.Curve().EllipticCurve(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	if prv, err = eck.Bytes(); err != nil {
		return nil, nil, err
	}
	pub, err = eck.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		return nil, nil, err
	}
	return prv, pub[1:], nil
}

// calcPubECDSA returns `pub` (X || Y) for the given `prv`, or nil if `prv` is invalid.
func calcPubECDSA(alg SEAlg, prv B64) B64 {
	prk, err := ecdsa.ParseRawPrivateKey(alg.Curve().EllipticCurve(), prv)
	if err != nil {
		return nil
	}
	pub, _ := prk.PublicKey.Bytes() // 0x04 || X || Y
	return pub[1:]
}

// ToPubEcdsa converts a Coz Key to [ecdsa.PublicKey]. It returns nil when the
// key has no standard library curve, such as ES256k, or when `pub` does not
// have the length [SEAlg.PubSize] gives for [Key.Alg].
func (c *Key) ToPubEcdsa() (key *ecdsa.PublicKey) {
	curve := c.Alg.Curve().EllipticCurve()
	if curve == nil || len(c.Pub) != c.Alg.PubSize() {
		return nil
	}
	size := c.Alg.PubSize() / 2
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(c.Pub[:size]),
		Y:     new(big.Int).SetBytes(c.Pub[size:]),
	}
}

// curveOrders contains curve group orders.
var curveOrders = map[SigAlg]*big.Int{
	ES224:  elliptic.P224().Params().N,
	ES256:  elliptic.P256().Params().N,
	ES384:  elliptic.P384().Params().N,
	ES512:  elliptic.P521().Params().N,
	ES256k: secp256k1Order,
}

// curveHalfOrders contains curve group orders halved for ToLowS.  From
// https://github.com/golang/go/issues/54549
var curveHalfOrders = map[SigAlg]*big.Int{
	// Logical right shift divides a number by 2 discretely.
	ES224:  new(big.Int).Rsh(elliptic.P224().Params().N, 1),
	ES256:  new(big.Int).Rsh(elliptic.P256().Params().N, 1),
	ES384:  new(big.Int).Rsh(elliptic.P384().Params().N, 1),
	ES512:  new(big.Int).Rsh(elliptic.P521().Params().N, 1),
	ES256k: new(big.Int).Rsh(secp256k1Order, 1),
}

// IsLowS checks if s is a low-S for ECDSA.  See Coz docs on low-S.
// It errors if c's `alg` is not ECDSA, if c's `alg` has no known curve order,
// or if s is nil, negative, or not less than the curve order.
func IsLowS(c *Key, s *big.Int) (bool, error) {
	half, order, err := curveOrder(c, "IsLowS")
	if err != nil {
		return false, err
	}
	if s == nil || s.Sign() < 0 || s.Cmp(order) >= 0 {
		return false, fmt.Errorf("IsLowS: s must be non-nil, non-negative, and less than the curve order")
	}
	return s.Cmp(half) != 1, nil
}

// curveOrder returns the half order and order of c's ECDSA curve.
func curveOrder(c *Key, fn string) (half, order *big.Int, err error) {
	if c.Alg.Genus() != ECDSA {
		return nil, nil, fmt.Errorf("%s: alg %q is not ECDSA", fn, c.Alg)
	}
	half, ok := curveHalfOrders[c.Alg.SigAlg()]
	order, ok2 := curveOrders[c.Alg.SigAlg()]
	if !ok || !ok2 {
		return nil, nil, fmt.Errorf("%s: alg %q has no known curve order", fn, c.Alg)
	}
	return half, order, nil
}

// ToLowS converts high-S to low-S or if already low-S returns itself.
// It does this by (N - S) where N is the order.  See Coz docs on low-S.
// It errors, leaving s unchanged, if s is zero or otherwise invalid for
// [IsLowS].
func ToLowS(c *Key, s *big.Int) error {
	lowS, err := IsLowS(c, s)
	if err != nil {
		return err
	}
	if s.Sign() == 0 {
		return errors.New("ToLowS: s must not be zero")
	}
	if !lowS {
		s.Sub(curveOrders[c.Alg.SigAlg()], s)
	}
	return nil
}

// ECDSAToLowSSig generates low-S signature from existing ecdsa signatures (high
// or low-S).  This is useful for migrating signatures from non-Coz systems
// that may have high S signatures. It errors if the signature has the wrong
// length or does not verify. See Coz docs on low-S.
//
// On error, ECDSAToLowSSig leaves coz unchanged. If [Coz.Czd] is set, it is
// recomputed for the low-S `sig`.
func ECDSAToLowSSig(c *Key, coz *Coz) (err error) {
	if c.Alg.Genus() != ECDSA {
		return nil
	}
	size := c.Alg.SigAlg().SigSize() / 2
	if len(coz.Sig) != 2*size {
		return fmt.Errorf("ECDSAToLowSSig: incorrect sig length for alg %q; expected %d, given %d", c.Alg, 2*size, len(coz.Sig))
	}
	r := big.NewInt(0).SetBytes(coz.Sig[:size])
	s := big.NewInt(0).SetBytes(coz.Sig[size:])

	// low-S
	err = ToLowS(c, s)
	if err != nil {
		return err
	}
	sig := PadInts(r, s, c.Alg.SigSize())

	// Make sure the possible mutation of the signature is valid before changing
	// coz. The old `czd` covers the old `sig`, so it is not checked.
	check := *coz
	check.Sig = sig
	check.Czd = nil
	valid, err := c.VerifyCoz(&check)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("ECDSAToLowSSig: signature does not verify")
	}
	coz.Sig = sig
	if len(coz.Czd) != 0 {
		cad := coz.Cad
		if len(cad) == 0 {
			b, err := compact(coz.Pay, false)
			if err != nil {
				return err
			}
			if cad, err = Hash(c.Alg.Hash(), b); err != nil {
				return err
			}
		}
		coz.Czd, err = GenCzd(c.Alg.Hash(), cad, sig)
	}
	return err
}
