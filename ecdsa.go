package coz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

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

// signECDSA signs the digest with a stdlib ECDSA curve and returns a low-S
// R || S. The digest is already hashed.
func (c *Key) signECDSA(digest B64) (sig B64, err error) {
	// Performance: reuse the stored pub, since ecdsa.ParseRawPrivateKey
	// recomputes it. See https://github.com/Cyphrme/Coz/pull/128
	curve := c.Alg.Curve().EllipticCurve()
	var prk *ecdsa.PrivateKey
	if len(c.Pub) == c.Alg.PubSize() {
		// Go 1.24+ requires PublicKey.X and PublicKey.Y to be populated.
		// Extract X and Y from existing c.Pub (stored as X||Y concatenation).
		half := c.Alg.PubSize() / 2
		prk = &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				Curve: curve,
				X:     new(big.Int).SetBytes(c.Pub[:half]),
				Y:     new(big.Int).SetBytes(c.Pub[half:]),
			},
			D: new(big.Int).SetBytes(c.Prv),
		}
	} else {
		// No pub, so ParseRawPrivateKey computes it from prv.
		if prk, err = ecdsa.ParseRawPrivateKey(curve, c.Prv); err != nil {
			return nil, withCode(ErrKey, err)
		}
	}
	r, s, err := ecdsa.Sign(rand.Reader, prk, digest)
	if err != nil {
		return nil, withCode(ErrKey, err) // e.g. a zero or out-of-range prv.
	}

	// S canonicalization generates signature with low-S.
	err = ToLowS(c, s)
	if err != nil {
		return nil, err
	}

	// ECDSA Sig is R || S rounded up to byte left padded.
	return PadInts(r, s, c.Alg.SigAlg().SigSize()), nil
}

// verifyECDSA verifies the ECDSA `sig` (R || S) over the hashed digest.
// Verify requires low-S and a valid on-curve `pub`.
func (c *Key) verifyECDSA(digest, sig B64) bool {
	size := c.Alg.SigAlg().SigSize() / 2
	r := big.NewInt(0).SetBytes(sig[:size])
	s := big.NewInt(0).SetBytes(sig[size:])

	// S canonicalization. Only accept low-S.
	lowS, err := IsLowS(c, s)
	if !lowS || err != nil {
		return false
	}

	pub, err := c.parsePubEcdsa()
	if err != nil {
		return false
	}
	return ecdsa.Verify(pub, digest, r, s)
}

// calcPubECDSA returns `pub` (X || Y) for `prv`, or nil if `prv` is invalid.
func calcPubECDSA(alg SEAlg, prv B64) B64 {
	prk, err := ecdsa.ParseRawPrivateKey(alg.Curve().EllipticCurve(), prv)
	if err != nil {
		return nil
	}
	pub, _ := prk.PublicKey.Bytes() // 0x04 || X || Y
	return pub[1:]
}

// parsePubEcdsa parses `pub` (X || Y) with the standard library, which errors
// if the point is not on the curve.
func (c *Key) parsePubEcdsa() (*ecdsa.PublicKey, error) {
	return ecdsa.ParseUncompressedPublicKey(c.Alg.Curve().EllipticCurve(), append([]byte{4}, c.Pub...))
}

// checkPubEcdsa errors if alg is ECDSA and `pub` is not on the curve.
func (c *Key) checkPubEcdsa() error {
	if c.Alg.SigAlg().Genus() != ECDSA {
		return nil
	}
	if c.Alg.SigAlg() == ES256k {
		_, err := parsePubES256k(c.Pub)
		return err
	}
	_, err := c.parsePubEcdsa()
	return err
}

// ToPubEcdsa converts a Coz Key to [ecdsa.PublicKey]. Returns nil for ES256k,
// which has no standard library curve.
func (c *Key) ToPubEcdsa() (key *ecdsa.PublicKey) {
	if c.Alg.SigAlg() == ES256k {
		return nil
	}
	size := c.Alg.PubSize() / 2
	return &ecdsa.PublicKey{
		Curve: c.Alg.Curve().EllipticCurve(),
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
	// Logical right shift divides a number by 2 discreetly.
	ES224:  new(big.Int).Rsh(elliptic.P224().Params().N, 1),
	ES256:  new(big.Int).Rsh(elliptic.P256().Params().N, 1),
	ES384:  new(big.Int).Rsh(elliptic.P384().Params().N, 1),
	ES512:  new(big.Int).Rsh(elliptic.P521().Params().N, 1),
	ES256k: new(big.Int).Rsh(secp256k1Order, 1),
}

// IsLowS checks if S is a low-S for ECDSA.  See Coz docs on low-S.
func IsLowS(c *Key, s *big.Int) (bool, error) {
	if c.Alg.Genus() != ECDSA {
		return false, fmt.Errorf("IsLowS: alg %q is not ECDSA", c.Alg)
	}
	return s.Cmp(curveHalfOrders[c.Alg.SigAlg()]) != 1, nil
}

// ToLowS converts high-S to low-S or if already low-S returns itself.
// It does this by (N - S) where N is the order.  See Coz docs on low-S.
func ToLowS(c *Key, s *big.Int) error {
	lowS, err := IsLowS(c, s)
	if err != nil {
		return err
	}
	if !lowS {
		s.Sub(curveOrders[c.Alg.SigAlg()], s)
		return nil
	}
	return nil
}

// ECDSAToLowSSig generates low-S signature from existing ecdsa signatures (high
// or low-S).  This is useful for migrating signatures from non-Coz systems
// that may have high S signatures. It errors if the signature has the wrong
// length or does not verify. See Coz docs on low-S.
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
	coz.Sig = PadInts(r, s, c.Alg.SigSize())

	// Make sure the possible mutation of the signature is valid.
	valid, err := c.VerifyCoz(coz)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("ECDSAToLowSSig: signature does not verify")
	}
	return nil
}
