package coz

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// ES256k is ECDSA over secp256k1 with SHA-256. Go's standard library has no
// secp256k1, so this file implements ES256k with dcrd's secp256k1 package.
//
// Coz's encodings are the same as the other ECDSA algs: `pub` is X || Y, `prv`
// is the scalar d, and `sig` is R || S, each left padded to 32 bytes. Like all
// Coz ECDSA, only low-S signatures are valid.
//
// Signing is deterministic (RFC 6979) and always yields a low-S signature.

// secp256k1Order is the order N of secp256k1.
var secp256k1Order = new(big.Int).Set(secp256k1.S256().Params().N)

// parsePrvES256k parses `prv` as a scalar d, which must be in [1, N-1].
func parsePrvES256k(prv []byte) (*secp256k1.PrivateKey, error) {
	if len(prv) != SEAlg(ES256k).PrvSize() {
		return nil, fmt.Errorf("incorrect prv length for alg %q; expected %d, given %d", ES256k, SEAlg(ES256k).PrvSize(), len(prv))
	}
	var d secp256k1.ModNScalar
	if overflow := d.SetByteSlice(prv); overflow || d.IsZero() {
		return nil, errors.New("prv is not in [1, N-1]")
	}
	return secp256k1.NewPrivateKey(&d), nil
}

// parsePubES256k parses `pub` (X || Y). It errors if the point is not on the
// curve or a coordinate is >= the field prime.
func parsePubES256k(pub []byte) (*secp256k1.PublicKey, error) {
	if len(pub) != SEAlg(ES256k).PubSize() {
		return nil, fmt.Errorf("incorrect pub length for alg %q; expected %d, given %d", ES256k, SEAlg(ES256k).PubSize(), len(pub))
	}
	return secp256k1.ParsePubKey(append([]byte{4}, pub...))
}

// signES256k signs the digest with `prv`. The digest should be SHA-256.
func (c *Key) signES256k(digest []byte) (B64, error) {
	if len(digest) == 0 {
		return nil, errors.New("ecdsa: hash cannot be empty") // Same as crypto/ecdsa.
	}
	prv, err := parsePrvES256k(c.Prv)
	if err != nil {
		return nil, err
	}
	sig := ecdsa.Sign(prv, digest)
	r, s := sig.R(), sig.S()
	var out [64]byte
	r.PutBytesUnchecked(out[:32])
	s.PutBytesUnchecked(out[32:])
	return out[:], nil
}

// verifyES256k verifies `sig` (R || S) over digest. Verify requires: exact
// length, R and S in [1, N-1], low-S (S <= N/2), and a valid on-curve `pub`.
func (c *Key) verifyES256k(digest []byte, sig []byte) bool {
	if len(digest) == 0 {
		return false // crypto/ecdsa rejects an empty digest.
	}
	if len(sig) != ES256k.SigSize() {
		return false
	}
	pub, err := parsePubES256k(c.Pub)
	if err != nil {
		return false
	}
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:]) {
		return false // R or S >= N
	}
	if r.IsZero() || s.IsZero() || s.IsOverHalfOrder() {
		return false
	}
	return ecdsa.NewSignature(&r, &s).Verify(digest, pub)
}

// calcPubES256k returns `pub` (X || Y) for `prv`, or nil if `prv` is invalid.
func calcPubES256k(prv []byte) B64 {
	k, err := parsePrvES256k(prv)
	if err != nil {
		return nil
	}
	return k.PubKey().SerializeUncompressed()[1:]
}

// newKeyES256k generates a secp256k1 `prv` and `pub`.
func newKeyES256k() (prv, pub B64, err error) {
	k, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, nil, err
	}
	prvArr := k.Key.Bytes() // Fixed 32 byte, left padded.
	return prvArr[:], k.PubKey().SerializeUncompressed()[1:], nil
}
