package coz

import (
	"errors"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// es256kAlg implements [SigAlgImpl] and [PubChecker] for ES256k.
type es256kAlg struct {
	params Params
}

// Params implements [SigAlgImpl].
func (a es256kAlg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a es256kAlg) Generate() (prv, pub B64, err error) { return newKeyES256k() }

// Pub implements [SigAlgImpl], returning `pub` (X || Y) for `prv`, or nil if `prv`
// is invalid.
func (a es256kAlg) Pub(prv B64) B64 { return calcPubES256k(prv) }

// CheckPub implements [PubChecker], erroring if `pub` is not a valid point on
// secp256k1.
func (a es256kAlg) CheckPub(pub B64) error {
	_, err := parsePubES256k(pub)
	return err
}

// Sign implements [SigAlgImpl]. It hashes digest with SHA-256 and signs it
// with `prv`.
func (a es256kAlg) Sign(prv, digest B64) (B64, error) {
	// `cad` is the message, so ECDSA signs H(`cad`), as standard ECDSA APIs do.
	hashed, err := Hash(a.params.Hash, digest)
	if err != nil {
		return nil, err
	}
	return signES256k(prv, hashed)
}

// Verify implements [SigAlgImpl]. It hashes digest with SHA-256 and verifies
// `sig` under `pub`.
func (a es256kAlg) Verify(pub, digest, sig B64) bool {
	// `cad` is the message, so ECDSA verifies over H(`cad`).
	hashed, err := Hash(a.params.Hash, digest)
	if err != nil {
		return false
	}
	return verifyES256k(pub, hashed, sig)
}

// secp256k1Order is the order N of secp256k1. Go's standard library has no
// secp256k1, so ES256k (ECDSA over secp256k1 with SHA-256) uses dcrd's package.
var secp256k1Order = new(big.Int).Set(secp256k1.S256().Params().N)

// parsePrvES256k parses `prv` as a scalar d, which must be in [1, N-1].
func parsePrvES256k(prv []byte) (*secp256k1.PrivateKey, error) {
	if len(prv) != SEAlg(ES256k).PrvSize() {
		return nil, errorf(ErrKey, "incorrect prv length for alg %q; expected %d, given %d", ES256k, SEAlg(ES256k).PrvSize(), len(prv))
	}
	var d secp256k1.ModNScalar
	if overflow := d.SetByteSlice(prv); overflow || d.IsZero() {
		return nil, errorf(ErrKey, "prv is not in [1, N-1]")
	}
	return secp256k1.NewPrivateKey(&d), nil
}

// parsePubES256k parses `pub` (X || Y). It errors if the point is not on the
// curve or a coordinate is >= the field prime.
func parsePubES256k(pub []byte) (*secp256k1.PublicKey, error) {
	if len(pub) != SEAlg(ES256k).PubSize() {
		return nil, errorf(ErrKey, "incorrect pub length for alg %q; expected %d, given %d", ES256k, SEAlg(ES256k).PubSize(), len(pub))
	}
	return secp256k1.ParsePubKey(append([]byte{4}, pub...))
}

// signES256k signs the digest with `prv` and returns R || S, each 32 bytes. The
// digest should be SHA-256. Signing is deterministic (RFC 6979) and always
// yields a low-S signature.
func signES256k(prv, digest []byte) (B64, error) {
	if len(digest) == 0 {
		return nil, errors.New("ecdsa: hash cannot be empty") // Same as crypto/ecdsa.
	}
	k, err := parsePrvES256k(prv)
	if err != nil {
		return nil, err
	}
	sig := ecdsa.Sign(k, digest)
	r, s := sig.R(), sig.S()
	var out [64]byte
	r.PutBytesUnchecked(out[:32])
	s.PutBytesUnchecked(out[32:])
	return out[:], nil
}

// verifyES256k verifies `sig` (R || S) over digest. Verify requires: exact
// length, R and S in [1, N-1], low-S (S <= N/2), and a valid on-curve `pub`.
func verifyES256k(pub, digest, sig []byte) bool {
	if len(digest) == 0 {
		return false // crypto/ecdsa rejects an empty digest.
	}
	if len(sig) != ES256k.SigSize() {
		return false
	}
	pk, err := parsePubES256k(pub)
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
	return ecdsa.NewSignature(&r, &s).Verify(digest, pk)
}

// calcPubES256k returns `pub` (X || Y) for the given `prv`, or nil if `prv` is invalid.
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
