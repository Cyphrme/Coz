package coz

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
)

// coreHshAlg implements [HshAlgImpl] for a core hash alg that returns a Go
// [hash.Hash].
type coreHshAlg struct {
	params  Params
	newHash func() hash.Hash
}

// Params implements [HshAlgImpl].
func (h coreHshAlg) Params() Params { return h.params }

// NewStreamHash implements [StreamHasher].
func (h coreHshAlg) NewStreamHash() hash.Hash { return h.newHash() }

// Hash implements [HshAlgImpl].
func (h coreHshAlg) Hash(msg []byte) (B64, error) {
	d := h.newHash()
	d.Write(msg)
	return d.Sum(nil), nil
}

// shakeHshAlg implements [HshAlgImpl] for SHAKE, producing HashSize bytes.
type shakeHshAlg struct {
	params Params
	shake  func(out, msg []byte)
	newXOF func() *sha3.SHAKE
}

// Params implements [HshAlgImpl].
func (h shakeHshAlg) Params() Params { return h.params }

// NewStreamHash implements [StreamHasher], returning a [shakeHash] that
// produces HashSize bytes.
func (h shakeHshAlg) NewStreamHash() hash.Hash {
	return &shakeHash{xof: h.newXOF(), size: h.params.HashSize}
}

// Hash implements [HshAlgImpl]. SHAKE permits any output size; Hash returns
// the static size HashSize.
func (h shakeHshAlg) Hash(msg []byte) (B64, error) {
	digest := make([]byte, h.params.HashSize)
	h.shake(digest, msg)
	return digest, nil
}

// shakeHash adapts a SHAKE XOF to [hash.Hash] with a fixed output size.
type shakeHash struct {
	xof  *sha3.SHAKE
	size int
}

// Write implements [hash.Hash].
func (s *shakeHash) Write(p []byte) (int, error) { return s.xof.Write(p) }

// Sum implements [hash.Hash]. Sum clones the XOF state with
// [*sha3.SHAKE.AppendBinary] and [*sha3.SHAKE.UnmarshalBinary] before reading
// size bytes, so Sum does not change the state, matching the [hash.Hash]
// contract. Stdlib [*sha3.SHAKE] has no public Clone, and marshaling is the
// contract-guaranteed way to copy its state.
func (s *shakeHash) Sum(b []byte) []byte {
	out := make([]byte, s.size)
	// Performance: a marshaled SHAKE state is 207 bytes, so a 256-byte stack
	// buffer avoids a heap allocation.
	var state [256]byte
	enc, _ := s.xof.AppendBinary(state[:0])

	// UnmarshalBinary checks the destination's rate instead of restoring it,
	// and the zero [sha3.SHAKE] is SHAKE256, so SHAKE128 starts from a fresh
	// SHAKE128.
	var xof sha3.SHAKE
	if s.xof.BlockSize() != xof.BlockSize() {
		xof = *sha3.NewSHAKE128()
	}
	if err := xof.UnmarshalBinary(enc); err != nil {
		panic(err) // Unreachable for a state marshaled by the same variant.
	}
	xof.Read(out)
	return append(b, out...)
}

// Reset implements [hash.Hash].
func (s *shakeHash) Reset() { s.xof.Reset() }

// Size implements [hash.Hash].
func (s *shakeHash) Size() int { return s.size }

// BlockSize implements [hash.Hash].
func (s *shakeHash) BlockSize() int { return s.xof.BlockSize() }

// sha224 is the SHA-224 implementation.
var sha224 = coreHshAlg{
	params: Params{
		Name: string(SHA224), Genus: SHA2, Family: SHA, Hash: SHA224,
		HashSize: 28,
	},
	newHash: sha256.New224, // There is no 224 package. 224 is in the 256 package.
}

// sha256Alg is the SHA-256 implementation.
var sha256Alg = coreHshAlg{
	params: Params{
		Name: string(SHA256), Genus: SHA2, Family: SHA, Hash: SHA256,
		HashSize: 32,
	},
	newHash: sha256.New,
}

// sha384 is the SHA-384 implementation.
var sha384 = coreHshAlg{
	params: Params{
		Name: string(SHA384), Genus: SHA2, Family: SHA, Hash: SHA384,
		HashSize: 48,
	},
	newHash: sha512.New384, // There is no 384 package. 384 is in the 512 package.
}

// sha512Alg is the SHA-512 implementation.
var sha512Alg = coreHshAlg{
	params: Params{
		Name: string(SHA512), Genus: SHA2, Family: SHA, Hash: SHA512,
		HashSize: 64,
	},
	newHash: sha512.New,
}

// sha3224 is the SHA3-224 implementation.
var sha3224 = coreHshAlg{
	params: Params{
		Name: string(SHA3224), Genus: SHA3, Family: SHA, Hash: SHA3224,
		HashSize: 28,
	},
	newHash: func() hash.Hash { return sha3.New224() },
}

// sha3256 is the SHA3-256 implementation.
var sha3256 = coreHshAlg{
	params: Params{
		Name: string(SHA3256), Genus: SHA3, Family: SHA, Hash: SHA3256,
		HashSize: 32,
	},
	newHash: func() hash.Hash { return sha3.New256() },
}

// sha3384 is the SHA3-384 implementation.
var sha3384 = coreHshAlg{
	params: Params{
		Name: string(SHA3384), Genus: SHA3, Family: SHA, Hash: SHA3384,
		HashSize: 48,
	},
	newHash: func() hash.Hash { return sha3.New384() },
}

// sha3512 is the SHA3-512 implementation.
var sha3512 = coreHshAlg{
	params: Params{
		Name: string(SHA3512), Genus: SHA3, Family: SHA, Hash: SHA3512,
		HashSize: 64,
	},
	newHash: func() hash.Hash { return sha3.New512() },
}

// shake128 is the SHAKE128 implementation. SHAKE does not satisfy Go's
// [hash.Hash] and uses [*sha3.SHAKE]. Although SHAKE permits arbitrary
// output sizes, Coz fixes SHAKE128 at 32 bytes (128 bits of pre-collision
// resistance, capacity 256).
var shake128 = shakeHshAlg{
	params: Params{
		Name: string(SHAKE128), Genus: SHA3, Family: SHA, Hash: SHAKE128,
		HashSize: 32,
	},
	shake:  shakeSum128,
	newXOF: sha3.NewSHAKE128,
}

// shake256 is the SHAKE256 implementation. Coz fixes SHAKE256 at 64 bytes (256
// bits of pre-collision resistance, capacity 512).
var shake256 = shakeHshAlg{
	params: Params{
		Name: string(SHAKE256), Genus: SHA3, Family: SHA, Hash: SHAKE256,
		HashSize: 64,
	},
	shake:  shakeSum256,
	newXOF: sha3.NewSHAKE256,
}

// shakeSum128 writes SHAKE128(msg) of len(out) bytes to out, matching the
// (out, msg) argument order of [shakeHshAlg.shake].
func shakeSum128(out, msg []byte) { copy(out, sha3.SumSHAKE128(msg, len(out))) }

// shakeSum256 writes SHAKE256(msg) of len(out) bytes to out, matching the
// (out, msg) argument order of [shakeHshAlg.shake].
func shakeSum256(out, msg []byte) { copy(out, sha3.SumSHAKE256(msg, len(out))) }
