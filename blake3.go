package coz

import (
	"hash"

	"github.com/zeebo/blake3"
)

// blake3Alg implements [HshAlgImpl] for BLAKE3.
type blake3Alg struct{}

// Params implements [HshAlgImpl].
func (blake3Alg) Params() Params {
	return Params{
		Name: string(BLAKE3), Genus: BLAKE3Gen, Family: BLAKE, Hash: BLAKE3,
		HashSize: 32,
	}
}

// Hash implements [HshAlgImpl]. BLAKE3 permits any output size; Hash returns
// the default size HashSize.
func (blake3Alg) Hash(msg []byte) (B64, error) {
	sum := blake3.Sum256(msg)
	return sum[:], nil
}

// NewStreamHash implements [StreamHasher].
func (blake3Alg) NewStreamHash() hash.Hash { return blake3.New() }
