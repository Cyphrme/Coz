package coz

import (
	"crypto/elliptic"
	"fmt"
	"hash"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
)

// SigAlgImpl implements a signing algorithm. Coz checks `prv`, `pub`, and `sig` lengths
// against Params before calling its methods.
type SigAlgImpl interface {
	Params() Params
	Generate() (prv, pub B64, err error)
	Pub(prv B64) B64
	Sign(prv, digest B64) (sig B64, err error)
	Verify(pub, digest, sig B64) bool
}

// PubChecker is an optional interface implemented by a [SigAlgImpl] whose public
// keys require validation beyond length.
type PubChecker interface {
	CheckPub(pub B64) error
}

// pubSigner is an internal optimization for algorithms whose signing can reuse
// an already-computed public key instead of deriving it from `prv`.
type pubSigner interface {
	signWithPub(prv, pub, digest B64) (B64, error)
}

// algEntry holds a registered signing algorithm and its cached parameters.
type algEntry struct {
	impl   SigAlgImpl
	params Params
}

// algMu serializes registry writes. Reads never take it; see algSnapshot.
var algMu sync.Mutex

// Performance: readers load an immutable snapshot with a single atomic load
// instead of taking an RWMutex, which is slower and contends across cores.
// Writers copy the map, update the copy, and publish it under algMu, so a
// published map is never mutated.
var (
	algSnapshot atomic.Pointer[map[SigAlg]algEntry]
	hshSnapshot atomic.Pointer[map[HshAlg]hshAlgEntry]
)

// hshAlgEntry holds a registered hash algorithm and its cached parameters.
type hshAlgEntry struct {
	impl   HshAlgImpl
	params Params
}

// init registers all core hash algorithms in canonical HshAlgs order, then all
// core signing algorithms in canonical SigAlgs order. Hash algs must be
// registered first because RegisterSigAlg checks that Params.Hash is known.
func init() {
	RegisterHshAlg(sha224)
	RegisterHshAlg(sha256Alg)
	RegisterHshAlg(sha384)
	RegisterHshAlg(sha512Alg)
	RegisterHshAlg(sha3224)
	RegisterHshAlg(sha3256)
	RegisterHshAlg(sha3384)
	RegisterHshAlg(sha3512)
	RegisterHshAlg(shake128)
	RegisterHshAlg(shake256)
	RegisterHshAlg(blake3Alg{})

	RegisterSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES224), Genus: ECDSA, Family: EC, Hash: SHA224,
			PubSize: 56, PrvSize: 28, SigSize: 56, Curve: P224,
		},
		curve: elliptic.P224(),
	})
	RegisterSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES256), Genus: ECDSA, Family: EC, Hash: SHA256,
			PubSize: 64, PrvSize: 32, SigSize: 64, Curve: P256,
		},
		curve: elliptic.P256(),
	})
	RegisterSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES384), Genus: ECDSA, Family: EC, Hash: SHA384,
			PubSize: 96, PrvSize: 48, SigSize: 96, Curve: P384,
		},
		curve: elliptic.P384(),
	})
	RegisterSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES512), Genus: ECDSA, Family: EC, Hash: SHA512,
			PubSize: 132, // X and Y are 66 bytes (Rounded up for P521)
			PrvSize: 66,  // Rounded up for P521
			// Curve P-521 uses 521 bits. This is then padded up to the nearest
			// byte (528) for R and S. 132 = (528*2)/8, not 128, 131, or 130.25.
			// See https://datatracker.ietf.org/doc/html/rfc4754#section-7
			SigSize: 132,
			Curve:   P521, // The curve != the alg
		},
		curve: elliptic.P521(),
	})
	RegisterSigAlg(es256kAlg{
		params: Params{
			Name: string(ES256k), Genus: ECDSA, Family: EC, Hash: SHA256,
			PubSize: 64, PrvSize: 32, SigSize: 64, Curve: Secp256k1,
		},
	})
	RegisterSigAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32,
			SigSize:       64, // RFC8032_5.1.6.6
			Curve:         Curve25519,
			Deterministic: true,
		},
	})
	RegisterSigAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519ph), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32,
			SigSize:       64, // RFC8032_5.1.6.6
			Curve:         Curve25519,
			Deterministic: true,
		},
		ph: true,
	})
	RegisterSigAlg(ed448Alg{
		params: Params{
			Name: string(Ed448), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
			Deterministic: true,
		},
	})
	RegisterSigAlg(ed448Alg{
		params: Params{
			Name: string(Ed448ph), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
			Deterministic: true,
		},
		ph: true,
	})
	RegisterSigAlg(blsAlg{
		params: Params{
			Name: string(BLS12381), Genus: BLS, Family: EC, Hash: SHA256,
			PubSize:       96, // Compressed G2 point.
			PrvSize:       32,
			SigSize:       48, // Compressed G1 point.
			Curve:         CurveBLS12381,
			Deterministic: true,
		},
	})
	RegisterSigAlg(mldsaAlg{
		params: Params{
			Name: string(MLDSA65Ed25519), Genus: CompositeMLDSA, Family: Composite, Hash: SHA512,
			PubSize: 1984, // ML-DSA-65 `pub` (1952) || Ed25519 `pub` (32).
			PrvSize: 64,   // ML-DSA-65 seed (32) || Ed25519 seed (32).
			SigSize: 3373, // ML-DSA-65 `sig` (3309) || Ed25519 `sig` (64).
		},
	})
}

// checkAlgName panics if name is reserved. The spec forbids ":" in `alg` labels
// because ":" delimits the `<alg>:<b64ut>` serialization, and "coz" collides
// with [ParseDigest]'s optional `coz:` prefix.
func checkAlgName(fn, name string) {
	if strings.Contains(name, ":") || name == "coz" {
		panic(fmt.Sprintf("%s: reserved alg name %q", fn, name))
	}
}

// RegisterSigAlg registers the signing algorithm impl under impl.Params().Name.
// Call it from init, like [crypto.RegisterHash] or [image.RegisterFormat],
// because it mutates the exported [Algs] and [SigAlgs] globals.
//
// RegisterSigAlg panics if impl is nil, if Params.Name is empty, reserved,
// contains ":", or is already registered, or if Params has an unknown Hash, a
// non-positive key or signature size, or an empty or unknown Genus or Family.
func RegisterSigAlg(impl SigAlgImpl) {
	if impl == nil {
		panic("RegisterSigAlg: impl must not be nil")
	}
	p := impl.Params()
	name := p.Name
	if name == "" {
		panic("RegisterSigAlg: name must not be empty")
	}
	if name == string(UnknownSEAlg) {
		panic(fmt.Sprintf("RegisterSigAlg: reserved alg name %q", name))
	}
	checkAlgName("RegisterSigAlg", name)
	if p.Hash.Size() == 0 {
		panic(fmt.Sprintf("RegisterSigAlg: %q has unknown hash %q", name, p.Hash))
	}
	if p.PubSize <= 0 || p.PrvSize <= 0 || p.SigSize <= 0 {
		panic(fmt.Sprintf("RegisterSigAlg: %q must have positive PubSize, PrvSize, and SigSize", name))
	}
	if p.Genus == "" || p.Genus == UnknownGenAlg {
		panic(fmt.Sprintf("RegisterSigAlg: %q must have a valid Genus", name))
	}
	if p.Family == "" || p.Family == UnknownFamAlg || p.Family == SHA {
		panic(fmt.Sprintf("RegisterSigAlg: %q must have a valid Family", name))
	}

	algMu.Lock()
	defer algMu.Unlock()

	if _, exists := lookupAlgEntry(SigAlg(name)); exists {
		panic(fmt.Sprintf("RegisterSigAlg: alg %q is already registered", name))
	}
	if _, exists := Algs[name]; exists {
		panic(fmt.Sprintf("RegisterSigAlg: alg %q is already registered or reserved", name))
	}

	// Performance: cache the full Params so Alg.Params returns it directly
	// instead of rebuilding it with about ten registry lookups.
	p.Use = SigUse
	p.HashSize = p.Hash.Size()
	fillB64Sizes(&p)

	next := cloneRegistry(algSnapshot.Load())
	next[SigAlg(name)] = algEntry{impl: impl, params: p}
	algSnapshot.Store(&next)
	Algs[name] = Alg(name)
	SigAlgs = append(SigAlgs, SigAlg(name))
}

// lookupAlgEntry returns the registered entry for s, if any.
func lookupAlgEntry(s SigAlg) (algEntry, bool) {
	m := algSnapshot.Load()
	if m == nil {
		return algEntry{}, false
	}
	e, ok := (*m)[s]
	return e, ok
}

// cloneRegistry returns a copy of the snapshot m, or an empty map if m is nil,
// so a writer can update the copy before publishing it.
func cloneRegistry[K comparable, V any](m *map[K]V) map[K]V {
	if m == nil {
		return make(map[K]V)
	}
	return maps.Clone(*m)
}

// fillB64Sizes sets the base64 size of each byte size in p.
func fillB64Sizes(p *Params) {
	p.HashSizeB64 = b64Size(p.HashSize)
	p.PubSizeB64 = b64Size(p.PubSize)
	p.PrvSizeB64 = b64Size(p.PrvSize)
	p.SigSizeB64 = b64Size(p.SigSize)
}

// b64Size returns the length of the unpadded base64 encoding of sizeInBytes
// bytes.
func b64Size(sizeInBytes int) int {
	return b64ut.EncodedLen(sizeInBytes)
}

// HshAlgImpl implements a hash algorithm.
type HshAlgImpl interface {
	Params() Params
	Hash(msg []byte) (digest B64, err error)
}

// StreamHasher is an optional interface implemented by a [HshAlgImpl] that
// supports streaming hashing, letting [HshAlg.NewStreamHash] return a
// streaming [hash.Hash].
type StreamHasher interface {
	NewStreamHash() hash.Hash
}

// RegisterHshAlg registers the hash algorithm impl under impl.Params().Name.
// Call it from init, like [crypto.RegisterHash] or [image.RegisterFormat],
// because it mutates the exported [Algs] and [HshAlgs] globals.
//
// RegisterHshAlg panics if impl is nil, if Params.Name is empty, reserved,
// contains ":", or is already registered, or if Params has a Hash other than
// its Name, a non-positive HashSize, an empty or unknown Genus, or an empty or
// unknown Family.
func RegisterHshAlg(impl HshAlgImpl) {
	if impl == nil {
		panic("RegisterHshAlg: impl must not be nil")
	}
	p := impl.Params()
	name := p.Name
	if name == "" {
		panic("RegisterHshAlg: name must not be empty")
	}
	if name == string(UnknownSEAlg) {
		panic(fmt.Sprintf("RegisterHshAlg: reserved alg name %q", name))
	}
	checkAlgName("RegisterHshAlg", name)
	if p.Hash != "" && p.Hash != HshAlg(name) {
		panic(fmt.Sprintf("RegisterHshAlg: %q has Hash %q, want itself", name, p.Hash))
	}
	if p.HashSize <= 0 {
		panic(fmt.Sprintf("RegisterHshAlg: %q must have positive HashSize", name))
	}
	if p.Genus == "" || p.Genus == UnknownGenAlg {
		panic(fmt.Sprintf("RegisterHshAlg: %q must have a valid Genus", name))
	}
	if p.Family == "" || p.Family == UnknownFamAlg {
		panic(fmt.Sprintf("RegisterHshAlg: %q must have a valid Family", name))
	}

	algMu.Lock()
	defer algMu.Unlock()

	if _, exists := lookupHshAlgEntry(HshAlg(name)); exists {
		panic(fmt.Sprintf("RegisterHshAlg: alg %q is already registered", name))
	}
	if _, exists := Algs[name]; exists {
		panic(fmt.Sprintf("RegisterHshAlg: alg %q is already registered or reserved", name))
	}

	// Performance: cache the full Params so Alg.Params returns it directly
	// instead of rebuilding it with several registry lookups.
	p = Params{
		Name:          name,
		Genus:         p.Genus,
		Family:        p.Family,
		Use:           HshUse,
		Hash:          HshAlg(name),
		HashSize:      p.HashSize,
		Deterministic: true, // Every hash is deterministic.
	}
	fillB64Sizes(&p)

	next := cloneRegistry(hshSnapshot.Load())
	next[HshAlg(name)] = hshAlgEntry{impl: impl, params: p}
	hshSnapshot.Store(&next)
	Algs[name] = Alg(name)
	HshAlgs = append(HshAlgs, HshAlg(name))
}

// lookupHshAlgEntry returns the registered hash entry for h, if any.
func lookupHshAlgEntry(h HshAlg) (hshAlgEntry, bool) {
	m := hshSnapshot.Load()
	if m == nil {
		return hshAlgEntry{}, false
	}
	e, ok := (*m)[h]
	return e, ok
}
