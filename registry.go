package coz

import (
	"crypto/elliptic"
	"fmt"
	"sync"
)

// AlgImpl implements a signing algorithm. Coz checks prv, pub, and sig lengths
// against Params before calling its methods.
type AlgImpl interface {
	Params() Params
	Generate() (prv, pub B64, err error)
	Pub(prv B64) B64
	Sign(prv, digest B64) (sig B64, err error)
	Verify(pub, digest, sig B64) bool
}

// PubChecker is an optional interface implemented by an [AlgImpl] whose public
// keys require validation beyond length.
type PubChecker interface {
	CheckPub(pub B64) error
}

// pubSigner is an internal optimization for algorithms whose signing can reuse
// an already-computed public key instead of deriving it from prv.
type pubSigner interface {
	signWithPub(prv, pub, digest B64) (B64, error)
}

// algEntry holds a registered signing algorithm and its cached parameters.
type algEntry struct {
	impl   AlgImpl
	params Params
	core   bool
}

var (
	algMu       sync.RWMutex
	algRegistry = make(map[SigAlg]algEntry)
)

// init registers all core signing algorithms in canonical SigAlgs order.
func init() {
	registerCoreAlg(ecdsaAlg{
		params: Params{
			Name: string(ES224), Genus: ECDSA, Family: EC, Hash: SHA224,
			PubSize: 56, PrvSize: 28, SigSize: 56, Curve: P224,
		},
		curve: elliptic.P224(),
	})
	registerCoreAlg(ecdsaAlg{
		params: Params{
			Name: string(ES256), Genus: ECDSA, Family: EC, Hash: SHA256,
			PubSize: 64, PrvSize: 32, SigSize: 64, Curve: P256,
		},
		curve: elliptic.P256(),
	})
	registerCoreAlg(ecdsaAlg{
		params: Params{
			Name: string(ES384), Genus: ECDSA, Family: EC, Hash: SHA384,
			PubSize: 96, PrvSize: 48, SigSize: 96, Curve: P384,
		},
		curve: elliptic.P384(),
	})
	registerCoreAlg(ecdsaAlg{
		params: Params{
			Name: string(ES512), Genus: ECDSA, Family: EC, Hash: SHA512,
			// Curve P-521 uses 521 bits, padded up to 66 bytes per coordinate
			// and per R/S integer (RFC 4754 §7).
			PubSize: 132, PrvSize: 66, SigSize: 132, Curve: P521,
		},
		curve: elliptic.P521(),
	})
	registerCoreAlg(es256kAlg{
		params: Params{
			Name: string(ES256k), Genus: ECDSA, Family: EC, Hash: SHA256,
			PubSize: 64, PrvSize: 32, SigSize: 64, Curve: Secp256k1,
		},
	})
	registerCoreAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32, SigSize: 64, Curve: Curve25519,
		},
	})
	registerCoreAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519ph), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32, SigSize: 64, Curve: Curve25519,
		},
		ph: true,
	})
	registerCoreAlg(ed448Alg{
		params: Params{
			Name: string(Ed448), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
		},
	})
	registerCoreAlg(ed448Alg{
		params: Params{
			Name: string(Ed448ph), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
		},
		ph: true,
	})
	registerCoreAlg(blsAlg{
		params: Params{
			Name: string(BLS12381), Genus: BLS, Family: EC, Hash: SHA256,
			// Compressed G2 pub (96) and compressed G1 sig (48).
			PubSize: 96, PrvSize: 32, SigSize: 48, Curve: CurveBLS12381,
		},
	})
	registerCoreAlg(mldsaAlg{
		params: Params{
			Name: string(MLDSA65Ed25519), Genus: CompositeMLDSA, Family: Composite, Hash: SHA512,
			// ML-DSA-65 || Ed25519: pub 1952+32, prv 32+32, sig 3309+64.
			PubSize: 1984, PrvSize: 64, SigSize: 3373,
		},
	})
}

// RegisterAlg registers an external signing algorithm under name. Call it from
// init, like [crypto.RegisterHash] or [image.RegisterFormat], because it
// mutates the exported [Algs] and [SigAlgs] globals.
//
// RegisterAlg panics if impl is nil, if name is empty, reserved, or already
// registered, or if Params has a mismatched Name, an unknown Hash, a
// non-positive key or signature size, or an empty or unknown Genus or Family.
func RegisterAlg(name string, impl AlgImpl) {
	registerAlg(name, impl, false)
}

// registerCoreAlg registers a core signing algorithm during package init.
func registerCoreAlg(impl AlgImpl) {
	registerAlg(impl.Params().Name, impl, true)
}

// registerAlg validates and stores impl under name in algRegistry, Algs, and
// SigAlgs. Core algorithms cannot be overwritten.
func registerAlg(name string, impl AlgImpl, core bool) {
	if impl == nil {
		panic("RegisterAlg: impl must not be nil")
	}
	if name == "" {
		panic("RegisterAlg: name must not be empty")
	}
	if name == string(SEAlgUnknown) {
		panic(fmt.Sprintf("RegisterAlg: reserved alg name %q", name))
	}

	p := impl.Params()
	if p.Name != name {
		panic(fmt.Sprintf("RegisterAlg: Params.Name %q does not match %q", p.Name, name))
	}
	if p.Hash.Size() == 0 {
		panic(fmt.Sprintf("RegisterAlg: %q has unknown hash %q", name, p.Hash))
	}
	if p.PubSize <= 0 || p.PrvSize <= 0 || p.SigSize <= 0 {
		panic(fmt.Sprintf("RegisterAlg: %q must have positive PubSize, PrvSize, and SigSize", name))
	}
	if p.Genus == "" || p.Genus == UnknownGenAlg {
		panic(fmt.Sprintf("RegisterAlg: %q must have a valid Genus", name))
	}
	if p.Family == "" || p.Family == UnknownFamAlg || p.Family == SHA {
		panic(fmt.Sprintf("RegisterAlg: %q must have a valid Family", name))
	}

	algMu.Lock()
	defer algMu.Unlock()

	if _, exists := algRegistry[SigAlg(name)]; exists {
		panic(fmt.Sprintf("RegisterAlg: alg %q is already registered", name))
	}
	if _, exists := Algs[name]; exists {
		panic(fmt.Sprintf("RegisterAlg: alg %q is already registered or reserved", name))
	}

	algRegistry[SigAlg(name)] = algEntry{
		impl:   impl,
		params: p,
		core:   core,
	}
	Algs[name] = Alg(name)
	SigAlgs = append(SigAlgs, SigAlg(name))
}

// lookupAlgEntry returns the registered entry for s, if any.
func lookupAlgEntry(s SigAlg) (algEntry, bool) {
	algMu.RLock()
	e, ok := algRegistry[s]
	algMu.RUnlock()
	return e, ok
}
