package coz

import (
	"crypto/elliptic"
	"fmt"
	"sync"
)

// SigAlgImpl implements a signing algorithm. Coz checks prv, pub, and sig lengths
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
// an already-computed public key instead of deriving it from prv.
type pubSigner interface {
	signWithPub(prv, pub, digest B64) (B64, error)
}

// algEntry holds a registered signing algorithm and its cached parameters.
type algEntry struct {
	impl   SigAlgImpl
	params Params
	core   bool
}

var (
	algMu       sync.RWMutex
	algRegistry = make(map[SigAlg]algEntry)
)

// init registers all core signing algorithms in canonical SigAlgs order.
func init() {
	registerCoreSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES224), Genus: ECDSA, Family: EC, Hash: SHA224,
			PubSize: 56, PrvSize: 28, SigSize: 56, Curve: P224,
		},
		curve: elliptic.P224(),
	})
	registerCoreSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES256), Genus: ECDSA, Family: EC, Hash: SHA256,
			PubSize: 64, PrvSize: 32, SigSize: 64, Curve: P256,
		},
		curve: elliptic.P256(),
	})
	registerCoreSigAlg(ecdsaAlg{
		params: Params{
			Name: string(ES384), Genus: ECDSA, Family: EC, Hash: SHA384,
			PubSize: 96, PrvSize: 48, SigSize: 96, Curve: P384,
		},
		curve: elliptic.P384(),
	})
	registerCoreSigAlg(ecdsaAlg{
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
	registerCoreSigAlg(es256kAlg{
		params: Params{
			Name: string(ES256k), Genus: ECDSA, Family: EC, Hash: SHA256,
			PubSize: 64, PrvSize: 32, SigSize: 64, Curve: Secp256k1,
		},
	})
	registerCoreSigAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32,
			SigSize: 64, // RFC8032_5.1.6.6
			Curve:   Curve25519,
		},
	})
	registerCoreSigAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519ph), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32,
			SigSize: 64, // RFC8032_5.1.6.6
			Curve:   Curve25519,
		},
		ph: true,
	})
	registerCoreSigAlg(ed448Alg{
		params: Params{
			Name: string(Ed448), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
		},
	})
	registerCoreSigAlg(ed448Alg{
		params: Params{
			Name: string(Ed448ph), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
		},
		ph: true,
	})
	registerCoreSigAlg(blsAlg{
		params: Params{
			Name: string(BLS12381), Genus: BLS, Family: EC, Hash: SHA256,
			PubSize: 96, // Compressed G2 point.
			PrvSize: 32,
			SigSize: 48, // Compressed G1 point.
			Curve:   CurveBLS12381,
		},
	})
	registerCoreSigAlg(mldsaAlg{
		params: Params{
			Name: string(MLDSA65Ed25519), Genus: CompositeMLDSA, Family: Composite, Hash: SHA512,
			PubSize: 1984, // ML-DSA-65 pub (1952) || Ed25519 pub (32).
			PrvSize: 64,   // ML-DSA-65 seed (32) || Ed25519 seed (32).
			SigSize: 3373, // ML-DSA-65 sig (3309) || Ed25519 sig (64).
		},
	})
}

// RegisterSigAlg registers an external signing algorithm under name. Call it from
// init, like [crypto.RegisterHash] or [image.RegisterFormat], because it
// mutates the exported [Algs] and [SigAlgs] globals.
//
// RegisterSigAlg panics if impl is nil, if name is empty, reserved, or already
// registered, or if Params has a mismatched Name, an unknown Hash, a
// non-positive key or signature size, or an empty or unknown Genus or Family.
func RegisterSigAlg(name string, impl SigAlgImpl) {
	registerSigAlg(name, impl, false)
}

// registerCoreSigAlg registers a core signing algorithm during package init.
func registerCoreSigAlg(impl SigAlgImpl) {
	registerSigAlg(impl.Params().Name, impl, true)
}

// registerSigAlg validates and stores impl under name in algRegistry, Algs, and
// SigAlgs. Core algorithms cannot be overwritten.
func registerSigAlg(name string, impl SigAlgImpl, core bool) {
	if impl == nil {
		panic("RegisterSigAlg: impl must not be nil")
	}
	if name == "" {
		panic("RegisterSigAlg: name must not be empty")
	}
	if name == string(SEAlgUnknown) {
		panic(fmt.Sprintf("RegisterSigAlg: reserved alg name %q", name))
	}

	p := impl.Params()
	if p.Name != name {
		panic(fmt.Sprintf("RegisterSigAlg: Params.Name %q does not match %q", p.Name, name))
	}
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

	if _, exists := algRegistry[SigAlg(name)]; exists {
		panic(fmt.Sprintf("RegisterSigAlg: alg %q is already registered", name))
	}
	if _, exists := Algs[name]; exists {
		panic(fmt.Sprintf("RegisterSigAlg: alg %q is already registered or reserved", name))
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
