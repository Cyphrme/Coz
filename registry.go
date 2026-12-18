package coz

import (
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"sync"

	"golang.org/x/crypto/sha3"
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
}

var (
	algMu       sync.RWMutex
	algRegistry = make(map[SigAlg]algEntry)
)

// hshAlgEntry holds a registered hash algorithm and its cached parameters.
type hshAlgEntry struct {
	impl   HshAlgImpl
	params Params
}

// hshAlgRegistry maps registered hash alg names to their entries. It is
// guarded by algMu.
var hshAlgRegistry = make(map[HshAlg]hshAlgEntry)

// init registers all core hash algorithms in canonical HshAlgs order, then all
// core signing algorithms in canonical SigAlgs order. Hash algs must be
// registered first because RegisterSigAlg checks that Params.Hash is known.
func init() {
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA224), Genus: SHA2, Family: SHA, Hash: SHA224,
			HashSize: 28,
		},
		newHash: sha256.New224, // There is no 224 package. 224 is in the 256 package.
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA256), Genus: SHA2, Family: SHA, Hash: SHA256,
			HashSize: 32,
		},
		newHash: sha256.New,
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA384), Genus: SHA2, Family: SHA, Hash: SHA384,
			HashSize: 48,
		},
		newHash: sha512.New384, // There is no 384 package. 384 is in the 512 package.
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA512), Genus: SHA2, Family: SHA, Hash: SHA512,
			HashSize: 64,
		},
		newHash: sha512.New,
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA3224), Genus: SHA3, Family: SHA, Hash: SHA3224,
			HashSize: 28,
		},
		newHash: sha3.New224,
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA3256), Genus: SHA3, Family: SHA, Hash: SHA3256,
			HashSize: 32,
		},
		newHash: sha3.New256,
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA3384), Genus: SHA3, Family: SHA, Hash: SHA3384,
			HashSize: 48,
		},
		newHash: sha3.New384,
	})
	RegisterHshAlg(coreHshAlg{
		params: Params{
			Name: string(SHA3512), Genus: SHA3, Family: SHA, Hash: SHA3512,
			HashSize: 64,
		},
		newHash: sha3.New512,
	})
	// SHAKE does not satisfy Go's [hash.Hash] and uses [sha3.ShakeHash].
	RegisterHshAlg(shakeHshAlg{
		params: Params{
			Name: string(SHAKE128), Genus: SHA3, Family: SHA, Hash: SHAKE128,
			HashSize: 32,
		},
		shake: sha3.ShakeSum128,
	})
	RegisterHshAlg(shakeHshAlg{
		params: Params{
			Name: string(SHAKE256), Genus: SHA3, Family: SHA, Hash: SHAKE256,
			HashSize: 64,
		},
		shake: sha3.ShakeSum256,
	})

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
			SigSize: 64, // RFC8032_5.1.6.6
			Curve:   Curve25519,
		},
	})
	RegisterSigAlg(ed25519Alg{
		params: Params{
			Name: string(Ed25519ph), Genus: EdDSA, Family: EC, Hash: SHA512,
			PubSize: 32, PrvSize: 32,
			SigSize: 64, // RFC8032_5.1.6.6
			Curve:   Curve25519,
		},
		ph: true,
	})
	RegisterSigAlg(ed448Alg{
		params: Params{
			Name: string(Ed448), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
		},
	})
	RegisterSigAlg(ed448Alg{
		params: Params{
			Name: string(Ed448ph), Genus: EdDSA, Family: EC, Hash: SHAKE256,
			PubSize: 57, PrvSize: 57, SigSize: 114, Curve: Curve448,
		},
		ph: true,
	})
	RegisterSigAlg(blsAlg{
		params: Params{
			Name: string(BLS12381), Genus: BLS, Family: EC, Hash: SHA256,
			PubSize: 96, // Compressed G2 point.
			PrvSize: 32,
			SigSize: 48, // Compressed G1 point.
			Curve:   CurveBLS12381,
		},
	})
	RegisterSigAlg(mldsaAlg{
		params: Params{
			Name: string(MLDSA65Ed25519), Genus: CompositeMLDSA, Family: Composite, Hash: SHA512,
			PubSize: 1984, // ML-DSA-65 pub (1952) || Ed25519 pub (32).
			PrvSize: 64,   // ML-DSA-65 seed (32) || Ed25519 seed (32).
			SigSize: 3373, // ML-DSA-65 sig (3309) || Ed25519 sig (64).
		},
	})
}

// RegisterSigAlg registers the signing algorithm impl under impl.Params().Name.
// Call it from init, like [crypto.RegisterHash] or [image.RegisterFormat],
// because it mutates the exported [Algs] and [SigAlgs] globals.
//
// RegisterSigAlg panics if impl is nil, if Params.Name is empty, reserved, or
// already registered, or if Params has an unknown Hash, a non-positive key or
// signature size, or an empty or unknown Genus or Family.
func RegisterSigAlg(impl SigAlgImpl) {
	if impl == nil {
		panic("RegisterSigAlg: impl must not be nil")
	}
	p := impl.Params()
	name := p.Name
	if name == "" {
		panic("RegisterSigAlg: name must not be empty")
	}
	if name == string(SEAlgUnknown) {
		panic(fmt.Sprintf("RegisterSigAlg: reserved alg name %q", name))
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

	algRegistry[SigAlg(name)] = algEntry{impl: impl, params: p}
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

// HshAlgImpl implements a hash algorithm.
type HshAlgImpl interface {
	Params() Params
	Hash(msg []byte) (digest B64, err error)
}

// coreHshAlg implements [HshAlgImpl] for a core hash alg that returns a Go
// [hash.Hash].
type coreHshAlg struct {
	params  Params
	newHash func() hash.Hash
}

// Params implements [HshAlgImpl].
func (h coreHshAlg) Params() Params { return h.params }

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
}

// Params implements [HshAlgImpl].
func (h shakeHshAlg) Params() Params { return h.params }

// Hash implements [HshAlgImpl]. SHAKE permits any output size; Hash returns
// the static size HashSize.
func (h shakeHshAlg) Hash(msg []byte) (B64, error) {
	digest := make([]byte, h.params.HashSize)
	h.shake(digest, msg)
	return digest, nil
}

// RegisterHshAlg registers the hash algorithm impl under impl.Params().Name.
// Call it from init, like [crypto.RegisterHash] or [image.RegisterFormat],
// because it mutates the exported [Algs] and [HshAlgs] globals.
//
// RegisterHshAlg panics if impl is nil, if Params.Name is empty or already
// registered, or if Params has a Hash other than its Name, a non-positive
// HashSize, an empty or unknown Genus, or an empty or unknown Family.
func RegisterHshAlg(impl HshAlgImpl) {
	if impl == nil {
		panic("RegisterHshAlg: impl must not be nil")
	}
	p := impl.Params()
	name := p.Name
	if name == "" {
		panic("RegisterHshAlg: name must not be empty")
	}
	if name == string(SEAlgUnknown) {
		panic(fmt.Sprintf("RegisterHshAlg: reserved alg name %q", name))
	}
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

	if _, exists := hshAlgRegistry[HshAlg(name)]; exists {
		panic(fmt.Sprintf("RegisterHshAlg: alg %q is already registered", name))
	}
	if _, exists := Algs[name]; exists {
		panic(fmt.Sprintf("RegisterHshAlg: alg %q is already registered or reserved", name))
	}

	hshAlgRegistry[HshAlg(name)] = hshAlgEntry{impl: impl, params: p}
	Algs[name] = Alg(name)
	HshAlgs = append(HshAlgs, HshAlg(name))
}

// lookupHshAlgEntry returns the registered hash entry for h, if any.
func lookupHshAlgEntry(h HshAlg) (hshAlgEntry, bool) {
	algMu.RLock()
	e, ok := hshAlgRegistry[h]
	algMu.RUnlock()
	return e, ok
}
