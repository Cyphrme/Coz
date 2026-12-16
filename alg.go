package coz

import (
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"math"
	"slices"
	"strings"

	"golang.org/x/crypto/sha3"
)

type (
	// Alg is a declarative abstraction for cryptographic functions for Coz.
	// For more on Alg, see the main Coz README.
	//
	// Hierarchy for signing and hashing cryptographic functions. Naming is
	// inspired by taxonomic rank.
	//
	//  - Level 0 species - "SpcAlg"  (e.g.: ES256) (species)
	//  - Level 1 genus   - "GenAlg"  (e.g.: ECDSA) (genus)
	//  - Level 2 family  - "FamAlg"  (e.g.: EC)    (family)
	//
	// The value for a Coz `alg` is always a specific (species) algorithm, e.g.
	// "ES256", and never any other rank, e.g. "ECDSA". The type `Alg` in this
	// package may be any algorithm of any rank.
	//
	// Cryptographic Signature/Encryption/Hashing hierarchy
	//
	//  - EC
	//    - ECDSA
	//      - ES224
	//      - ES256
	//      - ES384
	//      - ES512
	//      - ES256k
	//    - EdDSA
	//      - Ed25519
	//      - Ed25519ph
	//      - Ed448
	//      - Ed448ph
	//    - BLS
	//      - BLS12-381
	//  - Composite
	//    - CompositeMLDSA
	//      - MLDSA65-Ed25519
	//  - SHA
	//    - SHA-2
	//      - SHA-224
	//      - SHA-256
	//      - SHA-384
	//      - SHA-512
	//    - SHA-3
	//      - SHA3-224
	//      - SHA3-256
	//      - SHA3-384
	//      - SHA3-512
	//      - SHAKE128
	//      - SHAKE256
	//
	// "SE" (singing, encryption) is the super type of signing and encryption and
	// excludes hashing.
	//
	// See the main Coz README for Coz supported and unsupported things.
	Alg    string // Alg is for all "SpcAlg" cryptographic algorithms.
	GenAlg string // Algorithm genus.
	FamAlg string // Algorithm family

	SigAlg SEAlg // Signing Algorithm
	EncAlg SEAlg // Encryption Algorithm
	HshAlg Alg   // Hashing Algorithm

	Use string // The only valid values are 'sig', 'enc', and 'hsh'.
	Crv string // Curve type.  Used for EC curves.

	// SEAlg is the Signing or Encryption alg. Super type of SigAlg and EncAlg and
	// is itself not a specific algorithm and is not included in `Alg`.  It is
	// useful for algorithms that need `pub` and/or `d` and related functions.
	SEAlg Alg
)

////////////////
//  Alg
////////////////

const (
	UnknownAlg     Alg    = "UnknownAlg"
	UnknownSigAlg  SigAlg = "UnknownSigAlg"
	ES224          SigAlg = "ES224"
	ES256          SigAlg = "ES256"
	ES384          SigAlg = "ES384"
	ES512          SigAlg = "ES512"
	ES256k         SigAlg = "ES256k"
	Ed25519        SigAlg = "Ed25519"
	Ed25519ph      SigAlg = "Ed25519ph"
	Ed448          SigAlg = "Ed448"
	Ed448ph        SigAlg = "Ed448ph"
	BLS12381       SigAlg = "BLS12-381"
	MLDSA65Ed25519 SigAlg = "MLDSA65-Ed25519"
	UnknownEncAlg  EncAlg = "UnknownEncAlg"
	UnknownHshAlg  HshAlg = "UnknownHshAlg"
	SHA224         HshAlg = "SHA-224"
	SHA256         HshAlg = "SHA-256"
	SHA384         HshAlg = "SHA-384"
	SHA512         HshAlg = "SHA-512"
	SHA3224        HshAlg = "SHA3-224"
	SHA3256        HshAlg = "SHA3-256"
	SHA3384        HshAlg = "SHA3-384"
	SHA3512        HshAlg = "SHA3-512"
	SHAKE128       HshAlg = "SHAKE128"
	SHAKE256       HshAlg = "SHAKE256"
)

// Algs includes all algs, including
// unknown algs, SigAlg, EncAlg, and HshAlg.
var Algs = map[string]Alg{
	string(UnknownAlg):     Alg(UnknownAlg),
	string(UnknownSigAlg):  Alg(UnknownSigAlg),
	string(ES224):          Alg(ES224),
	string(ES256):          Alg(ES256),
	string(ES384):          Alg(ES384),
	string(ES512):          Alg(ES512),
	string(ES256k):         Alg(ES256k),
	string(Ed25519):        Alg(Ed25519),
	string(Ed25519ph):      Alg(Ed25519ph),
	string(Ed448):          Alg(Ed448),
	string(Ed448ph):        Alg(Ed448ph),
	string(BLS12381):       Alg(BLS12381),
	string(MLDSA65Ed25519): Alg(MLDSA65Ed25519),
	string(UnknownEncAlg):  Alg(UnknownEncAlg),
	string(UnknownHshAlg):  Alg(UnknownHshAlg),
	string(SHA224):         Alg(SHA224),
	string(SHA256):         Alg(SHA256),
	string(SHA384):         Alg(SHA384),
	string(SHA512):         Alg(SHA512),
	string(SHA3224):        Alg(SHA3224),
	string(SHA3256):        Alg(SHA3256),
	string(SHA3384):        Alg(SHA3384),
	string(SHA3512):        Alg(SHA3512),
	string(SHAKE128):       Alg(SHAKE128),
	string(SHAKE256):       Alg(SHAKE256),
}

var SigAlgs = []SigAlg{
	UnknownSigAlg,
	ES224,
	ES256,
	ES384,
	ES512,
	ES256k,
	Ed25519,
	Ed25519ph,
	Ed448,
	Ed448ph,
	BLS12381,
	MLDSA65Ed25519,
}

// EncAlgs lists the encryption algs.
var EncAlgs = []EncAlg{
	UnknownEncAlg,
}

// HshAlgs lists the hash algs.
var HshAlgs = []HshAlg{
	UnknownHshAlg,
	SHA224,
	SHA256,
	SHA384,
	SHA512,
	SHA3224,
	SHA3256,
	SHA3384,
	SHA3512,
	SHAKE128,
	SHAKE256,
}

// Parse returns the Alg named s, or UnknownAlg if s is not a known alg.
func Parse(s string) Alg {
	a := new(Alg)
	a.Parse(s)
	return *a
}

// Parse parses the name s into Alg, or UnknownAlg if s is not a known alg.
func (a *Alg) Parse(s string) {
	s = strings.Trim(s, `"`)
	if alg, ok := Algs[s]; ok {
		*a = alg
	} else {
		*a = UnknownAlg
	}
}

// Genus returns the genus of Alg.
func (a Alg) Genus() GenAlg {
	switch a {
	default:
		return UnknownGenAlg
	case Alg(ES224), Alg(ES256), Alg(ES384), Alg(ES512), Alg(ES256k):
		return ECDSA
	case Alg(Ed25519), Alg(Ed25519ph), Alg(Ed448), Alg(Ed448ph):
		return EdDSA
	case Alg(BLS12381):
		return BLS
	case Alg(MLDSA65Ed25519):
		return CompositeMLDSA
	case Alg(SHA224), Alg(SHA256), Alg(SHA384), Alg(SHA512):
		return SHA2
	case Alg(SHA3224), Alg(SHA3256), Alg(SHA3384), Alg(SHA3512), Alg(SHAKE128), Alg(SHAKE256):
		return SHA3
	}
}

// Family returns the family of Alg.
func (a Alg) Family() FamAlg {
	switch a {
	default:
		return UnknownFamAlg
	case Alg(ES224), Alg(ES256), Alg(ES384), Alg(ES512), Alg(ES256k), Alg(Ed25519), Alg(Ed25519ph), Alg(Ed448), Alg(Ed448ph), Alg(BLS12381):
		return EC
	case Alg(MLDSA65Ed25519):
		return Composite
	case Alg(SHA224), Alg(SHA256), Alg(SHA384), Alg(SHA512), Alg(SHA3224), Alg(SHA3256), Alg(SHA3384), Alg(SHA3512), Alg(SHAKE128), Alg(SHAKE256):
		return SHA
	}
}

// Hash returns the hash algorithm of Alg. If Alg is a hash algorithm, Hash
// returns Alg itself.
func (a Alg) Hash() HshAlg {
	// Return itself if type HshAlg
	if a.Family() == SHA {
		return HshAlg(a)
	}
	// Assume Alg's hashing alg is defined by SEAlg.
	return SEAlg(a).Hash()
}

// SigAlg returns Alg as type SigAlg.
func (a Alg) SigAlg() SigAlg {
	return SigAlg(a)
}

// Params reports all relevant parameters for an `alg`. If a parameter is not
// applicable for a particular `alg`, its value is be populated with the Go
// zero value, e.g. for the hash alg "SHA-256" Curve's value is 0 and omitted
// from JSON marshaling.
type Params struct {
	Name        string
	Genus       GenAlg `json:"Genus"`
	Family      FamAlg `json:"Family"`
	Use         Use    `json:"Use,omitempty"`
	Hash        HshAlg `json:"Hash,omitempty"` // Hash
	HashSize    int    `json:"HashSize,omitempty"`
	HashSizeB64 int    `json:"HashSizeB64,omitempty"`
	PubSize     int    `json:"PubSize,omitempty"` // Key
	PubSizeB64  int    `json:"PubSizeB64,omitempty"`
	PrvSize     int    `json:"PrvSize,omitempty"`
	PrvSizeB64  int    `json:"PrvSizeB64,omitempty"`
	Curve       Crv    `json:"Curve,omitempty"`
	SigSize     int    `json:"SigSize,omitempty"` // Sig
	SigSizeB64  int    `json:"SigSizeB64,omitempty"`
}

// Params returns the Params of Alg.
func (a Alg) Params() Params {
	p := Params{
		Name:     string(a),
		Genus:    a.Genus(),
		Family:   a.Family(),
		Use:      a.Use(),
		Hash:     a.Hash(),
		HashSize: a.Hash().Size(),
		PubSize:  SEAlg(a).PubSize(),
		PrvSize:  SEAlg(a).PrvSize(),
		Curve:    a.Curve(),
		SigSize:  a.SigAlg().SigSize(),
	}

	toB64 := func(sizeInBytes int) int {
		return int(math.Ceil(float64(4*sizeInBytes) / 3))
	}
	p.HashSizeB64 = toB64(p.HashSize)
	p.PubSizeB64 = toB64(p.PubSize)
	p.PrvSizeB64 = toB64(p.PrvSize)
	p.SigSizeB64 = toB64(p.SigSize)
	return p
}

// GenAlg "Genus".
const (
	UnknownGenAlg  GenAlg = "UnknownGenAlg"
	ECDSA          GenAlg = "ECDSA"
	EdDSA          GenAlg = "EdDSA"
	BLS            GenAlg = "BLS"
	CompositeMLDSA GenAlg = "CompositeMLDSA" // A post-quantum ML-DSA and classical signature hybrid.
	SHA2           GenAlg = "SHA2"
	SHA3           GenAlg = "SHA3"
)

// FamAlg "Family".
const (
	UnknownFamAlg FamAlg = "UnknownFamAlg"
	EC            FamAlg = "EC"
	SHA           FamAlg = "SHA"
	RSA           FamAlg = "RSA"
	Composite     FamAlg = "Composite" // Algs that combine two or more component algs.
)

////////////////
//  SEAlg
////////////////

const (
	SEAlgUnknown SEAlg = "UnknownSEAlg"
)

// SigAlg returns SEAlg as type SigAlg, or UnknownSigAlg if SEAlg is not a signature alg.
func (se SEAlg) SigAlg() SigAlg {
	if slices.Contains(SigAlgs, SigAlg(se)) {
		return SigAlg(se)
	}
	return UnknownSigAlg
}

// Parse parses the name s into SEAlg.
func (se *SEAlg) Parse(s string) {
	*se = SEAlg(Parse(s))
	if *se == SEAlg(UnknownAlg) {
		*se = SEAlgUnknown
	}
}

// Curve returns the curve for SEAlg.
func (se SEAlg) Curve() Crv {
	return Alg(se).Curve()
}

// Genus returns the genus of SEAlg.
func (se SEAlg) Genus() GenAlg {
	return Alg(se).Genus()
}

// Family returns the family of SEAlg.
func (se SEAlg) Family() FamAlg {
	return Alg(se).Family()
}

// Hash returns the hash algorithm of SEAlg.
func (se SEAlg) Hash() HshAlg {
	// Only SigAlgs support .Hash() at the moment.
	return se.SigAlg().Hash()
}

// SigSize returns the signature size in bytes for SEAlg.
func (se SEAlg) SigSize() int {
	return SigAlg(se).SigSize()
}

// PubSize returns the byte size of `pub`.  Returns 0 on invalid algorithm.
//
// For ECDSA `pub` is the concatenation of X and Y.
func (se SEAlg) PubSize() int {
	switch SigAlg(se) {
	default:
		return 0
	case Ed25519, Ed25519ph:
		return 32
	case ES224:
		return 56
	case Ed448, Ed448ph:
		return 57
	case ES256, ES256k:
		return 64
	case BLS12381:
		return 96 // Compressed G2 point.
	case ES384:
		return 96
	case ES512:
		return 132 // X and Y are 66 bytes (Rounded up for P521)
	case MLDSA65Ed25519:
		return 1984 // ML-DSA-65 pub (1952) || Ed25519 pub (32).
	}
}

// PrvSize returns the byte size of `prv`. Returns 0 on invalid algorithm.
func (se SEAlg) PrvSize() int {
	switch SigAlg(se) {
	default:
		return 0
	case ES224:
		return 28
	case ES256, ES256k, Ed25519, Ed25519ph, BLS12381:
		return 32
	case ES384:
		return 48
	case Ed448, Ed448ph:
		return 57
	case MLDSA65Ed25519:
		return 64 // ML-DSA-65 seed (32) || Ed25519 seed (32).
	case ES512:
		return 66 // Rounded up for P521
	}
}

////////////////
//  SigAlg
////////////////

// FamAlg returns the family of SigAlg.
func (s SigAlg) FamAlg() FamAlg {
	switch s {
	default:
		return UnknownFamAlg
	case ES224, ES256, ES384, ES512, ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph, BLS12381:
		return EC
	case MLDSA65Ed25519:
		return Composite
	}
}

// Genus returns the genus of SigAlg.
func (s SigAlg) Genus() GenAlg {
	switch s {
	default:
		return UnknownGenAlg
	case ES224, ES256, ES384, ES512, ES256k:
		return ECDSA
	case Ed25519, Ed25519ph, Ed448, Ed448ph:
		return EdDSA
	case BLS12381:
		return BLS
	case MLDSA65Ed25519:
		return CompositeMLDSA
	}
}

// Hash returns the hash algorithm of SigAlg.
func (s SigAlg) Hash() HshAlg {
	switch s {
	default:
		return UnknownHshAlg
	case ES224:
		return SHA224
	case ES256, ES256k, BLS12381:
		return SHA256
	case ES384:
		return SHA384
	case ES512, Ed25519, Ed25519ph, MLDSA65Ed25519:
		return SHA512
	case Ed448, Ed448ph:
		return SHAKE256
	}
}

// SigSize returns the signature size in bytes of SigAlg.
//
// Ed25519's SigSize is from RFC8032_5.1.6.6.
func (s SigAlg) SigSize() int {
	switch s {
	default:
		return 0
	case ES224:
		return 56
	case ES256, ES256k, Ed25519, Ed25519ph:
		return 64
	case BLS12381:
		return 48 // Compressed G1 point.
	case MLDSA65Ed25519:
		return 3373 // ML-DSA-65 sig (3309) || Ed25519 sig (64).
	case ES384:
		return 96
	case Ed448, Ed448ph:
		return 114
	case ES512:
		// Curve P-521 uses 521 bits. This is then padded up the the nearest
		// byte (528) for R and S. 132 = (528*2)/8, not 128, 131, or 130.25.
		// See https://datatracker.ietf.org/doc/html/rfc4754#section-7
		return 132
	}
}

////////////////
//  HshAlg
////////////////

// Parse parses the name s into HshAlg.
func (h *HshAlg) Parse(s string) {
	*h = HshAlg(Parse(s))
	if *h == HshAlg(UnknownAlg) {
		*h = UnknownHshAlg
	}
}

// ParseHashAlg returns the HshAlg named s.
func ParseHashAlg(s string) HshAlg {
	var h HshAlg
	h.Parse(s)
	return h
}

// goHash returns a Go [hash.Hash] for HshAlg.
//
// SHAKE does not satisfy Go's [hash.Hash] and uses [sha3.ShakeHash].
func (h *HshAlg) goHash() hash.Hash {
	switch *h {
	default:
		return nil
	case SHA224:
		return sha256.New224() // There is no 224 package. 224 is in the 256 package.
	case SHA256:
		return sha256.New()
	case SHA384:
		return sha512.New384() // There is no 384 package. 384 is in the 512 package.
	case SHA512:
		return sha512.New()
	case SHA3224:
		return sha3.New224()
	case SHA3256:
		return sha3.New256()
	case SHA3384:
		return sha3.New384()
	case SHA3512:
		return sha3.New512()
	}
}

// Size returns the digest size in bytes of HshAlg. SHAKE128 and SHAKE256 return
// the static sizes 32 and 64, which [Hash] produces, although SHAKE permits any
// output size.
func (h HshAlg) Size() int {
	switch h {
	default:
		return 0
	case SHA224, SHA3224:
		return 28
	case SHA256, SHA3256, SHAKE128:
		return 32
	case SHA384, SHA3384:
		return 48
	case SHA512, SHA3512, SHAKE256:
		return 64
	}
}

////////////////
//  Use
////////////////

const (
	UseUnknown Use = "UnknownUse"
	SigUse     Use = "sig" // "Signing Use"
	EncUse     Use = "enc" // "Encryption Use"
	HshUse     Use = "hsh" // "Hash Use"
)

// Use returns the use of Alg.
func (a Alg) Use() Use {
	switch a.Family() {
	default:
		return UseUnknown
	case EC, Composite:
		return SigUse
	case SHA:
		return HshUse
	}
}

// Parse parses the name s into Use, or UseUnknown if s is not a known use.
func (u *Use) Parse(s string) {
	switch Use(strings.Trim(s, "\"")) {
	default:
		*u = UseUnknown
	case SigUse:
		*u = SigUse
	case EncUse:
		*u = EncUse
	case HshUse:
		*u = HshUse
	}
}

// ParseUse returns the Use named s, or UseUnknown if s is not a known use.
func ParseUse(s string) Use {
	var u Use
	u.Parse(s)
	return u
}

////////////////
//  Curve
////////////////

const (
	UnknownCrv    Crv = "UnknownCrv"
	P224          Crv = "P-224"
	P256          Crv = "P-256"
	P384          Crv = "P-384"
	P521          Crv = "P-521"
	Secp256k1     Crv = "secp256k1"
	Curve25519    Crv = "Curve25519"
	Curve448      Crv = "Curve448"
	CurveBLS12381 Crv = "BLS12-381"
)

// Curve returns the curve of Alg, or empty if Alg has no curve.
func (a Alg) Curve() Crv {
	switch SigAlg(a) {
	default:
		return ""
	case ES224:
		return P224
	case ES256:
		return P256
	case ES384:
		return P384
	case ES512:
		return P521 // The curve != the alg
	case ES256k:
		return Secp256k1
	case Ed25519, Ed25519ph:
		return Curve25519
	case Ed448, Ed448ph:
		return Curve448
	case BLS12381:
		return CurveBLS12381
	}
}

// Parse parses the name s into Crv, or UnknownCrv if s is not a known curve.
func (c *Crv) Parse(s string) {
	switch Crv(s) {
	default:
		*c = UnknownCrv
	case P224:
		*c = P224
	case P256:
		*c = P256
	case P384:
		*c = P384
	case P521:
		*c = P521
	case Secp256k1:
		*c = Secp256k1
	case Curve25519:
		*c = Curve25519
	case Curve448:
		*c = Curve448
	case CurveBLS12381:
		*c = CurveBLS12381
	}
}

// EllipticCurve returns Go's [elliptic.Curve] for Crv, or nil if there is no
// matching [elliptic.Curve].
func (c Crv) EllipticCurve() elliptic.Curve {
	switch c {
	default:
		return nil
	case P224:
		return elliptic.P224()
	case P256:
		return elliptic.P256()
	case P384:
		return elliptic.P384()
	case P521:
		return elliptic.P521()
	}
}
