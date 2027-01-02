package coz

import (
	"crypto/elliptic"
	"hash"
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
	// The value for a Coz [Pay.Alg] is always a specific (species) algorithm, e.g.
	// "ES256", and never any other rank, e.g. "ECDSA". The type Alg in this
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
	//  - BLAKE
	//    - BLAKE3
	//      - BLAKE3
	//
	// "SE" (signing, encryption) is the super type of signing and encryption and
	// excludes hashing.
	//
	// See the main Coz README for Coz supported and unsupported things.
	Alg    string // Alg is for all "SpcAlg" cryptographic algorithms.
	GenAlg string // Algorithm genus.
	FamAlg string // Algorithm family

	SigAlg SEAlg // Signing Algorithm
	EncAlg SEAlg // Encryption Algorithm
	HshAlg Alg   // Hashing Algorithm

	Use string // The only valid values are "sig", "enc", and "hsh".
	Crv string // Curve type.  Used for EC curves.

	// SEAlg is the Signing or Encryption `alg`. Super type of SigAlg and EncAlg and
	// is itself not a specific algorithm and is not included in Alg.  It is
	// useful for algorithms that need [Key.Pub] and/or [Key.Prv] and related functions.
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
	BLAKE3         HshAlg = "BLAKE3"
)

// Algs includes all algs, including unknown algs, SigAlg, EncAlg, HshAlg, and
// any algs registered with [RegisterSigAlg] or [RegisterHshAlg]. Signing and
// hash algs are added by init.
var Algs = map[string]Alg{
	string(UnknownAlg):    Alg(UnknownAlg),
	string(UnknownSigAlg): Alg(UnknownSigAlg),
	string(UnknownEncAlg): Alg(UnknownEncAlg),
	string(UnknownHshAlg): Alg(UnknownHshAlg),
}

// SigAlgs lists the signing algs, including any registered with [RegisterSigAlg].
// Core signing algs are appended by init in canonical order.
var SigAlgs = []SigAlg{
	UnknownSigAlg,
}

// EncAlgs lists the encryption algs.
var EncAlgs = []EncAlg{
	UnknownEncAlg,
}

// HshAlgs lists the hash algs, including any registered with [RegisterHshAlg].
// Core hash algs are appended by init in canonical order.
var HshAlgs = []HshAlg{
	UnknownHshAlg,
}

// Parse returns the Alg named s, or UnknownAlg if s is not a known `alg`.
func Parse(s string) Alg {
	a := new(Alg)
	a.Parse(s)
	return *a
}

// Parse parses the name s into Alg, or UnknownAlg if s is not a known `alg`.
func (a *Alg) Parse(s string) {
	// The unknown sentinels, such as "UnknownSigAlg", are in [Algs] so that
	// they cannot be registered, but they are not algs.
	switch s {
	case string(UnknownAlg), string(UnknownSigAlg), string(UnknownEncAlg), string(UnknownHshAlg):
		*a = UnknownAlg
		return
	}
	if alg, ok := Algs[s]; ok {
		*a = alg
	} else {
		*a = UnknownAlg
	}
}

// Genus returns the genus of Alg, such as ECDSA, EdDSA, SHA-2, or SHA-3.
func (a Alg) Genus() GenAlg {
	if p, ok := lookupSEParams(SEAlg(a)); ok {
		return p.Genus
	}
	if e, ok := lookupHshAlgEntry(HshAlg(a)); ok {
		return e.params.Genus
	}
	return UnknownGenAlg
}

// Family returns the family of Alg, such as EC, SHA, or BLAKE.
func (a Alg) Family() FamAlg {
	if p, ok := lookupSEParams(SEAlg(a)); ok {
		return p.Family
	}
	if e, ok := lookupHshAlgEntry(HshAlg(a)); ok {
		return e.params.Family
	}
	return UnknownFamAlg
}

// Hash returns the hash algorithm of Alg. If Alg is a hash algorithm, Hash
// returns Alg itself.
func (a Alg) Hash() HshAlg {
	// Return itself if type HshAlg
	if _, ok := lookupHshAlgEntry(HshAlg(a)); ok {
		return HshAlg(a)
	}
	// Assume Alg's hashing alg is defined by SEAlg.
	return SEAlg(a).Hash()
}

// SigAlg returns Alg as a SigAlg, or UnknownSigAlg if Alg is not a signature
// `alg`.
func (a Alg) SigAlg() SigAlg {
	return SEAlg(a).SigAlg()
}

// Params reports all relevant parameters for an `alg`. If a parameter is not
// applicable for a particular `alg`, its value is populated with the Go
// zero value, e.g. for the hash `alg` "SHA-256" Curve's value is 0 and omitted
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
	// Deterministic is true if the alg is designed to never need new entropy
	// when signing or hashing. It is false if determinism is optional or only
	// preferred. Set it when registering a custom signing alg. Hashes are always
	// deterministic.
	Deterministic bool `json:"Deterministic,omitempty"`
}

// Deterministic reports whether Alg is designed to never need new entropy
// when signing or hashing. Algs where determinism is optional or only
// preferred report false, as do unknown algs.
func (a Alg) Deterministic() bool {
	if p, ok := lookupSEParams(SEAlg(a)); ok {
		return p.Deterministic
	}
	if e, ok := lookupHshAlgEntry(HshAlg(a)); ok {
		return e.params.Deterministic
	}
	return false
}

// Params returns the Params of Alg.
func (a Alg) Params() Params {
	// Performance: registration caches the full Params, so one lookup returns
	// it without rebuilding it from each getter.
	if p, ok := lookupSEParams(SEAlg(a)); ok {
		return p
	}
	if e, ok := lookupHshAlgEntry(HshAlg(a)); ok {
		return e.params
	}
	return Params{
		Name:   string(a),
		Genus:  UnknownGenAlg,
		Family: UnknownFamAlg,
		Use:    UnknownUse,
		Hash:   UnknownHshAlg,
	}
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
	BLAKE3Gen      GenAlg = "BLAKE3"
)

// FamAlg "Family".
const (
	UnknownFamAlg FamAlg = "UnknownFamAlg"
	EC            FamAlg = "EC"
	SHA           FamAlg = "SHA"
	BLAKE         FamAlg = "BLAKE"
	RSA           FamAlg = "RSA"
	Composite     FamAlg = "Composite" // Algs that combine two or more component algs.
)

////////////////
//  SEAlg
////////////////

const (
	UnknownSEAlg SEAlg = "UnknownSEAlg"
)

// SigAlg returns SEAlg as type SigAlg, or UnknownSigAlg if SEAlg is not a signature `alg`.
func (se SEAlg) SigAlg() SigAlg {
	if _, ok := lookupAlgEntry(SigAlg(se)); ok {
		return SigAlg(se)
	}
	if _, ok := lookupSymSigEntry(SigAlg(se)); ok {
		return SigAlg(se)
	}
	return UnknownSigAlg
}

// Parse parses the name s into SEAlg, or UnknownSEAlg if s is not a known
// signing or encryption `alg`.
func (se *SEAlg) Parse(s string) {
	*se = UnknownSEAlg
	if _, ok := lookupSEParams(SEAlg(s)); ok {
		*se = SEAlg(s)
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
	if p, ok := lookupSEParams(se); ok {
		return p.Hash
	}
	return UnknownHshAlg
}

// SigSize returns the signature size in bytes for SEAlg.
func (se SEAlg) SigSize() int {
	return SigAlg(se).SigSize()
}

// PubSize returns the byte size of [Key.Pub], or 0 on an invalid algorithm.
func (se SEAlg) PubSize() int {
	if p, ok := lookupSEParams(se); ok {
		return p.PubSize
	}
	return 0
}

// PrvSize returns the byte size of [Key.Prv], or 0 on an invalid algorithm.
func (se SEAlg) PrvSize() int {
	if p, ok := lookupSEParams(se); ok {
		return p.PrvSize
	}
	return 0
}

////////////////
//  SigAlg
////////////////

// Family returns the family of SigAlg.
func (s SigAlg) Family() FamAlg {
	if e, ok := lookupAlgEntry(s); ok {
		return e.params.Family
	}
	if e, ok := lookupSymSigEntry(s); ok {
		return e.params.Family
	}
	return UnknownFamAlg
}

// Genus returns the genus of SigAlg.
func (s SigAlg) Genus() GenAlg {
	if e, ok := lookupAlgEntry(s); ok {
		return e.params.Genus
	}
	if e, ok := lookupSymSigEntry(s); ok {
		return e.params.Genus
	}
	return UnknownGenAlg
}

// Hash returns the hash algorithm of SigAlg.
func (s SigAlg) Hash() HshAlg {
	if e, ok := lookupAlgEntry(s); ok {
		return e.params.Hash
	}
	if e, ok := lookupSymSigEntry(s); ok {
		return e.params.Hash
	}
	return UnknownHshAlg
}

// SigSize returns the signature size in bytes of SigAlg, or 0 on an invalid
// algorithm.
func (s SigAlg) SigSize() int {
	if e, ok := lookupAlgEntry(s); ok {
		return e.params.SigSize
	}
	if e, ok := lookupSymSigEntry(s); ok {
		return e.params.SigSize
	}
	return 0
}

////////////////
//  HshAlg
////////////////

// Parse parses the name s into HshAlg, or UnknownHshAlg if s is not a known
// hash `alg`.
func (h *HshAlg) Parse(s string) {
	*h = UnknownHshAlg
	if _, ok := lookupHshAlgEntry(HshAlg(s)); ok {
		*h = HshAlg(s)
	}
}

// ParseHashAlg returns the HshAlg named s, or UnknownHshAlg if s is not a known
// hash `alg`.
func ParseHashAlg(s string) HshAlg {
	var h HshAlg
	h.Parse(s)
	return h
}

// Size returns the digest size in bytes of HshAlg.
func (h HshAlg) Size() int {
	if e, ok := lookupHshAlgEntry(h); ok {
		return e.params.HashSize
	}
	return 0
}

// NewStreamHash returns a new streaming [hash.Hash] for HshAlg, producing
// the same digest as [Hash]. NewStreamHash returns nil if HshAlg is unknown
// or if its [HshAlgImpl] does not implement [StreamHasher].
func (h HshAlg) NewStreamHash() hash.Hash {
	e, ok := lookupHshAlgEntry(h)
	if !ok {
		return nil
	}
	if n, ok := e.impl.(StreamHasher); ok {
		return n.NewStreamHash()
	}
	return nil
}

////////////////
//  Use
////////////////

const (
	UnknownUse Use = "UnknownUse"
	SigUse     Use = "sig" // "Signing Use"
	EncUse     Use = "enc" // "Encryption Use"
	HshUse     Use = "hsh" // "Hash Use"
)

// Use returns the use of Alg.
func (a Alg) Use() Use {
	if _, ok := lookupAlgEntry(SigAlg(a)); ok {
		return SigUse
	}
	if _, ok := lookupSymSigEntry(SigAlg(a)); ok {
		return SigUse
	}
	if _, ok := lookupHshAlgEntry(HshAlg(a)); ok {
		return HshUse
	}
	return UnknownUse
}

// Parse parses the name s into Use, or UnknownUse if s is not a known use.
func (u *Use) Parse(s string) {
	switch Use(s) {
	default:
		*u = UnknownUse
	case SigUse:
		*u = SigUse
	case EncUse:
		*u = EncUse
	case HshUse:
		*u = HshUse
	}
}

// ParseUse returns the Use named s, or UnknownUse if s is not a known use.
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
	if e, ok := lookupAlgEntry(SigAlg(a)); ok {
		return e.params.Curve
	}
	return ""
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
