package coz

import (
	"fmt"
	"sync/atomic"
)

// SymSigAlgParams gives the parameters of a symmetric signing `alg`. Unlike
// asymmetric signing algs, symmetric signing algs have no `pub`, so there is
// no PubSize. Symmetric `prv` must be high entropy (generated with a
// CSPRNG); Coz's symmetric signing is not suitable for low-entropy keys like
// passwords.
type SymSigAlgParams struct {
	Family  FamAlg
	Genus   GenAlg
	Hash    HshAlg // Hash that computes `cad` and the symmetric `tmb`.
	PrvSize int    // Size of the secret `prv` in bytes, at least minSymPrvSize.
	SigSize int    // Size of `sig` in bytes.
	// Deterministic is copied to [Params.Deterministic]. Set it if the alg is
	// designed to never need new entropy when signing.
	Deterministic bool
}

// SymSigAlgImpl implements a symmetric signing algorithm, such as HMAC. Sign
// and Verify both use the secret `prv`. Coz checks `prv` and `sig` lengths
// against SymSigAlgParams before calling its methods.
type SymSigAlgImpl interface {
	Sign(prv, digest B64) (sig B64, err error)
	Verify(prv, digest, sig B64) bool
}

// symSigEntry holds a registered symmetric signing alg and its parameters.
type symSigEntry struct {
	impl   SymSigAlgImpl
	params Params
}

var symSigSnapshot atomic.Pointer[map[SigAlg]symSigEntry]

// minSymPrvSize is the smallest symmetric `prv` Coz accepts, 16 bytes
// (128 bits). A length check cannot detect a low-entropy secret, so `prv`
// must still be generated with a CSPRNG.
const minSymPrvSize = 16

// RegisterSymSigAlg registers the symmetric signing algorithm impl under alg.
// Call it from init, like [RegisterSigAlg], because it mutates the exported
// [Algs] and [SigAlgs] globals.
//
// RegisterSymSigAlg panics if impl is nil, if alg is empty, reserved, contains
// ":", or is already registered, or if params has an unknown Hash, a Hash whose
// [HshAlg.NewStreamHash] is nil, a PrvSize below [minSymPrvSize], a
// non-positive SigSize, or an empty or unknown Genus or Family.
//
// Symmetric `prv` must be high entropy (generated with a CSPRNG); Coz's
// symmetric signing is not suitable for low-entropy keys like passwords.
func RegisterSymSigAlg(alg SigAlg, params SymSigAlgParams, impl SymSigAlgImpl) {
	name := string(alg)
	if impl == nil {
		panic("RegisterSymSigAlg: impl must not be nil")
	}
	checkSymName("RegisterSymSigAlg", name)
	checkSymHash("RegisterSymSigAlg", name, params.Hash)
	if params.PrvSize < minSymPrvSize {
		panic(fmt.Sprintf("RegisterSymSigAlg: %q PrvSize must be at least %d bytes, given %d", name, minSymPrvSize, params.PrvSize))
	}
	if params.SigSize <= 0 {
		panic(fmt.Sprintf("RegisterSymSigAlg: %q must have positive SigSize", name))
	}
	checkGenusFamily("RegisterSymSigAlg", name, params.Genus, params.Family)

	algMu.Lock()
	defer algMu.Unlock()
	if _, exists := Algs[name]; exists {
		panic(fmt.Sprintf("RegisterSymSigAlg: alg %q is already registered or reserved", name))
	}

	p := Params{
		Name: name, Genus: params.Genus, Family: params.Family, Use: SigUse,
		Hash: params.Hash, HashSize: params.Hash.Size(),
		PrvSize: params.PrvSize, SigSize: params.SigSize,
		Deterministic: params.Deterministic,
	}
	fillB64Sizes(&p)

	next := cloneRegistry(symSigSnapshot.Load())
	next[alg] = symSigEntry{impl: impl, params: p}
	symSigSnapshot.Store(&next)
	Algs[name] = Alg(name)
	SigAlgs = append(SigAlgs, alg)
}

// checkSymName panics if name is empty or reserved.
func checkSymName(fn, name string) {
	if name == "" {
		panic(fn + ": alg must not be empty")
	}
	if name == string(UnknownSEAlg) || name == string(UnknownAlg) ||
		name == string(UnknownSigAlg) || name == string(UnknownEncAlg) {
		panic(fmt.Sprintf("%s: reserved alg name %q", fn, name))
	}
	checkAlgName(fn, name)
}

// checkSymHash panics if h is unknown or does not support streaming, which
// symmetric `tmb` needs.
func checkSymHash(fn, name string, h HshAlg) {
	if h.Size() == 0 {
		panic(fmt.Sprintf("%s: %q has unknown hash %q", fn, name, h))
	}
	if h.NewStreamHash() == nil {
		panic(fmt.Sprintf("%s: %q hash %q does not support streaming", fn, name, h))
	}
	// HMAC pads the key to the hash's block size. A block size of 0 drops the
	// key, so every `prv` gives the same `tmb`, and a negative one panics in
	// hmac.New. Require at least minSymPrvSize, the smallest symmetric `prv`.
	if h.NewStreamHash().BlockSize() < minSymPrvSize {
		panic(fmt.Sprintf("%s: %q hash %q block size must be at least %d bytes", fn, name, h, minSymPrvSize))
	}
}

// checkGenusFamily panics if genus or family is empty or unknown.
func checkGenusFamily(fn, name string, genus GenAlg, family FamAlg) {
	if genus == "" || genus == UnknownGenAlg {
		panic(fmt.Sprintf("%s: %q must have a valid Genus", fn, name))
	}
	if family == "" || family == UnknownFamAlg {
		panic(fmt.Sprintf("%s: %q must have a valid Family", fn, name))
	}
}

// lookupSymSigEntry returns the registered symmetric signing entry for s, if
// any.
func lookupSymSigEntry(s SigAlg) (symSigEntry, bool) {
	m := symSigSnapshot.Load()
	if m == nil {
		return symSigEntry{}, false
	}
	e, ok := (*m)[s]
	return e, ok
}

// lookupSEParams returns the Params of a registered signing or symmetric
// signing `alg`, if any.
func lookupSEParams(a SEAlg) (Params, bool) {
	if e, ok := lookupAlgEntry(SigAlg(a)); ok {
		return e.params, true
	}
	if e, ok := lookupSymSigEntry(SigAlg(a)); ok {
		return e.params, true
	}
	return Params{}, false
}

// isSymmetric reports whether a is a registered symmetric signing `alg`,
// whose keys keep the secret in `prv` and leave `pub` empty.
func isSymmetric(a SEAlg) bool {
	_, ok := lookupSymSigEntry(SigAlg(a))
	return ok
}
