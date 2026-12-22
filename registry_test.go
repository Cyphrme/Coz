package coz

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// testExtAlg implements [SigAlgImpl] and [PubChecker] for tests.
type testExtAlg struct {
	params Params
}

// Params implements [SigAlgImpl].
func (a testExtAlg) Params() Params { return a.params }

// Generate implements [SigAlgImpl].
func (a testExtAlg) Generate() (prv, pub B64, err error) {
	p, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return []byte(sk[:32]), B64(p), nil
}

// Pub implements [SigAlgImpl].
func (a testExtAlg) Pub(prv B64) B64 {
	return []byte(ed25519.NewKeyFromSeed(prv)[32:])
}

// Sign implements [SigAlgImpl].
func (a testExtAlg) Sign(prv, digest B64) (B64, error) {
	return ed25519.Sign(ed25519.NewKeyFromSeed(prv), digest), nil
}

// Verify implements [SigAlgImpl].
func (a testExtAlg) Verify(pub, digest, sig B64) bool {
	return ed25519.Verify(ed25519.PublicKey(pub), digest, sig)
}

// CheckPub implements [PubChecker], rejecting an all-zero public key.
func (a testExtAlg) CheckPub(pub B64) error {
	if bytes.Equal(pub, make([]byte, len(pub))) {
		return errors.New("all-zero pub")
	}
	return nil
}

// registerForTest registers impl under name and removes it when t ends so
// test-only algs never leak into other tests.
func registerForTest(t *testing.T, name string, impl SigAlgImpl) {
	t.Helper()
	RegisterSigAlg(impl)
	t.Cleanup(func() {
		algMu.Lock()
		defer algMu.Unlock()
		next := cloneRegistry(algSnapshot.Load())
		delete(next, SigAlg(name))
		algSnapshot.Store(&next)
		delete(Algs, name)
		SigAlgs = slices.DeleteFunc(SigAlgs, func(s SigAlg) bool {
			return s == SigAlg(name)
		})
	})
}

// validTestParams returns valid Params for an external test alg named name.
func validTestParams(name string) Params {
	return Params{
		Name:    name,
		Genus:   "TestGen",
		Family:  "TestFam",
		Hash:    SHA256,
		PubSize: 32,
		PrvSize: 32,
		SigSize: 64,
	}
}

// TestRegisterSigAlgPanics checks that RegisterSigAlg rejects invalid, reserved, or
// duplicate registrations.
func TestRegisterSigAlgPanics(t *testing.T) {
	registerForTest(t, "ExtDup", testExtAlg{params: validTestParams("ExtDup")})

	mod := func(fn func(*Params)) SigAlgImpl {
		p := validTestParams("ExtBad")
		fn(&p)
		return testExtAlg{params: p}
	}

	cases := []struct {
		name string
		impl SigAlgImpl
	}{
		{"nil impl", nil},
		{"empty name", testExtAlg{params: validTestParams("")}},
		{"UnknownAlg", testExtAlg{params: validTestParams(string(UnknownAlg))}},
		{"UnknownSEAlg", testExtAlg{params: validTestParams(string(UnknownSEAlg))}},
		{"UnknownSigAlg", testExtAlg{params: validTestParams(string(UnknownSigAlg))}},
		{"UnknownHshAlg", testExtAlg{params: validTestParams(string(UnknownHshAlg))}},
		{"colon", testExtAlg{params: validTestParams("Ext:Sig")}},
		{"coz", testExtAlg{params: validTestParams("coz")}},
		{"core sig", testExtAlg{params: validTestParams(string(ES256))}},
		{"core hash", testExtAlg{params: validTestParams(string(SHA256))}},
		{"duplicate", testExtAlg{params: validTestParams("ExtDup")}},
		{"unknown hash", mod(func(p *Params) { p.Hash = UnknownHshAlg })},
		{"zero pub", mod(func(p *Params) { p.PubSize = 0 })},
		{"zero prv", mod(func(p *Params) { p.PrvSize = 0 })},
		{"zero sig", mod(func(p *Params) { p.SigSize = 0 })},
		{"empty genus", mod(func(p *Params) { p.Genus = "" })},
		{"unknown genus", mod(func(p *Params) { p.Genus = UnknownGenAlg })},
		{"empty family", mod(func(p *Params) { p.Family = "" })},
		{"unknown family", mod(func(p *Params) { p.Family = UnknownFamAlg })},
		{"SHA family", mod(func(p *Params) { p.Family = SHA })},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: RegisterSigAlg did not panic", tc.name)
				}
			}()
			RegisterSigAlg(tc.impl)
		})
	}
}

// TestRegisterSigAlgEndToEnd checks that a registered external alg with a custom
// family, genus, and PubChecker works across Coz's API.
func TestRegisterSigAlgEndToEnd(t *testing.T) {
	const name = "ExtSig1"
	registerForTest(t, name, testExtAlg{params: validTestParams(name)})

	// Parse, Algs, SigAlgs, Params, and ParseDigest.
	if got := Parse(name); got != Alg(name) {
		t.Fatalf("Parse(%q) = %q", name, got)
	}
	var se SEAlg
	se.Parse(name)
	if se != SEAlg(name) || se.SigAlg() != SigAlg(name) {
		t.Fatalf("SEAlg.Parse/SigAlg = %q / %q", se, se.SigAlg())
	}
	if !slices.Contains(SigAlgs, SigAlg(name)) || Algs[name] != Alg(name) {
		t.Fatalf("Algs/SigAlgs missing %q", name)
	}
	p := Alg(name).Params()
	if p.Use != SigUse || p.Genus != "TestGen" || p.Family != "TestFam" || p.Hash != SHA256 || p.PubSize != 32 || p.SigSize != 64 {
		t.Fatalf("unexpected Params: %+v", p)
	}
	if alg, _, err := ParseDigest(name + ":U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"); err != nil || alg != Alg(name) {
		t.Fatalf("ParseDigest = %q, %v", alg, err)
	}

	// Key generation, JSON round-trip, signing, verification, and revocation.
	k, err := NewKey(SEAlg(name))
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	if err := k.Consistent(); err != nil {
		t.Fatalf("Consistent: %v", err)
	}
	rawKey, err := Marshal(k)
	if err != nil {
		t.Fatalf("Marshal key: %v", err)
	}
	var k2 Key
	if err := json.Unmarshal(rawKey, &k2); err != nil {
		t.Fatalf("Unmarshal key: %v", err)
	}

	cz, err := k.SignPay(&Pay{Alg: k.Alg, Tmb: k.Tmb, Typ: "cyphr.me/msg/create"})
	if err != nil {
		t.Fatalf("SignPay: %v", err)
	}
	if ok, err := k2.VerifyCoz(cz); !ok || err != nil {
		t.Fatalf("VerifyCoz = %v, %v", ok, err)
	}
	cz.Sig[0] ^= 0xff
	if ok, err := k2.VerifyCoz(cz); ok || err != nil {
		t.Fatalf("VerifyCoz(tampered) = %v, %v", ok, err)
	}

	rvk, err := k.Revoke()
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if ok, err := k2.VerifyCoz(rvk); !ok || err != nil {
		t.Fatalf("VerifyCoz(revoke) = %v, %v", ok, err)
	}

	// PubChecker rejects an all-zero `pub` in Thumbprint and Consistent.
	bad := &Key{Alg: SEAlg(name), Pub: make(B64, 32)}
	if _, err := Thumbprint(bad); err == nil {
		t.Error("Thumbprint accepted key rejected by PubChecker")
	}
	if err := bad.Consistent(); err == nil {
		t.Error("Consistent accepted key rejected by PubChecker")
	}
}

// exampleSigAlg implements [SigAlgImpl] using Ed25519 for ExampleRegisterSigAlg.
type exampleSigAlg struct{}

var _ SigAlgImpl = exampleSigAlg{}

// Params implements [SigAlgImpl].
func (exampleSigAlg) Params() Params {
	return Params{
		Name: "ExampleSig", Genus: "ExampleGen", Family: "ExampleFam",
		Hash: SHA512, PubSize: 32, PrvSize: 32, SigSize: 64,
	}
}

// Generate implements [SigAlgImpl].
func (exampleSigAlg) Generate() (prv, pub B64, err error) {
	p, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return []byte(sk[:32]), B64(p), nil
}

// Pub implements [SigAlgImpl].
func (exampleSigAlg) Pub(prv B64) B64 {
	return []byte(ed25519.NewKeyFromSeed(prv)[32:])
}

// Sign implements [SigAlgImpl].
func (exampleSigAlg) Sign(prv, digest B64) (B64, error) {
	return ed25519.Sign(ed25519.NewKeyFromSeed(prv), digest), nil
}

// Verify implements [SigAlgImpl].
func (exampleSigAlg) Verify(pub, digest, sig B64) bool {
	return ed25519.Verify(ed25519.PublicKey(pub), digest, sig)
}

// ExampleRegisterSigAlg demonstrates registering an external signing algorithm
// and using it to sign and verify a Coz.
func ExampleRegisterSigAlg() {
	RegisterSigAlg(exampleSigAlg{})

	key, err := NewKey("ExampleSig")
	if err != nil {
		panic(err)
	}
	cz, err := key.SignPay(&Pay{Alg: key.Alg, Tmb: key.Tmb, Typ: "cyphr.me/msg/create"})
	if err != nil {
		panic(err)
	}
	fmt.Println(key.VerifyCoz(cz))
	// Output:
	// true <nil>
}

// testExtHshAlg implements [HshAlgImpl] for tests using SHA-256.
type testExtHshAlg struct {
	params Params
}

// Params implements [HshAlgImpl].
func (h testExtHshAlg) Params() Params { return h.params }

// Hash implements [HshAlgImpl].
func (h testExtHshAlg) Hash(msg []byte) (B64, error) {
	d := sha256.Sum256(msg)
	return d[:], nil
}

// registerHshForTest registers impl and removes it when t ends so test-only
// hash algs never leak into other tests.
func registerHshForTest(t *testing.T, impl HshAlgImpl) {
	t.Helper()
	RegisterHshAlg(impl)
	name := impl.Params().Name
	t.Cleanup(func() {
		algMu.Lock()
		defer algMu.Unlock()
		next := cloneRegistry(hshSnapshot.Load())
		delete(next, HshAlg(name))
		hshSnapshot.Store(&next)
		delete(Algs, name)
		HshAlgs = slices.DeleteFunc(HshAlgs, func(h HshAlg) bool {
			return h == HshAlg(name)
		})
	})
}

// validTestHshParams returns valid Params for an external test hash alg named
// name.
func validTestHshParams(name string) Params {
	return Params{
		Name:     name,
		Genus:    "TestHshGen",
		Family:   "TestHshFam",
		HashSize: 32,
	}
}

// TestRegisterHshAlgPanics checks that RegisterHshAlg rejects invalid,
// reserved, or duplicate registrations.
func TestRegisterHshAlgPanics(t *testing.T) {
	registerHshForTest(t, testExtHshAlg{params: validTestHshParams("ExtHshDup")})

	mod := func(fn func(*Params)) HshAlgImpl {
		p := validTestHshParams("ExtHshBad")
		fn(&p)
		return testExtHshAlg{params: p}
	}

	cases := []struct {
		name string
		impl HshAlgImpl
	}{
		{"nil impl", nil},
		{"empty name", testExtHshAlg{params: validTestHshParams("")}},
		{"UnknownAlg", testExtHshAlg{params: validTestHshParams(string(UnknownAlg))}},
		{"UnknownSEAlg", testExtHshAlg{params: validTestHshParams(string(UnknownSEAlg))}},
		{"UnknownSigAlg", testExtHshAlg{params: validTestHshParams(string(UnknownSigAlg))}},
		{"UnknownHshAlg", testExtHshAlg{params: validTestHshParams(string(UnknownHshAlg))}},
		{"colon", testExtHshAlg{params: validTestHshParams("Ext:Hsh")}},
		{"coz", testExtHshAlg{params: validTestHshParams("coz")}},
		{"core hash", testExtHshAlg{params: validTestHshParams(string(SHA256))}},
		{"core sig", testExtHshAlg{params: validTestHshParams(string(ES256))}},
		{"duplicate", testExtHshAlg{params: validTestHshParams("ExtHshDup")}},
		{"other hash", mod(func(p *Params) { p.Hash = SHA512 })},
		{"zero size", mod(func(p *Params) { p.HashSize = 0 })},
		{"empty genus", mod(func(p *Params) { p.Genus = "" })},
		{"unknown genus", mod(func(p *Params) { p.Genus = UnknownGenAlg })},
		{"empty family", mod(func(p *Params) { p.Family = "" })},
		{"unknown family", mod(func(p *Params) { p.Family = UnknownFamAlg })},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: RegisterHshAlg did not panic", tc.name)
				}
			}()
			RegisterHshAlg(tc.impl)
		})
	}
}

// TestRegisterHshAlgEndToEnd checks that a registered external hash alg with a
// custom family and genus works across Coz's API, including as the Hash of a
// registered external signing alg.
func TestRegisterHshAlgEndToEnd(t *testing.T) {
	const hsh = "ExtHsh1"
	registerHshForTest(t, testExtHshAlg{params: validTestHshParams(hsh)})

	// Parse, HshAlgs, Algs, Params, Size, and Hash.
	if got := Parse(hsh); got != Alg(hsh) {
		t.Fatalf("Parse(%q) = %q", hsh, got)
	}
	var h HshAlg
	h.Parse(hsh)
	if h != HshAlg(hsh) || ParseHashAlg(hsh) != HshAlg(hsh) {
		t.Fatalf("HshAlg.Parse(%q) = %q", hsh, h)
	}
	if !slices.Contains(HshAlgs, HshAlg(hsh)) || Algs[hsh] != Alg(hsh) {
		t.Fatalf("Algs/HshAlgs missing %q", hsh)
	}
	a := Alg(hsh)
	if a.Use() != HshUse || a.Hash() != HshAlg(hsh) || a.Genus() != "TestHshGen" || a.Family() != "TestHshFam" {
		t.Fatalf("Use/Hash/Genus/Family = %q / %q / %q / %q", a.Use(), a.Hash(), a.Genus(), a.Family())
	}
	p := a.Params()
	if p.HashSize != 32 || p.HashSizeB64 != 43 {
		t.Fatalf("unexpected Params: %+v", p)
	}
	got, err := Hash(HshAlg(hsh), []byte("abc"))
	want := sha256.Sum256([]byte("abc"))
	if err != nil || !bytes.Equal(got, want[:]) {
		t.Fatalf("Hash = %x, %v", got, err)
	}
	if alg, _, err := ParseDigest(hsh + ":" + got.String()); err != nil || alg != Alg(hsh) {
		t.Fatalf("ParseDigest = %q, %v", alg, err)
	}

	// A signing alg that uses the external hash.
	const sig = "ExtSigHsh1"
	sp := validTestParams(sig)
	sp.Hash = HshAlg(hsh)
	registerForTest(t, sig, testExtAlg{params: sp})
	if Alg(sig).Hash() != HshAlg(hsh) || Alg(sig).Params().HashSize != 32 {
		t.Fatalf("%s Hash = %q", sig, Alg(sig).Hash())
	}
	k, err := NewKey(SEAlg(sig))
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	if err := k.Consistent(); err != nil {
		t.Fatalf("Consistent: %v", err)
	}
	cz, err := k.SignPay(&Pay{Alg: k.Alg, Tmb: k.Tmb, Typ: "cyphr.me/msg/create"})
	if err != nil {
		t.Fatalf("SignPay: %v", err)
	}
	if ok, err := k.VerifyCoz(cz); !ok || err != nil {
		t.Fatalf("VerifyCoz = %v, %v", ok, err)
	}
	rvk, err := k.Revoke()
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if ok, err := k.VerifyCoz(rvk); !ok || err != nil {
		t.Fatalf("VerifyCoz(revoke) = %v, %v", ok, err)
	}
}

// exampleHshAlg implements [HshAlgImpl] using SHA-256 for ExampleRegisterHshAlg.
type exampleHshAlg struct{}

var _ HshAlgImpl = exampleHshAlg{}

// Params implements [HshAlgImpl].
func (exampleHshAlg) Params() Params {
	return Params{
		Name: "ExampleHash", Genus: "ExampleGen", Family: "ExampleFam",
		HashSize: 32,
	}
}

// Hash implements [HshAlgImpl].
func (exampleHshAlg) Hash(msg []byte) (B64, error) {
	d := sha256.Sum256(msg)
	return d[:], nil
}

// ExampleRegisterHshAlg demonstrates registering an external hash algorithm
// and hashing a message with it.
func ExampleRegisterHshAlg() {
	RegisterHshAlg(exampleHshAlg{})

	digest, err := Hash("ExampleHash", []byte("hello"))
	fmt.Println(digest, err)
	fmt.Println(Parse("ExampleHash").Params().HashSize)
	// Output:
	// LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ <nil>
	// 32
}

// TestRegisterSymSigAlgReservedNames checks that RegisterSymSigAlg rejects
// `alg` labels containing ":" or named "coz".
func TestRegisterSymSigAlgReservedNames(t *testing.T) {
	for _, name := range []SigAlg{"Ext:Sym", "coz"} {
		t.Run(string(name), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("%q: RegisterSymSigAlg did not panic", name)
				}
			}()
			p := SymSigAlgParams{Family: "TestFam", Genus: "TestHMAC", Hash: SHA256, PrvSize: 32, SigSize: 32}
			RegisterSymSigAlg(name, p, testHMAC{})
		})
	}
}
