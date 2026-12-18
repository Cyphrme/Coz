package coz

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// testExtAlg is a minimal external [SigAlgImpl] and [PubChecker] for tests.
type testExtAlg struct {
	params Params
}

// Params returns the test algorithm parameters.
func (a testExtAlg) Params() Params { return a.params }

// Generate creates a new key pair for the test algorithm.
func (a testExtAlg) Generate() (prv, pub B64, err error) {
	p, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return []byte(sk[:32]), B64(p), nil
}

// Pub derives the public key for prv.
func (a testExtAlg) Pub(prv B64) B64 {
	return []byte(ed25519.NewKeyFromSeed(prv)[32:])
}

// Sign signs digest with prv.
func (a testExtAlg) Sign(prv, digest B64) (B64, error) {
	return ed25519.Sign(ed25519.NewKeyFromSeed(prv), digest), nil
}

// Verify verifies sig over digest under pub.
func (a testExtAlg) Verify(pub, digest, sig B64) bool {
	return ed25519.Verify(ed25519.PublicKey(pub), digest, sig)
}

// CheckPub rejects an all-zero public key so tests can verify [PubChecker].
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
		delete(algRegistry, SigAlg(name))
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
		{"UnknownSEAlg", testExtAlg{params: validTestParams(string(SEAlgUnknown))}},
		{"UnknownSigAlg", testExtAlg{params: validTestParams(string(UnknownSigAlg))}},
		{"UnknownHshAlg", testExtAlg{params: validTestParams(string(UnknownHshAlg))}},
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

	// PubChecker rejects an all-zero pub in Thumbprint and Consistent.
	bad := &Key{Alg: SEAlg(name), Pub: make(B64, 32)}
	if _, err := Thumbprint(bad); err == nil {
		t.Error("Thumbprint accepted key rejected by PubChecker")
	}
	if err := bad.Consistent(); err == nil {
		t.Error("Consistent accepted key rejected by PubChecker")
	}
}

// exampleSigAlg is a minimal external [SigAlgImpl] for ExampleRegisterSigAlg.
// It uses Ed25519 for its keys and signatures.
type exampleSigAlg struct{}

// Params returns the example algorithm parameters.
func (exampleSigAlg) Params() Params {
	return Params{
		Name: "ExampleSig", Genus: "ExampleGen", Family: "ExampleFam",
		Hash: SHA512, PubSize: 32, PrvSize: 32, SigSize: 64,
	}
}

// Generate creates a new ExampleSig key pair.
func (exampleSigAlg) Generate() (prv, pub B64, err error) {
	p, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return []byte(sk[:32]), B64(p), nil
}

// Pub returns pub for the ExampleSig seed prv.
func (exampleSigAlg) Pub(prv B64) B64 {
	return []byte(ed25519.NewKeyFromSeed(prv)[32:])
}

// Sign signs digest with prv.
func (exampleSigAlg) Sign(prv, digest B64) (B64, error) {
	return ed25519.Sign(ed25519.NewKeyFromSeed(prv), digest), nil
}

// Verify verifies sig over digest under pub.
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
