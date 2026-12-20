package coz

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
)

// testHS256 is a test symmetric signing alg, registered only by tests.
const testHS256 SigAlg = "TEST-HS256"

// testHMAC implements [SymSigAlgImpl] with HMAC-SHA-256.
type testHMAC struct{}

// Sign implements [SymSigAlgImpl].
func (testHMAC) Sign(prv, digest B64) (B64, error) {
	m := hmac.New(sha256.New, prv)
	m.Write(digest)
	return m.Sum(nil), nil
}

// Verify implements [SymSigAlgImpl].
func (testHMAC) Verify(prv, digest, sig B64) bool {
	s, _ := testHMAC{}.Sign(prv, digest)
	return hmac.Equal(s, sig)
}

// registerSymForTest registers the test symmetric signing alg and removes it
// when t ends.
func registerSymForTest(t *testing.T) {
	t.Helper()
	RegisterSymSigAlg(testHS256, SymSigAlgParams{Family: "TestFam", Genus: "TestHMAC", Hash: SHA256, PrvSize: 32, SigSize: 32}, testHMAC{})
	t.Cleanup(func() {
		algMu.Lock()
		defer algMu.Unlock()
		s := cloneRegistry(symSigSnapshot.Load())
		delete(s, testHS256)
		symSigSnapshot.Store(&s)
		delete(Algs, string(testHS256))
		SigAlgs = slices.DeleteFunc(SigAlgs, func(a SigAlg) bool { return a == testHS256 })
	})
}

// TestSymKey checks symmetric key generation, thumbprint, Consistent, and
// alg lookups.
func TestSymKey(t *testing.T) {
	registerSymForTest(t)
	alg := SEAlg(testHS256)
	k, err := NewKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Pub) != 0 || len(k.Prv) != 32 || k.Now == 0 {
		t.Fatalf("%s key = %+v", alg, k)
	}
	m := hmac.New(sha256.New, k.Prv)
	m.Write([]byte(`{"alg":"` + string(alg) + `"}`))
	if !bytes.Equal(k.Tmb, m.Sum(nil)) {
		t.Errorf("%s tmb = %x, want HMAC(prv, {alg})", alg, k.Tmb)
	}
	if alg.PubSize() != 0 || alg.PrvSize() != 32 || alg.Hash() != SHA256 || Alg(alg).Family() != "TestFam" {
		t.Errorf("%s params wrong", alg)
	}
	if Alg(alg).Use() != SigUse || alg.SigAlg() != testHS256 || testHS256.SigSize() != 32 {
		t.Error("Use/SigAlg/SigSize wrong")
	}
	b, err := Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	var k2 Key
	if err := k2.UnmarshalJSON(b); err != nil || !bytes.Equal(k2.Tmb, k.Tmb) {
		t.Errorf("%s unmarshal = %v", alg, err)
	}

	bad := *k
	bad.Pub = B64{1}
	if _, err := Thumbprint(&bad); err == nil || bad.Consistent() == nil {
		t.Errorf("%s accepted pub", alg)
	}
	bad = *k
	bad.Tmb = B64{1}
	if err := bad.Consistent(); !errors.Is(err, ErrTmbMismatch) {
		t.Errorf("%s wrong tmb: %v", alg, err)
	}
	only := Key{Alg: alg, Tmb: k.Tmb}
	if err := only.Consistent(); err != nil {
		t.Errorf("%s tmb-only: %v", alg, err)
	}
}

// TestSymSign checks signing, verification, and revocation with a symmetric
// signing key, including rejections.
func TestSymSign(t *testing.T) {
	registerSymForTest(t)
	k, err := NewSigningKey(testHS256)
	if err != nil {
		t.Fatal(err)
	}
	cz, err := k.SignPay(&Pay{Alg: SEAlg(testHS256), Tmb: k.Tmb, Typ: "cyphr.me/msg/create"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := k.VerifyCoz(cz); !ok || err != nil {
		t.Fatalf("VerifyCoz = %v, %v", ok, err)
	}
	other, _ := NewSigningKey(testHS256)
	if ok, _ := other.VerifyCoz(cz); ok {
		t.Error("VerifyCoz accepted another key")
	}
	cz.Sig[0] ^= 1
	if ok, _ := k.VerifyCoz(cz); ok {
		t.Error("VerifyCoz accepted altered sig")
	}
	withPub := *k
	withPub.Pub = B64{1}
	d := B64{1, 2, 3}
	if _, err := withPub.Sign(d); err == nil || withPub.Verify(d, cz.Sig) {
		t.Error("Sign/Verify accepted pub")
	}

	rvk, err := k.Revoke()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rvk.Pay, []byte(`"pub"`)) || k.Rvk == 0 {
		t.Errorf("revoke pay = %s", rvk.Pay)
	}
	holder := &Key{Alg: k.Alg, Tmb: k.Tmb, Prv: k.Prv}
	if ok, err := holder.VerifyCoz(rvk); !ok || err != nil {
		t.Errorf("VerifyCoz(revoke) = %v, %v", ok, err)
	}
	if _, err := k.SignPay(&Pay{}); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked key signed: %v", err)
	}

	defer func() {
		if recover() == nil {
			t.Error("RegisterSymSigAlg accepted PrvSize 15")
		}
	}()
	RegisterSymSigAlg("TEST-SHORT", SymSigAlgParams{Family: "TestFam", Genus: "TestHMAC", Hash: SHA256, PrvSize: 15, SigSize: 32}, testHMAC{})
}
