package coz

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// mustHex decodes a hex string and panics on error.
func mustHex(s string) B64 {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// TestEd25519ph tests the RFC 8032 section 7.3 "abc" vector.  Coz's digest is
// the message M, here "abc".
func TestEd25519ph(t *testing.T) {
	prv := mustHex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
	pub := mustHex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
	wantSig := mustHex("98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41" +
		"31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406")
	digest := []byte("abc")

	k := &Key{Alg: SEAlg(Ed25519ph), Pub: pub, Prv: prv}
	sig, err := k.Sign(digest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, wantSig) {
		t.Errorf("sig mismatch\n got: %x\nwant: %x", sig, wantSig)
	}
	if !k.Verify(digest, wantSig) {
		t.Error("Ed25519ph failed to verify the RFC 8032 vector")
	}

	// Same key and digest as plain Ed25519: signatures differ and do not
	// cross-verify.
	plain := &Key{Alg: SEAlg(Ed25519), Pub: pub, Prv: prv}
	sigPlain, err := plain.Sign(digest)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sigPlain, sig) {
		t.Fatal("Ed25519 and Ed25519ph signatures are equal")
	}
	if !plain.Verify(digest, sigPlain) {
		t.Fatal("Ed25519 signature failed to verify")
	}
	if plain.Verify(digest, wantSig) {
		t.Error("Ed25519 verified an Ed25519ph signature")
	}
	if k.Verify(digest, sigPlain) {
		t.Error("Ed25519ph verified an Ed25519 signature")
	}
}
