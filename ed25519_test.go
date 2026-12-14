package coz

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// Test_ed25519Malleability checks rejection of S >= L and demonstrates that the
// implementation is not malleable. The malleable form was generated using
// https://slowli.github.io/ed25519-quirks/malleability.
func Test_ed25519Malleability(t *testing.T) {
	msg := []byte("Hello, world!")
	// Public key b64ut: 6ySOZK7GdGzY-AJvpRwNyWOD4RtWGB4rDJCD0MLCG-M
	// Public key ub64p: 6ySOZK7GdGzY+AJvpRwNyWOD4RtWGB4rDJCD0MLCG+M=
	// Public key Hex: 85B3AC41C8A2F1D1CD1E684169E67253F26D1862605ACB615D2D4E0CC44941AA
	//
	// seed || pub key form:
	// Hex: 85B3AC41C8A2F1D1CD1E684169E67253F26D1862605ACB615D2D4E0CC44941AAEB248E64AEC6746CD8F8026FA51C0DC96383E11B56181E2B0C9083D0C2C21BE3
	// ub64p: hbOsQcii8dHNHmhBaeZyU/JtGGJgWsthXS1ODMRJQarrJI5krsZ0bNj4Am+lHA3JY4PhG1YYHisMkIPQwsIb4w==
	//
	// Seed:
	// ub64p: hbOsQcii8dHNHmhBaeZyU/JtGGJgWsthXS1ODMRJQao=
	pri := ed25519.NewKeyFromSeed(MustDecode("hbOsQcii8dHNHmhBaeZyU_JtGGJgWsthXS1ODMRJQao"))
	p := pri.Public()
	pub, ok := p.(ed25519.PublicKey)
	if !ok {
		return
	}
	k := &Key{Alg: SEAlg(Ed25519), Pub: B64(pub)}

	// ub64p: WA8oFP3rnGa/Fbcei89ztetTEJ921iOLgPlUbww2ZbyHq3pYD/ZN5mpUC7iBXMJdzM7zV1nbi0TSzbFpAk4ACA==
	canonical := MustDecode("WA8oFP3rnGa_Fbcei89ztetTEJ921iOLgPlUbww2ZbyHq3pYD_ZN5mpUC7iBXMJdzM7zV1nbi0TSzbFpAk4ACA")
	if !ed25519.Verify(pub, msg, canonical) || !k.Verify(msg, canonical) {
		t.Errorf("canonical signature was rejected")
	}

	// Alternative, malleable form. S is outside [0, L).
	malleable := MustDecode("WA8oFP3rnGa_Fbcei89ztetTEJ921iOLgPlUbww2Zbx0f3C1KVlgPkHxAltgVqFyzM7zV1nbi0TSzbFpAk4AGA")
	if ed25519.Verify(pub, msg, malleable) || k.Verify(msg, malleable) {
		t.Errorf("malleable signature with S >= L was accepted")
	}
}

// Test_ed25519LowOrder checks that a low-order signature is accepted.
// A is the identity and R is the order-2 point (0, -1), with S = 0.
// [8]R = [8]([S]B - [k]A) holds because both points have order dividing 8.
// crypto/ed25519.Verify checks [S]B = R + [k]A and rejects this signature.
func Test_ed25519LowOrder(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	order2 := []byte{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}
	sig := make([]byte, 64)
	copy(sig[:32], order2)
	msg := []byte("coze")

	if ed25519.Verify(identity, msg, sig) {
		t.Fatal("crypto/ed25519 accepted a low-order signature")
	}
	k := &Key{Alg: SEAlg(Ed25519), Pub: B64(identity)}
	if !k.Verify(msg, B64(sig)) {
		t.Error("Ed25519 rejected a low-order signature")
	}
}

// TestEd25519phZIP215 tests that Ed25519ph follows the same cofactored ZIP-215
// rules as Ed25519. A and R are the identity or the order-2 point, so
// [8]R = [8]([S]B - [k]A) holds. Only "low-order" fails cofactorless
// crypto/ed25519; "S=L" is rejected only by the S < L check.
func TestEd25519phZIP215(t *testing.T) {
	id := mustHex("0100000000000000000000000000000000000000000000000000000000000000")
	// y = p + 1 is a non-canonical encoding of the identity.
	idNC := mustHex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	order2 := mustHex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	zero := make(B64, 32)
	// L is the group order, so S = L is the smallest S that is out of range.
	l := mustHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")

	tests := []struct {
		name string
		pub  B64
		r    B64
		s    B64
		want bool
	}{
		{"low-order", id, order2, zero, true},
		{"S=0", id, id, zero, true},
		{"non-canonical A", idNC, id, zero, true},
		{"non-canonical R", id, idNC, zero, true},
		{"S=L", id, id, l, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &Key{Alg: SEAlg(Ed25519ph), Pub: tt.pub}
			sig := append(append(B64{}, tt.r...), tt.s...)
			if got := k.Verify([]byte("coze"), sig); got != tt.want {
				t.Errorf("Verify = %v, want %v", got, tt.want)
			}
		})
	}
}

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
