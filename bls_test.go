package coz

import (
	"bytes"
	"testing"
)

// blsCad is SHA-256("abc"), the message for the known answers below.
const blsCad = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

// blsOffPub and blsOffSig are compressed points on the curve that are not in the
// order r subgroup, found with py_ecc.
const (
	blsOffPub = "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001" +
		"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	blsOffSig = "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004"
)

// TestBLSKnown checks Go against @noble/curves' min-signature BLS12-381 with
// the basic ciphersuite. `prv` = 1 has the G2 generator as its `pub`.
func TestBLSKnown(t *testing.T) {
	for _, tt := range []struct{ prv, pub, sig string }{
		{
			"0000000000000000000000000000000000000000000000000000000000000001",
			"93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
			"b0881769cc5439bdf31f1f837e3b9ada3ca64899e339ed2418efb879d55a709a178b190ea768ee553048a3a74792904e",
		},
		{
			"56e2b88bd5d23f39f80a707926989a6399454513d7a1c67e700cd2f094b1902e",
			"aba965a52a8741e2b7c97ea05cc9de997497fa717a572db3cb220fe67b5b296690bef96d5fb0e1c2a58d5cac4240079206aa93b2d66e9744ed5edec80719f80bed73d4f26f9b63fee98d80df65b675ea82c5091a627189f4a599918ec5562356",
			"a6d48733ba670f535d90576bf744d66a8e1a27ee43f0b1da90ecbc4fc063422b07a0468076499af65621066b59e8ed69",
		},
	} {
		k := &Key{Alg: SEAlg(BLS12381), Prv: hexb(tt.prv)}
		if !bytes.Equal(k.calcPub(), hexb(tt.pub)) {
			t.Errorf("pub for prv %s = %x, want %s", tt.prv, k.calcPub(), tt.pub)
		}
		k.Pub = hexb(tt.pub)
		sig, err := k.Sign(hexb(blsCad))
		if err != nil || !bytes.Equal(sig, hexb(tt.sig)) {
			t.Errorf("sig for prv %s = %x, %v, want %s", tt.prv, sig, err, tt.sig)
		}
		if !k.Verify(hexb(blsCad), hexb(tt.sig)) {
			t.Errorf("sig for prv %s should verify", tt.prv)
		}
	}
}

// TestBLSReject checks that BLS12-381 rejects `prv`, `pub` and `sig` of the wrong
// length, outside [1, r-1], the identity, outside the subgroup, not compressed
// or with x >= p.
func TestBLSReject(t *testing.T) {
	k, err := NewKey(SEAlg(BLS12381))
	if err != nil {
		t.Fatal(err)
	}
	cad := hexb(blsCad)
	sig, err := k.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Verify(cad, sig) {
		t.Fatal("valid signature should verify")
	}
	// ident is the identity and big is x >= p, each with the compressed flag.
	ident := func(n int) B64 { return append(B64{0xc0}, make(B64, n-1)...) }
	big := func(n int) B64 { return bytes.Repeat([]byte{0xff}, n) }
	flip := func(b B64, i int, m byte) B64 { b = bytes.Clone(b); b[i] ^= m; return b }

	for name, prv := range map[string]B64{
		"prv 0":     make(B64, 32),
		"prv r":     hexb("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"),
		"prv 2^256": big(32),
		"prv 31 B":  k.Prv[:31],
		"prv 33 B":  append(bytes.Clone(k.Prv), 0),
	} {
		if _, err := signBLS(prv, cad); err == nil {
			t.Errorf("%s: signBLS should error", name)
		}
		if calcPubBLS(prv) != nil {
			t.Errorf("%s: calcPubBLS should be nil", name)
		}
	}

	for name, pub := range map[string]B64{
		"pub 95 B":         k.Pub[:95],
		"pub 97 B":         append(bytes.Clone(k.Pub), 0),
		"pub identity":     ident(96),
		"pub off subgroup": hexb(blsOffPub),
		"pub no flag":      flip(k.Pub, 0, 0x80),
		"pub x >= p":       append(B64{0x9f}, big(95)...),
	} {
		bad := &Key{Alg: k.Alg, Pub: pub}
		if _, err := Thumbprint(bad); err == nil {
			t.Errorf("%s: Thumbprint should error", name)
		}
		if bad.Verify(cad, sig) {
			t.Errorf("%s: Verify should fail", name)
		}
	}

	for name, s := range map[string]B64{
		"sig 47 B":         sig[:47],
		"sig 49 B":         append(bytes.Clone(sig), 0),
		"sig identity":     ident(48),
		"sig off subgroup": hexb(blsOffSig),
		"sig no flag":      flip(sig, 0, 0x80),
		"sig x >= p":       append(B64{0x9f}, big(47)...),
		"sig bit flipped":  flip(sig, 20, 1),
	} {
		if k.Verify(cad, s) {
			t.Errorf("%s: Verify should fail", name)
		}
	}
}
