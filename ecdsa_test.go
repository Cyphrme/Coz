package coz

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// ExampleECDSAToLowSSig demonstrates converting non-coz compliant high S
// signatures to the canonicalized, coz compliant low-S form.
func ExampleECDSAToLowSSig() {
	highSCozies := []string{
		`{"pay":{},"sig":"M7KSc35COCVvY1NBE1_SHghyhjp-E3s0Q4Oy1VWteyqgNf9tIsApPtsUTAXOr5Hu4txTzzLh_zTCL6suQ-Y1Fw"}`,
		`{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg"},"sig":"ZJMjyp3jKXdzrGU_1J511t1VxUEWxZLh8K2nTh7HHqrtzXLIcGurQ9E5iomY9_qrCdpl2lcBlKYNmroFmcOKkQ"}`,
	}

	for _, s := range highSCozies {
		cz := new(Coz)
		err := json.Unmarshal([]byte(s), cz)
		if err != nil {
			panic(err)
		}
		v, _ := GoldenKey.VerifyCoz(cz)
		if v {
			panic("High S coz should not validate.")
		}

		err = ECDSAToLowSSig(&GoldenKey, cz)
		if err != nil {
			panic(err)
		}

		v, _ = GoldenKey.VerifyCoz(cz)
		if !v {
			panic("low-S coz should validate.")
		}

		fmt.Printf("%s\n", cz)
	}

	// Output:
	// {"pay":{},"sig":"M7KSc35COCVvY1NBE1_SHghyhjp-E3s0Q4Oy1VWteypfygCR3T_WwiTrs_oxUG4Q2gqm3nQ1n1Axih-UuHzwOg"}
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg"},"sig":"ZJMjyp3jKXdzrGU_1J511t1VxUEWxZLh8K2nTh7HHqoSMo02j5RUvS7GdXZnCAVUswyU01AWCd7mHxC9Yp-awA"}
}

// TestECDSACadIsMessage checks that a standard ECDSA verifier, with `cad` as
// the message, verifies a Coz ES256 signature, and that Coz rejects a pre-1.0
// signature over the raw `cad`.
func TestECDSACadIsMessage(t *testing.T) {
	cad, pub := MustDecode(GoldenCad), GoldenKey.ToPubEcdsa()
	sig := MustDecode(GoldenSig)
	h := sha256.Sum256(cad)
	if !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("stdlib should verify sig over SHA-256(cad)")
	}

	// v08GoldenSig is GoldenSig from Coz 0.8 (pre-1.0), when ECDSA signed the raw
	// `cad` instead of H(`cad`).
	v08GoldenSig := MustDecode("OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg")
	if !ecdsa.Verify(pub, cad, new(big.Int).SetBytes(v08GoldenSig[:32]), new(big.Int).SetBytes(v08GoldenSig[32:])) {
		t.Fatal("v0.8 GoldenSig should be over raw cad")
	}
	if GoldenKey.Verify(cad, v08GoldenSig) {
		t.Error("Verify should reject pre-1.0 sig over raw cad")
	}
}

// TestECDSALowS checks low-S for every ECDSA alg: Sign produces low-S, the
// high-S form N - s of a valid signature is rejected, and ToLowS and
// ECDSAToLowSSig restore the original low-S signature.
func TestECDSALowS(t *testing.T) {
	// N from the stdlib and dcrd, not curveOrders: a wrong curveOrders entry would
	// cancel out when both building and repairing high-S.
	orders := map[SigAlg]*big.Int{
		ES224:  elliptic.P224().Params().N,
		ES256:  elliptic.P256().Params().N,
		ES384:  elliptic.P384().Params().N,
		ES512:  elliptic.P521().Params().N,
		ES256k: secp256k1.S256().Params().N,
	}
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k} {
		t.Run(string(alg), func(t *testing.T) {
			k, err := NewKey(SEAlg(alg))
			if err != nil {
				t.Fatal(err)
			}
			d, err := Hash(alg.Hash(), []byte("msg"))
			if err != nil {
				t.Fatal(err)
			}
			sig, err := k.Sign(d)
			if err != nil {
				t.Fatal(err)
			}
			size := alg.SigSize() / 2
			r := new(big.Int).SetBytes(sig[:size])
			s := new(big.Int).SetBytes(sig[size:])
			// Sign repeatedly, since a raw signature is high-S about half the time.
			for range 64 {
				sig, _ := k.Sign(d)
				if low, err := IsLowS(k, new(big.Int).SetBytes(sig[size:])); err != nil || !low {
					t.Fatalf("Sign produced high-S: %v", err)
				}
			}
			if !k.Verify(d, sig) {
				t.Fatal("low-S signature rejected")
			}

			highS := new(big.Int).Sub(orders[alg], s)
			high := PadInts(r, highS, alg.SigSize())
			if k.Verify(d, high) {
				t.Fatal("high-S signature accepted")
			}
			repaired := new(big.Int).Set(highS)
			if err := ToLowS(k, repaired); err != nil {
				t.Fatal(err)
			}
			if repaired.Cmp(s) != 0 {
				t.Fatal("ToLowS did not restore the original low-S")
			}
			if !k.Verify(d, PadInts(r, repaired, alg.SigSize())) {
				t.Fatal("repaired signature rejected")
			}

			// Same through ECDSAToLowSSig on a coz.
			cz, err := k.SignPayJSON([]byte(fmt.Sprintf(`{"alg":%q,"msg":"hi"}`, alg)))
			if err != nil {
				t.Fatal(err)
			}
			lowSig := bytes.Clone(cz.Sig)
			cz.Sig = PadInts(new(big.Int).SetBytes(cz.Sig[:size]), new(big.Int).Sub(orders[alg], new(big.Int).SetBytes(cz.Sig[size:])), alg.SigSize())
			if ok, _ := k.VerifyCoz(cz); ok {
				t.Fatal("high-S coz accepted")
			}
			if err := ECDSAToLowSSig(k, cz); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cz.Sig, lowSig) {
				t.Fatal("ECDSAToLowSSig did not restore the original low-S signature")
			}
			if ok, err := k.VerifyCoz(cz); !ok || err != nil {
				t.Fatalf("repaired coz: %t, %v", ok, err)
			}

			// Bad signatures error instead of panicking or passing.
			bad := bytes.Clone(lowSig)
			bad[0] ^= 1
			for name, sig := range map[string]B64{"nil": nil, "short": lowSig[:size], "long": append(bytes.Clone(lowSig), 0), "invalid": bad} {
				if err := ECDSAToLowSSig(k, &Coz{Pay: cz.Pay, Sig: sig}); err == nil {
					t.Errorf("%s: ECDSAToLowSSig should error", name)
				}
			}
		})
	}
}

// Test_curveOrder checks curveOrders and curveHalfOrders against the group
// orders N written out in hex, since those maps are built from library values.
func Test_curveOrder(t *testing.T) {
	for alg, hex := range map[SigAlg]string{
		ES224:  "FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D",
		ES256:  "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
		ES384:  "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
		ES512:  "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
		ES256k: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
	} {
		n, _ := new(big.Int).SetString(hex, 16)
		if curveOrders[alg].Cmp(n) != 0 || curveHalfOrders[alg].Cmp(new(big.Int).Rsh(n, 1)) != 0 {
			t.Errorf("%s: incorrect curve order or half order", alg)
		}
	}
}

// TestECDSAInvalidPub tests that ECDSA public keys not on the curve are
// rejected.  Coz depends on the standard library's on-curve check
// (ecdsa.ParseUncompressedPublicKey); these cases guard against a regression
// there, in either direction.
func TestECDSAInvalidPub(t *testing.T) {
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k} {
		t.Run(string(alg), func(t *testing.T) {
			good, err := NewKey(SEAlg(alg))
			if err != nil {
				t.Fatal(err)
			}
			d, _ := Hash(good.Alg.Hash(), []byte("msg"))
			sig, err := good.Sign(d)
			if err != nil {
				t.Fatal(err)
			}
			pub := func(p B64) *Key { return &Key{Alg: SEAlg(alg), Pub: p} }
			if err := pub(good.Pub).Consistent(); err != nil || !pub(good.Pub).Verify(d, sig) {
				t.Fatalf("valid pub rejected: %v", err)
			}

			offCurve := slices.Clone(good.Pub)
			offCurve[len(offCurve)-1] ^= 1
			bad := []struct {
				name string
				pub  B64
			}{
				{"all zeros (off curve)", make(B64, len(good.Pub))},
				{"off curve", offCurve},
				{"out of range (all 0xff)", slices.Repeat([]byte{0xff}, len(good.Pub))},
			}
			for _, b := range bad {
				if pub(b.pub).Consistent() == nil {
					t.Errorf("%s: Consistent should error", b.name)
				}
				if pub(b.pub).Verify(d, sig) {
					t.Errorf("%s: Verify should be false", b.name)
				}
				j := fmt.Sprintf(`{"alg":%q,"pub":%q}`, alg, b.pub.String())
				if json.Unmarshal([]byte(j), new(Key)) == nil {
					t.Errorf("%s: Unmarshal should error", b.name)
				}
			}
		})
	}

	// Sign errors with KEY on a zero or out-of-range ECDSA `prv`.
	for _, alg := range []SigAlg{ES256, ES384, ES512} {
		for name, prv := range map[string]B64{
			"zero":     make(B64, SEAlg(alg).PrvSize()),
			"all 0xff": slices.Repeat([]byte{0xff}, SEAlg(alg).PrvSize()),
		} {
			k := &Key{Alg: SEAlg(alg), Prv: prv}
			if _, err := k.Sign(B64("cad")); !errors.Is(err, ErrKey) {
				t.Errorf("%s %s: want %s, got %v", alg, name, ErrKey, err)
			}
		}
	}
}

// TestECDSAHelpers checks that ToPubEcdsa, IsLowS, ToLowS, and ECDSAToLowSSig
// handle edge cases without panicking or changing coz on error.
func TestECDSAHelpers(t *testing.T) {
	k, err := NewKey(SEAlg(ES256))
	if err != nil {
		t.Fatal(err)
	}

	// ToPubEcdsa returns nil on a short `pub` or a key with no stdlib curve.
	if k.ToPubEcdsa() == nil {
		t.Error("ToPubEcdsa returned nil for a valid ES256 key")
	}
	for name, bad := range map[string]*Key{
		"short pub": {Alg: SEAlg(ES256), Pub: k.Pub[:10]},
		"long pub":  {Alg: SEAlg(ES256), Pub: append(bytes.Clone(k.Pub), 0)},
		"empty pub": {Alg: SEAlg(ES256)},
		"ES256k":    {Alg: SEAlg(ES256k), Pub: make(B64, SEAlg(ES256k).PubSize())},
		"Ed25519":   {Alg: SEAlg(Ed25519), Pub: make(B64, 32)},
	} {
		if bad.ToPubEcdsa() != nil {
			t.Errorf("%s: ToPubEcdsa should return nil", name)
		}
	}

	// IsLowS and ToLowS error on s outside [0, N) and (0, N).
	n := curveOrders[ES256]
	for _, s := range []*big.Int{nil, big.NewInt(-1), n, new(big.Int).Add(n, big.NewInt(1))} {
		if _, err := IsLowS(k, s); err == nil {
			t.Errorf("IsLowS(%v) should error", s)
		}
	}
	for _, s := range []*big.Int{nil, big.NewInt(-1), big.NewInt(0), new(big.Int).Set(n), new(big.Int).Add(n, big.NewInt(1))} {
		v := new(big.Int)
		if s != nil {
			v.Set(s)
		}
		if err := ToLowS(k, s); err == nil || (s != nil && s.Cmp(v) != 0) {
			t.Errorf("ToLowS(%v) = %v, s is now %v; want error and s unchanged", v, err, s)
		}
	}
	if low, err := IsLowS(k, big.NewInt(0)); err != nil || !low {
		t.Errorf("IsLowS(0) = %t, %v", low, err)
	}

	// An external ECDSA `alg` has no known curve order, so IsLowS and ToLowS error.
	p := validTestParams("ExtECDSA")
	p.Genus = ECDSA
	registerForTest(t, "ExtECDSA", testExtAlg{params: p})
	ext := &Key{Alg: "ExtECDSA"}
	if _, err := IsLowS(ext, big.NewInt(1)); err == nil {
		t.Error("IsLowS should error for an external ECDSA alg")
	}
	if err := ToLowS(ext, big.NewInt(1)); err == nil {
		t.Error("ToLowS should error for an external ECDSA alg")
	}

	// ECDSAToLowSSig leaves coz unchanged when the signature does not verify,
	// and succeeds when `czd` is set for the high-S `sig`.
	cz, err := k.SignPayJSON([]byte(`{"alg":"ES256","msg":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	low := bytes.Clone(cz.Sig)
	highS := new(big.Int).Sub(n, new(big.Int).SetBytes(cz.Sig[32:]))
	high := PadInts(new(big.Int).SetBytes(cz.Sig[:32]), highS, 64)

	bad := &Coz{Pay: cz.Pay, Sig: bytes.Clone(high)}
	bad.Sig[0] ^= 1
	before := bytes.Clone(bad.Sig)
	if err := ECDSAToLowSSig(k, bad); err == nil || !bytes.Equal(bad.Sig, before) {
		t.Errorf("invalid sig: err %v, sig changed %t", err, !bytes.Equal(bad.Sig, before))
	}

	cz.Sig = bytes.Clone(high)
	if err := cz.MetaWithAlg(k.Alg); err != nil {
		t.Fatal(err)
	}
	highCzd := bytes.Clone(cz.Czd)
	if err := ECDSAToLowSSig(k, cz); err != nil {
		t.Fatalf("ECDSAToLowSSig with czd set: %v", err)
	}
	if !bytes.Equal(cz.Sig, low) || bytes.Equal(cz.Czd, highCzd) {
		t.Fatal("ECDSAToLowSSig did not restore low-S sig and recompute czd")
	}
	if ok, err := k.VerifyCoz(cz); !ok || err != nil {
		t.Fatalf("repaired coz with czd: %t, %v", ok, err)
	}
}
