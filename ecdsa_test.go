package coz

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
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
	// cad instead of H(cad).
	v08GoldenSig := MustDecode("OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg")
	if !ecdsa.Verify(pub, cad, new(big.Int).SetBytes(v08GoldenSig[:32]), new(big.Int).SetBytes(v08GoldenSig[32:])) {
		t.Fatal("v0.8 GoldenSig should be over raw cad")
	}
	if GoldenKey.Verify(cad, v08GoldenSig) {
		t.Error("Verify should reject pre-1.0 sig over raw cad")
	}
}

// Test_lowS tests to make sure generated ECDSA keys are low-s and not high-s.
func Test_lowS(t *testing.T) {
	d, err := Hash(SHA512, []byte("7AtyaCHO2BAG06z0W1tOQlZFWbhxGgqej4k9-HWP3DE-zshRbrE-69DIfgY704_FDYez7h_rEI1WQVKhv5Hd5Q"))
	if err != nil {
		panic(err)
	}

	// Tests runs 512 times (4 * 128)
	algs := []SigAlg{ES224, ES256, ES384, ES512, ES256k}
	for i := 0; i < 128; i++ {
		for _, alg := range algs {
			ck, err := NewSigningKey(alg)
			if err != nil {
				panic(err)
			}
			sig, err := ck.Sign(d)
			if err != nil {
				panic(err)
			}

			size := ck.Alg.SigAlg().SigSize() / 2
			s := big.NewInt(0).SetBytes(sig[size:])
			ls, err := IsLowS(ck, s)
			if err != nil {
				panic(err)
			}
			if !ls {
				t.Errorf("Signature was not low-s")
			}
		}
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
			if low, err := IsLowS(k, s); err != nil || !low {
				t.Fatalf("Sign produced high-S: %v", err)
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

// Test_curveOrder tests that the curve order values are correct.
func Test_curveOrder(t *testing.T) {
	algs := []SigAlg{
		ES224,
		ES256,
		ES384,
		ES512,
		ES256k,
	}

	s := ""
	for _, a := range algs {
		hexSize := Alg(a).Params().PubSize
		s += fmt.Sprintf("%0"+strconv.Itoa(hexSize)+"X\n", curveOrders[a])
	}
	s += "\n"
	for _, a := range algs {
		hexSize := Alg(a).Params().PubSize
		s += fmt.Sprintf("%0"+strconv.Itoa(hexSize)+"X\n", curveHalfOrders[a])
	}

	golden := `FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D
FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

7FFFFFFFFFFFFFFFFFFFFFFFFFFF8B51705C781F09EE94A2AE2E151E
7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE3B1A6C0FA1B96EFAC0D06D9245853BD76760CB5666294B9
00FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD28C343C1DF97CB35BFE600A47B84D2E81DDAE4DC44CE23D75DB7DB8F489C3204
7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
`
	if s != golden {
		t.Errorf("incorrect curve order values")
	}
}

// TestECDSAInvalidPub tests that ECDSA public keys not on the curve are
// rejected.  Coz depends on the standard library's on-curve check
// (ecdsa.ParseUncompressedPublicKey); these cases guard against a regression
// there, in either direction.  See Cyphrme/Coz#44.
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
}
