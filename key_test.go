package coz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

var GoldenKey = Key{
	Alg: SEAlg(ES256),
	Tag: "Zami's Majuscule Key.",
	Now: 1623132000,
	Pub: MustDecode("2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"),
	Prv: MustDecode("bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA"),
	Tmb: MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
}

const GoldenKeyString = `{
	"alg":"ES256",
	"now":1623132000,
	"tag":"Zami's Majuscule Key.",
	"prv":"bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA",
	"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
	"pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"
}`

// The last byte in Prv was changed from 80 (b64ut "VA"), to 81 (b64ut "VE),
// making it invalid. Note that Base64 needs to be to "E", not "B" through "D"
// for it to be effective as "B" through "D" is non-canonical base64 encoding
// and may decode to the same byte string.
var GoldenKeyBadD = Key{
	Alg: SEAlg(ES256),
	Tag: "GoldenKeyBadD",
	Now: 1623132000,
	Pub: MustDecode("2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"),
	Prv: MustDecode("bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVE"),
	Tmb: MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
}

// The last byte in X was changed from 230 (b64ut "5g") to 231 (b64ut
// "5w") , making it invalid. See documentation on GoldenKeyBadD.
var GoldenKeyBadX = Key{
	Alg: SEAlg(ES256),
	Tag: "GoldenKeyBadX",
	Now: 1623132000,
	Pub: MustDecode("2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5w"),
	Prv: MustDecode("bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVE"),
	Tmb: MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
}

var (
	GoldenTmb = "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"
	GoldenCad = "XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU"
	GoldenCzd = "pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI"
	GoldenSig = "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"
)

var GoldenPay = `{
	"msg": "Coz is a cryptographic JSON messaging specification.",
	"alg": "ES256",
	"now": 1623132000,
	"tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
	"typ": "cyphr.me/msg/create"
 }`

var GoldenCoz = `{
	"pay":` + GoldenPay + `,
	"sig": "` + GoldenSig + `"
 }`

// Encapsulated coz.
var GoldenECoz = `{
	"coz":` + GoldenCoz + `
}`

var GoldenCozWKey = `{
	"pay": ` + GoldenPay + `,
	"key": ` + GoldenKeyString + `,
	"sig": "` + GoldenSig + `"
 }`

var GoldenEmptyCoz = json.RawMessage(`{
	"pay":{},
	"sig":"sLX9D--2drUaFOb0CLMr8g6H2BBUYT6LrgKnck2uvgMcRAJFVYMOgqduZawJeRUDGNMb1pxFDAEijIdowEKKCg"
}`)

var GoldenCozNoAlg = json.RawMessage(`{
	"pay": {
			"msg": "Coz is a cryptographic JSON messaging specification.",
			"now": 1623132000,
			"tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
			"typ": "cyphr.me/msg/create"
	},
	"sig": "bTrXoFslrbHcGWLpw935tl640ej8Wcb3AWFdHBp8zOo9KVTcP3iBjgKddEx9ZkFwDvzqwA6faHgpuM07pPsn9w"
}`)

var GoldenPayNoAlg = json.RawMessage(`{
			"msg": "Coz is a cryptographic JSON messaging specification.",
			"now": 1623132000,
			"tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
			"typ": "cyphr.me/msg/create"
	}`)

// CustomStruct is for examples demonstrating Pay/Coz with custom structs.
type CustomStruct struct {
	Msg string `json:"msg,omitempty"`
}

// ExampleKey_String demonstrates printing a Key.
func ExampleKey_String() {
	fmt.Printf("%s\n", GoldenKey)

	// Output:
	// {"alg":"ES256","prv":"bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA","now":1623132000,"tag":"Zami's Majuscule Key.","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"}
}

// ExampleKey_jsonUnmarshal tests unmarshalling a Coz key.
func ExampleKey_jsonUnmarshal() {
	Key := new(Key)
	err := json.Unmarshal([]byte(GoldenKeyString), Key)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%+v\n", Key)

	// Output:
	//{"alg":"ES256","prv":"bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA","now":1623132000,"tag":"Zami's Majuscule Key.","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"}
}

// ExampleKey_jsonMarshal demonstrates JSON marshaling of a Key.
func ExampleKey_jsonMarshal() {
	b, err := Marshal(GoldenKey)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", string(b))

	// Output:
	//{"alg":"ES256","prv":"bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA","now":1623132000,"tag":"Zami's Majuscule Key.","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"}
}

// ExampleKey_Thumbprint demonstrates recalculating [Key.Tmb] with Key.Thumbprint.
func ExampleKey_Thumbprint() {
	gk2 := GoldenKey   // Make a copy.
	gk2.Tmb = []byte{} // Set to empty to ensure recalculation.
	err := gk2.Thumbprint()
	fmt.Println(gk2.Tmb, err)

	// Output:
	// U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg <nil>
}

// ExampleThumbprint demonstrates computing a key's thumbprint.
func ExampleThumbprint() {
	fmt.Println(Thumbprint(&GoldenKey))
	// Output: U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg <nil>
}

// ExampleKey_Sign demonstrates signing a digest with Key.Sign.
func ExampleKey_Sign() {
	// Manual signing of an empty pay, {"pay":{},"sig":"gPqXbN..."}, is a valid
	// Coz.  In this case, it would be better to use SignPayJSON.
	d, err := Hash(GoldenKey.Alg.Hash(), []byte("{}"))
	if err != nil {
		panic(err)
	}
	sig, err := GoldenKey.Sign(d)
	if err != nil {
		panic(err)
	}
	fmt.Println(GoldenKey.Verify(d, sig))

	// Signing a previously known `cad`.
	cad := MustDecode(GoldenCad)
	sig, err = GoldenKey.Sign(cad)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%v\n", GoldenKey.Verify(cad, sig))

	// Output:
	// true
	// true
}

// ExampleKey_SignPay demonstrates signing a [Pay] with `msg`, and verifying
// the result.
func ExampleKey_SignPay() {
	pay := Pay{
		Alg: SEAlg(ES256),
		Now: 1623132000, // Static for demonstration.  Use time.Now().Unix().
		Tmb: MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
		Typ: "cyphr.me/msg",
		Msg: "Coz is a cryptographic JSON messaging specification.",
	}

	coz, err := GoldenKey.SignPay(&pay)
	if err != nil {
		panic(err)
	}

	fmt.Println(GoldenKey.VerifyCoz(coz))

	// Output: true <nil>
}

// ExampleKey_SignPayJSON demonstrates signing a JSON payload with Key.SignPayJSON.
func ExampleKey_SignPayJSON() {
	coz, err := GoldenKey.SignPayJSON(json.RawMessage(GoldenPay))
	if err != nil {
		panic(err)
	}
	fmt.Println(GoldenKey.VerifyCoz(coz))

	// Output: true <nil>
}

// ExampleKey_SignPayJSON_empty demonstrates signing of an empty pay,
// {"pay":{},"sig":"gPqXbN..."}, is valid.
func ExampleKey_SignPayJSON_empty() {
	coz, err := GoldenKey.SignPayJSON([]byte("{}"))
	if err != nil {
		panic(err)
	}
	fmt.Println(GoldenKey.VerifyCoz(coz))

	// Output: true <nil>
}

// ExampleKey_Verify_empty demonstrates the verification of the empty pay coz from the README.
func ExampleKey_Verify_empty() {
	cz := new(Coz)
	err := json.Unmarshal(GoldenEmptyCoz, cz)
	if err != nil {
		panic(err)
	}
	fmt.Println(GoldenKey.VerifyCoz(cz))

	// Output: true <nil>
}

// ExampleKey_unmarshal demonstrates that unmarshal generates [Key.Tmb] from [Key.Pub].
func ExampleKey_unmarshal() {
	var GoldenPukNoTmb = json.RawMessage(`{
		"alg":"ES256",
		"now":1623132000,
		"tag":"Zami's Majuscule Key.",
		"pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"
	}`)
	czk := new(Key)
	err := json.Unmarshal(GoldenPukNoTmb, czk)
	if err != nil {
		panic(err)
	}
	fmt.Println(czk)
	// Output:
	//  {"alg":"ES256","now":1623132000,"tag":"Zami's Majuscule Key.","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"}
}

// ExampleKey_UnmarshalJSON_duplicate demonstrates that unmarshalling a Key that has duplicate field
// names results in an error.
func ExampleKey_UnmarshalJSON_duplicate() {
	k := &Key{}
	msg := []byte(`{"alg":"ES256","alg":"ES256"}`)
	err := json.Unmarshal(msg, k)
	fmt.Println(err)

	// Output:
	// /alg: duplicate field
}

// ExampleKey_SignCoz demonstrates signing a Coz with Key.SignCoz.
func ExampleKey_SignCoz() {
	cz := new(Coz)
	cz.Pay = json.RawMessage(GoldenPay)
	err := GoldenKey.SignCoz(cz)
	if err != nil {
		panic(err)
	}

	fmt.Println(GoldenKey.VerifyCoz(cz))

	// Output: true <nil>
}

// ExampleKey_Verify demonstrates verifying a digest and signature.
func ExampleKey_Verify() {
	fmt.Println(GoldenKey.Verify(MustDecode(GoldenCad), MustDecode(GoldenSig)))

	// Output: true
}

// ExampleKey_VerifyCoz demonstrates verifying a Coz.
func ExampleKey_VerifyCoz() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	fmt.Println(GoldenKey.VerifyCoz(cz))

	// Output: true <nil>
}

// ExampleKey_Valid demonstrates Valid on a good Coz key and a bad Coz key.
func ExampleKey_Valid() {
	fmt.Println(GoldenKey.Valid(), GoldenKeyBadD.Valid())

	// Output: true false
}

// ExampleNewSigningKey_valid demonstrates that NewSigningKey returns a valid key.
func ExampleNewSigningKey_valid() {
	ck, err := NewSigningKey(ES256)
	if err != nil {
		panic(err)
	}
	fmt.Println(ck.Valid())

	// Output: true
}

// ExampleNewSigningKey demonstrates generating signing keys for several algs.
func ExampleNewSigningKey() {
	algs := []SigAlg{
		ES224,
		ES256,
		ES384,
		ES512,
		ES256k,
		Ed25519,
		Ed448,
		BLS12381,
		MLDSA65Ed25519,
	}

	for _, alg := range algs {
		Key, err := NewSigningKey(alg)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s, %t\n", Key.Alg, Key.Valid())
	}

	// Output:
	// ES224, true
	// ES256, true
	// ES384, true
	// ES512, true
	// ES256k, true
	// Ed25519, true
	// Ed448, true
	// BLS12-381, true
	// MLDSA65-Ed25519, true
}

// ExampleNewSigningKey_bad demonstrates that NewSigningKey rejects a non-signing `alg`.
func ExampleNewSigningKey_bad() {
	fmt.Println(NewSigningKey(SigAlg(SHA256))) // Invalid signing alg, fails.

	// Output: <nil> NewKey: unsupported alg "SHA-256"
}

// ExampleKey_Consistent demonstrates the expectations from Consistent() when
// different key fields appear.  Note that some calls to Consistent() pass on
// _invalid_ keys depending on given fields.
func ExampleKey_Consistent() {
	// helper print function
	tf := func(err ...error) {
		for i, e := range err {
			if e != nil {
				fmt.Printf("%t", false)
			} else {
				fmt.Printf("%t", true)
			}
			if i < len(err)-1 {
				fmt.Printf(", ")
			}
		}
	}

	keys := []Key{GoldenKeyBadD, GoldenKeyBadX, GoldenKey}
	// Test new keys.  These keys should pass every test.
	algs := []string{"ES224", "ES256", "ES384", "ES512", "ES256k", "Ed25519"}
	for _, alg := range algs {
		key, err := NewSigningKey(SigAlg(Parse(alg)))
		if err != nil {
			panic(err)
		}
		keys = append(keys, *key)
	}

	for _, k := range keys {
		gk2 := k // Make a copy

		// Key with with [alg,prv,tmb,pub]
		p1 := gk2.Consistent()

		// A key with [alg,tmb,prv]
		gk2 = k
		gk2.Pub = []byte{}
		p2 := gk2.Consistent()

		// Key with [alg,prv].
		gk2 = k
		gk2.Pub = []byte{}
		gk2.Tmb = []byte{}
		p3 := gk2.Consistent()

		// A key with [alg,pub,prv].
		gk2 = k
		gk2.Tmb = []byte{}
		p4 := gk2.Consistent()

		// A key with [alg,pub,tmb]
		gk2 = k
		gk2.Prv = []byte{}
		p5 := gk2.Consistent()

		// Key with [alg,tmb]
		gk2 = k
		gk2.Prv = []byte{}
		gk2.Pub = []byte{}
		p6 := gk2.Consistent()

		tf(p1, p2, p3, p4, p5, p6)
		fmt.Printf("\n")
	}

	// Output:
	// false, false, true, false, true, true
	// false, false, true, false, false, true
	// true, true, true, true, true, true
	// true, true, true, true, true, true
	// true, true, true, true, true, true
	// true, true, true, true, true, true
	// true, true, true, true, true, true
	// true, true, true, true, true, true
	// true, true, true, true, true, true
}

// ExampleCanonicalHash_genCad demonstrates generating [Coz.Cad] with CanonicalHash. See also ExampleCanonicalHash.
func ExampleCanonicalHash_genCad() {
	fmt.Println(CanonicalHash([]byte(GoldenPay), nil, GoldenKey.Alg.Hash()))

	// Output: XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU <nil>
}

// ExampleKey_IsRevoked demonstrates IsRevoked before and after Revoke.
func ExampleKey_IsRevoked() {
	gk2 := GoldenKey // Make a copy
	fmt.Println(gk2.IsRevoked())
	coz, err := gk2.Revoke()
	if err != nil {
		panic(err)
	}

	pay := new(Pay)
	err = pay.UnmarshalJSON(coz.Pay)
	if err != nil {
		panic(err)
	}
	// Both the revoke coz and the key should be interpreted as revoked.
	fmt.Println(pay.IsRevoke())
	fmt.Println(gk2.IsRevoked())

	// Output:
	// false
	// true
	// true
}

// ExampleKey_RevokeWithKey demonstrates a revoke that carries the public key in
// the coz's [Coz.Key], outside [Coz.Pay].
func ExampleKey_RevokeWithKey() {
	gk2 := GoldenKey // Make a copy
	cz, err := gk2.RevokeWithKey()
	if err != nil {
		panic(err)
	}
	b, err := Marshal(cz)
	if err != nil {
		panic(err)
	}
	got := new(Coz)
	if err := got.UnmarshalJSON(b); err != nil {
		panic(err)
	}
	fmt.Println(got.Key.VerifyCoz(got))
	pay := new(Pay)
	if err := pay.UnmarshalJSON(got.Pay); err != nil {
		panic(err)
	}
	fmt.Println(pay.IsRevoke())

	// Output:
	// true <nil>
	// true
}

// ExampleCoz_verifyRevoke demonstrates the validity of the README's revoke example.
func ExampleCoz_verifyRevoke() {
	var goldenVerifyBinary = json.RawMessage(`{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/key/revoke",
    "rvk": 1623132000,
    "msg": "Posted my private key online",
    "pub": "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"
  },
  "sig": "fApf5EHoBNtML_dy4aJy5Aji7um9vtrAa1Bewd36mQ1QXoD8Qy-zfVQdDD6z6sKlQqylrt3miHqc99MzeN7dfg"
}`)

	coz := new(Coz)
	err := json.Unmarshal(goldenVerifyBinary, coz)
	if err != nil {
		panic(err)
	}

	fmt.Println(GoldenKey.VerifyCoz(coz))
	// Output:
	// true <nil>
}

// TestVerifySigLength tests that Verify requires a signature exactly the
// algorithm's size.
func TestVerifySigLength(t *testing.T) {
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph, BLS12381, MLDSA65Ed25519} {
		t.Run(string(alg), func(t *testing.T) {
			k, err := NewKey(SEAlg(alg))
			if err != nil {
				t.Fatal(err)
			}
			d, err := Hash(k.Alg.Hash(), []byte("msg"))
			if err != nil {
				t.Fatal(err)
			}
			sig, err := k.Sign(d)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != alg.SigSize() {
				t.Fatalf("sig is %d bytes, want %d", len(sig), alg.SigSize())
			}
			if !k.Verify(d, sig) {
				t.Fatal("valid signature should verify")
			}
			bad := map[string]B64{
				"nil":          nil,
				"empty":        B64{},
				"one byte":     sig[:1],
				"half":         sig[:len(sig)/2],
				"short by one": sig[:len(sig)-1],
				"long by one":  append(append(B64{}, sig...), 0),
				"doubled":      append(append(B64{}, sig...), sig...),
			}
			for name, s := range bad {
				if k.Verify(d, s) {
					t.Errorf("%s: signature should not verify", name)
				}
			}
		})
	}
}

// TestThumbprintOffCurve tests that Thumbprint errors on a `pub` that is not a
// valid point, such as an all-zero ECDSA `pub`, so a hand-built key gets no `tmb`.
func TestThumbprintOffCurve(t *testing.T) {
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k} {
		k := &Key{Alg: SEAlg(alg), Pub: make(B64, SEAlg(alg).PubSize())}
		tmb, err := Thumbprint(k)
		if err == nil {
			t.Errorf("%s: Thumbprint should error on an all-zero pub", alg)
		}
		if tmb != nil {
			t.Errorf("%s: Thumbprint should return nil tmb on error", alg)
		}
	}

	// y = 2 is not on the Ed448 curve.
	offCurve := make(B64, ed448PubSize)
	offCurve[0] = 2
	for _, alg := range []SigAlg{Ed448, Ed448ph} {
		tmb, err := Thumbprint(&Key{Alg: SEAlg(alg), Pub: offCurve})
		if err == nil {
			t.Errorf("%s: Thumbprint should error on an off-curve pub", alg)
		}
		if tmb != nil {
			t.Errorf("%s: Thumbprint should return nil tmb on error", alg)
		}
	}

	// Ed25519 is ZIP-215, which accepts low-order points such as all zeros.
	for _, alg := range []SigAlg{Ed25519, Ed25519ph} {
		if _, err := Thumbprint(&Key{Alg: SEAlg(alg), Pub: make(B64, SEAlg(alg).PubSize())}); err != nil {
			t.Errorf("%s: Thumbprint should accept a low-order pub: %v", alg, err)
		}
	}
}

// TestThumbprintMatchesCanonical tests that Thumbprint equals the digest of the
// key's marshaled form under KeyCanon, for every signing alg.
func TestThumbprintMatchesCanonical(t *testing.T) {
	for _, alg := range SigAlgs[1:] { // Skip UnknownSigAlg.
		t.Run(string(alg), func(t *testing.T) {
			for range 3 {
				k, err := NewKey(SEAlg(alg))
				if err != nil {
					t.Fatal(err)
				}
				b, err := Marshal(k)
				if err != nil {
					t.Fatal(err)
				}
				want, err := CanonicalHash(b, KeyCanon, k.Alg.Hash())
				if err != nil {
					t.Fatal(err)
				}
				got, err := Thumbprint(k)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("Thumbprint %s, want %s", got, want)
				}
				// Public only, as the key is when received.
				pub := &Key{Alg: k.Alg, Pub: k.Pub}
				if got, err = Thumbprint(pub); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("pub only Thumbprint %s, %v, want %s", got, err, want)
				}
			}
		})
	}

	got, err := Thumbprint(&GoldenKey)
	if err != nil || !bytes.Equal(got, GoldenKey.Tmb) {
		t.Fatalf("GoldenKey Thumbprint %s, %v, want %s", got, err, GoldenKey.Tmb)
	}
}

// TestThumbprintErrors tests that Thumbprint errors, with a nil `tmb`, on keys
// whose `alg` or `pub` is unusable.
func TestThumbprintErrors(t *testing.T) {
	validPub := GoldenKey.Pub
	for name, k := range map[string]*Key{
		"no alg":            {Pub: validPub},
		"unknown alg":       {Alg: "ES999", Pub: validPub},
		"hash alg":          {Alg: "SHA-256", Pub: validPub},
		"no pub":            {Alg: SEAlg(ES256)},
		"short pub":         {Alg: SEAlg(ES256), Pub: validPub[:63]},
		"long pub":          {Alg: SEAlg(ES256), Pub: append(B64{0}, validPub...)},
		"wrong alg for pub": {Alg: SEAlg(Ed25519), Pub: validPub},
		"invalid UTF-8 alg": {Alg: "\xffES256"},
	} {
		tmb, err := Thumbprint(k)
		if err == nil {
			t.Errorf("%s: Thumbprint should error", name)
		}
		if tmb != nil {
			t.Errorf("%s: Thumbprint should return nil tmb on error", name)
		}
		k.Tmb = MustDecode("e02u")
		if err := k.Thumbprint(); err == nil || len(k.Tmb) != 0 {
			t.Errorf("%s: Key.Thumbprint should error and clear tmb; got %v, %v", name, err, k.Tmb)
		}
	}
}

// TestVerifyCozHandBuiltKeyTmb tests VerifyCoz on keys built by hand, which skip
// Consistent, for every alg.  A is the signer and V is another key.
func TestVerifyCozHandBuiltKeyTmb(t *testing.T) {
	for _, alg := range SigAlgs[1:] { // Skip UnknownSigAlg.
		t.Run(string(alg), func(t *testing.T) {
			A, err := NewKey(SEAlg(alg))
			if err != nil {
				t.Fatal(err)
			}
			V, err := NewKey(SEAlg(alg))
			if err != nil {
				t.Fatal(err)
			}
			// A key labeled with V's `tmb` signs a `pay` that claims V's `tmb`.
			signer := *A
			signer.Tmb = V.Tmb
			czA, err := A.SignPayJSON([]byte(fmt.Sprintf(`{"alg":%q,"msg":"hi","tmb":%q}`, alg, A.Tmb)))
			czV, err2 := signer.SignPayJSON([]byte(fmt.Sprintf(`{"alg":%q,"msg":"hi","tmb":%q}`, alg, V.Tmb)))
			czN, err3 := A.SignPayJSON([]byte(fmt.Sprintf(`{"alg":%q,"msg":"hi"}`, alg)))
			if err != nil || err2 != nil || err3 != nil {
				t.Fatal(err, err2, err3)
			}

			for _, tt := range []struct {
				name    string
				key     *Key
				cz      *Coz
				want    bool
				wantErr bool
			}{
				{"honest key", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: A.Tmb}, czA, true, false},
				{"A pub with V tmb, pay tmb V", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: V.Tmb}, czV, false, true},
				{"A pub with V tmb, pay tmb A", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: V.Tmb}, czA, false, true},
				{"pub only, pay tmb A", &Key{Alg: A.Alg, Pub: A.Pub}, czA, true, false},
				{"pub only, pay tmb V", &Key{Alg: A.Alg, Pub: A.Pub}, czV, false, true},
				{"pub only, no pay tmb", &Key{Alg: A.Alg, Pub: A.Pub}, czN, true, false},
				{"honest key, no pay tmb", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: A.Tmb}, czN, true, false},
				{"other key", &Key{Alg: V.Alg, Pub: V.Pub, Tmb: V.Tmb}, czA, false, true},
				{"short pub", &Key{Alg: A.Alg, Pub: A.Pub[:len(A.Pub)-1]}, czA, false, true},
				{"empty pub", &Key{Alg: A.Alg, Tmb: A.Tmb}, czA, false, true},
			} {
				ok, err := tt.key.VerifyCoz(tt.cz)
				if ok != tt.want || (err != nil) != tt.wantErr {
					t.Errorf("%s: got %v, %v; want %v, error %v", tt.name, ok, err, tt.want, tt.wantErr)
				}
			}
		})
	}
}

// TestSignVerifyCozNil checks that SignCoz and VerifyCoz error on a nil *Coz,
// and that VerifyCoz errors when [Coz.Pay] is null.
func TestSignVerifyCozNil(t *testing.T) {
	k := &GoldenKey
	cz, err := k.SignPayJSON([]byte("{\"alg\":\"ES256\",\"msg\":\"hi\"}"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		sign bool
		cz   *Coz
		code Code
	}{
		{"sign nil coz", true, nil, ErrMissingPay},
		{"verify nil coz", false, nil, ErrMissingPay},
		{"verify null pay", false, &Coz{Pay: []byte("null"), Sig: cz.Sig}, ErrNotObject},
	} {
		var err error
		if tt.sign {
			err = k.SignCoz(tt.cz)
		} else {
			var ok bool
			ok, err = k.VerifyCoz(tt.cz)
			if ok {
				t.Errorf("%s: verified", tt.name)
			}
		}
		if CodeOf(err) != tt.code {
			t.Errorf("%s: got %v (%q), want code %q", tt.name, err, CodeOf(err), tt.code)
		}
	}
}

// TestSignCozClearsMeta checks that a re-signed Coz verifies, so stale `can`,
// `cad`, `czd`, and Parsed from a previous signature are not kept.
func TestSignCozClearsMeta(t *testing.T) {
	k := &GoldenKey
	cz, err := k.SignPayJSON([]byte(`{"alg":"ES256","msg":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := cz.Meta(); err != nil {
		t.Fatal(err)
	}
	cz.Pay = []byte(`{"alg":"ES256","msg":"bye"}`)
	if err := k.SignCoz(cz); err != nil {
		t.Fatal(err)
	}
	if ok, err := k.VerifyCoz(cz); !ok || err != nil {
		t.Errorf("VerifyCoz after re-sign: %v, %v", ok, err)
	}
}

// TestVerifyCozUnknownAlg checks that VerifyCoz returns [ErrUnknownAlg] for a
// hand-built key with an empty or unknown [Key.Alg], which [Key.UnmarshalJSON]
// cannot produce for an unknown alg.
func TestVerifyCozUnknownAlg(t *testing.T) {
	cz := new(Coz)
	if err := json.Unmarshal([]byte(GoldenCoz), cz); err != nil {
		t.Fatal(err)
	}
	for _, alg := range []SEAlg{"", "UNKNOWN"} {
		k := &Key{Alg: alg, Pub: GoldenKey.Pub}
		if ok, err := k.VerifyCoz(cz); ok || !errors.Is(err, ErrUnknownAlg) {
			t.Errorf("alg %q: got %v, %v; want false, ErrUnknownAlg", alg, ok, err)
		}
	}
}

// TestRevokePub checks that Revoke puts `pub` in `pay` for a classical key, and
// that RevokeWithKey attaches the public key without `prv`.
func TestRevokePub(t *testing.T) {
	gk := GoldenKey // Make a copy
	cz, err := gk.RevokeWithKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cz.Pay, []byte(`pub`)) {
		t.Error("ES256 revoke pay should include pub")
	}
	if cz.Key == nil || !bytes.Equal(cz.Key.Pub, gk.Pub) || len(cz.Key.Prv) != 0 || cz.Key.Rvk != 0 {
		t.Error("RevokeWithKey should attach alg, pub, and tmb only")
	}
}

// FuzzVerify checks that verifying arbitrary key and coz JSON does not panic,
// that every error has a code, and that a coz that verifies still verifies
// after a marshal and unmarshal round trip.
func FuzzVerify(f *testing.F) {
	addVectorSeeds(f, true)
	f.Add([]byte(`{}`), []byte(`{}`))
	f.Fuzz(func(t *testing.T, kb, cb []byte) {
		k := new(Key)
		if err := k.UnmarshalJSON(kb); err != nil && CodeOf(err) == "" {
			t.Fatalf("Key unmarshal error without code for %q: %v", kb, err)
		}
		cz := new(Coz)
		if err := cz.UnmarshalJSON(cb); err != nil {
			if CodeOf(err) == "" {
				t.Fatalf("Coz unmarshal error without code for %q: %v", cb, err)
			}
			return
		}
		ok, err := k.VerifyCoz(cz)
		if err != nil && CodeOf(err) == "" {
			t.Fatalf("VerifyCoz error without code for key %q coz %q: %v", kb, cb, err)
		}
		if cz.Key != nil {
			cz.Key.VerifyCoz(cz)
		}
		cz.Meta()
		if !ok {
			return
		}
		out, err := Marshal(cz)
		if err != nil {
			t.Fatalf("Marshal of verified coz: %v", err)
		}
		cz2 := new(Coz)
		if err := cz2.UnmarshalJSON(out); err != nil {
			t.Fatalf("unmarshal of marshaled verified coz %s: %v", out, err)
		}
		if ok, err := k.VerifyCoz(cz2); !ok {
			t.Fatalf("verified coz %s does not verify after round trip: %v", out, err)
		}
	})
}

// FuzzSignVerify checks that a coz signed by a key of any signing alg
// verifies, and that changing one byte of the signed coz makes it fail.
func FuzzSignVerify(f *testing.F) {
	var keys []*Key
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph, BLS12381, MLDSA65Ed25519} {
		k, err := NewSigningKey(alg)
		if err != nil {
			f.Fatal(err)
		}
		keys = append(keys, k)
	}
	f.Add([]byte(`{"msg":"hi"}`), uint8(1), uint16(3), byte(1))
	f.Add([]byte(`{"alg":"ES256","now":1623132000,"typ":"x"}`), uint8(1), uint16(40), byte(0x20))
	f.Add([]byte(`{}`), uint8(5), uint16(0), byte(0xff))
	f.Fuzz(func(t *testing.T, pay []byte, alg uint8, pos uint16, mask byte) {
		k := keys[int(alg)%len(keys)]
		cz, err := k.SignPayJSON(pay)
		if err != nil {
			if CodeOf(err) == "" {
				t.Fatalf("SignPayJSON error without code for %q: %v", pay, err)
			}
			return
		}
		if ok, err := k.VerifyCoz(cz); !ok {
			t.Fatalf("%s: signed coz %s does not verify: %v", k.Alg, cz, err)
		}
		out, err := Marshal(cz)
		if err != nil {
			t.Fatal(err)
		}
		if mask == 0 {
			mask = 1
		}
		mut := bytes.Clone(out)
		mut[int(pos)%len(mut)] ^= mask
		m := new(Coz)
		if m.UnmarshalJSON(mut) != nil {
			return // Not a coz, so it cannot verify.
		}
		if ok, _ := k.VerifyCoz(m); ok && (!bytes.Equal(m.Pay, cz.Pay) || !bytes.Equal(m.Sig, cz.Sig)) {
			t.Fatalf("%s: changed coz still verifies: %s -> %s", k.Alg, out, mut)
		}
	})
}

// TestKeyUnmarshalTopLevelNull checks that unmarshaling a top-level JSON null
// into a [Key] errors with [ErrNotObject], like an array, and leaves the
// receiver unchanged.
func TestKeyUnmarshalTopLevelNull(t *testing.T) {
	for _, in := range []string{`null`, ` null `} {
		k := Key{Tag: "keep"}
		if err := json.Unmarshal([]byte(in), &k); CodeOf(err) != ErrNotObject || k.Tag != "keep" {
			t.Errorf("Key %q: err = %v, [Key.Tag] = %q", in, err, k.Tag)
		}
	}
}

// TestKeyStateOnError checks that Key.UnmarshalJSON and Key.Consistent leave a
// key unchanged when they error, and that a failed Key.Revoke leaves `rvk` set.
func TestKeyStateOnError(t *testing.T) {
	invalidPrv := make(B64, len(GoldenKey.Prv)).String() // The zero scalar.

	// UnmarshalJSON leaves an existing key unchanged when Consistent fails.
	k := GoldenKey
	err := k.UnmarshalJSON([]byte(`{"alg":"ES256","pub":"` + GoldenKey.Pub.String() +
		`","prv":"` + invalidPrv + `"}`))
	if err == nil || k.Tag != GoldenKey.Tag || !bytes.Equal(k.Prv, GoldenKey.Prv) {
		t.Errorf("UnmarshalJSON on inconsistent key: %v, key %v", err, k)
	}

	// Consistent on invalid `prv` keeps `pub` and blames `prv`.
	k = GoldenKey
	k.Prv = make(B64, len(k.Prv))
	if err := k.Consistent(); !errors.Is(err, ErrKeyInconsistent) ||
		!strings.Contains(err.Error(), "invalid prv") || !bytes.Equal(k.Pub, GoldenKey.Pub) {
		t.Errorf("Consistent with invalid prv: %v, pub kept %v", err, bytes.Equal(k.Pub, GoldenKey.Pub))
	}

	// Consistent keeps `pub` and `tmb` when they do not match `prv`.
	k = GoldenKeyBadD
	if err := k.Consistent(); err == nil || !bytes.Equal(k.Pub, GoldenKey.Pub) ||
		!bytes.Equal(k.Tmb, GoldenKey.Tmb) {
		t.Errorf("Consistent on GoldenKeyBadD: %v", err)
	}
	k = GoldenKey
	k.Tmb = bytes.Clone(k.Tmb)
	k.Tmb[0] ^= 1
	if err := k.Consistent(); !errors.Is(err, ErrTmbMismatch) || k.Tmb[0] == GoldenKey.Tmb[0] {
		t.Errorf("Consistent with mismatched tmb: %v, tmb %s", err, k.Tmb)
	}

	// Revoke on a key without `prv` fails and leaves `rvk` set.
	k = Key{Alg: GoldenKey.Alg, Pub: GoldenKey.Pub, Rvk: 1}
	if _, err := k.Revoke(); err == nil || k.Rvk != 1 {
		t.Errorf("Revoke without prv: %v, rvk %d", err, k.Rvk)
	}

	// Revoke works on an already revoked key and sets `rvk` to the revoke `now`.
	k = GoldenKey
	k.Rvk = 1
	cz, err := k.Revoke()
	if err != nil || !k.IsRevoked() || k.Rvk == 1 {
		t.Fatalf("Revoke on revoked key: %v, rvk %d", err, k.Rvk)
	}
	if ok, err := GoldenKey.VerifyCoz(cz); !ok {
		t.Errorf("revoke coz does not verify: %v", err)
	}
}

// TestSignUnknownAlg checks that [Key.Sign] reports [ErrUnknownAlg] for an
// unknown [Key.Alg] even when [Key.Prv] is set.
func TestSignUnknownAlg(t *testing.T) {
	k := Key{Alg: "BOGUS", Prv: make(B64, 32)}
	if _, err := k.Sign(B64("abc")); !errors.Is(err, ErrUnknownAlg) {
		t.Errorf("Sign = %v, want %v", err, ErrUnknownAlg)
	}
}

// TestSignPayUnsetTmb checks that SignPay on a hand-built key without [Key.Tmb]
// checks `pay.tmb` against the thumbprint of [Key.Pub].
func TestSignPayUnsetTmb(t *testing.T) {
	hand := Key{Alg: GoldenKey.Alg, Prv: GoldenKey.Prv, Pub: GoldenKey.Pub}
	if _, err := hand.SignPayRaw(&Pay{Tmb: GoldenKey.Tmb}); err != nil {
		t.Errorf("correct `pay.tmb`: %v", err)
	}
	if _, err := hand.SignPayRaw(&Pay{Tmb: B64("bad")}); !errors.Is(err, ErrTmbMismatch) {
		t.Errorf("wrong `pay.tmb`: %v, want %v", err, ErrTmbMismatch)
	}
}
