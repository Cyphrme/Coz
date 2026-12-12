package coz

import (
	"bytes"
	"encoding/json"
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

// ExampleKey_Thumbprint demonstrates recalculating `tmb` with Key.Thumbprint.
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
	// Manual signing of empty Coz, `{"pay":{},"sig":"gPqXbN..."}`, is a valid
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

	// Signing a previously known cad.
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

// ExampleKey_SignPay demonstrates converting a custom data structure into a
// coz, signing it, and verifying the results.
func ExampleKey_SignPay() {
	customStruct := CustomStruct{
		Msg: "Coz is a cryptographic JSON messaging specification.",
	}

	pay := Pay{
		Alg:    SEAlg(ES256),
		Now:    1623132000, // Static for demonstration.  Use time.Now().Unix().
		Tmb:    MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
		Typ:    "cyphr.me/msg",
		Struct: customStruct,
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

// Test_SignPayJSON_CustomFields tests that custom fields in a JSON payload are
// preserved when SignPayJSON auto-updates the "now" field.
func Test_SignPayJSON_CustomFields(t *testing.T) {
	// A JSON payload with an arbitrary custom field "custom_field".
	payJSON := []byte(`{
		"msg": "Coz custom field test",
		"alg": "ES256",
		"now": 1000,
		"tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
		"typ": "cyphr.me/test",
		"custom_field": "should be preserved"
	}`)

	coz, err := GoldenKey.SignPayJSON(json.RawMessage(payJSON))
	if err != nil {
		t.Fatal(err)
	}

	// Verify the signature.
	valid, err := GoldenKey.VerifyCoz(coz)
	if !valid || err != nil {
		t.Fatalf("Coz failed to verify: %v", err)
	}

	// Verify "custom_field" is still in the payload.
	var payMap map[string]interface{}
	if err := json.Unmarshal(coz.Pay, &payMap); err != nil {
		t.Fatal(err)
	}

	if val, ok := payMap["custom_field"]; !ok || val != "should be preserved" {
		t.Errorf("Custom field was dropped or modified: %v", payMap)
	}

	// Verify "now" was updated.
	if now, ok := payMap["now"].(float64); !ok || int64(now) <= 1000 {
		t.Errorf("Now field was not updated correctly: %v", payMap["now"])
	}
}

// ExampleKey_SignPayJSON_empty demonstrates signing of empty Coz,
// `{"pay":{},"sig":"gPqXbN..."}`, is valid.
func ExampleKey_SignPayJSON_empty() {
	coz, err := GoldenKey.SignPayJSON([]byte("{}"))
	if err != nil {
		panic(err)
	}
	fmt.Println(GoldenKey.VerifyCoz(coz))

	// Output: true <nil>
}

// ExampleKey_Verify_empty demonstrates the verification of the empty coz from the README.
func ExampleKey_Verify_empty() {
	cz := new(Coz)
	err := json.Unmarshal(GoldenEmptyCoz, cz)
	if err != nil {
		panic(err)
	}
	fmt.Println(GoldenKey.VerifyCoz(cz))

	// Output: true <nil>
}

// ExampleKey_unmarshal demonstrates that unmarshal generates `tmb` from pub.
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
	// Coz: JSON duplicate field "alg"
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
}

// ExampleNewSigningKey_bad demonstrates that NewSigningKey rejects a non-signing alg.
func ExampleNewSigningKey_bad() {
	fmt.Println(NewSigningKey(SigAlg(SHA256))) // Invalid signing alg, fails.

	// Output: <nil> NewKey: unsupported alg "SHA-256"
}

// ExampleKey_Correct demonstrates the expectations from Correct() when
// different key fields appear.  Note that some calls to Correct() pass on
// _invalid_ keys depending on given fields.
func ExampleKey_Correct() {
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

		// Key with with [alg,d,tmb,x]
		p1 := gk2.Correct()

		// A key with [alg,tmb,d]
		gk2 = k
		gk2.Pub = []byte{}
		p2 := gk2.Correct()

		// Key with [alg,d].
		gk2 = k
		gk2.Pub = []byte{}
		gk2.Tmb = []byte{}
		p3 := gk2.Correct()

		// A key with [alg,pub,prv].
		gk2 = k
		gk2.Tmb = []byte{}
		p4 := gk2.Correct()

		// A key with [alg,pub,tmb]
		gk2 = k
		gk2.Prv = []byte{}
		p5 := gk2.Correct()

		// Key with [alg,tmb]
		gk2 = k
		gk2.Prv = []byte{}
		gk2.Pub = []byte{}
		p6 := gk2.Correct()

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

// ExampleCanonicalHash_genCad demonstrates generating `cad` with CanonicalHash. See also ExampleCanonicalHash.
func ExampleCanonicalHash_genCad() {
	fmt.Println(CanonicalHash([]byte(GoldenPay), nil, GoldenKey.Alg.Hash()))

	// Output: XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU <nil>
}

// BenchmarkNSV benchmarks several methods on a Coz key. (NSV = New, Sign,
// Verify) It generates a new Coz key, signs a message, and verifies the
// signature.
// go test -bench=.
// go test -bench=BenchmarkNSV -benchtime=30s
func BenchmarkNSV(b *testing.B) {
	algs := []SigAlg{ES224, ES256, ES384, ES512, ES256k, Ed25519, Ed448}
	for j := 0; j < b.N; j++ {
		for _, alg := range algs {
			ck, err := NewSigningKey(alg)
			if err != nil {
				b.Fatal("Could not generate Coz Key.")
			}

			if !ck.Valid() {
				b.Fatalf("The signature was invalid.  Alg: %s", ck.Alg)
			}
		}
	}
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

// ExampleCoz_verifyRevoke demonstrates the validity of the README's revoke example.
func ExampleCoz_verifyRevoke() {
	var goldenVerifyBinary = json.RawMessage(`{
  "pay": {
    "alg": "ES256",
    "msg": "Posted my private key online",
    "now": 1623132000,
    "rvk": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "pub": "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g",
    "typ": "cyphr.me/key/revoke"
  },
  "sig": "psGduF6IbPE_0FRgesk8IxTxxvHU3aqnxssQHB_SxF17-Mx2GeQk_kdOmVycNgB8NTOKC9DauemjImzT2pXIMw"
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

// TestKeyTmb_nilX tests that Thumbprint errors when pub is nil or the wrong length.
func TestKeyTmb_nilX(t *testing.T) {
	kb := []byte(`{
		"alg":"ES256",
		"now":1647357960,
		"tag":"Cyphr.me Dev Test Key 2",
		"tmb":"e02u-nce-Wdc_xH4-7WRp-4Fr6pKn2oY_8SX3wdT41U"
	}`)
	key := new(Key)
	err := json.Unmarshal(kb, key)
	if err != nil {
		t.Fatal(err)
	}

	// Test nil pub.
	err = key.Thumbprint() // Should error since pub is nil.
	if err == nil {
		t.Fatal("key.Thumbprint() must error when pub is nil.")
	}
	if len(key.Tmb) != 0 {
		t.Fatal("key.Thumbprint() must set thumbprint to nil on error.")
	}

	// Test malformed pub.
	key.Pub = MustDecode("e02u") // incorrect pub for alg ES256 (known by length)
	key.Tmb = MustDecode("e02u") // incorrect.  Should be set to nil on Thumbprint error.
	err = key.Thumbprint()       // Should error
	if err == nil {
		t.Fatal("key.Thumbprint() must error when pub is incorrect length.")
	}
}

// TestVerifySigLength tests that Verify requires a signature exactly the
// algorithm's size. See Cyphrme/Coz#44.
func TestVerifySigLength(t *testing.T) {
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k, Ed25519, Ed25519ph, Ed448, Ed448ph} {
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

// TestThumbprintOffCurve tests that Thumbprint errors on a pub that is not a
// valid point, such as an all-zero ECDSA pub, so a hand-built key gets no tmb.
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

// TestThumbprintErrors tests that Thumbprint errors, with a nil tmb, on keys
// whose alg or pub is unusable.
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

// signWithTmb signs pay with the given tmb using k, without SignPay's tmb check,
// so a coz can claim a tmb that is not k's.
func signWithTmb(t *testing.T, k *Key, tmb B64) *Coz {
	t.Helper()
	pay := fmt.Sprintf(`{"alg":%q,"msg":"spoof","tmb":%q}`, k.Alg, tmb)
	if tmb == nil {
		pay = fmt.Sprintf(`{"alg":%q,"msg":"spoof"}`, k.Alg)
	}
	b, err := Canonical([]byte(pay), nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Hash(k.Alg.Hash(), b)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign(d)
	if err != nil {
		t.Fatal(err)
	}
	return &Coz{Pay: b, Sig: sig}
}

// TestVerifyCozHandBuiltKeyTmb tests VerifyCoz on keys built by hand, which skip
// Correct, for every alg.  A is the signer and V is another key.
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
			czA := signWithTmb(t, A, A.Tmb) // pay.tmb is A's
			czV := signWithTmb(t, A, V.Tmb) // pay.tmb is V's, signed by A
			czN := signWithTmb(t, A, nil)   // no pay.tmb

			// J1-J8 from the investigation, with hand-built keys.
			for _, tt := range []struct {
				name string
				key  *Key
				cz   *Coz
				want bool
			}{
				{"J1 honest A key, czA", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: A.Tmb}, czA, true},
				{"J2 A pub + V tmb, czV", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: V.Tmb}, czV, false},
				{"J3 A pub + V tmb, czA", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: V.Tmb}, czA, false},
				{"J4 A pub no tmb, czA", &Key{Alg: A.Alg, Pub: A.Pub}, czA, true},
				{"J5 A pub no tmb, czV", &Key{Alg: A.Alg, Pub: A.Pub}, czV, false},
				{"J6 A pub no tmb, czN", &Key{Alg: A.Alg, Pub: A.Pub}, czN, true},
				{"J7 honest A key, czN", &Key{Alg: A.Alg, Pub: A.Pub, Tmb: A.Tmb}, czN, true},
				{"J8 honest V key, czA", &Key{Alg: V.Alg, Pub: V.Pub, Tmb: V.Tmb}, czA, false},
			} {
				ok, err := tt.key.VerifyCoz(tt.cz)
				if ok != tt.want {
					t.Errorf("%s: got %v, %v; want %v", tt.name, ok, err, tt.want)
				}
			}

			// J8 with V's key is rejected because the signature is A's.  Its error
			// is the tmb mismatch, since pay.tmb is A's.
			if ok, err := (&Key{Alg: V.Alg, Pub: V.Pub, Tmb: V.Tmb}).VerifyCoz(czA); ok || err == nil || !strings.Contains(err.Error(), "do not match") {
				t.Errorf("J8: got %v, %v", ok, err)
			}
			// The forged key reports that its tmb does not match its pub.
			if _, err := (&Key{Alg: A.Alg, Pub: A.Pub, Tmb: V.Tmb}).VerifyCoz(czV); err == nil || !strings.Contains(err.Error(), "does not match its pub") {
				t.Errorf("J2: error %v", err)
			}
		})
	}
}

// TestVerifyCozJSONKeyTmb tests that keys from JSON, which Correct checks, keep
// their VerifyCoz results.
func TestVerifyCozJSONKeyTmb(t *testing.T) {
	A, err := NewKey(SEAlg(ES256))
	if err != nil {
		t.Fatal(err)
	}
	V, err := NewKey(SEAlg(ES256))
	if err != nil {
		t.Fatal(err)
	}
	czA, czV := signWithTmb(t, A, A.Tmb), signWithTmb(t, A, V.Tmb)
	load := func(s string) *Key {
		k := new(Key)
		if err := json.Unmarshal([]byte(s), k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	if ok, err := load(fmt.Sprintf(`{"alg":"ES256","pub":%q}`, A.Pub)).VerifyCoz(czA); !ok || err != nil {
		t.Errorf("JSON key without tmb, czA: %v, %v", ok, err)
	}
	if ok, _ := load(fmt.Sprintf(`{"alg":"ES256","pub":%q}`, A.Pub)).VerifyCoz(czV); ok {
		t.Error("JSON key without tmb, czV: should reject")
	}
	forged := new(Key)
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"alg":"ES256","pub":%q,"tmb":%q}`, A.Pub, V.Tmb)), forged); err == nil {
		t.Error("JSON key with a forged tmb should fail to unmarshal")
	}
}

// TestVerifyCozInvalidPub tests that VerifyCoz errors on a pub that is not a
// valid point when it computes the thumbprint.
func TestVerifyCozInvalidPub(t *testing.T) {
	A, err := NewKey(SEAlg(ES256))
	if err != nil {
		t.Fatal(err)
	}
	czA := signWithTmb(t, A, A.Tmb)
	if ok, err := (&Key{Alg: A.Alg, Pub: make(B64, len(A.Pub))}).VerifyCoz(czA); ok || err == nil {
		t.Errorf("all-zero pub: got %v, %v; want error", ok, err)
	}
	if ok, err := (&Key{Alg: A.Alg, Pub: A.Pub[:10]}).VerifyCoz(czA); ok || err == nil {
		t.Errorf("short pub: got %v, %v; want error", ok, err)
	}
}
