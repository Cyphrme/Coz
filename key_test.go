package coz

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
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
	GoldenCzd = "k0-4mPqRJkY3g0pX14wLiIpZkTsVv453xJ4vYZKcLJE"
	GoldenSig = "OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg"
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
	"sig":"UG0KP-cElD3mPoN8LRVd4_uoNzMwmpUm3pKxt-iy6So8f1JxmxMcO9JFzsmecFXyt5PjsOTZdUKyV6eZRNl-hg"
}`)

var GoldenCozNoAlg = json.RawMessage(`{
	"pay": {
			"msg": "Coz is a cryptographic JSON messaging specification.",
			"now": 1623132000,
			"tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
			"typ": "cyphr.me/msg/create"
	},
	"sig": "37R-VP0BaR31_vjtOgdZP7lpanTMdQy07xz83o_I7mFMMt2BdoZwdXOAn0dxtKpPrhPPNxBTe-O12ifeiCnONQ"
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
	// Manual signing of empty Coz, `{"pay":{},"sig":"9iesKU..."}`, is a valid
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
// `{"pay":{},"sig":"9iesKU..."}`, is valid.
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
  "sig": "X7MazsPsPvAeaaZ1A_Zi_pN4Tppfq12q9zSN4OCHs0drYvWuAkKT7c092Y8FCtRmXxt3WyG66Om5jduoULC9fQ"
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

// ExampleECDSAToLowSSig demonstrates converting non-coz compliant high S
// signatures to the canonicalized, coz compliant low-S form.
func ExampleECDSAToLowSSig() {
	highSCozies := []string{
		`{"pay":{},"sig":"nN7tddth3aiSHaEh0WfhFzXFSSWuAfB7wdS_fUAc9kai2fBx9jXY8j-MWDZW-5Pm4AsX7ed5UQ9MAStNOMNa8g"}`,
		`{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg"},"sig":"fGNQ_xCWAlvSjuNZdh6Suam7_O7-LdoKmC8LAjPawRv7XciadwUmLXGom6StDQKpY5ue0gXuLz3xk-_jhaq_tg"}`,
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
	// {"pay":{},"sig":"nN7tddth3aiSHaEh0WfhFzXFSSWuAfB7wdS_fUAc9kZdJg-NCconDsBzp8mpBGwY3Nviv7-eTXWnuJ91w5_KXw"}
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg"},"sig":"fGNQ_xCWAlvSjuNZdh6Suam7_O7-LdoKmC8LAjPawRsEojdkiPrZ045XZFtS8v1WWUtb26Epb0cCJdrfdrhlmw"}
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
		})
	}
}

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
	// Ed25519ph is verified by the standard library, which is cofactorless.
	k = &Key{Alg: SEAlg(Ed25519ph), Pub: B64(identity)}
	h := sha512.Sum512(msg)
	if k.Verify(h[:], B64(sig)) {
		t.Error("Ed25519ph accepted a low-order signature")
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
// the prehash PH(M), here SHA-512("abc").
func TestEd25519ph(t *testing.T) {
	prv := mustHex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
	pub := mustHex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
	wantSig := mustHex("98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41" +
		"31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406")
	h := sha512.Sum512([]byte("abc"))
	digest := h[:]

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
	// Ed25519ph requires a SHA-512 digest.
	if _, err := k.Sign(digest[:32]); err == nil {
		t.Error("Ed25519ph signed a digest that is not 64 bytes")
	}
	if k.Verify(digest[:32], wantSig) {
		t.Error("Ed25519ph verified a digest that is not 64 bytes")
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
			if err := pub(good.Pub).Correct(); err != nil || !pub(good.Pub).Verify(d, sig) {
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
				if pub(b.pub).Correct() == nil {
					t.Errorf("%s: Correct should error", b.name)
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
	for _, alg := range []SigAlg{ES224, ES256, ES384, ES512, ES256k, Ed25519, Ed25519ph, Ed448} {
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
