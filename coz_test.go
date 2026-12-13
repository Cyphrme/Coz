package coz

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"flag"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// ExampleCoz_verifyBinary demonstrates verifying the README's example coz where
// there is a reference to an external binary payload.
func ExampleCoz_verifyBinary() {
	var goldenVerifyBinary = json.RawMessage(`{
 "pay": {
  "alg": "ES256",
  "file_name": "coz_logo_icon_256.png",
  "id": "oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo",
  "now": 1623132000,
  "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
  "typ": "cyphr.me/file/create"
 },
 "sig": "DDrJ4pxyu046XxfGil4KYg98cm612Q62fvFFpBiFKoNxWsfYOScet3capjSQKvh1BKXrSihcThGlCrvrpM5jcA"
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

// ExampleCoz_wrapped demonstrates unmarshaling and verifying a coz wrapped in
// "coz", as in the README.
func ExampleCoz_wrapped() {
	var w struct {
		Coz *Coz `json:"coz"`
	}
	if err := json.Unmarshal([]byte(`{"coz":`+GoldenCoz+`}`), &w); err != nil {
		fmt.Println(err)
	}
	fmt.Println(GoldenKey.VerifyCoz(w.Coz))

	// Output:
	// true <nil>
}

// ExampleCoz_wrappedMarshal demonstrates marshaling a coz wrapped in "coz".
func ExampleCoz_wrappedMarshal() {
	cz := new(Coz)
	if err := json.Unmarshal([]byte(GoldenCoz), cz); err != nil {
		fmt.Println(err)
	}
	b, err := Marshal(struct {
		Coz *Coz `json:"coz"`
	}{cz})
	if err != nil {
		fmt.Println(err)
	}
	fmt.Printf("%s\n", b)

	// Output:
	// {"coz":{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"}}
}

// ExamplePay_embedded demonstrates signing a Pay with a custom struct set in Pay.Struct.
func ExamplePay_embedded() {
	// Example custom struct.
	type User struct {
		DisplayName string
		FirstName   string
		LastName    string
		Email       string `json:",omitempty"` // Example of non-required field.
	}

	user := User{
		DisplayName: "Coz",
		FirstName:   "Foo",
		LastName:    "Bar",
	}

	// Example of converting a custom struct to a coz.
	pay := Pay{
		Alg:    GoldenKey.Alg,
		Tmb:    GoldenKey.Tmb,
		Struct: &user,
	}

	coz, err := GoldenKey.SignPay(&pay)
	if err != nil {
		panic(err)
	}

	v, err := GoldenKey.VerifyCoz(coz)
	if err != nil {
		panic(err)
	}

	// Set sig to nil for deterministic printout
	coz.Sig = nil
	fmt.Println(v)
	fmt.Printf("%+v\n", coz)

	// Output:
	// true
	// {"pay":{"alg":"ES256","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","DisplayName":"Coz","FirstName":"Foo","LastName":"Bar"}}
}

// ExamplePay_dig demonstrates using the `dig` (digest) field in a coz payload.
// `dig` is used to reference external content by its digest. The digest
// algorithm must match `pay.alg`'s hash (e.g., ES256 uses SHA-256).
func ExamplePay_dig() {
	// Content whose digest will be included in the payload.
	content := "Coz is a cryptographic JSON messaging specification."

	// Calculate the SHA-256 digest of the content.
	// ES256's hash algorithm is SHA-256, so dig's algorithm matches alg.
	dig, err := Hash(SHA256, []byte(content))
	if err != nil {
		panic(err)
	}

	// Custom struct with a dig field for the digest.
	type PayWithDig struct {
		Dig B64 `json:"dig,omitempty"`
	}

	pay := Pay{
		Alg:    GoldenKey.Alg,
		Tmb:    GoldenKey.Tmb,
		Typ:    "cyphr.me/file",
		Struct: &PayWithDig{Dig: dig},
	}

	coz, err := GoldenKey.SignPay(&pay)
	if err != nil {
		panic(err)
	}

	v, err := GoldenKey.VerifyCoz(coz)
	if err != nil {
		panic(err)
	}

	// Set sig to nil for deterministic printout
	coz.Sig = nil
	fmt.Println(v)
	fmt.Println(coz)

	// Output:
	// true
	// {"pay":{"alg":"ES256","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/file","dig":"YBG8cU5hkhPdyEJDhRB0Qk90NZuU0B34dnMQbkFMtBI"}}
}

// ExampleParseDigest parses a bare digest, a labeled digest, and a "coz:"
// digest. A bare value returns an empty alg; fill it from pay.alg.
func ExampleParseDigest() {
	for _, s := range []string{
		GoldenTmb,
		"SHA-256:oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo",
		"coz:ES256:" + GoldenTmb,
	} {
		alg, dig, err := ParseDigest(s)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%q %s %s\n", alg, alg.Hash(), dig)
	}

	// Output:
	// "" UnknownHshAlg U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg
	// "SHA-256" SHA-256 oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo
	// "ES256" SHA-256 U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg
}

// ExamplePay_jsonUnmarshal tests round trip unmarshalling a Pay (with "custom"
// type `msg`, which does not appear in Pay; there is no Pay.MSG).  Round trip
// unmarshal, marshal, and unmarshal again. Also tests order for type Pay (not
// type Coz);  GoldenPay's order is `msg`, `alg`, `now`, `tmb`, `typ`.
func ExamplePay_jsonUnmarshal() {
	pay := &Pay{}
	err := json.Unmarshal([]byte(GoldenPay), pay)
	if err != nil {
		panic(err)
	}

	marshaled, err := json.Marshal(pay)
	if err != nil {
		panic(err)
	}

	// And one last round trip Unmarshal
	roundTrip := &Pay{}
	err = json.Unmarshal(marshaled, roundTrip)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", marshaled)
	fmt.Printf("%s\n", roundTrip)

	// Output:
	// {"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}
	// {"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}
}

// ExamplePay_jsonUnmarshalCustomManual demonstrates "manually" unmarshalling,
// that is calling [json.Unmarshal] instead of the Coz helpers. This test
// requires [Pay.Struct] to be properly populated from [json.Unmarshal].
func ExamplePay_jsonUnmarshalCustomManual() {
	var pay Pay
	err := json.Unmarshal([]byte(GoldenPay), &pay)
	if err != nil {
		panic(err)
	}
	fmt.Println(pay)

	// Output:
	// {"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}
}

// ExamplePay_jsonMarshalCustom demonstrates marshalling Pay with a custom
// structure.
func ExamplePay_jsonMarshalCustom() {
	customStruct := CustomStruct{
		Msg: "Coz is a cryptographic JSON messaging specification.",
	}

	inputPay := Pay{
		Alg:    SEAlg(ES256),
		Now:    1623132000, // Static for demonstration.  Use time.Now().Unix().
		Tmb:    MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
		Typ:    "cyphr.me/msg/create",
		Struct: customStruct,
	}

	// May also call inputPay.MarshalJSON() or Marshal(&inputPay) instead.
	s, err := Marshal(&inputPay)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(s))

	// Output:
	// {"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create","msg":"Coz is a cryptographic JSON messaging specification."}
}

// ExamplePay_jsonUnmarshalCustom demonstrates unmarshalling Pay with a custom
// structure.
func ExamplePay_jsonUnmarshalCustom() {
	pay := new(Pay)
	var emptyCustomStruct CustomStruct
	pay.Struct = &emptyCustomStruct
	err := json.Unmarshal([]byte(GoldenPay), &pay)
	if err != nil {
		fmt.Printf("Unmarshal error: %s\n", err)
	}
	fmt.Println(pay)
	fmt.Println(pay.Struct)

	// Output:
	// {"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create","msg":"Coz is a cryptographic JSON messaging specification."}
	// &{Coz is a cryptographic JSON messaging specification.}
}

// ExamplePay_String_custom demonstrates [fmt.Stringer] on [Pay] with a custom
// structure.
func ExamplePay_String_custom() {
	customStruct := CustomStruct{
		Msg: "Coz is a cryptographic JSON messaging specification.",
	}

	inputPay := Pay{
		Alg:    SEAlg(ES256),
		Now:    1623132000, // Static for demonstration.  Use time.Now().Unix().
		Tmb:    MustDecode("U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
		Typ:    "cyphr.me/msg/create",
		Struct: customStruct,
	}
	fmt.Println(inputPay)

	// Output:
	// {"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create","msg":"Coz is a cryptographic JSON messaging specification."}
}

// ExamplePay_UnmarshalJSON_duplicate demonstrates that unmarshalling a `pay` that has duplicate field
// names results in an error.
func ExamplePay_UnmarshalJSON_duplicate() {
	h := &Pay{}
	msg := []byte(`{"alg":"ES256","alg":"ES384"}`)
	err := json.Unmarshal(msg, h)
	fmt.Println(err)

	// Output:
	// Coz: JSON duplicate field "alg"
}

// ExampleCoz_UnmarshalJSON_duplicate demonstrates that unmarshalling a `coz` that has duplicate field
// names results in an error.
func ExampleCoz_UnmarshalJSON_duplicate() {
	h := &Pay{}
	msg := []byte(`{"coz":{"pay":"ES256","pay":"ES384"}}`)
	err := json.Unmarshal(msg, h)
	fmt.Println(err)

	// Output:
	// Coz: JSON duplicate field "pay"
}

// ExampleCoz_embed demonstrates how to embed a JSON `coz` into a third party
// JSON structure.
func ExampleCoz_embed() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	type Outer struct {
		Name string `json:"name"`
		Coz  Coz    `json:"coz"` // Embed a Coz into a larger, application defined JSON structure.
	}
	b, _ := json.Marshal(Outer{Name: "Bob", Coz: *cz})
	fmt.Printf("%s", b)

	// Output:
	// {"name":"Bob","coz":{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"}}
}

// ExampleCoz_String demonstrates printing a Coz.
func ExampleCoz_String() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}
	fmt.Println(cz)

	// Output:
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"}
}

// TestParseDigest checks rejected digest serializations.
func TestParseDigest(t *testing.T) {
	for _, s := range []string{ // All are expected to fail.
		"",            // A missing value is not a digest.
		"coz:ES256",   // The "coz:" prefix still needs both an alg and a digest.
		"SHA-512:",    // Labeled form with the digest omitted.
		"nope:AAAA",   // The label is not a Coz alg. AAAA is valid b64ut, so this rejects the alg.
		"SHA-256:!!!", // The alg is known, and the digest is not b64ut.
	} {
		if _, _, err := ParseDigest(s); err == nil {
			t.Errorf("ParseDigest(%q) accepted an invalid digest", s)
		}
	}
}

// TestPay_digestLabel signs a bare digest and a labeled digest in pay. Both
// values must survive unchanged. Signing does not interpret the label.
func TestPay_digestLabel(t *testing.T) {
	// ES256's hash is SHA-256, so an aligned digest is bare b64ut.
	bare, err := Hash(SHA256, []byte("aligned with ES256"))
	if err != nil {
		t.Fatal(err)
	}
	// SHA-512 does not match ES256, so the value names its own algorithm.
	sha512Dig, err := Hash(SHA512, []byte("not aligned with ES256"))
	if err != nil {
		t.Fatal(err)
	}
	labeled := "SHA-512:" + sha512Dig.String()

	// Sign both as ordinary JSON strings. Coz does not parse the label.
	payJSON := fmt.Sprintf(
		`{"alg":"ES256","dig":"%s","id":"%s","tmb":"%s"}`,
		bare, labeled, GoldenKey.Tmb,
	)
	coz, err := GoldenKey.SignPayJSON(json.RawMessage(payJSON))
	if err != nil {
		t.Fatal(err)
	}
	valid, err := GoldenKey.VerifyCoz(coz)
	if !valid || err != nil {
		t.Fatalf("Coz failed to verify: %v", err)
	}

	// Verification must leave both application fields unchanged.
	var payMap map[string]any
	if err := json.Unmarshal(coz.Pay, &payMap); err != nil {
		t.Fatal(err)
	}
	if payMap["dig"] != bare.String() {
		t.Errorf("bare dig changed: %v", payMap["dig"])
	}
	if payMap["id"] != labeled {
		t.Errorf("labeled digest changed: %v", payMap["id"])
	}
}

// TestPay_SignPayJSON_CustomFields tests that custom fields in a JSON payload
// are preserved and ordered properly with SignPayJSON.
func TestPay_SignPayJSON_CustomFields(t *testing.T) {
	// A JSON payload with custom fields. Custom fields are deliberately
	// anti-alphabetical ("z_last" before "a_first") so that any map-based
	// remarshal will detectably reorder them.
	payJSON := json.RawMessage([]byte(`{
		"alg": "ES256",
		"now": 1000,
		"tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
		"typ": "cyphr.me/test",
		"msg": "Coz custom field test",
		"custom_field": "should be preserved",
		"z_last": "should appear first",
		"a_first": "should appear second"
	}`))

	coz, err := GoldenKey.SignPayJSON(payJSON)
	if err != nil {
		t.Fatal(err)
	}

	// Verify the signature.
	valid, err := GoldenKey.VerifyCoz(coz)
	if !valid || err != nil {
		t.Fatalf("Coz failed to verify: %v", err)
	}

	// Verify "custom_field" is still in the payload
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

	out := string(coz.Pay)

	// Verify both custom fields are present.
	if !strings.Contains(out, `"z_last"`) {
		t.Fatalf("z_last field dropped from payload: %s", out)
	}
	if !strings.Contains(out, `"a_first"`) {
		t.Fatalf("a_first field dropped from payload: %s", out)
	}

	// Verify field ordering: "z_last" must appear before "a_first" in the
	// output bytes, matching the input order.  If SignPayJSON round-trips
	// through a map, Go's json.Marshal will alphabetize the keys and this
	// assertion will fail.
	zIdx := strings.Index(out, `"z_last"`)
	aIdx := strings.Index(out, `"a_first"`)
	if zIdx >= aIdx {
		t.Errorf("SignPayJSON destroyed field order: z_last at byte %d, a_first at byte %d.\nPayload: %s", zIdx, aIdx, out)
	}
}

// ExampleCoz_Meta demonstrates populating can, cad, and czd with Coz.Meta.
func ExampleCoz_Meta() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	err = cz.Meta()
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", cz)

	// Output:
	//{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"can":["msg","alg","now","tmb","typ"],"cad":"XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU","sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA","czd":"pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI"}
}

// ExampleCoz_MetaWithAlg demonstrates MetaWithAlg with matching, missing, and mismatched algs.
func ExampleCoz_MetaWithAlg() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	// coz.pay.alg given and parameter alg given.
	err = cz.MetaWithAlg(SEAlg(ES256))
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", cz)

	// coz.pay.alg given and parameter alg not given.  (Alg is parsed from pay).
	err = cz.MetaWithAlg("")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", cz)

	// Test mismatch alg, which must error.
	err = cz.MetaWithAlg(SEAlg(ES224))
	if err == nil {
		fmt.Println("Test must error")
	}

	// Test no coz.pay.alg or alg given, which must error.
	// Will error with MetaWithAlg: pay.alg or alg parameter must be set
	cz2 := new(Coz)
	err = json.Unmarshal(GoldenCozNoAlg, cz2)
	if err != nil {
		panic(err)
	}
	err = cz2.Meta()
	if err == nil {
		fmt.Println("Test must error")
	}

	// Test no coz.pay.alg but alg is given (contextual coz)
	err = cz2.MetaWithAlg(SEAlg(ES256))
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", cz2)

	// Test no coz.pay.alg or coz.sig, so czd should not be calculated
	cz3 := new(Coz)
	err = json.Unmarshal(GoldenPayNoAlg, &cz3.Pay)
	if err != nil {
		panic(err)
	}
	err = cz3.MetaWithAlg(SEAlg(ES256))
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", cz3)

	// Output:
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"can":["msg","alg","now","tmb","typ"],"cad":"XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU","sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA","czd":"pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI"}
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"can":["msg","alg","now","tmb","typ"],"cad":"XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU","sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA","czd":"pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI"}
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"can":["msg","now","tmb","typ"],"cad":"BZxsmjnmvPrvEQHZ6Ux0IR1QPFRhpjSmkpAjKvUMtfc","sig":"bTrXoFslrbHcGWLpw935tl640ej8Wcb3AWFdHBp8zOo9KVTcP3iBjgKddEx9ZkFwDvzqwA6faHgpuM07pPsn9w","czd":"XGkgqyncCG2w_03TfjTvIlGU0HZGvaiHRdCEwhuHgaI"}
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"can":["msg","now","tmb","typ"],"cad":"BZxsmjnmvPrvEQHZ6Ux0IR1QPFRhpjSmkpAjKvUMtfc"}
}

// ExampleCoz_MetaWithAlg_contextual demonstrates MetaWithAlg when sig or pay.alg is missing.
func ExampleCoz_MetaWithAlg_contextual() {
	// Test MetaWithAlg using no sig, which should calc what it can.
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}
	cz.Sig = []byte{} // set sig to nothing.
	err = cz.MetaWithAlg("")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", cz)

	// Empty coz with coz.parsed.alg
	cz = new(Coz)
	err = json.Unmarshal(GoldenEmptyCoz, cz)
	if err != nil {
		panic(err)
	}
	err = cz.MetaWithAlg(GoldenKey.Alg)
	if err != nil {
		panic(err)
	}

	fmt.Printf("%s\n", cz)

	// Output:
	// {"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"can":["msg","alg","now","tmb","typ"],"cad":"XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU"}
	// {"pay":{},"cad":"RBNvo1WzZ4oRRq0W9-hknpT7T8If536DEMBg9hyq_4o","sig":"sLX9D--2drUaFOb0CLMr8g6H2BBUYT6LrgKnck2uvgMcRAJFVYMOgqduZawJeRUDGNMb1pxFDAEijIdowEKKCg","czd":"HOiSDZkbETMlyiE4ZrR_v-FZffB3E26DDFOaI7Vhh60"}
}

// ExampleCoz_jsonUnmarshal tests unmarshalling a coz.
func ExampleCoz_jsonUnmarshal() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	// remarshal for comparison
	b, err := Marshal(cz)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(b))

	// Output:
	//{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"}
}

// ExampleCoz_jsonMarshal demonstrates JSON marshaling of a Coz.
func ExampleCoz_jsonMarshal() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	b, err := Marshal(cz)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%+s\n", b)

	// Output:
	//{"pay":{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"},"sig":"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"}
}

// ExampleCoz_jsonMarshalPretty demonstrates pretty JSON marshaling of a Coz.
func ExampleCoz_jsonMarshalPretty() {
	cz := new(Coz)
	err := json.Unmarshal([]byte(GoldenCoz), cz)
	if err != nil {
		panic(err)
	}

	b, err := MarshalPretty(cz)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%+s\n", b)

	// Output:
	// 	{
	//     "pay": {
	//         "msg": "Coz is a cryptographic JSON messaging specification.",
	//         "alg": "ES256",
	//         "now": 1623132000,
	//         "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
	//         "typ": "cyphr.me/msg/create"
	//     },
	//     "sig": "6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA"
	// }
}

// ExampleMarshal_jsonRawMessage demonstrates using empty string, two quote
// characters, and nil for [json.RawMessage].  When using [json.RawMessage], it
// should always be valid JSON or nil or otherwise it will result in an error.
func ExampleMarshal_jsonRawMessage() {
	o := json.RawMessage([]byte("")) // empty string
	anon := struct {
		Obj *json.RawMessage `json:"obj,omitempty"`
	}{
		Obj: &o,
	}

	// Incorrect usage with pointer to a zero value string.
	// Pointer to empty string will fail Marshal since an empty string is not
	// valid JSON., while the value `""` will pass.
	b, err := Marshal(anon)         // fails
	fmt.Printf("%s\n%+v\n", err, b) // Error is populated and b is empty because of error.

	// Correct usage with quotes characters.
	quotes := []byte("\"\"") // string with two quote characters
	anon.Obj = (*json.RawMessage)(&quotes)
	b, err = Marshal(anon)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", b)

	// Correct usage with with `nil`, which prints as the JSON "null".
	o = nil
	anon.Obj = &o
	b, err = Marshal(anon)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", b)

	// Output:
	// json: error calling MarshalJSON for type *jsontext.Value: unexpected end of JSON input
	// []
	// {"obj":""}
	// {"obj":null}
}

// Example_checkJSON demonstrates that checkJSON returns the top-level names.
func Example_checkJSON() {

	data := `{"a": "x", "b":"y", "c": {"z": 1, "zz": 2}}`
	keys, err := checkJSON([]byte(data))
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(keys)

	// Output:
	// [a b c]
}

// Test_checkJSON tests checkJSON on valid JSON and on duplicate names.
func Test_checkJSON(t *testing.T) {
	// Happy path; no duplicate.  Should not error.
	data := `{"a": "x", "b":"y", "c": {"z": 1, "zz": 2}}`
	keys, err := checkJSON([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, []string{"a", "b", "c"}) {
		t.Fatalf("Top level keys returned incorrectly. Got: %v", keys)
	}

	// Duplicate, should error.
	data = `{"a": "aValue", "a":true,"c":["field_3 string 1","field3 string2"], "d": {"z": 1, "zz": 2}}`
	_, err = checkJSON([]byte(data))
	if err == nil {
		t.Fatal("Should have found duplicate.")
	}

	// Recursive check with duplicate in inner struct.  Should error.
	data = `{"a": "aValue", "b":"bValue", "c": {"z": 1, "z": 2}}`
	_, err = checkJSON([]byte(data))
	if err == nil {
		t.Fatal("Recursive check should have found duplicate.")
	}
}

// Example_rvk_max_size demonstrates RVK_MAX_SIZE enforcement for revoke messages.
func Example_rvk_max_size() {
	// Save original and restore after test.
	original := RVK_MAX_SIZE
	defer func() { RVK_MAX_SIZE = original }()

	// Set a very small limit for testing.
	RVK_MAX_SIZE = 50

	// A revoke payload that exceeds the limit.
	p := &Pay{}
	oversized := []byte(`{"alg":"ES256","now":1623132000,"rvk":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"}`)
	err := json.Unmarshal(oversized, p)
	fmt.Println(err)

	// A normal (non-revoke) payload of the same size should succeed.
	p2 := &Pay{}
	normal := []byte(`{"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}`)
	err = json.Unmarshal(normal, p2)
	fmt.Println(err)

	// Setting RVK_MAX_SIZE to 0 disables the limit.
	RVK_MAX_SIZE = 0
	p3 := &Pay{}
	err = json.Unmarshal(oversized, p3)
	fmt.Println(err)

	// Output:
	// Pay.UnmarshalJSON: revoke message size 101 exceeds RVK_MAX_SIZE 50
	// <nil>
	// <nil>
}

// Example_now_rvk_correct_incorrect demonstrates expectations for values that are non-integer, negative, too
// large, and normal values for `rvk` and `now`.  Because this is so critical,
// tests are exhaustive for every condition for both `now` and `rvk`.
func Example_now_rvk_correct_incorrect() {
	p := &Pay{}

	// Try 2^53 - 1 as type string which must error since `rvk`/`now` is of type integer. (Errors.)
	err := json.Unmarshal([]byte(`{"rvk":"9007199254740991"}`), p)
	if err != nil {
		fmt.Println(err)
	}

	err = json.Unmarshal([]byte(`{"now":"9007199254740991"}`), p)
	if err != nil {
		fmt.Println(err)
	}

	// 2^53 which is too big.
	err = json.Unmarshal([]byte(`{"rvk":9007199254740992}`), p)
	if err != nil {
		fmt.Println(err)
	}

	err = json.Unmarshal([]byte(`{"now":9007199254740992}`), p)
	if err != nil {
		fmt.Println(err)
	}

	//  Negative 2^53 + 1 must error as rvk must be positive. (Errors.)
	err = json.Unmarshal([]byte(`{"rvk":-9007199254740991}`), p)
	if err != nil {
		fmt.Println(err)
	}

	err = json.Unmarshal([]byte(`{"now":-9007199254740991}`), p)
	if err != nil {
		fmt.Println(err)
	}

	//  Negative 1 must error as rvk must be positive. (Errors.)
	err = json.Unmarshal([]byte(`{"rvk":-1}`), p)
	if err != nil {
		fmt.Println(err)
	}

	err = json.Unmarshal([]byte(`{"now":-1}`), p)
	if err != nil {
		fmt.Println(err)
	}

	// Finally, 2^53 - 1 as an integer, the largest valid rvk value, which is
	// okay. (Passes)
	err = json.Unmarshal([]byte(`{"rvk":9007199254740991}`), p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	err = json.Unmarshal([]byte(`{"now":9007199254740991}`), p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	// 0 is okay.  Not revoked. Go omits zero value for JSON. (Passes)
	err = json.Unmarshal([]byte(`{"rvk":0}`), p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	err = json.Unmarshal([]byte(`{"now":0}`), p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	// 1 is okay. Revoked. (Passes)
	err = json.Unmarshal([]byte(`{"rvk":1}`), p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	err = json.Unmarshal([]byte(`{"now":1}`), p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	// Output:
	// coz.Timestamp.UnmarshalJSON: json: cannot unmarshal string into Go value of type int64
	// coz.Timestamp.UnmarshalJSON: json: cannot unmarshal string into Go value of type int64
	// coz.Timestamp: value given 9007199254740992 is invalid. Must be between 0 and 9007199254740991 inclusive
	// coz.Timestamp: value given 9007199254740992 is invalid. Must be between 0 and 9007199254740991 inclusive
	// coz.Timestamp: value given -9007199254740991 is invalid. Must be between 0 and 9007199254740991 inclusive
	// coz.Timestamp: value given -9007199254740991 is invalid. Must be between 0 and 9007199254740991 inclusive
	// coz.Timestamp: value given -1 is invalid. Must be between 0 and 9007199254740991 inclusive
	// coz.Timestamp: value given -1 is invalid. Must be between 0 and 9007199254740991 inclusive
	// {"rvk":9007199254740991}
	// {"now":9007199254740991}
	// {}
	// {}
	// {"rvk":1}
	// {"now":1}
}

// ExampleTimestamp_marshal tests JSON.Marshaler.  This is not exhaustive as
// Example_now_rvk_correct_incorrect is assumed to be exhaustive.
func ExampleTimestamp_marshal() {
	// Max safe value (passes)
	p := Pay{
		Now: 1623132000,
		Rvk: 9007199254740991, // Max safe value
	}
	_, err := Marshal(p)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(p)

	// Above max safe value (errors)
	p = Pay{
		Now: 9007199254740992, // Max safe value +1
	}

	_, err = Marshal(p)
	if err != nil {
		fmt.Println(err)
	}

	// Negative value (errors)
	p = Pay{Now: -1}
	_, err = Marshal(p)
	if err != nil {
		fmt.Println(err)
	}

	// Output:
	// {"now":1623132000,"rvk":9007199254740991}
	// json: error calling MarshalJSON for type *coz.Timestamp: coz.Timestamp: value given 9007199254740992 is invalid. Must be between 0 and 9007199254740991 inclusive
	// json: error calling MarshalJSON for type *coz.Timestamp: coz.Timestamp: value given -1 is invalid. Must be between 0 and 9007199254740991 inclusive
}

// TestTimestampNegative checks that negative JSON numbers, including "-0", are
// rejected for `now` and `rvk`, while "0" stays valid.
func TestTimestampNegative(t *testing.T) {
	for _, c := range []struct {
		in      string
		wantErr bool
	}{
		{"-0", true},
		{" -0 ", true},
		{"0", false},
		{"-1", true},
		{"-9007199254740991", true},
	} {
		var ts Timestamp
		if err := ts.UnmarshalJSON([]byte(c.in)); (err != nil) != c.wantErr {
			t.Errorf("Timestamp %q: err = %v", c.in, err)
		}
		for _, in := range []string{`{"alg":"ES256","now":` + c.in + `}`, `{"alg":"ES256","rvk":` + c.in + `}`} {
			var p Pay
			if err := p.UnmarshalJSON([]byte(in)); (err != nil) != c.wantErr {
				t.Errorf("Pay %s: err = %v", in, err)
			}
		}
	}
}

// TestTimestampNull checks that JSON null is rejected for `now` and `rvk`,
// while "0" stays valid.
func TestTimestampNull(t *testing.T) {
	for _, c := range []struct {
		in      string
		wantErr bool
	}{
		{"null", true},
		{" null ", true},
		{"0", false},
		{`"null"`, true},
	} {
		var ts Timestamp
		if err := ts.UnmarshalJSON([]byte(c.in)); (err != nil) != c.wantErr {
			t.Errorf("Timestamp %q: err = %v", c.in, err)
		}
		for _, in := range []string{`{"alg":"ES256","now":` + c.in + `}`, `{"alg":"ES256","rvk":` + c.in + `}`} {
			var p Pay
			if err := p.UnmarshalJSON([]byte(in)); (err != nil) != c.wantErr {
				t.Errorf("Pay %s: err = %v", in, err)
			}
		}
	}
}

// TestPayStrictTypes checks that a null typ, or a null or empty alg or tmb, is
// an error in Meta and VerifyCoz, since standard pay fields are strictly typed.
func TestPayStrictTypes(t *testing.T) {
	for _, tt := range []struct {
		name, in string
		wantErr  bool
	}{
		{"alg null", `{"alg":null}`, true},
		{"alg empty", `{"alg":""}`, true},
		{"tmb null", `{"alg":"ES256","tmb":null}`, true},
		{"tmb empty", `{"alg":"ES256","tmb":""}`, true},
		{"typ null", `{"alg":"ES256","typ":null}`, true},
		{"typ empty", `{"alg":"ES256","typ":""}`, false},
		{"valid", `{"alg":"ES256","tmb":"` + GoldenKey.Tmb.String() + `","typ":"t"}`, false},
	} {
		cz := &Coz{Pay: []byte(tt.in)}
		if err := cz.Meta(); (err != nil) != tt.wantErr {
			t.Errorf("%s: Meta err = %v", tt.name, err)
		}
		if _, err := GoldenKey.VerifyCoz(cz); (err != nil) != tt.wantErr {
			t.Errorf("%s: VerifyCoz err = %v", tt.name, err)
		}
	}
}

// TestCozUnmarshalFresh tests that unmarshalling replaces any previously set
// Key and Parsed instead of carrying them over, and does not modify the
// caller's preset Key.
func TestCozUnmarshalFresh(t *testing.T) {
	for _, tt := range []struct {
		in      string
		wantKey bool // Result has a key from the JSON.
	}{
		{`{"pay":{"alg":"ES256"},"sig":"AA"}`, false},
		{`{"pay":{"alg":"ES256"},"key":` + GoldenKeyString + `,"sig":"AA"}`, true},
	} {
		preset := &Key{Alg: SEAlg(ES256), Tag: "preset", Prv: GoldenKey.Prv, Pub: GoldenKey.Pub, Tmb: GoldenKey.Tmb}
		presetCopy := *preset
		cz := &Coz{Key: preset, Parsed: &Pay{Typ: "old"}}
		if err := json.Unmarshal([]byte(tt.in), cz); err != nil {
			t.Fatalf("%s: %v", tt.in, err)
		}
		if cz.Key == preset {
			t.Errorf("%s: result kept preset Key", tt.in)
		}
		if (cz.Key != nil) != tt.wantKey {
			t.Errorf("%s: result Key %v, want key from JSON=%v", tt.in, cz.Key, tt.wantKey)
		}
		if !reflect.DeepEqual(*preset, presetCopy) {
			t.Errorf("%s: preset Key modified: got %s", tt.in, preset)
		}
		if cz.Parsed != nil {
			t.Errorf("%s: result kept preset Parsed %+v", tt.in, cz.Parsed)
		}
	}
}

// TestMetaNoAlg checks that Meta and MetaWithAlg give a clear error when
// neither pay.alg nor the alg parameter is set.
func TestMetaNoAlg(t *testing.T) {
	const want = "MetaWithAlg: pay.alg or alg parameter must be set"
	for _, in := range [][]byte{GoldenCozNoAlg, GoldenEmptyCoz} {
		cz := new(Coz)
		if err := json.Unmarshal(in, cz); err != nil {
			t.Fatal(err)
		}
		if err := cz.Meta(); err == nil || err.Error() != want {
			t.Errorf("Meta: err = %v, want %q", err, want)
		}
		if err := cz.MetaWithAlg(""); err == nil || err.Error() != want {
			t.Errorf("MetaWithAlg: err = %v, want %q", err, want)
		}
	}
}

// TestMetaMissingSig checks that Meta and MetaWithAlg allow a missing sig and
// return cad with an empty czd.
func TestMetaMissingSig(t *testing.T) {
	for _, in := range []string{
		`{"pay":{"alg":"ES256"}}`,
	} {
		var cads []string
		for _, meta := range []func(*Coz) error{
			(*Coz).Meta,
			func(cz *Coz) error { return cz.MetaWithAlg("") },
		} {
			cz := new(Coz)
			if err := json.Unmarshal([]byte(in), cz); err != nil {
				t.Fatal(err)
			}
			if err := meta(cz); err != nil {
				t.Errorf("%s: %v", in, err)
				continue
			}
			if len(cz.Cad) == 0 || len(cz.Czd) != 0 {
				t.Errorf("%s: cad %q, czd %q", in, cz.Cad, cz.Czd)
			}
			cads = append(cads, cz.Cad.String())
		}
		if cads[0] != cads[1] {
			t.Errorf("%s: Meta cad %s != MetaWithAlg cad %s", in, cads[0], cads[1])
		}
	}
	// A missing pay is still an error.
	cz := new(Coz)
	if err := json.Unmarshal([]byte(`{"sig":"AA"}`), cz); err != nil {
		t.Fatal(err)
	}
	if err := cz.Meta(); err == nil || err.Error() != "Meta: missing pay" {
		t.Errorf("missing pay: err = %v", err)
	}
}

// TestCozUnmarshalNull checks that a JSON null pay, cad, sig, or czd is an
// error, while a null key or can reads as absent, and a null inside pay is not
// an error.
func TestCozUnmarshalNull(t *testing.T) {
	for _, tt := range []struct {
		in      string
		wantErr bool
	}{
		{`{"pay":null}`, true},
		{`{"key":null}`, false}, // Reads as absent.
		{`{"can":null}`, false}, // Reads as absent.
		{`{"cad":null}`, true},
		{`{"czd":null}`, true},
		{`{"sig":null}`, true},
		{`{"pay":{"alg":"ES256"}}`, false},
		{`{"pay":{"x":null}}`, false},
	} {
		if err := json.Unmarshal([]byte(tt.in), new(Coz)); (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v", tt.in, err)
		}
	}
}

// TestMetaWithAlgHashAlg checks that MetaWithAlg accepts a hash alg and computes
// cad and czd with it.
func TestMetaWithAlgHashAlg(t *testing.T) {
	for _, h := range HshAlgs[1:] { // Skip UnknownHshAlg.
		cz := &Coz{Pay: GoldenPayNoAlg, Sig: []byte("sig")}
		if err := cz.MetaWithAlg(SEAlg(h)); err != nil {
			t.Errorf("%s: %v", h, err)
			continue
		}
		cp, err := compact(GoldenPayNoAlg, false) // cad is the digest of compact pay.
		if err != nil {
			t.Fatal(err)
		}
		wantCad, err := Hash(h, cp)
		if err != nil {
			t.Fatal(err)
		}
		wantCzd, err := GenCzd(h, wantCad, cz.Sig)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cz.Cad, wantCad) || !bytes.Equal(cz.Czd, wantCzd) {
			t.Errorf("%s: cad %s, czd %s", h, cz.Cad, cz.Czd)
		}
	}

	// An unknown alg still errors.
	cz := &Coz{Pay: GoldenPayNoAlg}
	if err := cz.MetaWithAlg("bogus"); err == nil {
		t.Error("bogus alg: want error")
	}
}

// TestMetaParsedCustomFields tests that Meta and MetaWithAlg fill the standard
// fields of Parsed but not custom fields, while still rejecting invalid custom
// fields.
func TestMetaParsedCustomFields(t *testing.T) {
	pay := []byte(`{"msg":"hi","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create","extra":{"a":[1,2]}}`)
	for _, meta := range []struct {
		name string
		call func(*Coz) error
	}{
		{"Meta", func(cz *Coz) error { return cz.Meta() }},
		{"MetaWithAlg", func(cz *Coz) error { return cz.MetaWithAlg("") }},
	} {
		cz := &Coz{Pay: pay, Sig: MustDecode(GoldenSig)}
		if err := meta.call(cz); err != nil {
			t.Fatalf("%s: %v", meta.name, err)
		}
		p := cz.Parsed
		if p.Alg != SEAlg(ES256) || p.Now != 1623132000 || p.Typ != "cyphr.me/msg/create" || !bytes.Equal(p.Tmb, GoldenKey.Tmb) {
			t.Errorf("%s: Parsed standard fields %+v", meta.name, p)
		}
		if p.Struct != nil {
			t.Errorf("%s: Parsed.Struct %v, want nil", meta.name, p.Struct)
		}
		if len(cz.Can) != 6 || cz.Can[0] != "msg" || cz.Can[5] != "extra" {
			t.Errorf("%s: Can %v, want all six names in order", meta.name, cz.Can)
		}
	}

	// A typed struct pre-set on Parsed is still filled, as before.
	type extra struct {
		Msg string `json:"msg"`
	}
	e := new(extra)
	cz := &Coz{Pay: pay, Parsed: &Pay{Struct: e}}
	if err := cz.MetaWithAlg(""); err != nil {
		t.Fatal(err)
	}
	if e.Msg != "hi" || cz.Parsed.Struct != e {
		t.Errorf("pre-set typed struct: %+v", e)
	}

	// Custom fields are still validated.
	for _, bad := range []string{
		`{"alg":"ES256","msg":1,"msg":2}`,
		`{"alg":"ES256","msg":{"a":1,"a":2}}`,
		`{"alg":"ES256","msg":"\xff"}`,
		`{"alg":"ES256","msg":[1,}`,
	} {
		if err := (&Coz{Pay: []byte(bad)}).Meta(); err == nil {
			t.Errorf("%s: Meta should error", bad)
		}
	}
}

var update = flag.Bool("update", false, "rewrite test/vectors.json from Go's results")

// vecCase is one case in test/vectors.json.
type vecCase struct {
	Name   string   `json:"name"`
	Op     string   `json:"op"`
	Key    string   `json:"key,omitempty"`
	Coz    string   `json:"coz,omitempty"`
	CozHex string   `json:"coz_hex,omitempty"`
	Want   string   `json:"want"`
	Absent []string `json:"absent,omitempty"`
}

// vecRun runs case c and returns its outcome and, for meta, the absent members.
func vecRun(c vecCase, keys map[string]jsontext.Value) (want string, absent []string) {
	raw := []byte(c.Coz)
	if c.CozHex != "" {
		raw, _ = hex.DecodeString(c.CozHex)
	}
	cz := new(Coz)
	if cz.UnmarshalJSON(raw) != nil {
		return "error", nil
	}
	if c.Op == "meta" {
		if cz.Meta() != nil {
			return "error", nil
		}
		for name, empty := range map[string]bool{"key": cz.Key == nil, "sig": len(cz.Sig) == 0, "czd": len(cz.Czd) == 0} {
			if empty {
				absent = append(absent, name)
			}
		}
		slices.Sort(absent)
		return "ok", absent
	}
	k := new(Key)
	if k.UnmarshalJSON(keys[c.Key]) != nil {
		return "error", nil
	}
	switch ok, err := k.VerifyCoz(cz); {
	case err != nil:
		return "error", nil
	case ok:
		return "valid", nil
	}
	return "invalid", nil
}

// TestVectors checks Go against test/vectors.json, the cases shared by every
// Coz implementation. With -update, it rewrites the outcomes from Go's results.
func TestVectors(t *testing.T) {
	b, err := os.ReadFile("test/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Comment string                    `json:"comment"`
		Keys    map[string]jsontext.Value `json:"keys"`
		Cases   []vecCase                 `json:"cases"`
	}
	if err = json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	var keys, cases []string // One line each, so the file stays readable.
	for _, name := range slices.Sorted(maps.Keys(f.Keys)) {
		n, _ := Marshal(name)
		v := slices.Clone(f.Keys[name]) // Compact works in place.
		v.Compact()
		keys = append(keys, string(n)+": "+string(v))
	}
	for i, c := range f.Cases {
		want, absent := vecRun(c, f.Keys)
		if !*update && (c.Want != want || !slices.Equal(c.Absent, absent)) {
			t.Errorf("%s %s: got %s %v, want %s %v", c.Op, c.Name, want, absent, c.Want, c.Absent)
		}
		f.Cases[i].Want, f.Cases[i].Absent = want, absent
		line, _ := Marshal(f.Cases[i])
		cases = append(cases, string(line))
	}
	if *update {
		cm, _ := Marshal(f.Comment)
		out := fmt.Sprintf("{\n \"comment\": %s,\n \"keys\": {\n  %s\n },\n \"cases\": [\n  %s\n ]\n}\n", cm, strings.Join(keys, ",\n  "), strings.Join(cases, ",\n  "))
		if err = os.WriteFile("test/vectors.json", []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
