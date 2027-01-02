package coz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"testing"
)

// ExampleAlg_jsonMarshal demonstrates JSON marshaling of Alg and SEAlg.
func ExampleAlg_jsonMarshal() {
	type algStruct struct {
		A Alg `json:"alg"`
	}

	b, err := Marshal(algStruct{A: Alg(ES256)})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", b)

	type seAlgStruct struct {
		A SEAlg `json:"alg"`
	}

	b, err = Marshal(seAlgStruct{A: SEAlg(ES256)})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", b)

	// Output:
	// {"alg":"ES256"}
	// {"alg":"ES256"}
}

// TestAlgParse checks that Alg.Parse returns the named alg.
// An unknown name gives UnknownAlg, with unknown genus and family.
func TestAlgParse(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"ES224", "ES224"},
		{"ES256", "ES256"},
		{`"ES256"`, "UnknownAlg"},
		{"ES384", "ES384"},
		{"ES512", "ES512"},
		{"ES256k", "ES256k"},
		{"Ed25519", "Ed25519"},
		{"Ed25519ph", "Ed25519ph"},
		{"Ed448", "Ed448"},
		{"Ed448ph", "Ed448ph"},
		{"BLS12-381", "BLS12-381"},
		{"MLDSA65-Ed25519", "MLDSA65-Ed25519"},
		{"SHA-224", "SHA-224"},
		{"SHA-256", "SHA-256"},
		{"SHA-384", "SHA-384"},
		{"SHA-512", "SHA-512"},
		{"SHA3-224", "SHA3-224"},
		{"SHA3-256", "SHA3-256"},
		{"SHA3-384", "SHA3-384"},
		{"SHA3-512", "SHA3-512"},
		{"SHAKE128", "SHAKE128"},
		{"SHAKE256", "SHAKE256"},
		{"BLAKE3", "BLAKE3"},
		{"UnknownAlg", "UnknownAlg"},
		{"UnknownSigAlg", "UnknownAlg"},
		{"UnknownEncAlg", "UnknownAlg"},
		{"UnknownHshAlg", "UnknownAlg"},
		{"UnknownSEAlg", "UnknownAlg"},
		{"", "UnknownAlg"},
		{"foo", "UnknownAlg"},
	} {
		var got Alg
		got.Parse(tt.in)
		if string(got) != tt.want || string(Parse(tt.in)) != tt.want {
			t.Errorf("Parse(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if tt.want == "UnknownAlg" {
			if got.Genus() != UnknownGenAlg || got.Family() != UnknownFamAlg ||
				SigAlg(got).Genus() != UnknownGenAlg || SigAlg(got).Family() != UnknownFamAlg {
				t.Errorf("Parse(%q): genus or family not unknown", tt.in)
			}
		}
	}
}

// ExampleHshAlg_print demonstrates printing a HshAlg.
func ExampleHshAlg_print() {
	h := SHA256
	fmt.Println(h)

	// Output:
	// SHA-256
}

// ExampleHshAlg_jsonMarshal demonstrates JSON marshaling of a HshAlg.
func ExampleHshAlg_jsonMarshal() {
	type testStruct = struct {
		H HshAlg `json:"hshAlg"`
	}
	z := testStruct{H: SHA256}
	jm, err := Marshal(z)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%+s\n", jm)

	// Output:
	// {"hshAlg":"SHA-256"}
}

// ExampleCrv_Parse demonstrates parsing curve names, including unknown names.
func ExampleCrv_Parse() {
	var c Crv
	for _, crv := range []string{"P-224", "P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Curve448", "foo"} {
		c.Parse(crv)
		fmt.Println(c)
	}

	// Output:
	// P-224
	// P-256
	// P-384
	// P-521
	// secp256k1
	// Curve25519
	// Curve448
	// UnknownCrv
}

// ExampleUse_Parse demonstrates parsing use names, including unknown names.
func ExampleUse_Parse() {
	var u Use
	for _, use := range []string{"sig", "enc", "hsh", "foo", `"sig"`} {
		u.Parse(use)
		fmt.Println(u)
	}

	// Output:
	// sig
	// enc
	// hsh
	// UnknownUse
	// UnknownUse
}

// ExampleAlg_Params demonstrates printing the Params of every `alg`.
func ExampleAlg_Params() {
	algs := []Alg{
		Alg(ES224), Alg(ES256), Alg(ES384), Alg(ES512), Alg(ES256k), Alg(Ed25519), Alg(Ed25519ph),
		Alg(Ed448), Alg(Ed448ph), Alg(BLS12381), Alg(MLDSA65Ed25519), Alg(SHA224), Alg(SHA256), Alg(SHA384), Alg(SHA512), Alg(SHA3224),
		Alg(SHA3256), Alg(SHA3384), Alg(SHA3512), Alg(SHAKE128), Alg(SHAKE256), Alg(BLAKE3),
	}
	fmt.Println(algs)

	for _, a := range algs {
		params := a.Params()

		b, _ := Marshal(params)
		fmt.Printf("%s\n", b)
	}

	// Output:
	// [ES224 ES256 ES384 ES512 ES256k Ed25519 Ed25519ph Ed448 Ed448ph BLS12-381 MLDSA65-Ed25519 SHA-224 SHA-256 SHA-384 SHA-512 SHA3-224 SHA3-256 SHA3-384 SHA3-512 SHAKE128 SHAKE256 BLAKE3]
	// {"Name":"ES224","Genus":"ECDSA","Family":"EC","Use":"sig","Hash":"SHA-224","HashSize":28,"HashSizeB64":38,"PubSize":56,"PubSizeB64":75,"PrvSize":28,"PrvSizeB64":38,"Curve":"P-224","SigSize":56,"SigSizeB64":75}
	// {"Name":"ES256","Genus":"ECDSA","Family":"EC","Use":"sig","Hash":"SHA-256","HashSize":32,"HashSizeB64":43,"PubSize":64,"PubSizeB64":86,"PrvSize":32,"PrvSizeB64":43,"Curve":"P-256","SigSize":64,"SigSizeB64":86}
	// {"Name":"ES384","Genus":"ECDSA","Family":"EC","Use":"sig","Hash":"SHA-384","HashSize":48,"HashSizeB64":64,"PubSize":96,"PubSizeB64":128,"PrvSize":48,"PrvSizeB64":64,"Curve":"P-384","SigSize":96,"SigSizeB64":128}
	// {"Name":"ES512","Genus":"ECDSA","Family":"EC","Use":"sig","Hash":"SHA-512","HashSize":64,"HashSizeB64":86,"PubSize":132,"PubSizeB64":176,"PrvSize":66,"PrvSizeB64":88,"Curve":"P-521","SigSize":132,"SigSizeB64":176}
	// {"Name":"ES256k","Genus":"ECDSA","Family":"EC","Use":"sig","Hash":"SHA-256","HashSize":32,"HashSizeB64":43,"PubSize":64,"PubSizeB64":86,"PrvSize":32,"PrvSizeB64":43,"Curve":"secp256k1","SigSize":64,"SigSizeB64":86}
	// {"Name":"Ed25519","Genus":"EdDSA","Family":"EC","Use":"sig","Hash":"SHA-512","HashSize":64,"HashSizeB64":86,"PubSize":32,"PubSizeB64":43,"PrvSize":32,"PrvSizeB64":43,"Curve":"Curve25519","SigSize":64,"SigSizeB64":86,"Deterministic":true}
	// {"Name":"Ed25519ph","Genus":"EdDSA","Family":"EC","Use":"sig","Hash":"SHA-512","HashSize":64,"HashSizeB64":86,"PubSize":32,"PubSizeB64":43,"PrvSize":32,"PrvSizeB64":43,"Curve":"Curve25519","SigSize":64,"SigSizeB64":86,"Deterministic":true}
	// {"Name":"Ed448","Genus":"EdDSA","Family":"EC","Use":"sig","Hash":"SHAKE256","HashSize":64,"HashSizeB64":86,"PubSize":57,"PubSizeB64":76,"PrvSize":57,"PrvSizeB64":76,"Curve":"Curve448","SigSize":114,"SigSizeB64":152,"Deterministic":true}
	// {"Name":"Ed448ph","Genus":"EdDSA","Family":"EC","Use":"sig","Hash":"SHAKE256","HashSize":64,"HashSizeB64":86,"PubSize":57,"PubSizeB64":76,"PrvSize":57,"PrvSizeB64":76,"Curve":"Curve448","SigSize":114,"SigSizeB64":152,"Deterministic":true}
	// {"Name":"BLS12-381","Genus":"BLS","Family":"EC","Use":"sig","Hash":"SHA-256","HashSize":32,"HashSizeB64":43,"PubSize":96,"PubSizeB64":128,"PrvSize":32,"PrvSizeB64":43,"Curve":"BLS12-381","SigSize":48,"SigSizeB64":64,"Deterministic":true}
	// {"Name":"MLDSA65-Ed25519","Genus":"CompositeMLDSA","Family":"Composite","Use":"sig","Hash":"SHA-512","HashSize":64,"HashSizeB64":86,"PubSize":1984,"PubSizeB64":2646,"PrvSize":64,"PrvSizeB64":86,"SigSize":3373,"SigSizeB64":4498}
	// {"Name":"SHA-224","Genus":"SHA2","Family":"SHA","Use":"hsh","Hash":"SHA-224","HashSize":28,"HashSizeB64":38,"Deterministic":true}
	// {"Name":"SHA-256","Genus":"SHA2","Family":"SHA","Use":"hsh","Hash":"SHA-256","HashSize":32,"HashSizeB64":43,"Deterministic":true}
	// {"Name":"SHA-384","Genus":"SHA2","Family":"SHA","Use":"hsh","Hash":"SHA-384","HashSize":48,"HashSizeB64":64,"Deterministic":true}
	// {"Name":"SHA-512","Genus":"SHA2","Family":"SHA","Use":"hsh","Hash":"SHA-512","HashSize":64,"HashSizeB64":86,"Deterministic":true}
	// {"Name":"SHA3-224","Genus":"SHA3","Family":"SHA","Use":"hsh","Hash":"SHA3-224","HashSize":28,"HashSizeB64":38,"Deterministic":true}
	// {"Name":"SHA3-256","Genus":"SHA3","Family":"SHA","Use":"hsh","Hash":"SHA3-256","HashSize":32,"HashSizeB64":43,"Deterministic":true}
	// {"Name":"SHA3-384","Genus":"SHA3","Family":"SHA","Use":"hsh","Hash":"SHA3-384","HashSize":48,"HashSizeB64":64,"Deterministic":true}
	// {"Name":"SHA3-512","Genus":"SHA3","Family":"SHA","Use":"hsh","Hash":"SHA3-512","HashSize":64,"HashSizeB64":86,"Deterministic":true}
	// {"Name":"SHAKE128","Genus":"SHA3","Family":"SHA","Use":"hsh","Hash":"SHAKE128","HashSize":32,"HashSizeB64":43,"Deterministic":true}
	// {"Name":"SHAKE256","Genus":"SHA3","Family":"SHA","Use":"hsh","Hash":"SHAKE256","HashSize":64,"HashSizeB64":86,"Deterministic":true}
	// {"Name":"BLAKE3","Genus":"BLAKE3","Family":"BLAKE","Use":"hsh","Hash":"BLAKE3","HashSize":32,"HashSizeB64":43,"Deterministic":true}
}

// TestParseTypedUnknown checks that SEAlg.Parse, HshAlg.Parse and ParseHashAlg
// return their own unknown value for unknown names.
func TestParseTypedUnknown(t *testing.T) {
	for _, s := range []string{"foo", ""} {
		var se SEAlg
		se.Parse(s)
		if se != UnknownSEAlg {
			t.Errorf("SEAlg.Parse(%q) = %q, want %q", s, se, UnknownSEAlg)
		}
		var h HshAlg
		h.Parse(s)
		if h != UnknownHshAlg || ParseHashAlg(s) != h {
			t.Errorf("HshAlg.Parse(%q) = %q, want %q", s, h, UnknownHshAlg)
		}
	}
	var se SEAlg
	se.Parse("ES256")
	if se != SEAlg(ES256) {
		t.Errorf("SEAlg.Parse(%q) = %q, want ES256", "ES256", se)
	}
	var h HshAlg
	h.Parse("SHA-256")
	if h != SHA256 || ParseHashAlg("SHA-256") != h {
		t.Errorf("HshAlg.Parse(%q) = %q, want SHA-256", "SHA-256", h)
	}
}

// TestParseAlgCategory checks that SEAlg.Parse and HshAlg.Parse accept only
// algs of their own category, and that [Alg.SigAlg] returns UnknownSigAlg for
// an `alg` that is not a signature `alg`.
func TestParseAlgCategory(t *testing.T) {
	for _, tt := range []struct {
		in  string
		se  SEAlg
		h   HshAlg
		sig SigAlg
	}{
		{"ES256", SEAlg(ES256), UnknownHshAlg, ES256},
		{`"Ed25519"`, UnknownSEAlg, UnknownHshAlg, UnknownSigAlg}, // Quotes are not ignored.
		{"SHA-256", UnknownSEAlg, SHA256, UnknownSigAlg},
		{"BLAKE3", UnknownSEAlg, BLAKE3, UnknownSigAlg},
		{"UnknownSigAlg", UnknownSEAlg, UnknownHshAlg, UnknownSigAlg},
		{"UnknownEncAlg", UnknownSEAlg, UnknownHshAlg, UnknownSigAlg},
		{"UnknownHshAlg", UnknownSEAlg, UnknownHshAlg, UnknownSigAlg},
		{"UnknownSEAlg", UnknownSEAlg, UnknownHshAlg, UnknownSigAlg},
		{"foo", UnknownSEAlg, UnknownHshAlg, UnknownSigAlg},
	} {
		var se SEAlg
		se.Parse(tt.in)
		var h HshAlg
		h.Parse(tt.in)
		if se != tt.se || h != tt.h || ParseHashAlg(tt.in) != tt.h || Parse(tt.in).SigAlg() != tt.sig {
			t.Errorf("Parse(%q): SEAlg %q, HshAlg %q, SigAlg %q; want %q, %q, %q",
				tt.in, se, h, Parse(tt.in).SigAlg(), tt.se, tt.h, tt.sig)
		}
	}
}

// TestBLAKE3 checks BLAKE3 against the official BLAKE3 test vectors and that
// BLAKE3 is registered with its genus, family, and size.
func TestBLAKE3(t *testing.T) {
	for _, tt := range []struct {
		n    int
		want string
	}{
		{0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"},
		{1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"},
	} {
		msg := make([]byte, tt.n)
		for i := range msg {
			msg[i] = byte(i % 251) // The official vectors repeat bytes 0 to 250.
		}
		got, err := Hash(BLAKE3, msg)
		if err != nil || hex.EncodeToString(got) != tt.want {
			t.Errorf("BLAKE3 of %d bytes = %x, %v, want %s", tt.n, got, err, tt.want)
		}
	}

	var h HshAlg
	h.Parse("BLAKE3")
	p := Alg(BLAKE3).Params()
	if h != BLAKE3 || ParseHashAlg("BLAKE3") != BLAKE3 || HshAlgs[len(HshAlgs)-1] != BLAKE3 ||
		p.Genus != BLAKE3Gen || p.Family != BLAKE || p.Use != HshUse || BLAKE3.Size() != 32 {
		t.Errorf("BLAKE3 Parse/Params = %q, %+v", h, p)
	}
	d, err := Hash(BLAKE3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if alg, dig, err := ParseDigest("BLAKE3:" + d.String()); err != nil || alg != Alg(BLAKE3) || !bytes.Equal(dig, d) {
		t.Errorf("ParseDigest = %q, %s, %v", alg, dig, err)
	}
}

// testStreamHshAlg implements [HshAlgImpl] and [StreamHasher] for tests using
// SHA-256.
type testStreamHshAlg struct{ testExtHshAlg }

// NewStreamHash implements [StreamHasher].
func (testStreamHshAlg) NewStreamHash() hash.Hash { return sha256.New() }

// TestHshAlgNewStreamHash checks that [HshAlg.NewStreamHash] streams the same
// digest as [Hash] for every built-in hash alg and for a registered external
// [HshAlgImpl] that implements [StreamHasher], and returns nil for an unknown
// alg or an external [HshAlgImpl] without [StreamHasher].
func TestHshAlgNewStreamHash(t *testing.T) {
	registerHshForTest(t, testExtHshAlg{params: validTestHshParams("ExtNoStream")})
	registerHshForTest(t, testStreamHshAlg{testExtHshAlg{params: validTestHshParams("ExtStream")}})

	msg := []byte("The quick brown fox jumps over the lazy dog")
	check := func(alg HshAlg) {
		t.Helper()
		h := alg.NewStreamHash()
		if h == nil {
			t.Fatalf("%s.NewStreamHash() = nil", alg)
		}
		h.Write(msg[:10])
		h.Write(msg[10:])
		want, err := Hash(alg, msg)
		got := h.Sum(nil)
		if err != nil || !bytes.Equal(got, want) || !bytes.Equal(h.Sum(nil), want) {
			t.Errorf("%s.NewStreamHash() = %x, want %x (%v)", alg, got, want, err)
		}
		if h.Size() != alg.Size() || len(got) != alg.Size() {
			t.Errorf("%s.NewStreamHash().Size() = %d, want %d", alg, h.Size(), alg.Size())
		}
		h.Reset()
		h.Write(msg)
		if !bytes.Equal(h.Sum(nil), want) {
			t.Errorf("%s.NewStreamHash() after Reset = %x, want %x", alg, h.Sum(nil), want)
		}
	}
	core := []HshAlg{SHA224, SHA256, SHA384, SHA512, SHA3224, SHA3256,
		SHA3384, SHA3512, SHAKE128, SHAKE256, BLAKE3}
	for _, alg := range core {
		check(alg)
	}
	check("ExtStream")
	if HshAlg("ExtNoStream").NewStreamHash() != nil || UnknownHshAlg.NewStreamHash() != nil || HshAlg("nope").NewStreamHash() != nil {
		t.Error("NewStreamHash() != nil for an alg without streaming")
	}
}
