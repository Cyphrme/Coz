package coz

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// ExampleB64_zero_nil demonstrates that B64 of nil is "" while B64 of 0 is "AA".
func ExampleB64_zero_nil() {
	var b []byte
	b = nil
	fmt.Printf("B64 string nil: `%s`\n", B64(b))

	b = []byte{0}
	fmt.Printf("B64 string zero: `%s`\n", B64(b))

	// Output:
	// B64 string nil: ``
	// B64 string zero: `AA`
}

// ExampleB64_marshalJSON demonstrates JSON marshaling of a B64.
func ExampleB64_marshalJSON() {
	h := B64([]byte{0, 255})
	b, err := h.MarshalJSON()
	if err != nil {
		panic(err)
	}

	fmt.Println(string(b))
	// Output:
	// "AP8"
}

// ExampleDecode demonstrates decoding a b64ut string.
func ExampleDecode() {
	b, err := Decode(GoldenTmb)
	if err != nil {
		panic(err)
	}
	fmt.Println(b)
	// Output: U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg
}

// ExampleMustDecode demonstrates decoding a b64ut string with MustDecode.
func ExampleMustDecode() {
	fmt.Println(MustDecode(GoldenTmb))
	// Output: U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg
}

type B64Struct struct {
	B B64
}

// ExampleB64_unmarshalJSON demonstrates JSON unmarshaling of a B64.
func ExampleB64_unmarshalJSON() {
	f := new(B64Struct)
	err := json.Unmarshal([]byte(`{"B":"AP8"}`), f)
	if err != nil {
		panic(err)
	}

	b, err := Marshal(f)
	if err != nil {
		panic(err)
	}

	fmt.Printf("%s,%#v\n", b, B64(b))
	// Output:
	// {"B":"AP8"},eyJCIjoiQVA4In0
}

// ExampleB64_non_strict_decode demonstrates that Coz Go will error on non-canonical base 64 encoding.  See
// https://github.com/Cyphrme/Coz/issues/18. The last three characters of
// example `tmb` is `hOk`, but `hOl` also decodes to the same byte value (in
// Hex, `84E9`) even though they are different UTF-8 values. Tool for decoding
// [hOk](https://convert.zamicol.com/#?inAlph=base64&in=hOk&outAlph=Hex) and
// [hOl](https://convert.zamicol.com/#?inAlph=base64&in=hOl&outAlph=Hex).
//
// As an added concern, Go's base64 ignores new line and carriage return.
// Thankfully, JSON unmarshal does not, making Coz's interpretation of base 64
// non-malleable since Coz is JSON.
func ExampleB64_non_strict_decode() {
	// Canonical
	f := new(B64Struct)
	err := json.Unmarshal([]byte(`{"B":"hOk"}`), f)
	if err != nil {
		panic(err)
	}
	fmt.Println(f)

	// Non-canonical (hOk and hOl will decode to the same bytes when non-canonical
	// is permitted.)
	f2 := new(B64Struct)
	err = json.Unmarshal([]byte(`{"B":"hOl"}`), f2)
	if err != nil { // Correctly errors
		fmt.Println("unmarshalling error: ", err)
	}

	// Print Unicode to show that Go is interpreting the string below correctly.
	b1 := fmt.Appendf(nil, `{"B":"hOk"}`)
	b2 := fmt.Appendf(nil, "{\"B\":\"hOk\n\"}") // Unicode U+000A is line feed.
	b3 := fmt.Appendf(nil, "{\"B\":\"hOk\r\"}") // Unicode U+000D is line feed.

	fmt.Printf("%U\n", b1)
	fmt.Printf("%U\n", b2)
	fmt.Printf("%U\n", b3)

	fb1 := new(B64Struct)
	err = json.Unmarshal(b1, fb1) // Will not error
	if err != nil {
		fmt.Println(err)
	}
	fb2 := new(B64Struct)
	err = json.Unmarshal(b2, fb2) // Correctly errors.
	if err != nil {
		fmt.Println(err)
	}
	fb3 := new(B64Struct)
	err = json.Unmarshal(b3, fb3) // Correctly errors.
	if err != nil {
		fmt.Println(err)
	}

	// Output:
	// &{hOk}
	// unmarshalling error:  illegal base64 data at input byte 2
	// [U+007B U+0022 U+0042 U+0022 U+003A U+0022 U+0068 U+004F U+006B U+0022 U+007D]
	// [U+007B U+0022 U+0042 U+0022 U+003A U+0022 U+0068 U+004F U+006B U+000A U+0022 U+007D]
	// [U+007B U+0022 U+0042 U+0022 U+003A U+0022 U+0068 U+004F U+006B U+000D U+0022 U+007D]
	// invalid character '\n' in string
	// invalid character '\r' in string
}

// FuzzCastB64ToString ensures that casting to and from B64 and string does not
// cause unexpected issues (issues like replacing bytes with the unicode
// replacement character).
// https://go.dev/security/fuzz/
// https://go.dev/doc/tutorial/fuzz
func FuzzCastB64ToString(f *testing.F) {
	f.Add(100)
	f.Fuzz(func(t *testing.T, a int) {
		var b B64
		var err error
		for range a {
			b = make([]byte, 32)
			_, err = rand.Read(b)
			if err != nil {
				t.Fatal(err)
			}

			s := string(b)
			bb := B64(s)
			if !bytes.Equal(b, bb) {
				t.Fatalf("Casting to string: %s failed when converting back B64.", s)
			}
		}
	})
}

// ExampleB64s demonstrates using B64s as a map key and that fmt prints "RFC
// 4648 base 64 URI canonical with padding truncated" properly.
func ExampleB64s() {
	b := MustDecode("zVzgRU3WFpnrlVJAnI4ZU1Od4Agl5Zd4jIP79oubOW0")  // Random b64ut value 1
	b2 := MustDecode("vZIAk8rjcSIKZKokGylCtVoI3DXvFYJn4XNWzf_C_FA") // Random b64ut value 2

	// Insert a B64s value into a map to test correct printing. (The value of the
	// map already works for B64 as shown in other tests, but here B64s is tested
	// as a value anyway.)
	lp := make(map[B64s]B64)
	lp[B64s(b)] = B64(b2)

	// Test all the variations of printing these values using different fmt
	// outputs. This ensures that less commons/tricky/confusing interfaces, like
	// `type GoStringer interface` are implemented correctly.
	fmt.Printf("%s\n", B64s(b))
	fmt.Printf("%s\n", B64s(b2))
	fmt.Printf("%s\n", lp)
	fmt.Printf("%+v\n", lp)
	fmt.Printf("%#v\n", lp)

	// Output:
	// zVzgRU3WFpnrlVJAnI4ZU1Od4Agl5Zd4jIP79oubOW0
	// vZIAk8rjcSIKZKokGylCtVoI3DXvFYJn4XNWzf_C_FA
	// map[zVzgRU3WFpnrlVJAnI4ZU1Od4Agl5Zd4jIP79oubOW0:vZIAk8rjcSIKZKokGylCtVoI3DXvFYJn4XNWzf_C_FA]
	// map[zVzgRU3WFpnrlVJAnI4ZU1Od4Agl5Zd4jIP79oubOW0:vZIAk8rjcSIKZKokGylCtVoI3DXvFYJn4XNWzf_C_FA]
	// map[coz.B64s]coz.B64{zVzgRU3WFpnrlVJAnI4ZU1Od4Agl5Zd4jIP79oubOW0:vZIAk8rjcSIKZKokGylCtVoI3DXvFYJn4XNWzf_C_FA}
}

// TestB64UnmarshalJSONNull tests that JSON null sets B64 to nil, as
// encoding/json does for []byte, rather than decoding "null" as base64.
func TestB64UnmarshalJSONNull(t *testing.T) {
	for _, tt := range []struct {
		in      string
		wantNil bool
	}{
		{`null`, true},
		{`""`, false}, // Empty string is empty, non-nil.
		{`"AP8"`, false},
	} {
		b := B64("xx")
		if err := json.Unmarshal([]byte(tt.in), &b); err != nil {
			t.Fatalf("%s: %v", tt.in, err)
		}
		if (b == nil) != tt.wantNil {
			t.Errorf("%s: got %v, nil=%v, want nil=%v", tt.in, b, b == nil, tt.wantNil)
		}
	}
}

// TestB64UnmarshalJSONString checks that B64 unmarshals only a JSON string or
// null, rejecting true and numbers.
func TestB64UnmarshalJSONString(t *testing.T) {
	for _, in := range []string{`true`, `false`, `123`} {
		b := B64("xx")
		if err := json.Unmarshal([]byte(in), &b); err == nil {
			t.Errorf("%s: got %v, want error", in, b)
		}
	}
	for _, tt := range []struct {
		in   string
		want string
	}{
		{`"AP8"`, "\x00\xff"},
		{`null`, ""},
	} {
		var b B64
		if err := json.Unmarshal([]byte(tt.in), &b); err != nil {
			t.Errorf("%s: %v", tt.in, err)
		} else if string(b) != tt.want {
			t.Errorf("%s: got %v, want %v", tt.in, []byte(b), []byte(tt.want))
		}
	}
}

// oldB64Decode decodes b64ut the way B64.UnmarshalJSON did before it avoided
// strings, as the reference for TestB64UnmarshalJSONMatchesOld.
func oldB64Decode(b []byte) (B64, error) {
	s, err := base64.URLEncoding.Strict().WithPadding(base64.NoPadding).DecodeString(strings.Trim(string(b), "\""))
	return B64(s), err
}

// TestB64MarshalJSONMatchesOld tests that MarshalJSON output equals the former
// fmt based output, including nil and empty.
func TestB64MarshalJSONMatchesOld(t *testing.T) {
	for n := range 70 {
		b := make(B64, n)
		for i := range b {
			b[i] = byte(i*37 + n)
		}
		got, err := b.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("\"%v\"", b); string(got) != want {
			t.Errorf("len %d: got %s, want %s", n, got, want)
		}
	}
	got, err := B64(nil).MarshalJSON()
	if err != nil || string(got) != `""` {
		t.Errorf("nil: got %s, %v", got, err)
	}
}

// TestB64UnmarshalJSONMatchesOld tests that UnmarshalJSON gives the same bytes
// and errors as the former string based decoding on valid, non-canonical, and
// malformed JSON strings.
func TestB64UnmarshalJSONMatchesOld(t *testing.T) {
	for _, in := range []string{
		`""`, `"AA"`, `"AAA"`, `"AAAA"`, `"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"`,
		`"AB"`, `"AA=="`, `"A"`, `"+/"`, `"A A"`, `"AA\n"`, `"\u0041A"`, `"AA\""`, `""AA""`, `"é"`,
	} {
		want, wantErr := oldB64Decode([]byte(in))
		var got B64
		err := got.UnmarshalJSON([]byte(in))
		if (err == nil) != (wantErr == nil) || (err != nil && err.Error() != wantErr.Error()) {
			t.Errorf("%s: got error %v, want %v", in, err, wantErr)
		}
		if err == nil && (!bytes.Equal(got, want) || (got == nil) != (want == nil)) {
			t.Errorf("%s: got %v, want %v", in, got, want)
		}
	}
}

// TestGenCzdMatchesOld tests that GenCzd hashes the same bytes as the former
// fmt based canon, for each sig size.
func TestGenCzdMatchesOld(t *testing.T) {
	for _, n := range []int{0, 1, 32, 48, 64, 66, 114, 132} {
		cad, sig := make(B64, 32), make(B64, n)
		for i := range cad {
			cad[i] = byte(i + 1)
		}
		for i := range sig {
			sig[i] = byte(i*7 + 3)
		}
		want, err := Hash(SHA256, fmt.Appendf(nil, `{"cad":%q,"sig":%q}`, cad, sig))
		if err != nil {
			t.Fatal(err)
		}
		got, err := GenCzd(SHA256, cad, sig)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("sig len %d: got %s, %v, want %s", n, got, err, want)
		}
	}
	if _, err := GenCzd(UnknownHshAlg, B64{1}, B64{2}); err == nil {
		t.Error("GenCzd should error on an unknown hash alg")
	}
}
