package coz

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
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
// example [Key.Tmb] is "hOk", but "hOl" also decodes to the same byte value (in
// Hex, "84E9") even though they are different UTF-8 values. Tool for decoding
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

	// A line feed (U+000A) and a carriage return (U+000D) correctly error.
	for _, s := range []string{"\n", "\r"} {
		fmt.Println(json.Unmarshal(fmt.Appendf(nil, `{"B":"hOk%s"}`, s), new(B64Struct)))
	}

	// Output:
	// &{hOk}
	// unmarshalling error:  invalid b64ut: illegal base64 data at input byte 2
	// invalid character '\n' in string
	// invalid character '\r' in string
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
	// type GoStringer interface are implemented correctly.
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

// TestB64UnmarshalJSON checks that B64 unmarshals only a canonical b64ut JSON
// string, so null, true, numbers and non-canonical or padded base64 error with
// TYPE. It also checks [B64s.UnmarshalText] on the same `b64ut` strings.
func TestB64UnmarshalJSON(t *testing.T) {
	for _, tt := range []struct {
		in, want string
		wantErr  bool
	}{
		{`""`, "", false}, // Empty string is empty, non-nil.
		{`"AA"`, "\x00", false},
		{`"AP8"`, "\x00\xff", false},
		{`null`, "", true},
		{`true`, "", true},
		{`123`, "", true},
		{`"AB"`, "", true},   // Non-canonical trailing bits.
		{`"AA=="`, "", true}, // Padded.
		{`"A"`, "", true},
		{`"+/"`, "", true}, // Not the URL alphabet.
		{`"A A"`, "", true},
		{`"é"`, "", true},
		{`"`, "", true}, // A lone quote, which is not valid JSON.
	} {
		var b B64
		// Called directly, since json.Unmarshal rejects invalid JSON first.
		err := b.UnmarshalJSON([]byte(tt.in))
		if (err != nil) != tt.wantErr || string(b) != tt.want || (err == nil && b == nil) {
			t.Errorf("%s: got %v, %v; want %q, error %v", tt.in, b, err, tt.want, tt.wantErr)
		}
		if tt.wantErr && CodeOf(err) != ErrType { // Every error is a TYPE.
			t.Errorf("%s: code %q, want %q", tt.in, CodeOf(err), ErrType)
		}
		// [B64s.UnmarshalText] takes unquoted `b64ut` text, so check it only on rows
		// that are JSON strings. len(tt.in) >= 2 excludes the lone quote row, which
		// would panic when sliced.
		if len(tt.in) >= 2 && tt.in[0] == '"' && tt.in[len(tt.in)-1] == '"' {
			var bs B64s
			err := bs.UnmarshalText([]byte(tt.in[1 : len(tt.in)-1]))
			if (err != nil) != tt.wantErr || string(bs) != tt.want {
				t.Errorf("B64s %s: got %v, %v; want %q, error %v", tt.in, []byte(bs), err, tt.want, tt.wantErr)
			}
			if err != nil && CodeOf(err) != ErrType {
				t.Errorf("B64s %s: code %q, want %q", tt.in, CodeOf(err), ErrType)
			}
		}
	}
	if _, err := Decode("!!"); CodeOf(err) != ErrType {
		t.Errorf("Decode(%q): code %q, want %q", "!!", CodeOf(err), ErrType)
	}
	// encoding/base64 would otherwise skip the LF.
	if _, err := Decode("AA\n"); CodeOf(err) != ErrType {
		t.Errorf("Decode(%q) = %v, want error %q", "AA\n", err, ErrType)
	}
}

// FuzzB64 checks that unmarshaling and decoding arbitrary B64 does not panic,
// and that a B64 that unmarshals marshals to JSON that unmarshals to the same
// bytes. It also checks that text [B64s.UnmarshalText] accepts marshals back
// to the same text.
func FuzzB64(f *testing.F) {
	for _, s := range []string{`""`, `"AA"`, `"A"`, `"AB"`, `"-_"`, `"AA=="`, `null`, `5`, `"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"`, `"!!"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var x B64
		if x.UnmarshalJSON(b) == nil {
			out, err := x.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			var y B64
			if err := y.UnmarshalJSON(out); err != nil || !bytes.Equal(x, y) {
				t.Fatalf("B64 %s marshaled to %s, which unmarshals to %v, %v", b, out, y, err)
			}
		}
		Decode(string(b))
		var bs B64s
		if bs.UnmarshalText(b) == nil {
			if out, err := bs.MarshalText(); err != nil || !bytes.Equal(out, b) {
				t.Fatalf("B64s %q decoded to %v, which marshals to %q, %v", b, []byte(bs), out, err)
			}
		}
	})
}

// TestB64sMapKey checks that map[B64s] keys marshal and unmarshal as canonical
// b64ut in encoding/json and encoding/json/v2, and that non-canonical keys error.
func TestB64sMapKey(t *testing.T) {
	k := B64s([]byte{0xfb, 0xff})
	if got, err := jsonv2.Marshal(map[B64s]int{k: 1}); err != nil || string(got) != `{"-_8":1}` {
		t.Errorf("json/v2 marshal = %s, %v", got, err)
	}
	var a, b, c, d map[B64s]int
	if ea := json.Unmarshal([]byte(`{"-_8":1}`), &a); ea != nil || a[k] != 1 {
		t.Errorf("json unmarshal = %v, %v", a, ea)
	}
	if eb := jsonv2.Unmarshal([]byte(`{"-_8":1}`), &b); eb != nil || b[k] != 1 {
		t.Errorf("json/v2 unmarshal = %v, %v", b, eb)
	}
	var e, f map[B64s]int
	// encoding/json unescapes \n in a key before [B64s.UnmarshalText] sees it.
	if json.Unmarshal([]byte(`{"AA\n":1}`), &e) == nil || jsonv2.Unmarshal([]byte(`{"AA\r":1}`), &f) == nil {
		t.Error("map key with LF or CR accepted")
	}
	// "-_9" has non-canonical trailing bits.
	if json.Unmarshal([]byte(`{"-_9":1}`), &c) == nil || jsonv2.Unmarshal([]byte(`{"-_9":1}`), &d) == nil {
		t.Error("non-canonical map key accepted")
	}
}
