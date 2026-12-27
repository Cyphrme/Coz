package coz

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// jsonGoldenUser is a third-party struct used by the JSON golden tests.
// Only S and B are set in the cases; N, Z, NS, and NM are left at zero on
// purpose, to pin how encoding/json (v1) prints zero values.  That is a
// main difference between JSON v1 and v2.
type jsonGoldenUser struct {
	S  string         // Set to "<&>\u2028".
	N  int            `json:",omitempty"` // Zero; omitempty, so it must be omitted.
	Z  int            // Zero int; printed as 0.
	NS []string       // Nil slice; v1 prints null (v2 defaults to []).
	NM map[string]int // Nil map; v1 prints null (v2 defaults to {}).
	B  []byte         // Set to {1, 2, 255}; printed as base64.
}

// jsonGoldenCases pins the exact output of Coz's JSON functions; wants are from encoding/json (v1).
var jsonGoldenCases = []struct {
	name, want string
	f          func() ([]byte, error)
}{
	{"Marshal all runes", "ae6d9cc0986cec05302180c9d6f278e9cab5b54998db9d37f50ad867d6897081", func() ([]byte, error) {
		h := sha256.New()
		for r := rune(0); r <= utf8.MaxRune; r++ {
			if !utf8.ValidRune(r) {
				continue
			}
			b, err := Marshal(string(r))
			if err != nil {
				return nil, err
			}
			h.Write(b)
		}
		return fmt.Appendf(nil, "%x", h.Sum(nil)), nil
	}},
	{"Marshal special characters", "\"<&> \\u2028\\u2029 \\u0000\\u001f\x7f\\t\\n\\\"\\\\/ é�\"", func() ([]byte, error) {
		return Marshal("<&> \u2028\u2029 \x00\x1f\x7f\t\n\"\\/ é\ufffd")
	}},
	{"Marshal map", "{\"a\":[1,\"<&>\"],\"m\":{\"b\":2,\"y\":1},\"z\":1}", func() ([]byte, error) {
		return Marshal(map[string]any{"z": 1, "a": []any{1, "<&>"}, "m": map[string]int{"y": 1, "b": 2}})
	}},
	{"Marshal numbers", "[null,1,1e+21,1e-7,0.1,12345678901234567000,0.1]", func() ([]byte, error) {
		return Marshal([]any{nil, 1.0, 1e21, 1e-7, 0.1, 12345678901234567890.0, float32(0.1)})
	}},
	{"Marshal user struct", "{\"S\":\"<&>\\u2028\",\"Z\":0,\"NS\":null,\"NM\":null,\"B\":\"AQL/\"}", func() ([]byte, error) {
		return Marshal(jsonGoldenUser{S: "<&>\u2028", B: []byte{1, 2, 255}})
	}},
	{"MarshalPretty map", "{\n    \"a\": [],\n    \"e\": {},\n    \"n\": [\n        {\n            \"<\": \"&\"\n        }\n    ],\n    \"z\": 1\n}", func() ([]byte, error) {
		return MarshalPretty(map[string]any{"z": 1, "e": map[string]any{}, "a": []any{}, "n": []any{map[string]any{"<": "&"}}})
	}},
	{"MarshalPretty Pay", "{\n    \"alg\": \"ES256\",\n    \"typ\": \"<&>\"\n}", func() ([]byte, error) {
		return MarshalPretty(&Pay{Alg: SEAlg(ES256), Typ: "<&>"})
	}},
	{"Marshal Pay", "{\"alg\":\"ES256\",\"now\":1623132000,\"tmb\":\"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg\",\"typ\":\"<&>\",\"rvk\":1}", func() ([]byte, error) {
		return Marshal(&Pay{Alg: SEAlg(ES256), Now: 1623132000, Tmb: MustDecode(GoldenTmb), Typ: "<&>", Rvk: 1})
	}},
	{"Marshal Pay with typed Struct", "{\"alg\":\"ES256\",\"S\":\"<&>\\u2028\",\"Z\":0,\"NS\":null,\"NM\":null,\"B\":null}", func() ([]byte, error) {
		return Marshal(&Pay{Alg: SEAlg(ES256), Struct: &jsonGoldenUser{S: "<&>\u2028"}})
	}},
	{"Marshal Pay round trip", "{\"z\":1,\"alg\":\"ES256\",\"a\":\"<&>\",\"now\":1,\"m\":{\"b\":1,\"a\":2}}", func() ([]byte, error) {
		p := new(Pay)
		err := json.Unmarshal([]byte(`{"z":1,"alg":"ES256","a":"<&>","now":1,"m":{"b":1,"a":2}}`), p)
		if err != nil {
			return nil, err
		}
		return Marshal(p)
	}},
	{"Marshal Coz", "{\"pay\":{\"msg\":\"Coz is a cryptographic JSON messaging specification.\",\"alg\":\"ES256\",\"now\":1623132000,\"tmb\":\"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg\",\"typ\":\"cyphr.me/msg/create\"},\"key\":{\"alg\":\"ES256\",\"prv\":\"bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA\",\"now\":1623132000,\"tag\":\"Zami's Majuscule Key.\",\"tmb\":\"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg\",\"pub\":\"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g\"},\"sig\":\"6PGc7F7QKZW7Det4HDHOv7OUZPm8CWdG9GcxYIfu27NsOI-d3MYPf7nl8T-0NZlQJF6CYZiPDwfpXCo_WvTuoA\"}", func() ([]byte, error) {
		cz := new(Coz)
		if err := json.Unmarshal([]byte(GoldenCozWKey), cz); err != nil {
			return nil, err
		}
		return Marshal(cz)
	}},
	{"Canon", "[\"z\" \"alg\" \"a\" \"é\"]", func() ([]byte, error) {
		c, err := Canon([]byte(`{"z":1,"alg":"ES256","a":{"y":1,"b":2},"\u00e9":1}`))
		return fmt.Appendf(nil, "%q", c), err
	}},
	{"Canonical nil", "{\"z\":1,\"a\":\"<&>\u2028\\u0041\",\"m\":{\"b\":1.0,\"a\":[1e3]}}", func() ([]byte, error) {
		return Canonical([]byte(" {\"z\" : 1, \"a\":\"<&>\u2028\\u0041\", \"m\":{\"b\":1.0,\"a\":[ 1e3 ]}} "), nil)
	}},
	{"Canonical canon", "{\"m\":{\"b\":1,\"a\":[2]},\"a\":\"<&>\",\"x\":\"\\u2028\",\"n\":1.0,\"big\":12345678901234567890}", func() ([]byte, error) {
		return Canonical([]byte(`{"z":1,"a":"<&>","m":{"b":1,"a":[2]},"x":"\u2028","n":1.0,"big":12345678901234567890}`), []string{"m", "a", "x", "n", "big", "missing"})
	}},
	{"Canonical struct", "{\"msg\":\"<&>\"}", func() ([]byte, error) {
		return Canonical([]byte(`{"z":1,"msg":"<&>"}`), &CustomStruct{})
	}},
	{"Thumbprint", "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg", func() ([]byte, error) {
		t, err := Thumbprint(&GoldenKey)
		return []byte(t.String()), err
	}},
	{"Meta GoldenCoz", "[\"msg\" \"alg\" \"now\" \"tmb\" \"typ\"] XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU pLJPWGeMfXSYEyKh2NfbupI1nzxiSyLczzHYYc2fjuI", func() ([]byte, error) {
		cz := new(Coz)
		if err := json.Unmarshal([]byte(GoldenCoz), cz); err != nil {
			return nil, err
		}
		err := cz.Meta()
		return fmt.Appendf(nil, "%q %s %s", cz.Can, cz.Cad, cz.Czd), err
	}},
}

// TestJSONGolden tests that Coz's JSON output matches the encoding/json v1 golden values.
func TestJSONGolden(t *testing.T) {
	for _, c := range jsonGoldenCases {
		b, err := c.f()
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(b) != c.want {
			t.Errorf("%s:\n got: %q\nwant: %q", c.name, b, c.want)
		}
	}
}

// TestJSONStrict tests that duplicates, invalid UTF-8, and trailing data
// error for every JSON input.
func TestJSONStrict(t *testing.T) {
	inputs := []struct {
		name, json, err string
		code            Code
	}{
		{"duplicate", `{"alg":"ES256","alg":"ES384"}`, `/alg: duplicate field`, ErrDuplicate},
		{"duplicate escaped", `{"alg":"ES256","\u0061lg":"ES384"}`, `/alg: duplicate field`, ErrDuplicate},
		{"duplicate nested", `{"a":{"b":1,"b":2}}`, `duplicate field`, ErrDuplicate},
		{"duplicate in array", `{"a":[1,{"b":1,"b":2}]}`, `duplicate field`, ErrDuplicate},
		{"invalid UTF-8 value", "{\"a\":\"\xff\"}", "invalid UTF-8", ErrJSON},
		{"invalid UTF-8 name", "{\"\xff\":1}", "invalid UTF-8", ErrJSON},
		{"surrogate", `{"a":"\ud800"}`, "invalid surrogate pair", ErrJSON},
		{"trailing data", `{"a":1} {"b":2}`, "after top-level value", ErrJSON},
	}
	funcs := []struct {
		name string
		f    func([]byte) error
	}{
		{"json.Unmarshal Pay", func(b []byte) error { return json.Unmarshal(b, new(Pay)) }},
		{"json.Unmarshal typed Pay", func(b []byte) error { return json.Unmarshal(b, &Pay{Struct: &CustomStruct{}}) }},
		{"json.Unmarshal Key", func(b []byte) error { return json.Unmarshal(b, new(Key)) }},
		{"json.Unmarshal Coz", func(b []byte) error { return json.Unmarshal(b, new(Coz)) }},
		{"json.Unmarshal Coz pay", func(b []byte) error {
			return json.Unmarshal(slices.Concat([]byte(`{"pay":`), b, []byte(`}`)), new(Coz))
		}},
		{"Canon", func(b []byte) error { _, err := Canon(b); return err }},
		{"Canonical nil", func(b []byte) error { _, err := Canonical(b, nil); return err }},
		{"Canonical canon", func(b []byte) error { _, err := Canonical(b, []string{"a"}); return err }},
		{"Canonical struct", func(b []byte) error { _, err := Canonical(b, &CustomStruct{}); return err }},
		{"Meta", func(b []byte) error { return (&Coz{Pay: b, Sig: MustDecode(GoldenSig)}).Meta() }},
		{"SignPayJSON", func(b []byte) error { _, err := GoldenKey.SignPayJSON(b); return err }},
		{"VerifyCoz", func(b []byte) error {
			_, err := GoldenKey.VerifyCoz(&Coz{Pay: b, Sig: MustDecode(GoldenSig)})
			return err
		}},
	}
	for _, in := range inputs {
		for _, f := range funcs {
			if f.name == "json.Unmarshal Coz pay" && in.name == "trailing data" {
				continue // Not trailing data inside of a coz.
			}
			err := f.f([]byte(in.json))
			if err == nil || !strings.Contains(err.Error(), in.err) {
				t.Errorf("%s: %s: want error containing %q, got: %v", f.name, in.name, in.err, err)
			}
			// encoding/json errors on trailing data before calling UnmarshalJSON.
			v1 := strings.HasPrefix(f.name, "json.Unmarshal") && in.name == "trailing data"
			if !v1 && !errors.Is(err, in.code) {
				t.Errorf("%s: %s: want %s, got: %v", f.name, in.name, in.code, err)
			}
		}
	}

	// Marshal errors on invalid UTF-8 instead of replacing it with U+FFFD.
	if _, err := Marshal("a\xffb"); err == nil {
		t.Error("Marshal: invalid UTF-8 should error")
	}
	if _, err := Marshal(Pay{Typ: "a\xffb"}); err == nil {
		t.Error("Marshal Pay: invalid UTF-8 should error")
	}
}

// TestJSONCaseSensitive tests that field names are case-sensitive, so that a
// name like "ALG" or "Alg" cannot be parsed as `alg`.
func TestJSONCaseSensitive(t *testing.T) {
	for in, alg := range map[string]SEAlg{
		`{"alg":"ES256","ALG":"ES384"}`: SEAlg(ES256),
		`{"ALG":"ES384","alg":"ES256"}`: SEAlg(ES256),
		`{"Alg":"ES256"}`:               "",
	} {
		p := new(Pay)
		if err := json.Unmarshal([]byte(in), p); err != nil {
			t.Fatal(err)
		}
		if p.Alg != alg {
			t.Errorf("%s: got alg %q, want %q", in, p.Alg, alg)
		}
		cz := new(Coz)
		if err := json.Unmarshal([]byte(`{"pay":`+in+`,"sig":"AA"}`), cz); err != nil {
			t.Fatal(err)
		}
		err := cz.Meta()
		if alg == "" && err == nil {
			t.Errorf("%s: Meta without alg should error", in)
		}
		if alg != "" && (err != nil || cz.Parsed.Alg != alg) {
			t.Errorf("%s: Meta got alg %q, err %v, want %q", in, cz.Parsed.Alg, err, alg)
		}
	}
	cz := new(Coz)
	if err := json.Unmarshal([]byte(`{"Pay":{"alg":"ES256"},"SIG":"AA"}`), cz); err != nil {
		t.Fatal(err)
	}
	if cz.Pay != nil || cz.Sig != nil {
		t.Errorf("Coz fields should be case-sensitive, got: %s", cz)
	}
}

// TestCanonNotObject tests that non-object JSON errors instead of panicking.
func TestCanonNotObject(t *testing.T) {
	for _, in := range []string{`null`, `[]`, `"a"`, `1`} {
		if _, err := Canon([]byte(in)); err == nil {
			t.Errorf("Canon(%s) should error", in)
		}
		if _, err := GoldenKey.SignPayJSON([]byte(in)); err == nil {
			t.Errorf("SignPayJSON(%s) should error", in)
		}
		cz := new(Coz)
		if err := json.Unmarshal([]byte(`{"pay":`+in+`,"sig":"AA"}`), cz); err != nil {
			continue
		}
		if err := cz.MetaWithAlg(SEAlg(ES256)); err == nil {
			t.Errorf("Meta with pay %s should error", in)
		}
	}
	// Empty or whitespace input is invalid JSON.
	for _, in := range []string{``, ` `} {
		if _, err := Canon([]byte(in)); !errors.Is(err, ErrJSON) {
			t.Errorf("Canon(%q): want %s, got %v", in, ErrJSON, err)
		}
	}
}

// TestPayMarshalStruct tests Pay with an empty Pay or an empty Struct.
func TestPayMarshalStruct(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1}`:               `{"a":1}`,
		`{"a":1,"alg":"ES256"}`: `{"a":1,"alg":"ES256"}`,
		`{"alg":"ES256"}`:       `{"alg":"ES256"}`,
		`{}`:                    `{}`,
	} {
		p := new(Pay)
		if err := json.Unmarshal([]byte(in), p); err != nil {
			t.Fatal(err)
		}
		b, err := Marshal(p)
		if err != nil || string(b) != want {
			t.Errorf("%s: got %s, %v, want %s", in, b, err, want)
		}
	}
	for _, s := range []any{map[string]any{}, &struct{}{}} {
		b, err := Marshal(&Pay{Alg: SEAlg(ES256), Struct: s})
		if err != nil || string(b) != `{"alg":"ES256"}` {
			t.Errorf("%T: got %s, %v", s, b, err)
		}
		b, err = Marshal(&Pay{Struct: s})
		if err != nil || string(b) != `{}` {
			t.Errorf("%T: got %s, %v", s, b, err)
		}
	}
	for _, s := range []any{(*CustomStruct)(nil), []int{1}, map[string]any{"alg": "ES384"}} {
		if b, err := Marshal(&Pay{Alg: SEAlg(ES256), Struct: s}); err == nil {
			t.Errorf("%T: should error, got %s", s, b)
		}
	}
}

// escapedAlgMarshaler marshals to a JSON object with an escaped "alg" name.
type escapedAlgMarshaler struct{}

func (escapedAlgMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`{"\u0061lg":"ES384"}`), nil
}

// TestPayMarshalMutated checks that fields added, modified, or removed on an
// unmarshaled Pay are reflected on remarshal while preserving original input
// field order for retained fields.
func TestPayMarshalMutated(t *testing.T) {
	dig, err := Hash(SHA256, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	tmb := MustDecode(GoldenTmb)

	type orderedStruct struct {
		Second string `json:"second"`
		First  string `json:"first"`
		Note   string `json:"note"`
	}

	cases := []struct {
		name   string
		in     string
		mutate func(*Pay)
		want   string
	}{
		{
			name: "add standard fields after unmarshal",
			in:   `{"msg":"hi","alg":"ES256"}`,
			mutate: func(p *Pay) {
				p.Now = 1623132000
				p.Tmb = tmb
				p.Typ = "cyphr.me/msg"
				p.Rvk = 1623132001
				p.Dig = dig
			},
			want: `{"msg":"hi","alg":"ES256","now":1623132000,"tmb":"` + GoldenTmb + `","typ":"cyphr.me/msg","rvk":1623132001,"dig":"` + dig.String() + `"}`,
		},
		{
			name: "add standard fields to custom-only pay",
			in:   `{"z":1,"a":2}`,
			mutate: func(p *Pay) {
				p.Alg = SEAlg(ES256)
				p.Msg = "hi"
			},
			want: `{"z":1,"a":2,"alg":"ES256","msg":"hi"}`,
		},
		{
			name: "clear standard field and add another",
			in:   `{"msg":"hi","alg":"ES256","z":1}`,
			mutate: func(p *Pay) {
				p.Msg = ""
				p.Typ = "t"
			},
			want: `{"alg":"ES256","z":1,"typ":"t"}`,
		},
		{
			name: "add new custom fields to unmarshaled map",
			in:   `{"z":1,"alg":"ES256"}`,
			mutate: func(p *Pay) {
				m := p.Struct.(map[string]jsontext.Value)
				m["b"] = jsontext.Value(`3`)
				m["a"] = jsontext.Value(`2`)
			},
			want: `{"z":1,"alg":"ES256","a":2,"b":3}`,
		},
		{
			name: "delete and add custom fields in unmarshaled map",
			in:   `{"z":1,"alg":"ES256","a":2}`,
			mutate: func(p *Pay) {
				m := p.Struct.(map[string]jsontext.Value)
				delete(m, "z")
				m["b"] = jsontext.Value(`3`)
			},
			want: `{"alg":"ES256","a":2,"b":3}`,
		},
		{
			name: "delete all custom fields in unmarshaled map",
			in:   `{"z":1,"alg":"ES256"}`,
			mutate: func(p *Pay) {
				delete(p.Struct.(map[string]jsontext.Value), "z")
			},
			want: `{"alg":"ES256"}`,
		},
		{
			name: "attach typed Struct after unmarshaling standard-only pay",
			in:   `{"msg":"hi","alg":"ES256"}`,
			mutate: func(p *Pay) {
				p.Struct = &customNote{Note: "n"}
			},
			want: `{"msg":"hi","alg":"ES256","note":"n"}`,
		},
		{
			name: "replace Struct with typed struct keeping can and struct order",
			in:   `{"note":"old","msg":"hi","alg":"ES256"}`,
			mutate: func(p *Pay) {
				p.Struct = &orderedStruct{Second: "2", First: "1", Note: "new"}
			},
			want: `{"note":"new","msg":"hi","alg":"ES256","second":"2","first":"1"}`,
		},
		{
			name: "clear standard field and provide it via Struct map",
			in:   `{"alg":"ES256","a":1}`,
			mutate: func(p *Pay) {
				p.Alg = ""
				p.Struct.(map[string]jsontext.Value)["alg"] = jsontext.Value(`"ES384"`)
			},
			want: `{"alg":"ES384","a":1}`,
		},
		{
			name: "clear Struct to nil",
			in:   `{"a":1,"alg":"ES256"}`,
			mutate: func(p *Pay) {
				p.Struct = nil
			},
			want: `{"alg":"ES256"}`,
		},
		{
			name: "nil jsontext.Value in Struct map marshals as null",
			in:   `{"alg":"ES256","a":1}`,
			mutate: func(p *Pay) {
				p.Struct.(map[string]jsontext.Value)["b"] = nil
			},
			want: `{"alg":"ES256","a":1,"b":null}`,
		},
		{
			name: "fresh Pay with map[string]jsontext.Value sorts keys",
			in:   ``,
			mutate: func(p *Pay) {
				p.Alg = SEAlg(ES256)
				p.Struct = map[string]jsontext.Value{
					"z": jsontext.Value(`1`),
					"a": jsontext.Value(`{"b":1,"a":2}`),
				}
			},
			want: `{"alg":"ES256","a":{"b":1,"a":2},"z":1}`,
		},
		{
			name: "special strings and large B64 dig",
			in:   `{"typ":"old"}`,
			mutate: func(p *Pay) {
				p.Typ = "<&>\u2028\u2029"
				p.Dig = bytes.Repeat([]byte{0xab}, 128) // Encoded length > 128-byte stack buffer.
			},
			want: `{"typ":"<&>\u2028\u2029","dig":"` + B64(bytes.Repeat([]byte{0xab}, 128)).String() + `"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p Pay
			if tc.in != "" {
				if err := p.UnmarshalJSON([]byte(tc.in)); err != nil {
					t.Fatal(err)
				}
			}
			tc.mutate(&p)

			// Check pointer Marshal, value Marshal, direct MarshalJSON, MarshalPretty, and idempotence.
			gotPtr, err := Marshal(&p)
			if err != nil {
				t.Fatalf("Marshal(&p): %v", err)
			}
			if string(gotPtr) != tc.want {
				t.Errorf("Marshal(&p) = %s, want %s", gotPtr, tc.want)
			}
			gotVal, err := Marshal(p)
			if err != nil || string(gotVal) != tc.want {
				t.Errorf("Marshal(p) = %s, %v; want %s", gotVal, err, tc.want)
			}
			gotMethod, err := p.MarshalJSON()
			if err != nil || string(gotMethod) != tc.want {
				t.Errorf("p.MarshalJSON() = %s, %v; want %s", gotMethod, err, tc.want)
			}
			gotPretty, err := MarshalPretty(&p)
			if err != nil {
				t.Fatalf("MarshalPretty(&p): %v", err)
			}
			compacted, err := Canonical(gotPretty, nil)
			if err != nil || string(compacted) != tc.want {
				t.Errorf("compact(MarshalPretty(&p)) = %s, %v; want %s", compacted, err, tc.want)
			}
			// Round-trip stability.
			var p2 Pay
			if err := p2.UnmarshalJSON(gotPtr); err != nil {
				t.Fatalf("round-trip unmarshal %s: %v", gotPtr, err)
			}
			again, err := Marshal(&p2)
			if err != nil || string(again) != tc.want {
				t.Errorf("round-trip Marshal = %s, %v; want %s", again, err, tc.want)
			}
		})
	}

	// SignPay on an unmarshaled Pay after adding alg, tmb, and now must keep them.
	var p Pay
	if err := p.UnmarshalJSON([]byte(`{"msg":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	p.Alg = GoldenKey.Alg
	p.Tmb = GoldenKey.Tmb
	p.Now = 1
	cz, err := GoldenKey.SignPay(&p)
	if err != nil {
		t.Fatalf("SignPay: %v", err)
	}
	if ok, err := GoldenKey.VerifyCoz(cz); !ok || err != nil {
		t.Fatalf("VerifyCoz: %v, %v", ok, err)
	}
	for _, field := range []string{`"msg":"hello"`, `"alg":"ES256"`, `"now":`, `"tmb":"` + GoldenTmb + `"`} {
		if !strings.Contains(string(cz.Pay), field) {
			t.Errorf("SignPay dropped %s from pay: %s", field, cz.Pay)
		}
	}
}

// TestPayMarshalErrors checks that Pay.MarshalJSON and Pay.MarshalJSONTo reject
// duplicate fields, non-object Structs, invalid timestamps, and invalid JSON/UTF-8.
func TestPayMarshalErrors(t *testing.T) {
	unmarshaled := func(in string, mutate func(*Pay)) Pay {
		var p Pay
		if err := p.UnmarshalJSON([]byte(in)); err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			mutate(&p)
		}
		return p
	}

	var nilRawMap map[string]jsontext.Value
	cases := []struct {
		name      string
		p         Pay
		code      Code
		strictOpt bool // Enforced by coz.Marshal / Pay.MarshalJSON options, not v1 json.Marshal.
	}{
		{"dup in raw map fresh", Pay{Alg: SEAlg(ES256), Struct: map[string]jsontext.Value{"alg": jsontext.Value(`"ES384"`)}}, ErrDuplicate, false},
		{"dup in raw map unmarshaled", unmarshaled(`{"alg":"ES256","a":1}`, func(p *Pay) {
			p.Struct.(map[string]jsontext.Value)["alg"] = jsontext.Value(`"ES384"`)
		}), ErrDuplicate, false},
		{"dup in map[string]any", Pay{Alg: SEAlg(ES256), Struct: map[string]any{"alg": "ES384"}}, ErrDuplicate, false},
		{"dup in struct unmarshaled", unmarshaled(`{"msg":"hi","alg":"ES256"}`, func(p *Pay) {
			p.Struct = &struct {
				Msg string `json:"msg"`
			}{Msg: "dup"}
		}), ErrDuplicate, false},
		{"dup escaped key in custom marshaler", Pay{Alg: SEAlg(ES256), Struct: escapedAlgMarshaler{}}, ErrDuplicate, false},
		{"nested dup in raw map", Pay{Alg: SEAlg(ES256), Struct: map[string]jsontext.Value{"x": jsontext.Value(`{"a":1,"a":2}`)}}, ErrDuplicate, true},
		{"nil raw map Struct", Pay{Alg: SEAlg(ES256), Struct: nilRawMap}, ErrNotObject, false},
		{"nil typed struct ptr", Pay{Alg: SEAlg(ES256), Struct: (*CustomStruct)(nil)}, ErrNotObject, false},
		{"slice Struct", Pay{Alg: SEAlg(ES256), Struct: []int{1}}, ErrNotObject, false},
		{"invalid Now negative", Pay{Now: -1}, ErrTimestamp, false},
		{"invalid Now overflow", Pay{Now: MaxSafeTimestamp + 1}, ErrTimestamp, false},
		{"invalid Rvk negative", Pay{Rvk: -1}, ErrTimestamp, false},
		{"invalid UTF-8 in Typ", Pay{Typ: "a\xffb"}, ErrJSON, true},
		{"invalid UTF-8 in raw map key", Pay{Struct: map[string]jsontext.Value{"a\xffb": jsontext.Value(`1`)}}, ErrJSON, true},
		{"empty non-nil raw value", Pay{Struct: map[string]jsontext.Value{"x": jsontext.Value{}}}, ErrJSON, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := []struct {
				name string
				fn   func() ([]byte, error)
			}{
				{"coz.Marshal", func() ([]byte, error) { return Marshal(&tc.p) }},
				{"Pay.MarshalJSON", func() ([]byte, error) { return tc.p.MarshalJSON() }},
			}
			if !tc.strictOpt {
				calls = append(calls, struct {
					name string
					fn   func() ([]byte, error)
				}{"json.Marshal", func() ([]byte, error) { return json.Marshal(&tc.p) }})
			}
			for _, call := range calls {
				b, err := call.fn()
				if err == nil {
					t.Errorf("%s: expected %s error, got %s", call.name, tc.code, b)
					continue
				}
				if got := CodeOf(err); got != tc.code {
					t.Errorf("%s: CodeOf(%v) = %q, want %q", call.name, err, got, tc.code)
				}
				if !errors.Is(err, tc.code) {
					t.Errorf("%s: errors.Is(%v, %s) = false", call.name, err, tc.code)
				}
			}
		})
	}
}

// TestCanonicalRaw tests that SignPayJSON updates `now` without changing other
// values, such as the big integer and nested key order.
func TestCanonicalRaw(t *testing.T) {
	cz, err := GoldenKey.SignPayJSON([]byte(`{"alg":"ES256","now":1,"n":12345678901234567890,"z":{"b":1,"a":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cz.Pay, []byte(`,"n":12345678901234567890,"z":{"b":1,"a":2}}`)) {
		t.Errorf("SignPayJSON: got %s", cz.Pay)
	}
}

// TestCompactPay checks that `cad` is the hash of the compact `pay` as given, and
// that SignPayJSON signs the compact `pay`.
func TestCompactPay(t *testing.T) {
	for _, pay := range []string{
		`{"alg":"ES256","n":1e2}`,
		`{"alg":"ES256","n":12345678901234567890}`,
		`{"alg":"ES256","n":1.0,"s":"<&>\u0041"}`,
		`{ "alg" : "ES256" , "z" : { "b" : 1e2 , "a" : [ 1.50 ] } }`,
	} {
		cz := &Coz{Pay: []byte(pay), Sig: MustDecode(GoldenSig)}
		if err := cz.Meta(); err != nil {
			t.Fatalf("%s: %v", pay, err)
		}
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, []byte(pay)); err != nil {
			t.Fatal(err)
		}
		want, err := Hash(SHA256, compacted.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cz.Cad, want) {
			t.Errorf("%s: cad is not the hash of the compact pay", pay)
		}

		// Sign and verify round trip.
		signed, err := GoldenKey.SignPayJSON([]byte(pay))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(signed.Pay, compacted.Bytes()) {
			t.Errorf("SignPayJSON changed pay: got %s, want %s", signed.Pay, compacted.Bytes())
		}
		if ok, err := GoldenKey.VerifyCoz(signed); !ok || err != nil {
			t.Errorf("%s: VerifyCoz: %v, %v", pay, ok, err)
		}
	}
}

// TestUnmarshalErrorTypes checks that a non-object Coz, Pay, or Key errors
// with "must be an object", without naming a Go type.
func TestUnmarshalErrorTypes(t *testing.T) {
	type outerPtr struct {
		C *Coz `json:"c"`
	}
	for _, c := range []struct {
		name string
		f    func() error
		want string
	}{
		{"Coz", func() error { return new(Coz).UnmarshalJSON([]byte(`[]`)) }, "must be an object"},
		{"Pay", func() error { return new(Pay).UnmarshalJSON([]byte(`[]`)) }, "must be an object"},
		{"Key", func() error { return new(Key).UnmarshalJSON([]byte(`[]`)) }, "must be an object"},
		{"*Coz field", func() error { return json.Unmarshal([]byte(`{"c":"x"}`), new(outerPtr)) }, "must be an object"},
		{"key now", func() error { return json.Unmarshal([]byte(`{"pay":{},"key":{"now":"x"}}`), new(Coz)) }, "/key/now: must be an integer"},
	} {
		if err := c.f(); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "**") {
			t.Errorf("%s: want error containing %q and no pointer type, got: %v", c.name, c.want, err)
		}
	}
}

// TestPointerError checks that unmarshal errors are prefixed with the JSON
// pointer of the incorrectly typed value, and keep their code.
func TestPointerError(t *testing.T) {
	for _, c := range []struct {
		name, kind, in, want string
		code                 Code
	}{
		{`key tag`, `coz`, `{"pay":{},"key":{"tag":5}}`, `/key/tag: must be a string`, ErrType},
		{`pay alg`, `pay`, `{"alg":5}`, `/alg: must be a string`, ErrType},
		{`pay typ`, `pay`, `{"typ":true}`, `/typ: must be a string`, ErrType},
		{`can element`, `coz`, `{"pay":{},"can":["a",5]}`, `/can/1: must be a string`, ErrType},
		{`key now`, `key`, `{"now":"x"}`, `/now: must be an integer`, ErrTimestamp},
		{`key pub`, `key`, `{"pub":5}`, `/pub: must be a string`, ErrType},
		{`can string`, `coz`, `{"pay":{},"can":"x"}`, `/can: must be an array`, ErrType},
		{`pay msg`, `pay`, `{"msg":5}`, `/msg: must be a string`, ErrType},
		{`key number`, `coz`, `{"key":5}`, `/key: must be an object`, ErrNotObject},
		{`coz array`, `coz`, `[]`, `must be an object`, ErrNotObject},
		{`pay null`, `coz`, `{"pay":null}`, `/pay: must be an object`, ErrNotObject},
		{`pay string`, `coz`, `{"pay":"x"}`, `/pay: must be an object`, ErrNotObject},
		{`pay array`, `coz`, `{"pay":[]}`, `/pay: must be an object`, ErrNotObject},
		{`empty cad`, `coz`, `{"cad":""}`, `/cad: must not be empty`, ErrEmpty},
		{`empty key pub`, `coz`, `{"key":{"pub":""}}`, `/key/pub: must not be empty`, ErrEmpty},
		{`empty key alg`, `key`, `{"alg":""}`, `/alg: must not be empty`, ErrEmpty},
		{`empty pay alg`, `pay`, `{"alg":""}`, `/alg: must not be empty`, ErrEmpty},
		{`pay dig b64`, `pay`, `{"dig":"!!"}`, `/dig: invalid b64ut`, ErrType},
		{`pay now -0`, `pay`, `{"now":-0}`, `/now: must be between 0 and`, ErrTimestamp},
	} {
		var err error
		switch c.kind {
		case "coz":
			err = new(Coz).UnmarshalJSON([]byte(c.in))
		case "key":
			err = new(Key).UnmarshalJSON([]byte(c.in))
		case "pay":
			err = new(Pay).UnmarshalJSON([]byte(c.in))
		}
		if err == nil || !strings.HasPrefix(err.Error(), c.want) || !errors.Is(err, c.code) {
			t.Errorf("%s: want error starting with %q and code %s, got: %v", c.name, c.want, c.code, err)
		}
	}
}

// TestMissingPay checks that a Coz without `pay`, such as a wrapped coz
// unmarshaled as a Coz, errors with a clear message.
func TestMissingPay(t *testing.T) {
	cz := new(Coz)
	if err := json.Unmarshal([]byte(`{"coz":{"pay":{"alg":"ES256"}}}`), cz); err != nil {
		t.Fatal(err)
	}
	if err := cz.MetaWithAlg(SEAlg(ES256)); err == nil || err.Error() != "Coz: missing pay" {
		t.Errorf("MetaWithAlg: want %q, got %v", "Coz: missing pay", err)
	}
	if _, err := GoldenKey.VerifyCoz(cz); err == nil || err.Error() != "Coz: missing pay" {
		t.Errorf("VerifyCoz: want %q, got %v", "Coz: missing pay", err)
	}
	// A nil Pay errors instead of panicking.
	for name, sign := range map[string]func(*Pay) (*Coz, error){"SignPay": GoldenKey.SignPay, "SignPayRaw": GoldenKey.SignPayRaw} {
		if _, err := sign(nil); err == nil || err.Error() != "Coz: missing pay" {
			t.Errorf("%s(nil): want %q, got %v", name, "Coz: missing pay", err)
		}
	}
}

// TestCodeOf checks that CodeOf finds the code of errors from json.Unmarshal
// (v1 and v2), whose syntax errors bypass Coz's UnmarshalJSON.
func TestCodeOf(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want Code
	}{
		{"malformed", jsonv2.Unmarshal([]byte(`{a}`), new(Coz)), ErrJSON},
		{"trailing data", jsonv2.Unmarshal([]byte(`{"pay":{}} {}`), new(Coz)), ErrJSON},
		{"empty", jsonv2.Unmarshal([]byte(``), new(Coz)), ErrJSON},
		{"duplicate", jsonv2.Unmarshal([]byte(`{"pay":{},"pay":{}}`), new(Coz)), ErrDuplicate},
		{"v1 malformed", json.Unmarshal([]byte(`{a}`), new(Coz)), ErrJSON},
		{"v1 empty", json.Unmarshal([]byte(``), new(Coz)), ErrJSON},
		{"bad alg type", jsonv2.Unmarshal([]byte(`{"sig":1}`), new(Coz)), ErrType},
		{"direct code", ErrMissingPay, ErrMissingPay},
		{"nil", nil, ""},
		{"unrelated", errors.New("other"), ""},
	} {
		if got := CodeOf(c.err); got != c.want {
			t.Errorf("%s: want %q, got %q (%v)", c.name, c.want, got, c.err)
		}
	}
}

// FuzzUnmarshal checks that unmarshaling arbitrary bytes into Coz, Pay, and
// Key does not panic, that every error has a code, and that marshaling is
// stable: a value that unmarshals marshals, unmarshals, and marshals to the
// same bytes.
func FuzzUnmarshal(f *testing.F) {
	addVectorSeeds(f, false)
	for _, s := range []string{``, `null`, `[]`, `{"pay":null}`, `{"pay":{},"can":[null]}`, `{"pay":{},"key":{"tag":5}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		cz := new(Coz)
		if err := cz.UnmarshalJSON(b); err == nil {
			stable(t, "Coz", cz, func(b []byte) (any, error) {
				cz := new(Coz)
				return cz, cz.UnmarshalJSON(b)
			})
		} else if CodeOf(err) == "" {
			t.Fatalf("Coz unmarshal error without code for %q: %v", b, err)
		}
		p := new(Pay)
		if err := p.UnmarshalJSON(b); err == nil {
			stable(t, "Pay", p, func(b []byte) (any, error) {
				p := new(Pay)
				return p, p.UnmarshalJSON(b)
			})
		} else if CodeOf(err) == "" {
			t.Fatalf("Pay unmarshal error without code for %q: %v", b, err)
		}
		k := new(Key)
		if err := k.UnmarshalJSON(b); err == nil {
			stable(t, "Key", k, func(b []byte) (any, error) {
				k := new(Key)
				return k, k.UnmarshalJSON(b)
			})
			k.Valid()
			k.Consistent()
			k.Thumbprint() // On error, Thumbprint clears `tmb`.
		} else if CodeOf(err) == "" {
			t.Fatalf("Key unmarshal error without code for %q: %v", b, err)
		}
	})
}

// stable checks that v marshals, unmarshals with unmarshal, and marshals
// again to the same bytes.
func stable(t *testing.T, name string, v any, unmarshal func([]byte) (any, error)) {
	out, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal of unmarshaled %s: %v", name, err)
	}
	w, err := unmarshal(out)
	if err != nil {
		t.Fatalf("unmarshal of marshaled %s %s: %v", name, out, err)
	}
	again, err := Marshal(w)
	if err != nil || !bytes.Equal(out, again) {
		t.Fatalf("%s marshal not stable: %s then %s, %v", name, out, again, err)
	}
}
