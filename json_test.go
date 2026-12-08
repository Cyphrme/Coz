package coz

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
	{"Marshal Pay", "{\"alg\":\"ES256\",\"now\":1623132000,\"tmb\":\"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg\",\"typ\":\"<&>\",\"rvk\":1}", func() ([]byte, error) {
		return Marshal(&Pay{Alg: SEAlg(ES256), Now: 1623132000, Tmb: MustDecode(GoldenTmb), Typ: "<&>", Rvk: 1})
	}},
	{"Marshal Pay with typed Struct", "{\"alg\":\"ES256\",\"S\":\"\\u003c\\u0026\\u003e\\u2028\",\"Z\":0,\"NS\":null,\"NM\":null,\"B\":null}", func() ([]byte, error) {
		return Marshal(&Pay{Alg: SEAlg(ES256), Struct: &jsonGoldenUser{S: "<&>\u2028"}})
	}},
	{"Marshal Pay round trip", "{\"z\":1,\"alg\":\"ES256\",\"a\":\"<&>\",\"now\":1,\"m\":{\"a\":2,\"b\":1}}", func() ([]byte, error) {
		p := new(Pay)
		err := json.Unmarshal([]byte(`{"z":1,"alg":"ES256","a":"<&>","now":1,"m":{"b":1,"a":2}}`), p)
		if err != nil {
			return nil, err
		}
		return Marshal(p)
	}},
	{"Marshal Coz", "{\"pay\":{\"msg\":\"Coz is a cryptographic JSON messaging specification.\",\"alg\":\"ES256\",\"now\":1623132000,\"tmb\":\"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg\",\"typ\":\"cyphr.me/msg/create\"},\"key\":{\"alg\":\"ES256\",\"prv\":\"bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA\",\"now\":1623132000,\"tag\":\"Zami's Majuscule Key.\",\"tmb\":\"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg\",\"pub\":\"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g\"},\"sig\":\"OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg\"}", func() ([]byte, error) {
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
	{"Canonical canon", "{\"m\":{\"a\":[2],\"b\":1},\"a\":\"<&>\",\"x\":\"\\u2028\",\"n\":1}", func() ([]byte, error) {
		return Canonical([]byte(`{"z":1,"a":"<&>","m":{"b":1,"a":[2]},"x":"\u2028","n":1.0}`), []string{"m", "a", "x", "n", "missing"})
	}},
	{"Canonical struct", "{\"msg\":\"<&>\"}", func() ([]byte, error) {
		return Canonical([]byte(`{"z":1,"msg":"<&>"}`), &CustomStruct{})
	}},
	{"Thumbprint", "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg", func() ([]byte, error) {
		t, err := Thumbprint(&GoldenKey)
		return []byte(t.String()), err
	}},
	{"Meta GoldenCoz", "[\"msg\" \"alg\" \"now\" \"tmb\" \"typ\"] XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU xrYMu87EXes58PnEACcDW1t0jF2ez4FCN-njTF0MHNo", func() ([]byte, error) {
		cz := new(Coz)
		if err := json.Unmarshal([]byte(GoldenCoz), cz); err != nil {
			return nil, err
		}
		err := cz.Meta()
		return fmt.Appendf(nil, "%q %s %s", cz.Can, cz.Cad, cz.Czd), err
	}},
}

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

// TestIssue44: cad is the hash of the compact pay as given.
func TestIssue44(t *testing.T) {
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
