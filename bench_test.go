package coz

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// benchLargePay has many custom fields and nesting, for measuring JSON parsing costs.
var benchLargePay = func() []byte {
	var sb strings.Builder
	sb.WriteString(`{"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"`)
	for i := range 50 {
		fmt.Fprintf(&sb, `, "f%d": {"s": "value <&> %d", "n": [1, 2.5, 1e2, %d], "b": true, "z": null}`, i, i, i)
	}
	sb.WriteString(`}`)
	return []byte(sb.String())
}()

// benchPays is the shared `pay` input for the JSON-heavy benchmarks.
var benchPays = []struct {
	name string
	in   []byte
}{
	{"golden", []byte(GoldenPay)},
	{"large", benchLargePay},
}

// benchEdKey returns a new Ed25519 key for benchmarks.
func benchEdKey(b *testing.B) *Key {
	k, err := NewKey(SEAlg(Ed25519))
	if err != nil {
		b.Fatal(err)
	}
	return k
}

// BenchmarkCozUnmarshal benchmarks unmarshaling a Coz.
func BenchmarkCozUnmarshal(b *testing.B) {
	in := []byte(GoldenCoz)
	b.ReportAllocs()
	for b.Loop() {
		if err := json.Unmarshal(in, new(Coz)); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCozUnmarshalBackslash benchmarks unmarshaling Cozies whose input
// contains a backslash, which takes the escape check walk: a `msg` with a
// newline escape, and a `can` with an escaped custom name.
func BenchmarkCozUnmarshalBackslash(b *testing.B) {
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"msg", `{"pay":{"alg":"ES256","msg":"a\nb"},"sig":"nAWo01RjD5KgbO8nyhTPnbVz_LFdsX3dV4gccxDHk1JX88kwcePohVQxFL6ytev_BHzNEpxobvR5j1Kke8YU_A"}`},
		{"can", `{"pay":{"alg":"ES256"},"can":["a\u0062"],"sig":"-zddb8ldjbYOBZLql5Q1EVC4ORZGAbqAMFGFq1rpDk9ohsVQMTO1fLciqu9mnqtzpwvCj0ta9yIRFdk-a14nAQ"}`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			in := []byte(tc.in)
			b.ReportAllocs()
			for b.Loop() {
				if err := json.Unmarshal(in, new(Coz)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPayUnmarshal benchmarks unmarshaling a Pay.
func BenchmarkPayUnmarshal(b *testing.B) {
	for _, p := range benchPays {
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := json.Unmarshal(p.in, new(Pay)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPayMarshal benchmarks marshaling a Pay across fresh, typed Struct,
// and unmarshaled round-trip shapes.
func BenchmarkPayMarshal(b *testing.B) {
	fresh := &Pay{
		Alg: SEAlg(ES256),
		Now: 1623132000,
		Tmb: MustDecode(GoldenTmb),
		Typ: "cyphr.me/msg/create",
		Msg: "Coz is a cryptographic JSON messaging specification.",
	}
	typed := &Pay{
		Alg:    SEAlg(ES256),
		Now:    1623132000,
		Tmb:    MustDecode(GoldenTmb),
		Typ:    "cyphr.me/msg/create",
		Msg:    "Coz is a cryptographic JSON messaging specification.",
		Struct: &customNote{Note: "A custom field."},
	}
	golden := new(Pay)
	if err := json.Unmarshal([]byte(GoldenPay), golden); err != nil {
		b.Fatal(err)
	}
	large := new(Pay)
	if err := json.Unmarshal(benchLargePay, large); err != nil {
		b.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		p    *Pay
	}{
		{"fresh", fresh},
		{"typed_struct", typed},
		{"roundtrip/golden", golden},
		{"roundtrip/large", large},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Marshal(tc.p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("pretty/golden", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := MarshalPretty(golden); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkKeyUnmarshal benchmarks unmarshaling a public Key.
func BenchmarkKeyUnmarshal(b *testing.B) {
	// Public key only, so that Consistent does not sign and verify.
	in := []byte(`{"alg":"ES256","tag":"Zami's Majuscule Key.","now":1623132000,"pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"}`)
	b.ReportAllocs()
	for b.Loop() {
		if err := json.Unmarshal(in, new(Key)); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkKeyUnmarshalBackslash benchmarks unmarshaling a public Key whose
// `tag` contains a newline escape, which takes the escape check walk.
func BenchmarkKeyUnmarshalBackslash(b *testing.B) {
	// Public key only, so that Consistent does not sign and verify.
	in := []byte(`{"alg":"ES256","tag":"Zami's\nMajuscule Key.","now":1623132000,"pub":"2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g","tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"}`)
	b.ReportAllocs()
	for b.Loop() {
		if err := json.Unmarshal(in, new(Key)); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkMeta benchmarks Coz.Meta.
func BenchmarkMeta(b *testing.B) {
	sig := MustDecode(GoldenSig)
	for _, p := range benchPays {
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				cz := &Coz{Pay: p.in, Sig: sig}
				if err := cz.Meta(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkCanonical benchmarks Canonical.
func BenchmarkCanonical(b *testing.B) {
	canon := []string{"alg", "now", "tmb", "typ", "msg"}
	for _, p := range benchPays {
		b.Run(p.name+"/compact", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Canonical(p.in, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(p.name+"/canon", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Canonical(p.in, canon); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkThumbprint benchmarks Thumbprint.
func BenchmarkThumbprint(b *testing.B) {
	k := GoldenKey
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Thumbprint(&k); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSignPayJSON benchmarks Key.SignPayJSON.
func BenchmarkSignPayJSON(b *testing.B) {
	k := benchEdKey(b)
	// "no now" signs the compacted input. "has now" updates `now` and re-marshals Pay.
	for _, p := range []struct {
		name string
		in   []byte
	}{
		{"no now", []byte(`{"alg":"Ed25519","msg":"Coz is a cryptographic JSON messaging specification.","typ":"cyphr.me/msg/create"}`)},
		{"has now", []byte(`{"alg":"Ed25519","msg":"Coz is a cryptographic JSON messaging specification.","now":1,"typ":"cyphr.me/msg/create"}`)},
	} {
		b.Run("Ed25519/"+p.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := k.SignPayJSON(p.in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkVerifyCoz benchmarks Key.VerifyCoz.
func BenchmarkVerifyCoz(b *testing.B) {
	b.Run("ES256", func(b *testing.B) {
		cz := &Coz{Pay: []byte(GoldenPay), Sig: MustDecode(GoldenSig)}
		k := GoldenKey
		b.ReportAllocs()
		for b.Loop() {
			if ok, err := k.VerifyCoz(cz); !ok || err != nil {
				b.Fatal(ok, err)
			}
		}
	})
	b.Run("Ed25519", func(b *testing.B) {
		k := benchEdKey(b)
		cz, err := k.SignPayJSON([]byte(`{"alg":"Ed25519","msg":"Coz is a cryptographic JSON messaging specification.","typ":"cyphr.me/msg/create"}`))
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if ok, err := k.VerifyCoz(cz); !ok || err != nil {
				b.Fatal(ok, err)
			}
		}
	})
}

// BenchmarkNSV benchmarks generating a new key (New), signing (Sign) and
// verifying (Verify) for each signing alg.
func BenchmarkNSV(b *testing.B) {
	for _, alg := range SigAlgs[1:] { // Skip UnknownSigAlg.
		b.Run(string(alg), func(b *testing.B) {
			for b.Loop() {
				k, err := NewSigningKey(alg)
				if err != nil {
					b.Fatal(err)
				}
				if !k.Valid() {
					b.Fatal("key is not valid")
				}
			}
		})
	}
}
