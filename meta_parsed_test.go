package coz

import (
	"bytes"
	"testing"
)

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
