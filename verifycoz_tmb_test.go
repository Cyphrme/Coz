package coz

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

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

// TestVerifyCozTmbOnlyKey tests that a key with only tmb keeps the old
// comparison, since there is no pub to compute a thumbprint from.
func TestVerifyCozTmbOnlyKey(t *testing.T) {
	A, err := NewKey(SEAlg(ES256))
	if err != nil {
		t.Fatal(err)
	}
	czA := signWithTmb(t, A, A.Tmb)
	// Without pub the signature can't verify, but the tmb check runs first.
	if _, err := (&Key{Alg: A.Alg, Tmb: A.Tmb}).VerifyCoz(czA); err != nil {
		t.Errorf("tmb only key with matching tmb: %v", err)
	}
	other := B64(append([]byte{}, A.Tmb...))
	other[0] ^= 1
	if _, err := (&Key{Alg: A.Alg, Tmb: other}).VerifyCoz(czA); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Errorf("tmb only key with other tmb: %v", err)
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
