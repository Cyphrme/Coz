package coz

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
)

// KeyCanon is the canonical form of a Coz key.
var KeyCanon = []string{"alg", "pub"}

// Key is a Coz key. See README.md for details on Coz key. Fields [Key.Alg] and
// [Key.Tmb] must be in correct relative order for thumbprint canon because JSON
// marshal uses struct order.
//
// Standard Coz key Fields
//
//	"alg" - Specific key algorithm. E.g. "ES256" or "Ed25519".
//	"prv" - Private component. E.g. "bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA".
//	"now" - Unix time of when the key was created. E.g. 1626069600.
//	"tag" - Human readable, non-programmatic label. E.g. "My Coz key".
//	"rvk" - Unix time of key revocation. See docs on "rvk". E.g. 1626069601.
//	"tmb" - Key thumbprint. E.g. "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg".
//	"typ" - Application label for key. E.g. "coz/key".
//	"pub" - Public component. E.g. "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g".
type Key struct {
	Alg SEAlg     `json:"alg,omitempty"`
	Prv B64       `json:"prv,omitempty"`
	Now Timestamp `json:"now,omitempty"`
	Tag string    `json:"tag,omitempty"`
	Rvk Timestamp `json:"rvk,omitempty"`
	Tmb B64       `json:"tmb,omitempty"`
	Typ string    `json:"typ,omitempty"`
	Pub B64       `json:"pub,omitempty"`
}

// String implements [fmt.Stringer]. Returns empty on error.
func (c Key) String() string {
	b, err := Marshal(c)
	if err != nil {
		return ""
	}
	return string(b)
}

// NewKey generates a new Coz key.
func NewKey(alg SEAlg) (c *Key, err error) {
	e, ok := lookupAlgEntry(SigAlg(alg))
	if !ok {
		return nil, errorf(ErrUnknownAlg, "NewKey: unsupported alg %q", alg)
	}
	c = new(Key)
	c.Alg = alg
	c.Prv, c.Pub, err = e.impl.Generate()
	if err != nil {
		return nil, err
	}
	c.Now = Now()
	return c, c.Thumbprint()
}

// NewSigningKey generates a new signing Coz key.
func NewSigningKey(alg SigAlg) (c *Key, err error) {
	return NewKey(SEAlg(alg))
}

// Thumbprint sets the key's [Key.Tmb]. On error, [Key.Tmb] is set to nil so an unverified
// [Key.Tmb] is never kept.
func (c *Key) Thumbprint() (err error) {
	c.Tmb, err = Thumbprint(c)
	return err
}

// Thumbprint returns [Key.Tmb], the digest of canon [Key.Alg] and [Key.Pub]. Pub must be set and
// be a valid length. On error, [Key.Tmb] is nil.
func Thumbprint(c *Key) (tmb B64, err error) {
	if len(c.Pub) != c.Alg.PubSize() {
		return nil, errorf(ErrKey, "Thumbprint: incorrect pub length for alg %q; expected %d; given %d", c.Alg, c.Alg.PubSize(), len(c.Pub))
	}
	// ECDSA and Ed448 [Key.Pub] must be a valid point.
	if err := c.checkPub(); err != nil {
		return nil, errorf(ErrKey, "Thumbprint: %w", err)
	}
	return thumbprint(c)
}

// thumbprint hashes canon [Key.Alg] and [Key.Pub], built directly instead of marshaling the
// whole key and reordering it. The caller must have checked [Key.Pub].
func thumbprint(c *Key) (tmb B64, err error) {
	// The order is KeyCanon.
	// Performance: size b once so appends never regrow it. 20 covers the keys
	// and punctuation.
	b := make([]byte, 0, 20+len(c.Alg)+base64.RawURLEncoding.EncodedLen(len(c.Pub)))
	b, err = jsontext.AppendQuote(append(b, `{"alg":`...), string(c.Alg))
	if err != nil {
		return nil, err
	}
	b = append(b, `,"pub":"`...)
	b = base64.RawURLEncoding.AppendEncode(b, c.Pub)
	b = append(b, `"}`...)
	return Hash(c.Alg.Hash(), b)
}

// UnmarshalJSON unmarshals key, replacing any previously set fields. Errors
// on duplicates, invalid UTF-8, and standard fields that are incorrectly typed.
// If [Key.Alg] is present, it then runs [Key.Consistent], which checks that the
// fields agree and sets [Key.Tmb]. A key without [Key.Alg] is only type checked.
func (c *Key) UnmarshalJSON(b []byte) error {
	czk2 := new(key2) // Break infinite unmarshal loop
	err := json.Unmarshal(b, czk2, keyOptions)
	if err != nil {
		return jsonErr(err)
	}
	if i := emptyB64(czk2.Pub, czk2.Prv, czk2.Tmb); i >= 0 {
		return errorf(ErrEmpty, "/%s: must not be empty", []string{"pub", "prv", "tmb"}[i])
	}

	*c = *(*Key)(czk2)
	if c.Alg == "" {
		return nil
	}
	return c.Consistent() // Consistent sets [Key.Tmb].
}

// Sign uses a private Coz key to sign digest. Alg takes digest, typically
// [Coz.Cad], as the message, not a prehash.
//
// Sign() and Verify() do not check if the Coz is correct, such as checking
// "pay.alg" and "pay.tmb" matches with Key.  Use SignPay, SignCoz, SignPayJSON,
// and/or VerifyCoz if needing Coz validation.
func (c *Key) Sign(digest B64) (sig B64, err error) {
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok {
		if len(c.Prv) != 0 {
			return nil, errorf(ErrKey, "Sign: incorrect prv length for alg %q; expected 0, given %d", c.Alg, len(c.Prv))
		}
		return nil, errorf(ErrUnknownAlg, "Sign: unsupported alg %q", c.Alg)
	}
	if len(c.Prv) != e.params.PrvSize {
		return nil, errorf(ErrKey, "Sign: incorrect prv length for alg %q; expected %d, given %d", c.Alg, e.params.PrvSize, len(c.Prv))
	}
	if ps, ok := e.impl.(pubSigner); ok && len(c.Pub) == e.params.PubSize {
		return ps.signWithPub(c.Prv, c.Pub, digest)
	}
	return e.impl.Sign(c.Prv, digest)
}

// SignPay signs coz.Pay and returns a new Coz with coz.Sig populated. If set,
// SignPay checks that "pay.alg" and "key.alg" match and that "pay.tmb" is
// correct according to key.
//
// If [Pay.Now] is non-zero, SignPay updates it to the current Unix timestamp
// before signing. This is the recommended behavior for most use cases. To sign
// without modifying [Pay.Now], use SignPayRaw.
//
// SignPay works with contextual cozies that lack "pay.alg" and/or "pay.tmb" and
// uses key as a source of truth.
func (c *Key) SignPay(p *Pay) (coz *Coz, err error) {
	if p == nil {
		return nil, errorf(ErrMissingPay, "Coz: missing pay")
	}
	// Auto-update [Pay.Now] if present (non-zero).
	if p.Now != 0 {
		p.Now = Now()
	}
	return c.signPayJSON(p, nil)
}

// SignPayRaw signs coz.Pay without modifying any fields. Unlike SignPay,
// it does not update [Pay.Now]. Use this when you need exact control over
// the payload being signed.
func (c *Key) SignPayRaw(p *Pay) (coz *Coz, err error) {
	if p == nil {
		return nil, errorf(ErrMissingPay, "Coz: missing pay")
	}
	return c.signPayJSON(p, nil)
}

// SignPayJSON signs a json "coz.pay". If the JSON contains a non-zero [Pay.Now]
// field, it is updated to the current Unix timestamp before signing. See
// documentation on SignPay.
func (c *Key) SignPayJSON(pay jsontext.Value) (coz *Coz, err error) {
	p := new(Pay)
	names, err := p.unmarshal(pay, true)
	if err != nil {
		return nil, err
	}
	if names == nil { // A null [Coz.Pay] unmarshals without error.
		return nil, errorf(ErrType, "/pay: must not be null")
	}
	// Auto-update [Pay.Now] if present (non-zero).
	if p.Now != 0 {
		p.Now = Now() // Use Now() per existing code logic.
		return c.signPayJSON(p, nil)
	}
	return c.signPayJSON(p, pay)
}

// signPayJSON efficiently consolidates common code between SignPay and
// SignPayJSON. Parameter p must be given and b is optional.  If b is nil, b is
// generated from p. If b is not nil b is compacted.
func (c *Key) signPayJSON(p *Pay, b jsontext.Value) (coz *Coz, err error) {
	// A revoked key must not sign, as in CozJS. Revoke clears "key.rvk" while it
	// signs, so revoking still works.
	if c.IsRevoked() {
		return nil, errorf(ErrRevoked, "Coz: key is revoked")
	}
	if p.Alg != "" && c.Alg != p.Alg {
		return nil, errorf(ErrAlgMismatch, "SignPay: key.alg %q and pay.alg %q do not match", c.Alg, p.Alg)
	}
	if len(p.Tmb) != 0 && !bytes.Equal(c.Tmb, p.Tmb) {
		return nil, errorf(ErrTmbMismatch, "SignPay: key tmb %q and pay.tmb %q do not match", c.Tmb, p.Tmb)
	}

	if b == nil {
		b, err = Marshal(p)
		if err != nil {
			return nil, err
		}
	} else {
		b, err = compact(b, false) // Checked by SignPayJSON.
		if err != nil {
			return nil, err
		}
	}

	d, err := Hash(c.Alg.Hash(), b)
	if err != nil {
		return nil, err
	}
	sig, err := c.Sign(d)
	if err != nil {
		return nil, err
	}

	coz = new(Coz)
	coz.Pay = b
	coz.Sig = sig
	return coz, nil
}

// SignCoz signs "coz.pay" and sets "coz.sig". Since SignPayJSON may modify
// "pay.now" if present, SignCoz also updates [Coz.Pay] to match the signed
// payload. See documentation on SignPay.
func (c *Key) SignCoz(cz *Coz) (err error) {
	coz, err := c.SignPayJSON(cz.Pay)
	if err != nil {
		return err
	}
	cz.Pay = coz.Pay // Pay may have been modified (e.g., [Pay.Now] updated).
	cz.Sig = coz.Sig
	return nil
}

// Verify uses a Coz key to verify sig over digest. Alg takes digest,
// typically [Coz.Cad], as the message, not a prehash.
//
// The signature must be exactly Alg.SigSize() bytes. For example, ECDSA
// signatures are r || s with each integer left-padded to a fixed width.
// Other lengths are rejected for canonicalization.
//
// Like [Key.Sign], Verify does not check the coz. Use [Key.VerifyCoz] for that.
func (c *Key) Verify(digest, sig B64) (valid bool) {
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok {
		return false
	}
	if len(c.Pub) != e.params.PubSize {
		return false
	}
	// Exact length for canonical [Coz.Czd]. The [Key.Pub] and [Coz.Sig] length checks also keep
	// algs of different sizes, such as Ed448 and Ed25519, from verifying each
	// other's signatures.
	if len(sig) != e.params.SigSize {
		return false
	}
	return e.impl.Verify(c.Pub, digest, sig)
}

// VerifyCoz cryptographically verifies [Coz.Pay] with given [Coz.Sig].
//
// If set, VerifyCoz checks that:
//   - "pay.alg" and "key.alg" match,
//   - "pay.tmb" and "key.tmb" are the thumbprint of "key.pub",
//   - [Coz.Cad] is the digest of [Coz.Pay],
//   - [Coz.Czd] is the digest of [Coz.Cad] and [Coz.Sig].
//
// VerifyCoz works with contextual cozies that lack "pay.alg" and/or "pay.tmb" and
// uses key as a source of truth.  Always returns false on error.
func (c *Key) VerifyCoz(cz *Coz) (bool, error) {
	p := new(Pay)
	if _, err := p.unmarshal(cz.Pay, false); err != nil {
		return false, err
	}
	if p.Alg != "" && c.Alg != p.Alg {
		return false, errorf(ErrAlgMismatch, "VerifyCoz: key.alg %q and pay.alg %q do not match", c.Alg, p.Alg)
	}
	// Compute [Key.Tmb] from [Key.Pub] so a hand-built key can't claim another key's [Key.Tmb].
	tmb, err := Thumbprint(c)
	if err != nil {
		return false, fmt.Errorf("VerifyCoz: %w", err)
	}
	if len(c.Tmb) != 0 && !bytes.Equal(c.Tmb, tmb) {
		return false, errorf(ErrTmbMismatch, "VerifyCoz: key tmb %q does not match its pub", c.Tmb)
	}
	if len(p.Tmb) != 0 && !bytes.Equal(tmb, p.Tmb) {
		return false, errorf(ErrTmbMismatch, "VerifyCoz: key tmb %q and pay.tmb %q do not match", tmb, p.Tmb)
	}

	b, err := compact(cz.Pay, false)
	if err != nil {
		return false, err
	}

	d, err := Hash(c.Alg.Hash(), b)
	if err != nil {
		return false, err
	}
	if len(cz.Cad) != 0 && !bytes.Equal(cz.Cad, d) {
		return false, errorf(ErrCadMismatch, "VerifyCoz: coz cad %q does not match pay", cz.Cad)
	}
	// Check [Coz.Czd] when given.
	if len(cz.Czd) != 0 {
		czd, err := GenCzd(c.Alg.Hash(), d, cz.Sig)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(cz.Czd, czd) {
			return false, errorf(ErrCzdMismatch, "VerifyCoz: coz czd %q does not match cad and sig", cz.Czd)
		}
	}

	return c.Verify(d, cz.Sig), nil
}

// Valid cryptographically validates a private Coz Key by signing a message and
// verifying the resulting signature with the given [Key.Pub].
//
// Valid always returns false on public keys.  Use function "Verify" for public
// keys with signed message.  See also function Consistent.
func (c *Key) Valid() (valid bool) {
	d, err := Hash(c.Alg.Hash(), []byte("7AtyaCHO2BAG06z0W1tOQlZFWbhxGgqej4k9-HWP3DE-zshRbrE-69DIfgY704_FDYez7h_rEI1WQVKhv5Hd5Q"))
	if err != nil {
		return false
	}
	sig, err := c.Sign(d)
	if err != nil {
		return false
	}
	return c.Verify(d, sig)
}

// Consistent checks that the given fields of a Coz key agree with each other, as
// far as can be known from them. It answers "Is the given Coz key plausible
// using the information provided?", so it may return no error on
// cryptographically invalid public keys. Consistent requires [Key.Alg], since every
// check depends on it, and at least one of [Key.Tmb], [Key.Pub], or [Key.Prv].
// Consistent is useful for sanity checking public keys without signed messages,
// [Key.Tmb] only keys, and private keys. Use [Key.VerifyCoz] to verify a public key
// when a signed message is available. Consistent is an advanced function;
// understand it thoroughly before use.
//
// Consistent:
//
//  1. Checks the length of [Key.Pub] and/or [Key.Tmb] against [Key.Alg].
//  2. If [Key.Pub] and [Key.Tmb] are present, verifies [Key.Tmb].
//  3. If [Key.Prv] is present, verifies [Key.Tmb] and [Key.Pub] if present, and verifies
//     the key by verifying a generated signature.
//  4. If possible, sets [Key.Tmb] and/or [Key.Pub].
func (c *Key) Consistent() (err error) {
	if c.Alg == "" {
		return errorf(ErrKey, "Consistent: alg must be set")
	}
	if len(c.Tmb) == 0 && len(c.Pub) == 0 && len(c.Prv) == 0 {
		return errorf(ErrKey, "Consistent: at least one of [pub, tmb, prv] must be set")
	}

	// [Key.Prv] is set.
	// Calculate [Key.Pub] from [Key.Prv] and compare with given value.
	if len(c.Prv) != 0 {
		givenPub := c.Pub
		c.Pub = c.calcPub()
		if len(givenPub) != 0 && !bytes.Equal(c.Pub, givenPub) {
			return errorf(ErrKeyInconsistent, "Consistent: incorrect Pub; expected %q, given %q", c.Pub, givenPub)
		}
		if !c.Valid() {
			return errorf(ErrKeyInconsistent, "Consistent: key is invalid")
		}
	}

	// [Key.Pub] is set.
	// Calculate [Key.Tmb] from [Key.Pub] and compare with given value.
	if len(c.Pub) != 0 {
		if len(c.Pub) != c.Alg.PubSize() {
			return errorf(ErrKey, "Consistent: incorrect pub length for alg %q; expected %d, given %d", c.Alg, c.Alg.PubSize(), len(c.Pub))
		}
		if err := c.checkPub(); err != nil {
			return errorf(ErrKey, "Consistent: %w", err)
		}
		givenTmb := c.Tmb
		c.Tmb, err = thumbprint(c) // Thumbprint's checks of [Key.Pub] were just done.
		if err != nil {
			return err
		}
		if len(givenTmb) != 0 && !bytes.Equal(c.Tmb, givenTmb) {
			return errorf(ErrTmbMismatch, "Consistent: incorrect tmb; expected %q, given %q", c.Tmb, givenTmb)
		}
	}

	// [Key.Tmb] only key.  (Coz assumes [Key.Pub] is calculable from [Key.Prv], so at this point
	// [Key.Tmb] should always be set. See checksum_and_seed.md for exposition.
	if len(c.Tmb) != c.Alg.Hash().Size() {
		return errorf(ErrKey, "Consistent: incorrect tmb length for alg %q; expected %d, given %d", c.Alg, c.Alg.Hash().Size(), len(c.Tmb))
	}
	return nil
}

// revokePubMax is the largest [Key.Pub] that Revoke puts in [Coz.Pay]: ES512's 132 bytes,
// the largest classical [Key.Pub].
const revokePubMax = 132

// Revoke returns a signed revoke coz and sets [Key.Rvk] on the key itself.
// Revoke includes [Key.Pub] in [Coz.Pay] when [Key.Pub] is at most 132 bytes.
func (c *Key) Revoke() (coz *Coz, err error) {
	err = c.Consistent()
	if err != nil {
		return nil, fmt.Errorf("Revoke: Coz key is not consistent; %w", err)
	}

	r := new(Pay)
	r.Alg = c.Alg
	r.Now = Now()
	r.Rvk = r.Now
	r.Tmb = c.Tmb
	// If needing [Pay.Typ] populated, use Sign.
	// Classical keys carry [Key.Pub] in [Coz.Pay] so the revoke is self-contained; larger
	// post-quantum keys go in the coz's [Coz.Key] instead (see RevokeWithKey).
	if len(c.Pub) <= revokePubMax {
		r.Struct = struct {
			Pub B64 `json:"pub"`
		}{c.Pub}
	}

	// SignPayRaw, since SignCoz would set [Pay.Now] again and [Pay.Now] could differ from [Pay.Rvk].
	// Signing refuses a revoked key, so clear [Key.Rvk] while signing, as CozJS does.
	rvk := c.Rvk
	c.Rvk = 0
	coz, err = c.SignPayRaw(r)
	c.Rvk = rvk
	if err != nil {
		return nil, err
	}
	c.Rvk = r.Now // Sets [Key.Rvk] to the same value as the self-revoke coz.
	return coz, nil
}

// RevokeWithKey returns a signed revoke coz with the public key in [Coz.Key], for
// keys whose [Key.Pub] is too large for a revoke [Coz.Pay].
func (c *Key) RevokeWithKey() (*Coz, error) {
	cz, err := c.Revoke()
	if err != nil {
		return nil, err
	}
	cz.Key = &Key{Alg: c.Alg, Pub: c.Pub, Tmb: c.Tmb} // Never [Key.Prv].
	return cz, nil
}

// IsRevoked returns true if the given Key is marked as revoked.
func (c Key) IsRevoked() bool {
	return isRevoke(c.Rvk)
}

// checkPub runs the [PubChecker] of [Key.Alg], if it implements one.
func (c *Key) checkPub() error {
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok {
		return nil
	}
	if pc, ok := e.impl.(PubChecker); ok {
		return pc.CheckPub(c.Pub)
	}
	return nil
}

// calcPub recalculates [Key.Pub] from [Key.Prv] and returns [Key.Pub]. [Key.Pub] will not be set on the
// key from here. Algorithms are constant-time.
// https://cs.opensource.google/go/go/+/refs/tags/go1.18.3:src/crypto/elliptic/elliptic.go;l=455;drc=7f9494c277a471f6f47f4af3036285c0b1419816
func (c *Key) calcPub() B64 {
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok || len(c.Prv) != e.params.PrvSize {
		return nil
	}
	return e.impl.Pub(c.Prv)
}
