package coz

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
)

// KeyCanon is the canonical form of a Coz key.
var KeyCanon = []string{"alg", "pub"}

// Key is a Coz key. See README.md for details on Coz key.
//
// Standard Coz key Fields
//
//	`alg` - Specific key algorithm. E.g. "ES256" or "Ed25519".
//	`prv` - Private component. E.g. "bNstg4_H3m3SlROufwRSEgibLrBuRq9114OvdapcpVA".
//	`now` - Unix time of when the key was created. E.g. 1626069600.
//	`tag` - Human readable, non-programmatic label. E.g. "My Coz key".
//	`rvk` - Unix time of key revocation. See docs on `rvk`. E.g. 1626069601.
//	`tmb` - Key thumbprint. E.g. "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg".
//	`typ` - Application label for key. E.g. "coz/key".
//	`pub` - Public component. E.g. "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g".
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
	// Symmetric signing: draw a random secret into [Key.Prv] and leave
	// [Key.Pub] empty.
	if isSymmetric(alg) {
		c = &Key{Alg: alg, Prv: make(B64, alg.PrvSize()), Now: Now()}
		if _, err := rand.Read(c.Prv); err != nil {
			return nil, err
		}
		return c, c.Thumbprint()
	}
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
// be a valid length. For a symmetric key, [Key.Tmb] is instead the HMAC keyed
// with [Key.Prv]. On error, [Key.Tmb] is nil.
func Thumbprint(c *Key) (tmb B64, err error) {
	if isSymmetric(c.Alg) {
		return symThumbprint(c, "Thumbprint")
	}
	if len(c.Pub) != c.Alg.PubSize() {
		return nil, errorf(ErrKey, "Thumbprint: incorrect pub length for alg %q; expected %d; given %d", c.Alg, c.Alg.PubSize(), len(c.Pub))
	}
	// ECDSA and Ed448 `pub` must be a valid point.
	if err := c.checkPub(); err != nil {
		return nil, errorf(ErrKey, "Thumbprint: %w", err)
	}
	return thumbprint(c)
}

// thumbprint hashes canon `alg` and `pub`, built directly instead of marshaling the
// whole key and reordering it. The caller must have checked `pub`.
func thumbprint(c *Key) (tmb B64, err error) {
	// The order is KeyCanon.
	// Performance: size b once so appends never regrow it. 20 covers the keys
	// and punctuation.
	b := make([]byte, 0, 20+len(c.Alg)+b64ut.EncodedLen(len(c.Pub)))
	b, err = jsontext.AppendQuote(append(b, `{"alg":`...), string(c.Alg))
	if err != nil {
		return nil, err
	}
	b = append(b, `,"pub":"`...)
	b = b64ut.AppendEncode(b, c.Pub)
	b = append(b, `"}`...)
	return Hash(c.Alg.Hash(), b)
}

// symThumbprint returns the symmetric `tmb` of c: the HMAC, keyed with
// `prv`, of the canonical JSON `{"alg":"<alg>"}`, using the partner hash
// of [Key.Alg]. It errors if `prv` is the wrong length, shorter than
// [minSymPrvSize], or `pub` is set. Symmetric `prv` must be high entropy
// (generated with a CSPRNG); symmetric `tmb` is not suitable for
// low-entropy keys like passwords.
func symThumbprint(c *Key, fn string) (tmb B64, err error) {
	if len(c.Pub) != 0 {
		return nil, errorf(ErrKey, "%s: symmetric key must not have pub", fn)
	}
	if len(c.Prv) != c.Alg.PrvSize() {
		return nil, errorf(ErrKey, "%s: incorrect prv length for alg %q; expected %d, given %d", fn, c.Alg, c.Alg.PrvSize(), len(c.Prv))
	}
	// Defense in depth: registration already requires PrvSize >= minSymPrvSize.
	if len(c.Prv) < minSymPrvSize {
		return nil, errorf(ErrKey, "%s: symmetric prv must be at least %d bytes, given %d", fn, minSymPrvSize, len(c.Prv))
	}
	h := c.Alg.Hash()
	if h.NewStreamHash() == nil {
		return nil, errorf(ErrUnknownAlg, "%s: hash %q does not support streaming", fn, h)
	}
	b, err := jsontext.AppendQuote(append(make([]byte, 0, 10+len(c.Alg)), `{"alg":`...), string(c.Alg))
	if err != nil {
		return nil, err
	}
	b = append(b, '}')
	// crypto/hmac needs a hash.Hash constructor, for BlockSize,
	// which NewStreamHash provides.
	m := hmac.New(h.NewStreamHash, c.Prv)
	m.Write(b)
	return m.Sum(nil), nil
}

// UnmarshalJSON unmarshals key, replacing any previously set fields. Errors
// on duplicates, invalid UTF-8, and standard fields that are incorrectly typed.
// If [Key.Alg] is present, it then runs [Key.Consistent], which checks that the
// fields agree and sets [Key.Tmb]. A key without [Key.Alg] is only type checked.
func (c *Key) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "null" { // json/v2 reads null as a no-op.
		return errorf(ErrNotObject, "must be an object")
	}
	czk2 := new(key2) // Break infinite unmarshal loop
	err := json.Unmarshal(b, czk2, keyOptions)
	if err != nil {
		return jsonErr(err)
	}
	k := *(*Key)(czk2)
	// Check consistency before assigning, so *c is unchanged on error.
	if k.Alg != "" {
		if err := k.Consistent(); err != nil { // Consistent sets `tmb`.
			return err
		}
	}
	*c = k
	return nil
}

// Sign uses a private Coz key to sign digest. Alg takes digest, typically
// [Coz.Cad], as the message, not a prehash.
//
// Sign() and Verify() do not check if the Coz is correct, such as checking
// `pay.alg` and `pay.tmb` matches with Key.  Use SignPay, SignCoz, SignPayJSON,
// and/or VerifyCoz if needing Coz validation.
func (c *Key) Sign(digest B64) (sig B64, err error) {
	// Symmetric signing algs sign with the secret `prv`.
	if se, ok := lookupSymSigEntry(SigAlg(c.Alg)); ok {
		if len(c.Pub) != 0 {
			return nil, errorf(ErrKey, "Sign: symmetric key must not have pub")
		}
		if len(c.Prv) != se.params.PrvSize {
			return nil, errorf(ErrKey, "Sign: incorrect prv length for alg %q; expected %d, given %d", c.Alg, se.params.PrvSize, len(c.Prv))
		}
		return se.impl.Sign(c.Prv, digest)
	}
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok {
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
// SignPay checks that `pay.alg` and `key.alg` match and that `pay.tmb` is
// correct according to key.
//
// If [Pay.Now] is non-zero, SignPay updates it to the current Unix timestamp
// before signing. This is the recommended behavior for most use cases. To sign
// without modifying [Pay.Now], use SignPayRaw.
//
// SignPay works with contextual cozies that lack `pay.alg` and/or `pay.tmb` and
// uses key as a source of truth.
func (c *Key) SignPay(p *Pay) (coz *Coz, err error) {
	if p == nil {
		return nil, errorf(ErrMissingPay, "Coz: missing pay")
	}
	// Auto-update `now` if present (non-zero).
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

// SignPayJSON signs a json `coz.pay`. If the JSON contains a non-zero [Pay.Now]
// field, it is updated to the current Unix timestamp before signing. See
// documentation on SignPay.
func (c *Key) SignPayJSON(pay jsontext.Value) (coz *Coz, err error) {
	p := new(Pay)
	_, err = p.unmarshal(pay, true)
	if err != nil {
		return nil, err
	}
	// Auto-update `now` if present (non-zero).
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
	// A revoked key must not sign, as in CozJS. Revoke signs with a copy whose
	// `rvk` is cleared, so revoking still works.
	if c.IsRevoked() {
		return nil, errorf(ErrRevoked, "Coz: key is revoked")
	}
	if p.Alg != "" && c.Alg != p.Alg {
		return nil, errorf(ErrAlgMismatch, "SignPay: key.alg %q and pay.alg %q do not match", c.Alg, p.Alg)
	}
	if len(p.Tmb) != 0 {
		// A hand-built key may leave `tmb` unset, so derive it from `pub`, or
		// from `prv` for a symmetric key, as VerifyCoz does.
		tmb := c.Tmb
		if len(tmb) == 0 {
			if tmb, err = Thumbprint(c); err != nil {
				return nil, fmt.Errorf("SignPay: %w", err)
			}
		}
		if !bytes.Equal(tmb, p.Tmb) {
			return nil, errorf(ErrTmbMismatch, "SignPay: key tmb %q and pay.tmb %q do not match", tmb, p.Tmb)
		}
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
	// Check the final bytes, since SignPay builds `pay` from p without
	// unmarshaling it, and updating `now` can make `pay` larger.
	if p.Rvk > 0 && MaxRvkSize > 0 && len(b) > MaxRvkSize {
		return nil, errorf(ErrRevokeSize, "SignPay: revoke message size %d exceeds MaxRvkSize %d", len(b), MaxRvkSize)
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

// SignCoz signs `coz.pay` and sets `coz.sig`. Since SignPayJSON may modify
// `pay.now` if present, SignCoz also updates [Coz.Pay] to match the signed
// payload. See documentation on SignPay.
func (c *Key) SignCoz(cz *Coz) (err error) {
	if cz == nil {
		return errorf(ErrMissingPay, "SignCoz: nil coz")
	}
	coz, err := c.SignPayJSON(cz.Pay)
	if err != nil {
		return err
	}
	// Pay may have been modified (e.g., `now` updated). Replacing the whole
	// Coz also drops `can`, `cad`, `czd`, and Parsed from a previous
	// signature or Meta, which no longer match.
	coz.Key = cz.Key
	*cz = *coz
	return nil
}

// Verify uses a Coz key to verify `sig` over digest. Alg takes digest,
// typically [Coz.Cad], as the message, not a prehash.
//
// The signature must be exactly Alg.SigSize() bytes. For example, ECDSA
// signatures are r || s with each integer left-padded to a fixed width.
// Other lengths are rejected for canonicalization.
//
// Like [Key.Sign], Verify does not check the coz. Use [Key.VerifyCoz] for that.
func (c *Key) Verify(digest, sig B64) (valid bool) {
	// Symmetric signing algs verify with the secret `prv` and reject `pub`.
	if se, ok := lookupSymSigEntry(SigAlg(c.Alg)); ok {
		if len(c.Pub) != 0 || len(c.Prv) != se.params.PrvSize || len(sig) != se.params.SigSize {
			return false
		}
		return se.impl.Verify(c.Prv, digest, sig)
	}
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok {
		return false
	}
	if len(c.Pub) != e.params.PubSize {
		return false
	}
	// Exact length for canonical `czd`. The `pub` and `sig` length checks also keep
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
//   - `pay.alg` and `key.alg` match,
//   - `pay.tmb` and `key.tmb` are the thumbprint of `key.pub`, or of `key.prv`
//     for a symmetric key,
//   - [Coz.Cad] is the digest of [Coz.Pay],
//   - [Coz.Czd] is the digest of [Coz.Cad] and [Coz.Sig].
//
// VerifyCoz works with contextual cozies that lack `pay.alg` and/or `pay.tmb` and
// uses key as a source of truth.  Always returns false on error.
func (c *Key) VerifyCoz(cz *Coz) (bool, error) {
	if cz == nil {
		return false, errorf(ErrMissingPay, "VerifyCoz: nil coz")
	}
	if c.Alg == "" {
		return false, errorf(ErrUnknownAlg, "VerifyCoz: key.alg must be set")
	}
	if _, ok := lookupSEParams(c.Alg); !ok {
		return false, errorf(ErrUnknownAlg, "VerifyCoz: unsupported alg %q", c.Alg)
	}
	p := new(Pay)
	names, err := p.unmarshal(cz.Pay, false)
	if err != nil {
		return false, err
	}
	if names == nil { // A null `pay` unmarshals without error.
		return false, errorf(ErrType, "/pay: must not be null")
	}
	if p.Alg != "" && c.Alg != p.Alg {
		return false, errorf(ErrAlgMismatch, "VerifyCoz: key.alg %q and pay.alg %q do not match", c.Alg, p.Alg)
	}
	// Compute `tmb` from `pub`, or from `prv` for a symmetric key, so a
	// hand-built key can't claim another key's `tmb`.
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
	// A `czd` commits to `sig`, so a `czd` without `sig` cannot match.
	if len(cz.Czd) != 0 && len(cz.Sig) == 0 {
		return false, errorf(ErrCzdMismatch, "VerifyCoz: coz czd %q given without sig", cz.Czd)
	}
	// Check `czd` when given.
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
// verifying the resulting signature with the given [Key.Pub], or with [Key.Prv]
// for a symmetric key.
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
	// Check `alg` before sizes, which are 0 for an unknown `alg`.
	if _, ok := lookupSEParams(c.Alg); !ok {
		return errorf(ErrUnknownAlg, "Consistent: unsupported alg %q", c.Alg)
	}
	if isSymmetric(c.Alg) {
		return c.symConsistent()
	}
	if len(c.Tmb) == 0 && len(c.Pub) == 0 && len(c.Prv) == 0 {
		return errorf(ErrKey, "Consistent: at least one of [pub, tmb, prv] must be set")
	}
	// Work on locals, and set [Key.Pub] and [Key.Tmb] on c only once every check
	// passes, so c is unchanged on error.
	pub, tmb := c.Pub, c.Tmb

	// `prv` is set.
	// Calculate `pub` from `prv` and compare with given value.
	if len(c.Prv) != 0 {
		pub = c.calcPub()
		if len(pub) == 0 {
			return errorf(ErrKeyInconsistent, "Consistent: invalid prv")
		}
		if len(c.Pub) != 0 && !bytes.Equal(pub, c.Pub) {
			return errorf(ErrKeyInconsistent, "Consistent: incorrect Pub; expected %q, given %q", pub, c.Pub)
		}
		// Valid needs `pub` set, so check a copy.
		k := *c
		k.Pub = pub
		if !k.Valid() {
			return errorf(ErrKeyInconsistent, "Consistent: key is invalid")
		}
	}

	// `pub` is set.
	// Calculate `tmb` from `pub` and compare with given value.
	if len(pub) != 0 {
		if len(pub) != c.Alg.PubSize() {
			return errorf(ErrKey, "Consistent: incorrect pub length for alg %q; expected %d, given %d", c.Alg, c.Alg.PubSize(), len(pub))
		}
		k := *c // Copy, so a calculated `pub` is checked without setting it on c.
		k.Pub = pub
		if err := k.checkPub(); err != nil {
			return errorf(ErrKey, "Consistent: %w", err)
		}
		tmb, err = thumbprint(&k) // Thumbprint's checks of `pub` were just done.
		if err != nil {
			return err
		}
		if len(c.Tmb) != 0 && !bytes.Equal(tmb, c.Tmb) {
			return errorf(ErrTmbMismatch, "Consistent: incorrect tmb; expected %q, given %q", tmb, c.Tmb)
		}
	}

	// `tmb` only key.  (Coz assumes `pub` is calculable from `prv`, so at this point
	// `tmb` should always be set. See the README section "Does Coz have checksums?" for exposition.
	if len(tmb) != c.Alg.Hash().Size() {
		return errorf(ErrKey, "Consistent: incorrect tmb length for alg %q; expected %d, given %d", c.Alg, c.Alg.Hash().Size(), len(tmb))
	}
	c.Pub, c.Tmb = pub, tmb
	return nil
}

// symConsistent checks a symmetric key: `pub` must be empty, `prv` must have
// the `alg` size, and `tmb`, if set, must be the symmetric thumbprint. If
// `prv` is set, symConsistent sets `tmb`. A key with only `tmb` can only be
// checked for length, since the thumbprint depends on the secret.
func (c *Key) symConsistent() error {
	if len(c.Pub) != 0 {
		return errorf(ErrKey, "Consistent: symmetric key must not have pub")
	}
	if len(c.Tmb) == 0 && len(c.Prv) == 0 {
		return errorf(ErrKey, "Consistent: at least one of [tmb, prv] must be set")
	}
	if len(c.Prv) != 0 {
		given := c.Tmb
		tmb, err := symThumbprint(c, "Consistent")
		if err != nil {
			return err
		}
		if len(given) != 0 && !bytes.Equal(given, tmb) {
			return errorf(ErrTmbMismatch, "Consistent: incorrect tmb; expected %q, given %q", tmb, given)
		}
		c.Tmb = tmb
		return nil
	}
	if len(c.Tmb) != c.Alg.Hash().Size() {
		return errorf(ErrKey, "Consistent: incorrect tmb length for alg %q; expected %d, given %d", c.Alg, c.Alg.Hash().Size(), len(c.Tmb))
	}
	return nil
}

// revokePubMax is the largest `pub` that Revoke puts in `pay`: ES512's 132 bytes,
// the largest classical `pub`.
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
	// If needing `typ` populated, use Sign.
	// Classical keys carry `pub` in `pay` so the revoke is self-contained; larger
	// post-quantum keys go in the coz's `key` instead (see RevokeWithKey).
	// A symmetric key has no `pub`, so its revoke `pay` carries none.
	if !isSymmetric(c.Alg) && len(c.Pub) <= revokePubMax {
		r.Struct = struct {
			Pub B64 `json:"pub"`
		}{c.Pub}
	}

	// SignPayRaw, since SignCoz would set `now` again and `now` could differ from `rvk`.
	// Signing refuses a revoked key, so sign with a copy whose `rvk` is cleared,
	// as CozJS does, without changing c while signing.
	k := *c
	k.Rvk = 0
	coz, err = k.SignPayRaw(r)
	if err != nil {
		return nil, err
	}
	c.Rvk = r.Now // Sets `rvk` to the same value as the self-revoke coz.
	return coz, nil
}

// RevokeWithKey returns a signed revoke coz with the public key in [Coz.Key], for
// keys whose [Key.Pub] is too large for a revoke [Coz.Pay].
func (c *Key) RevokeWithKey() (*Coz, error) {
	cz, err := c.Revoke()
	if err != nil {
		return nil, err
	}
	cz.Key = &Key{Alg: c.Alg, Pub: c.Pub, Tmb: c.Tmb} // Never `prv`.
	if isSymmetric(c.Alg) {
		cz.Key.Pub = nil
	}
	return cz, nil
}

// IsRevoked returns true if the given Key is marked as revoked.
func (c Key) IsRevoked() bool {
	return isRevoke(c.Rvk)
}

// checkPub runs the [PubChecker] of `alg`, if it implements one.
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

// calcPub recalculates `pub` from `prv` and returns `pub`. `pub` will not be set on the
// key from here. Algorithms are constant-time, except ES256k: dcrd secp256k1
// uses variable-time base point multiplication and inversion.
// https://cs.opensource.google/go/go/+/refs/tags/go1.18.3:src/crypto/elliptic/elliptic.go;l=455;drc=7f9494c277a471f6f47f4af3036285c0b1419816
func (c *Key) calcPub() B64 {
	e, ok := lookupAlgEntry(SigAlg(c.Alg))
	if !ok || len(c.Prv) != e.params.PrvSize {
		return nil
	}
	return e.impl.Pub(c.Prv)
}
