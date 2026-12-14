package coz

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/hdevalence/ed25519consensus"
)

// KeyCanon is the canonical form of a Coz key.
var KeyCanon = []string{"alg", "pub"}

// Key is a Coz key. See `README.md` for details on Coz key. Fields `alg` and
// `tmb` must be in correct relative order for thumbprint canon because JSON
// marshal uses struct order.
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
	c = new(Key)
	c.Alg = alg

	switch c.Alg.SigAlg() {
	default:
		return nil, errorf(ErrUnknownAlg, "NewKey: unsupported alg %q", alg)
	case ES224, ES256, ES384, ES512:
		eck, err := ecdsa.GenerateKey(c.Alg.Curve().EllipticCurve(), rand.Reader)
		if err != nil {
			return nil, err
		}

		if c.Prv, err = eck.Bytes(); err != nil {
			return nil, err
		}
		pub, err := eck.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			return nil, err
		}
		c.Pub = pub[1:]
	case ES256k:
		c.Prv, c.Pub, err = newKeyES256k()
		if err != nil {
			return nil, err
		}
	case Ed25519, Ed25519ph:
		pub, pri, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		// ed25519.GenerateKey returns "private key" that is the seed || publicKey.
		// Remove public key for 32 byte "seed", which is used as the private key.
		c.Prv = []byte(pri[:32])
		c.Pub = B64(pub)
	case Ed448, Ed448ph:
		// circl's private key is seed || pub. The 57 byte seed is `prv`.
		pub, pri, err := ed448.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		c.Prv = []byte(pri[:ed448.SeedSize])
		c.Pub = B64(pub)
	}

	c.Now = Now()
	return c, c.Thumbprint()
}

// NewSigningKey generates a new signing Coz key.
func NewSigningKey(alg SigAlg) (c *Key, err error) {
	return NewKey(SEAlg(alg))
}

// Thumbprint sets `tmb` on the key with [Thumbprint]. On error, tmb is set to
// nil.
func (c *Key) Thumbprint() (err error) {
	c.Tmb, err = Thumbprint(c)
	return err
}

// Thumbprint returns `tmb`, the digest of canon [alg, pub]. Pub must be set and
// be a valid length. On error, tmb is nil.
func Thumbprint(c *Key) (tmb B64, err error) {
	if len(c.Pub) != c.Alg.PubSize() {
		return nil, errorf(ErrKey, "Thumbprint: incorrect pub length for alg %q; expected %d; given %d", c.Alg, c.Alg.PubSize(), len(c.Pub))
	}
	// ECDSA and Ed448 pub must be a valid point.
	if err := c.checkPubEcdsa(); err != nil {
		return nil, errorf(ErrKey, "Thumbprint: %w", err)
	}
	if err := c.checkPubEd448(); err != nil {
		return nil, errorf(ErrKey, "Thumbprint: %w", err)
	}
	return thumbprint(c)
}

// thumbprint hashes canon [alg, pub], built directly instead of marshaling the
// whole key and reordering it. The caller must have checked pub.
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

// UnmarshalJSON unmarshals `key`, replacing any previously set fields. Errors
// on duplicates, invalid UTF-8, and standard fields that are incorrectly typed.
// If `alg` is present, it then runs [Key.Consistent], which checks that the
// fields agree and sets `tmb`. A key without `alg` is only type checked.
func (c *Key) UnmarshalJSON(b []byte) error {
	czk2 := new(key2) // Break infinite unmarshal loop
	err := json.Unmarshal(b, czk2, keyOptions)
	if err != nil {
		return jsonErr(err)
	}
	if i := emptyB64(czk2.Pub, czk2.Prv, czk2.Tmb); i >= 0 {
		return errorf(ErrEmpty, "Key.UnmarshalJSON: key.%s must not be empty", []string{"pub", "prv", "tmb"}[i])
	}

	*c = *(*Key)(czk2)
	if c.Alg == "" {
		return nil
	}
	return c.Consistent() // Consistent sets tmb.
}

// Sign uses a private Coz key to sign digest. Alg takes digest, typically
// `cad`, as the message, not a prehash.
//
// Sign() and Verify() do not check if the Coz is correct, such as checking
// pay.alg and pay.tmb matches with Key.  Use SignPay, SignCoz, SignPayJSON,
// and/or VerifyCoz if needing Coz validation.
func (c *Key) Sign(digest B64) (sig B64, err error) {
	if len(c.Prv) != c.Alg.PrvSize() {
		return nil, errorf(ErrKey, "Sign: incorrect prv length for alg %q; expected %d, given %d", c.Alg, c.Alg.PrvSize(), len(c.Prv))
	}

	switch c.Alg.SigAlg().Genus() {
	default:
		return nil, errorf(ErrUnknownAlg, "Sign: unsupported alg %q", c.Alg)
	case ECDSA:
		// `cad` is the message, so ECDSA signs H(cad), as standard ECDSA APIs do.
		digest, err = Hash(c.Alg.Hash(), digest)
		if err != nil {
			return nil, err
		}
		if c.Alg.SigAlg() == ES256k {
			return c.signES256k(digest)
		}
		// Performance: the hand-built key reuses the stored pub, since
		// ecdsa.ParseRawPrivateKey recomputes it (ES256 Sign about 37%
		// slower). See https://github.com/golang/go/issues/70468 (Go 1.24
		// panics without X and Y) and
		// https://github.com/Cyphrme/Coz/pull/128
		curve := c.Alg.Curve().EllipticCurve()
		var prk *ecdsa.PrivateKey
		if len(c.Pub) == c.Alg.PubSize() {
			// Go 1.24+ requires PublicKey.X and PublicKey.Y to be populated.
			// Extract X and Y from existing c.Pub (stored as X||Y concatenation).
			half := c.Alg.PubSize() / 2
			prk = &ecdsa.PrivateKey{
				PublicKey: ecdsa.PublicKey{
					Curve: curve,
					X:     new(big.Int).SetBytes(c.Pub[:half]),
					Y:     new(big.Int).SetBytes(c.Pub[half:]),
				},
				D: new(big.Int).SetBytes(c.Prv),
			}
		} else {
			// No pub, so ParseRawPrivateKey computes it from prv.
			if prk, err = ecdsa.ParseRawPrivateKey(curve, c.Prv); err != nil {
				return nil, withCode(ErrKey, err)
			}
		}
		r, s, err := ecdsa.Sign(rand.Reader, prk, digest)
		if err != nil {
			return nil, withCode(ErrKey, err) // e.g. a zero or out-of-range prv.
		}

		// S canonicalization generates signature with low-S.
		err = ToLowS(c, s)
		if err != nil {
			return nil, err
		}

		// ECDSA Sig is R || S rounded up to byte left padded.
		return PadInts(r, s, c.Alg.SigAlg().SigSize()), nil
	case EdDSA:
		if c.Alg.SigAlg() == Ed448 {
			return ed448.Sign(ed448.NewKeyFromSeed(c.Prv), digest, ed448Ctx), nil
		}
		if c.Alg.SigAlg() == Ed448ph {
			return ed448.SignPh(ed448.NewKeyFromSeed(c.Prv), digest, ed448Ctx), nil
		}
		pk := ed25519.NewKeyFromSeed(c.Prv)
		if c.Alg.SigAlg() == Ed25519ph {
			sum := sha512.Sum512(digest)
			return pk.Sign(nil, sum[:], ed25519phOpts)
		}
		return ed25519.Sign(pk, digest), nil
	}
}

// ed25519phOpts selects Ed25519ph (RFC 8032). The standard library expects the
// SHA-512 prehash PH(M), so callers pass the SHA-512 of `cad`, the message.
var ed25519phOpts = &ed25519.Options{Hash: crypto.SHA512}

// SignPay signs coz.Pay and returns a new Coz with coz.Sig populated. If set,
// SignPay checks that `pay.alg` and `key.alg` match and that `pay.tmb` is
// correct according to `key`.
//
// If `pay.Now` is non-zero, SignPay updates it to the current Unix timestamp
// before signing. This is the recommended behavior for most use cases. To sign
// without modifying `now`, use SignPayRaw.
//
// SignPay works with contextual cozies that lack pay.alg and/or pay.tmb and
// uses key as a source of truth.
func (c *Key) SignPay(p *Pay) (coz *Coz, err error) {
	if p == nil {
		return nil, errorf(ErrMissingPay, "Coz: missing pay")
	}
	// Auto-update now if present (non-zero).
	if p.Now != 0 {
		p.Now = Now()
	}
	return c.signPayJSON(p, nil)
}

// SignPayRaw signs coz.Pay without modifying any fields. Unlike SignPay,
// it does not update `pay.Now`. Use this when you need exact control over
// the payload being signed.
func (c *Key) SignPayRaw(p *Pay) (coz *Coz, err error) {
	if p == nil {
		return nil, errorf(ErrMissingPay, "Coz: missing pay")
	}
	return c.signPayJSON(p, nil)
}

// SignPayJSON signs a json `coz.pay`. If the JSON contains a non-zero `now`
// field, it is updated to the current Unix timestamp before signing. See
// documentation on SignPay.
func (c *Key) SignPayJSON(pay jsontext.Value) (coz *Coz, err error) {
	p := new(Pay)
	names, err := p.unmarshal(pay, true)
	if err != nil {
		return nil, err
	}
	if names == nil { // A null pay unmarshals without error.
		return nil, errorf(ErrType, "Coz: pay must not be null")
	}
	// Auto-update now if present (non-zero).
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
	// A revoked key must not sign, as in CozJS. Revoke clears key.rvk while it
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

// SignCoz signs `coz.pay` and sets `coz.sig`. Since SignPayJSON may modify
// `pay.now` if present, SignCoz also updates `cz.Pay` to match the signed
// payload. See documentation on SignPay.
func (c *Key) SignCoz(cz *Coz) (err error) {
	coz, err := c.SignPayJSON(cz.Pay)
	if err != nil {
		return err
	}
	cz.Pay = coz.Pay // Pay may have been modified (e.g., now updated).
	cz.Sig = coz.Sig
	return nil
}

// Verify uses a Coz key to verify sig over digest. Alg takes digest,
// typically `cad`, as the message, not a prehash.
//
// The signature must be exactly Alg.SigSize() bytes. For example, ECDSA
// signatures are r || s with each integer left-padded to a fixed width.
// Other lengths are rejected for canonicalization.
//
// Like [Key.Sign], Verify does not check the coz. Use [Key.VerifyCoz] for that.
func (c *Key) Verify(digest, sig B64) (valid bool) {
	if len(c.Pub) != c.Alg.PubSize() {
		return false
	}
	// Exact length for canonical czd. The pub and sig length checks also keep
	// algs of different sizes, such as Ed448 and Ed25519, from verifying each
	// other's signatures.
	if len(sig) != c.Alg.SigAlg().SigSize() {
		return false
	}
	if c.Alg.SigAlg().Genus() == ECDSA {
		// `cad` is the message, so ECDSA verifies over H(cad).
		var err error
		if digest, err = Hash(c.Alg.Hash(), digest); err != nil {
			return false
		}
	}
	switch c.Alg.SigAlg() {
	default:
		return false
	case ES224, ES256, ES384, ES512:
		size := c.Alg.SigAlg().SigSize() / 2
		r := big.NewInt(0).SetBytes(sig[:size])
		s := big.NewInt(0).SetBytes(sig[size:])

		// S canonicalization. Only accept low-S.
		lowS, err := IsLowS(c, s)
		if !lowS || err != nil {
			return false
		}

		pub, err := c.parsePubEcdsa()
		if err != nil {
			return false
		}
		return ecdsa.Verify(pub, digest, r, s)
	case ES256k:
		return c.verifyES256k(digest, sig)
	case Ed25519ph:
		return verifyEd25519ph(c.Pub, digest, sig)
	case Ed25519:
		// ZIP-215, as required by registry.md: [8]R = [8]([S]B - [k]A),
		// reject S >= L, and accept non-canonical and low-order points.
		// crypto/ed25519.Verify checks the cofactorless equation instead.
		return ed25519consensus.Verify(ed25519.PublicKey(c.Pub), digest, sig)
	case Ed448:
		return verifyEd448(c.Pub, digest, sig, false)
	case Ed448ph:
		return verifyEd448(c.Pub, digest, sig, true)
	}
}

// VerifyCoz cryptographically verifies `pay` with given `sig`.
//
// If set, VerifyCoz checks that:
//   - `pay.alg` and `key.alg` match,
//   - `pay.tmb` and `key.tmb` are the thumbprint of `key.pub`,
//   - `cz.Cad` is the digest of `pay`,
//   - `cz.Czd` is the digest of `cad` and `sig`.
//
// VerifyCoz works with contextual cozies that lack pay.alg and/or pay.tmb and
// uses key as a source of truth.  Always returns false on error.
func (c *Key) VerifyCoz(cz *Coz) (bool, error) {
	p := new(Pay)
	if _, err := p.unmarshal(cz.Pay, false); err != nil {
		return false, err
	}
	if p.Alg != "" && c.Alg != p.Alg {
		return false, errorf(ErrAlgMismatch, "VerifyCoz: key.alg %q and pay.alg %q do not match", c.Alg, p.Alg)
	}
	// Compute tmb from pub so a hand-built key can't claim another key's tmb.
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
	// Check czd when given.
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
// verifying the resulting signature with the given "pub".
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
// cryptographically invalid public keys. Consistent requires `alg`, since every
// check depends on it, and at least one of [`tmb`, `pub`, `prv`].
// Consistent is useful for sanity checking public keys without signed messages,
// `tmb` only keys, and private keys. Use [Key.VerifyCoz] to verify a public key
// when a signed message is available. Consistent is an advanced function;
// understand it thoroughly before use.
//
// Consistent:
//
//  1. Checks the length of `pub` and/or `tmb` against `alg`.
//  2. If `pub` and `tmb` are present, verifies `tmb`.
//  3. If `prv` is present, verifies `tmb` and `pub` if present, and verifies
//     the key by verifying a generated signature.
//  4. If possible, sets tmb and/or pub.
func (c *Key) Consistent() (err error) {
	if c.Alg == "" {
		return errorf(ErrKey, "Consistent: alg must be set")
	}
	if len(c.Tmb) == 0 && len(c.Pub) == 0 && len(c.Prv) == 0 {
		return errorf(ErrKey, "Consistent: at least one of [pub, tmb, prv] must be set")
	}

	// prv is set.
	// Calculate pub from prv and compare with given value.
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

	// pub is set.
	// Calculate tmb from pub and compare with given value.
	if len(c.Pub) != 0 {
		if len(c.Pub) != c.Alg.PubSize() {
			return errorf(ErrKey, "Consistent: incorrect pub length for alg %q; expected %d, given %d", c.Alg, c.Alg.PubSize(), len(c.Pub))
		}
		if err := c.checkPubEcdsa(); err != nil {
			return errorf(ErrKey, "Consistent: %w", err)
		}
		if err := c.checkPubEd448(); err != nil {
			return errorf(ErrKey, "Consistent: %w", err)
		}
		givenTmb := c.Tmb
		c.Tmb, err = thumbprint(c) // Thumbprint's checks of pub were just done.
		if err != nil {
			return err
		}
		if len(givenTmb) != 0 && !bytes.Equal(c.Tmb, givenTmb) {
			return errorf(ErrTmbMismatch, "Consistent: incorrect tmb; expected %q, given %q", c.Tmb, givenTmb)
		}
	}

	// tmb only key.  (Coz assumes `pub` is calculable from `prv`, so at this point
	// `tmb` should always be set. See `checksum_and_seed.md` for exposition.
	if len(c.Tmb) != c.Alg.Hash().Size() {
		return errorf(ErrKey, "Consistent: incorrect tmb length for alg %q; expected %d, given %d", c.Alg, c.Alg.Hash().Size(), len(c.Tmb))
	}
	return nil
}

// Revoke returns a signed revoke coz and sets `rvk` on the key itself.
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
	// If needing "typ" populated, use Sign.

	// SignPayRaw, since SignCoz would set now again and now could differ from rvk.
	// Signing refuses a revoked key, so clear `rvk` while signing, as CozJS does.
	rvk := c.Rvk
	c.Rvk = 0
	coz, err = c.SignPayRaw(r)
	c.Rvk = rvk
	if err != nil {
		return nil, err
	}
	c.Rvk = r.Now // Sets `Key.Rvk` to the same value as the self-revoke coz.
	return coz, nil
}

// IsRevoked returns true if the given Key is marked as revoked.
func (c Key) IsRevoked() bool {
	return isRevoke(c.Rvk)
}

// calcPub recalculates 'pub' from 'prv' and returns 'pub'. 'pub' will not be set on the
// key from here. Algorithms are constant-time.
// https://cs.opensource.google/go/go/+/refs/tags/go1.18.3:src/crypto/elliptic/elliptic.go;l=455;drc=7f9494c277a471f6f47f4af3036285c0b1419816
func (c *Key) calcPub() B64 {
	switch c.Alg.SigAlg() {
	default:
		return nil
	case ES224, ES256, ES384, ES512:
		curve := c.Alg.Curve().EllipticCurve()
		prv := c.Prv
		// elliptic.ScalarBaseMult reduces prv to the curve size and modulo N,
		// so keep that for keys that Sign later rejects as invalid.
		if size := c.Alg.PrvSize(); len(prv) != size {
			k := new(big.Int).SetBytes(prv)
			if len(prv) > size {
				k.Mod(k, curve.Params().N)
			}
			prv = k.FillBytes(make([]byte, size))
		}
		if k := new(big.Int).SetBytes(prv); k.Cmp(curve.Params().N) >= 0 {
			prv = k.Mod(k, curve.Params().N).FillBytes(make([]byte, len(prv)))
		}
		if new(big.Int).SetBytes(prv).Sign() == 0 {
			return make(B64, c.Alg.PubSize()) // [0]G is infinity, encoded as 0 || 0.
		}
		prk, err := ecdsa.ParseRawPrivateKey(curve, prv)
		if err != nil {
			return nil
		}
		pub, err := prk.PublicKey.Bytes()
		if err != nil {
			return nil
		}
		return pub[1:]
	case ES256k:
		return calcPubES256k(c.Prv)
	case Ed25519, Ed25519ph:
		return []byte(ed25519.NewKeyFromSeed(c.Prv)[32:])
	case Ed448, Ed448ph:
		if len(c.Prv) != ed448.SeedSize {
			return nil
		}
		return []byte(ed448.NewKeyFromSeed(c.Prv)[ed448.SeedSize:])
	}
}

// parsePubEcdsa parses `pub` (X || Y) with the standard library, which errors
// if the point is not on the curve.
func (c *Key) parsePubEcdsa() (*ecdsa.PublicKey, error) {
	return ecdsa.ParseUncompressedPublicKey(c.Alg.Curve().EllipticCurve(), append([]byte{4}, c.Pub...))
}

// checkPubEcdsa errors if alg is ECDSA and `pub` is not on the curve.
func (c *Key) checkPubEcdsa() error {
	if c.Alg.SigAlg().Genus() != ECDSA {
		return nil
	}
	if c.Alg.SigAlg() == ES256k {
		_, err := parsePubES256k(c.Pub)
		return err
	}
	_, err := c.parsePubEcdsa()
	return err
}

// ToPubEcdsa converts a Coz Key to [ecdsa.PublicKey]. Returns nil for ES256k,
// which has no standard library curve.
func (c *Key) ToPubEcdsa() (key *ecdsa.PublicKey) {
	if c.Alg.SigAlg() == ES256k {
		return nil
	}
	if pub, err := c.parsePubEcdsa(); err == nil {
		return pub
	}
	// Not a valid point, so build the key as before, which panics on a short pub.
	size := c.Alg.PubSize() / 2
	return &ecdsa.PublicKey{
		Curve: c.Alg.Curve().EllipticCurve(),
		X:     new(big.Int).SetBytes(c.Pub[:size]),
		Y:     new(big.Int).SetBytes(c.Pub[size:]),
	}
}

// curveOrders contains curve group orders.
var curveOrders = map[SigAlg]*big.Int{
	ES224:  elliptic.P224().Params().N,
	ES256:  elliptic.P256().Params().N,
	ES384:  elliptic.P384().Params().N,
	ES512:  elliptic.P521().Params().N,
	ES256k: secp256k1Order,
}

// curveHalfOrders contains curve group orders halved for ToLowS.  From
// https://github.com/golang/go/issues/54549
var curveHalfOrders = map[SigAlg]*big.Int{
	// Logical right shift divides a number by 2 discreetly.
	ES224:  new(big.Int).Rsh(elliptic.P224().Params().N, 1),
	ES256:  new(big.Int).Rsh(elliptic.P256().Params().N, 1),
	ES384:  new(big.Int).Rsh(elliptic.P384().Params().N, 1),
	ES512:  new(big.Int).Rsh(elliptic.P521().Params().N, 1),
	ES256k: new(big.Int).Rsh(secp256k1Order, 1),
}

// IsLowS checks if S is a low-S for ECDSA.  See Coz docs on low-S.
func IsLowS(c *Key, s *big.Int) (bool, error) {
	if c.Alg.Genus() != ECDSA {
		return false, fmt.Errorf("IsLowS: alg %q is not ECDSA", c.Alg)
	}
	return s.Cmp(curveHalfOrders[c.Alg.SigAlg()]) != 1, nil
}

// ToLowS converts high-S to low-S or if already low-S returns itself.
// It does this by (N - S) where N is the order.  See Coz docs on low-S.
func ToLowS(c *Key, s *big.Int) error {
	lowS, err := IsLowS(c, s)
	if err != nil {
		return err
	}
	if !lowS {
		s.Sub(curveOrders[c.Alg.SigAlg()], s)
		return nil
	}
	return nil
}

// ECDSAToLowSSig generates low-S signature from existing ecdsa signatures (high
// or low-S).  This is useful for migrating signatures from non-Coz systems
// that may have high S signatures. It errors if the signature has the wrong
// length or does not verify. See Coz docs on low-S.
func ECDSAToLowSSig(c *Key, coz *Coz) (err error) {
	if c.Alg.Genus() != ECDSA {
		return nil
	}
	size := c.Alg.SigAlg().SigSize() / 2
	if len(coz.Sig) != 2*size {
		return fmt.Errorf("ECDSAToLowSSig: incorrect sig length for alg %q; expected %d, given %d", c.Alg, 2*size, len(coz.Sig))
	}
	r := big.NewInt(0).SetBytes(coz.Sig[:size])
	s := big.NewInt(0).SetBytes(coz.Sig[size:])

	// low-S
	err = ToLowS(c, s)
	if err != nil {
		return err
	}
	coz.Sig = PadInts(r, s, c.Alg.SigSize())

	// Make sure the possible mutation of the signature is valid.
	valid, err := c.VerifyCoz(coz)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("ECDSAToLowSSig: signature does not verify")
	}
	return nil
}
