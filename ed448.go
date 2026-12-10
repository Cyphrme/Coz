package coz

import (
	"github.com/cloudflare/circl/ecc/goldilocks"
)

// ed448Ctx is the RFC 8032 context for Ed448. Coz uses pure Ed448 (not
// Ed448ph) with an empty context, and signs `cad` as the message,
// like Ed25519.
const ed448Ctx = ""

// checkPubEd448 errors if alg is Ed448 and `pub` does not decode to a point on
// the curve.
func (c *Key) checkPubEd448() error {
	if c.Alg.SigAlg() != Ed448 {
		return nil
	}
	_, err := goldilocks.FromBytes(c.Pub)
	return err
}
