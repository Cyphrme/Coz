# Coz Algorithm Registry

This registry defines the normative parameters for each `alg` in Coz.

## Signing

| Name            | Genus          | Family    | Use | Curve      | Hash     | HashSize | HashSizeB64 | PubSize | PubSizeB64 | PrvSize | PrvSizeB64 | SigSize | SigSizeB64 | Deterministic |
| --------------- | -------------- | --------- | --- | ---------- | -------- | -------- | ----------- | ------- | ---------- | ------- | ---------- | ------- | ---------- | ------------- |
| ES224           | ECDSA          | EC        | sig | P-224      | SHA-224  | 28       | 38          | 56      | 75         | 28      | 38         | 56      | 75         | false         |
| ES256           | ECDSA          | EC        | sig | P-256      | SHA-256  | 32       | 43          | 64      | 86         | 32      | 43         | 64      | 86         | false         |
| ES384           | ECDSA          | EC        | sig | P-384      | SHA-384  | 48       | 64          | 96      | 128        | 48      | 64         | 96      | 128        | false         |
| ES512           | ECDSA          | EC        | sig | P-521      | SHA-512  | 64       | 86          | 132     | 176        | 66      | 88         | 132     | 176        | false         |
| ES256k          | ECDSA          | EC        | sig | secp256k1  | SHA-256  | 32       | 43          | 64      | 86         | 32      | 43         | 64      | 86         | false         |
| Ed25519         | EdDSA          | EC        | sig | Curve25519 | SHA-512  | 64       | 86          | 32      | 43         | 32      | 43         | 64      | 86         | true          |
| Ed25519ph       | EdDSA          | EC        | sig | Curve25519 | SHA-512  | 64       | 86          | 32      | 43         | 32      | 43         | 64      | 86         | true          |
| Ed448           | EdDSA          | EC        | sig | Curve448   | SHAKE256 | 64       | 86          | 57      | 76         | 57      | 76         | 114     | 152        | true          |
| Ed448ph         | EdDSA          | EC        | sig | Curve448   | SHAKE256 | 64       | 86          | 57      | 76         | 57      | 76         | 114     | 152        | true          |
| BLS12-381       | BLS            | EC        | sig | BLS12-381  | SHA-256  | 32       | 43          | 96      | 128        | 32      | 43         | 48      | 64         | true          |
| MLDSA65-Ed25519 | CompositeMLDSA | Composite | sig |            | SHA-512  | 64       | 86          | 1984    | 2646       | 64      | 86         | 3373    | 4498       | false         |

No symmetric signing algs are built in. Symmetric signing is supported by
the core interface, and symmetric signing algs, such as HS256 and HS512 in
[CozGoX](https://github.com/Cyphrme/CozGoX), are registered externally
with `RegisterSymSigAlg`.

## Hashing

| Name     | Genus | Family | Use | HashSize | HashSizeB64 |
| -------- | ----- | ------ | --- | -------- | ----------- |
| SHA-224  | SHA2  | SHA    | hsh | 28       | 38          |
| SHA-256  | SHA2  | SHA    | hsh | 32       | 43          |
| SHA-384  | SHA2  | SHA    | hsh | 48       | 64          |
| SHA-512  | SHA2  | SHA    | hsh | 64       | 86          |
| SHA3-224 | SHA3  | SHA    | hsh | 28       | 38          |
| SHA3-256 | SHA3  | SHA    | hsh | 32       | 43          |
| SHA3-384 | SHA3  | SHA    | hsh | 48       | 64          |
| SHA3-512 | SHA3  | SHA    | hsh | 64       | 86          |
| SHAKE128 | SHA3  | SHA    | hsh | 32       | 43          |
| SHAKE256 | SHA3  | SHA    | hsh | 64       | 86          |
| BLAKE3   | BLAKE3 | BLAKE  | hsh | 32       | 43          |

### Notes

- Sizes are in bytes. B64 columns are b64ut and sizes are `ceil(4*n/3)`.
- Hex size is simply double of the byte size.  Omitted from the tables for
  brevity.
- Variable length hashes, like SHAKE128/SHAKE256, have defined fixed defaults;
  both permit arbitrary output length.
- BLAKE3 is an extendable-output function with a default output of 32 bytes.
  Coz uses that default.
- `BLS12-381` is BLS over the BLS12-381 pairing curve, with small signatures.
  `pub` is a compressed G2 point (96 bytes) and `sig` is a compressed G1 point
  (48 bytes), in the ZCash serialization. `prv` is the scalar d, 32 bytes
  big-endian.
- `MLDSA65-Ed25519` is a post-quantum and classical hybrid: ML-DSA-65 and
  Ed25519 together. `pub` is the ML-DSA-65 pub (1952 bytes) followed by the
  Ed25519 pub (32), `prv` is the ML-DSA-65 seed (32) followed by the Ed25519
  seed (32), and `sig` is the ML-DSA-65 sig (3309) followed by the Ed25519 sig
  (64). It has no curve.
- `SigSize` is exact for canonicalization. ECDSA `sig` is `r || s`, with each
  integer left-padded to the curve's byte size. Other lengths are invalid.
- ECDSA `pub` is `X || Y` (uncompressed, without the 0x04 prefix) and `prv` is
  the scalar d, each left-padded to the curve's byte size.
- `Deterministic` is true if the alg is designed to never need new entropy when
  signing or hashing, as every hash is. It is false if determinism is optional
  or only preferred, as for ECDSA (RFC 6979 is optional) and `MLDSA65-Ed25519`.
- ES512's curve size rounds P-521's 521 bits up to 66 bytes, so `sig` is 132
  bytes. See [RFC 4754](https://datatracker.ietf.org/doc/html/rfc4754#section-7).

## Verification Requirements
External algorithm specifications sometimes leave verification criteria
underspecified or optional. This section defines the tighter rules required for
Coz.

### ECDSA
- `cad` is the message, so `sig` is over H(`cad`), where H is the alg's hash.
  Standard ECDSA APIs, such as WebCrypto, verify with `cad` as the message.
- Reject signatures where $S > n/2$ (low-S required).
- Reject $R = 0$, $S = 0$, or values $\ge n$.
- Reject public keys that are not on the curve (this includes (0, 0)).

### BLS
- `BLS12-381` is BLS with public keys in G2 and signatures in G1
  (minimal-signature-size), using the basic ciphersuite
  `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_` from
  [draft-irtf-cfrg-bls-signature][bls]. The draft is not yet an RFC.
- `cad` is the message. BLS hashes the message to the curve itself, so Coz does
  not pre-hash it.
- Ethereum uses the proof of possession ciphersuite, so `BLS12-381` signatures
  are not compatible with Ethereum's.
- Signing is deterministic and a valid `sig` is unique, so there is no
  malleability rule like ECDSA's low-S.
- Reject `prv` that is 0 or $\ge r$, where $r$ is the group order.
- Reject `pub` or `sig` that is the point at infinity, is uncompressed, has a
  coordinate $\ge p$, is not on the curve, or is not in the order $r$
  subgroup. The subgroup check on `sig` is required, since skipping it makes
  signatures malleable.
- Aggregate signatures are not defined by Coz.

### EdDSA
- For `Ed25519` and `Ed25519ph`, verify per
  [ZIP-215](https://zips.z.cash/zip-0215): use
  $[8]R = [8]([s]B - [k]A)$. For `Ed448` and `Ed448ph`, use
  $[4]R = [4]([s]B - [k]A)$.
- Coz deliberately verifies `Ed25519` and `Ed25519ph` per ZIP-215, not RFC 8032,
  which rejects non-canonical encodings and leaves the equation open. So
  conforming verifiers, or single versus batch verification, can disagree.
  ZIP-215 makes every verifier agree, as in Zebra, Monocypher, and noble;
  signing is unchanged.
- `Ed25519ph` is RFC 8032 Ed25519ph with an empty context; `cad` is the
  message. It is verified like `Ed25519`.
- `Ed448` is pure RFC 8032 Ed448 with an empty context; `cad` is the message.
- `Ed448ph` is RFC 8032 Ed448ph with an empty context; `cad` is the message.
  It is verified like `Ed448`.
- `Ed25519`, `Ed25519ph`, `Ed448`, and `Ed448ph` reject $S \ge L$ and accept
  $S = 0$.
- For all four: accept low-order points for both $A$ and $R$.
- For `Ed25519` and `Ed25519ph`: accept non-canonical point encodings.
  `Ed448` and `Ed448ph` reject them.

### Composite
- `MLDSA65-Ed25519` is `id-MLDSA65-Ed25519-SHA512` from [RFC 10073][composite]
  with `cad` as the message and an empty context.
- Both halves sign the message representative
  M' = Prefix || Label || 0x00 || SHA-512(`cad`), where Prefix is
  `CompositeAlgorithmSignatures2025` and Label is
  `COMPSIG-MLDSA65-Ed25519-SHA512`. The label binds each half to this alg, so
  neither half verifies as a plain signature of `cad`.
- The ML-DSA-65 half is pure FIPS 204 ML-DSA with Label as its context. Signing
  is hedged, FIPS 204's default, which mixes in randomness for side-channel
  resistance. So a key can give different `sig`s for one `cad`.
- The Ed25519 half is pure Ed25519 over M' and follows the EdDSA rules above.
- Each half verifies on its own, and `sig` is valid only if both do.
- Component keys must be freshly generated and never reused on their own or in
  another composite.
- `pub` is too large to fit in a revoke `pay` of at most 2048 bytes, so a
  revoke refers to the key by `tmb` and carries it in the coz's `key`.

[bls]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/
[composite]: https://www.rfc-editor.org/info/rfc10073
