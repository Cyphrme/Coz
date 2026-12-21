# Streaming Hashes

`HshAlg.NewStreamHash` returns a streaming `hash.Hash` for a hash `alg`. It
produces the same digest as `Hash`, but reads its input in pieces, so a large
file or stream can be hashed without holding all of it in memory. This suits
signing `dig`, the digest of external content that is sent separately from
the Coz message.

NewStreamHash works for the built-in hashes, such as SHA-256, SHA-384,
SHA-512, SHA3-256, and BLAKE3, and for any hash registered with
`RegisterHshAlg` whose `HshAlgImpl` implements `StreamHasher`, such as BLAKE2b
or Keccak from [CozGoX](https://github.com/Cyphrme/CozGoX). It returns nil if
the `alg` is unknown or does not support streaming.

## Sign a streamed digest

Stream the content through the hasher with `io.Copy`, put the digest in
`pay.dig`, and sign. In a real program, replace the `strings.NewReader` with
an `os.File` opened by `os.Open`.

```go
// Stream the content to compute `dig` without buffering it all.
h := SHA256.NewStreamHash()
r := strings.NewReader(content)
if _, err := io.Copy(h, r); err != nil {
	panic(err)
}

// `dig` is not a field of `Pay`, so carry it in `Pay.Struct`.
type payDig struct {
	Dig B64 `json:"dig,omitempty"`
}
pay := Pay{
	Alg:    key.Alg,
	Tmb:    key.Tmb,
	Typ:    "cyphr.me/file/create",
	Struct: &payDig{Dig: h.Sum(nil)},
}
cz, err := key.SignPay(&pay)
```

The digest algorithm must be the hash of `pay.alg`. For example, ES256 uses
SHA-256, so use `SHA256.NewStreamHash()`.

## Verify a streamed digest

Verify the Coz signature with `Key.VerifyCoz`, read `pay.dig`, then stream
the received content through a new hasher and compare the digests.

```go
ok, err := key.VerifyCoz(cz)

var p payDig
if err := json.Unmarshal(cz.Pay, &p); err != nil {
	panic(err)
}
h := SHA256.NewStreamHash()
if _, err := io.Copy(h, received); err != nil {
	panic(err)
}
match := bytes.Equal(h.Sum(nil), p.Dig)
```

The content is authentic only if both the signature is valid and the digests
match.

See `ExampleHshAlg_NewStreamHash` for a complete, runnable version.

## Streaming with Boz

[Boz](https://github.com/Cyphrme/Boz), the binary form of Coz, can frame a
signed Coz together with streamed binary bytes on one wire with
`KindStream`. The Coz can carry `dig` of those bytes, computed as above.
