# Coz Use Cases

This guide shows common ways to use Coz, with complete signed examples. Every
example is signed with a real key, so you can verify each one as shown.

## Keys

Most examples use the example key from the [README](../README.md), called the
"golden" key in the Go tests:

```json
{
  "alg": "ES256",
  "now": 1623132000,
  "pub": "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g",
  "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"
}
```

Two more example keys are used where a second party is needed. Their public
keys are shown in the sections that use them:

- The **example user key**, `tmb` `otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0`,
  stands for an end user who holds their own key.
- The **example archive key**,
  `tmb` `wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk`, stands for an
  organization that publishes a key for its announcements.

The `typ` values, such as `cyphr.me/session`, are examples. Applications choose
their own `typ` values and the custom fields that go with them.

## Verifying examples

With Go, unmarshal the key and the coz, then call `VerifyCoz`:

```go
key := new(coz.Key)
json.Unmarshal(keyJSON, key)
cz := new(coz.Coz)
json.Unmarshal(cozJSON, cz)
ok, err := key.VerifyCoz(cz) // true if the signature is valid
```

With the [Coz CLI](https://github.com/Cyphrme/CozCLI), pass the coz and the
public key. It prints `true` or `false`:

```sh
coz verify coz.json key.json
```

`coz tmb key.json` prints a key's thumbprint, and `coz meta coz.json` prints a
coz's `cad` and `czd`.

## 1. Bearer tokens and stateless sessions

A server can issue a signed coz as a bearer token. The token carries the
session data, such as the user (`sub`), an expiration time (`exp`), and
permissions (`scope`). Any server that has the issuer's public key can verify
the token without looking up a session, which makes sessions stateless.

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/session",
    "sub": "user-123",
    "exp": 1623135600,
    "scope": "read"
  },
  "sig": "ofrptiP3xn8LOllvwNdxVRmnyuQwne0nKV9iWH-oS0wjAGzJKQSXjEQKC-QMS4yGGx6TxII8FuAz5eyQ83JGZQ"
}
```

For transport, minify the coz to one line. As an HTTP bearer token:

```http
Authorization: Bearer {"pay":{"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/session","sub":"user-123","exp":1623135600,"scope":"read"},"sig":"ofrptiP3xn8LOllvwNdxVRmnyuQwne0nKV9iWH-oS0wjAGzJKQSXjEQKC-QMS4yGGx6TxII8FuAz5eyQ83JGZQ"}
```

Or as a cookie:

```http
Set-Cookie: session={"pay":{"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/session","sub":"user-123","exp":1623135600,"scope":"read"},"sig":"ofrptiP3xn8LOllvwNdxVRmnyuQwne0nKV9iWH-oS0wjAGzJKQSXjEQKC-QMS4yGGx6TxII8FuAz5eyQ83JGZQ"}; Path=/; Secure; HttpOnly; SameSite=Lax
```

The server verifies the signature, then checks `exp` and `scope`. The `tmb`
tells the server which issuer key to use.

## 2. Passwordless login

Instead of a password, the user proves they hold a private key. The server
sends a random challenge (`nonce`). The user signs it with their key, and the
server verifies the signature with the user's registered public key. Because
the nonce is random and used once, a copied response cannot be replayed.

Example user key:

```json
{
  "alg": "ES256",
  "now": 1797467847,
  "tag": "Example user key",
  "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
  "pub": "4bghB7Xo12Akjj4fAHlvFTrvhkY3wiG8srFTlAQYRViAbFOTeGkkmZ0OP9p53a_6xHHV2_pAXLv8wEkIMKxsmw"
}
```

The user's signed response, naming the server it is meant for in `aud`:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
    "typ": "cyphr.me/login",
    "nonce": "Q2hhbGxlbmdlLW5vbmNlLTQy",
    "aud": "https://example.com"
  },
  "sig": "0ZnQR_q_98xTFkVNO938aUsXVBdxgrk9R0Mrs9eeYukweK2QBz58wZGBdQqvyXKXeQzYgcOy1hEHAHyon9dBZg"
}
```

The server checks that the signature verifies, that `nonce` matches the
challenge it sent and has not been used, and that `aud` is itself.

## 3. Signed user comments and votes

If a user signs their comment, anyone can check that the comment is exactly
what the user wrote. A platform or third party cannot quietly edit it, because
any change breaks the signature. The same applies to votes.

A comment signed by the example user key:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
    "typ": "cyphr.me/comment",
    "msg": "Signed comments cannot be edited without breaking the signature.",
    "thread": "t-42"
  },
  "sig": "kbaxLd2Y6o237S1YnkGfiqG39CGCpHpHE-rHooLMf4MDC6pK1Tek47X4GgsWwbAyBXC7GW88bS-FCGzKz-KrnA"
}
```

A vote by the same user:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
    "typ": "cyphr.me/vote",
    "target": "t-42",
    "vote": 1
  },
  "sig": "K8tCIotc_TWE9BXArgL8A3yn8Wyoug2u0W6qLTGilGJ7p_2ZOUxRD7AyCyKUTmna9w0UJ0RnwnZc7fzc_vEiUw"
}
```

Readers verify the coz with the author's public key, which can be looked up by
`tmb`.

## 4. Signed announcements and message verification

An organization publishes its public key and `tmb`. Readers compare the `tmb`
of a received key with the published `tmb`, then verify announcements with that
key.

An announcement signed by the golden key:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/announce",
    "msg": "Scheduled maintenance on 2026-12-20."
  },
  "sig": "P770a3eiQNtjwVQdFSQpNNuhQ7qYggk2pOoDnABIFI1e6-68sE_Ows0utmNBJrysCLH0e6vcqvCgK8gG7Ig2zw"
}
```

If the private key is compromised, the key revokes itself with a coz whose
`rvk` is greater than 0. After seeing a valid revoke, readers stop trusting
messages from that key.

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/key/revoke",
    "rvk": 1623132000,
    "pub": "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"
  },
  "sig": "vbx5k0v_C1KhVmBl2LChiy9yhnzY_rfbem7e1dRsbmlZjlli70y2-5Ch8WKGJEEvFgcaIr_ZTPOh8d8zqDhWlQ"
}
```

## 5. Coz instead of PGP for signed notices

Some sites publish a PGP public key so readers can check that later official
messages are authentic. For example, the farewell page of Anna's Archive ends
by publishing a PGP public key "for future official messages". The same
pattern works with Coz: publish a Coz public key, sign notices as cozies, and
revoke the key with `rvk` if it is compromised.

Compared with a PGP signed message, a coz is JSON, so it can be read and
handled with ordinary JSON tools. The short `tmb` is easy
to compare and publish.

The published public key:

```json
{
  "alg": "ES256",
  "now": 1797467847,
  "tag": "Example Archive key",
  "tmb": "wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk",
  "pub": "H7sywfZegEYEHx7W6Lwr5reJlNFg7p3tZm0hXFjFJ_zfddeD0JwEw0eOJnpxwbxdpbhRDJTl96auODrF3WsJWw"
}
```

A signed notice:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1797467847,
    "tmb": "wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk",
    "typ": "cyphr.me/announce",
    "msg": "This is an official notice from the archive."
  },
  "sig": "X1ehDYjE6aw73jknsH7PriMHmV270xwZPN1_pvQwf5xTeUESPQsAjO8OA2SORegzzdEXFUlPbIStBpEPOsfzgw"
}
```

A reader checks that the key's `tmb` matches the published one, then verifies
the notice. If the key is compromised, a revoke tells readers to stop trusting
it:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1797467900,
    "tmb": "wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk",
    "typ": "cyphr.me/key/revoke",
    "rvk": 1797467900,
    "pub": "H7sywfZegEYEHx7W6Lwr5reJlNFg7p3tZm0hXFjFJ_zfddeD0JwEw0eOJnpxwbxdpbhRDJTl96auODrF3WsJWw"
  },
  "sig": "L1yrKXkbpr_5OQrFu5Qiwp8T_tA0w0g4PuP_leDIs7Nzqvc_eTJgCQ76gMkEPJMihSqCOeoj8seQ2rkQVQS2hQ"
}
```

The keys and notices here are examples made for this guide, not messages from
any real site.

## 6. Release and file signing

To sign a release file, put the file's digest in `dig` and sign the coz. A
downloader hashes the file and compares it with `dig`, then verifies the
signature. This plays the role of a PGP signature on a release.

`dig` below is the SHA-256 digest of `docs/img/coz_logo_icon_256.png` in this
repository, the same digest as in the README's binary example:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/release",
    "file": "coz_logo_icon_256.png",
    "dig": "oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo"
  },
  "sig": "Ex2mHdOy17hS1EmNpFhUPA5P_DszgITq74ZneFM0a1Z5AGce3nYviudnMGbnr4QYjCLunGIS1wkKDqbSMLKb7g"
}
```

## 7. Signed webhooks and API requests

A webhook sender signs the request so the receiver knows it is authentic. The
body itself can be sent as usual; the coz carries the body's digest in `dig`.
`now` lets the receiver reject old requests, which limits replay.

Body:

```json
{"event":"order.paid","order":"A-1001"}
```

Signed webhook, sent for example in a header:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/webhook",
    "dig": "DDXv8iXIuj_3Y9DpGQf-e1Aw4YE39JDMD1uxLAaF1H4"
  },
  "sig": "QGOIsj7M_1FIRy-0t4fvSsc54cRlTU9wKyFrlpkW_0VIBc_A6CRxNkjCkMBAcCfrlZPmJP9MwoObJ79eJ1zOWA"
}
```

The receiver verifies the signature, checks that `dig` matches the body, and
checks that `now` is recent.

## 8. Audit logs and chain of custody

Each log entry can name the previous entry by its `czd`, the digest of the
previous coz's `cad` and `sig`. Changing or removing an earlier entry changes
its `czd`, so the chain no longer matches.

Entry 1:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/audit",
    "event": "received",
    "item": "evidence-7"
  },
  "sig": "eRxxhXSDGtkxTk2Bv8bPD12zUlUGrlQejtcSv4LumlQEU0G0Qg2BgfZ72GsZH2LzWH5UCvdaGx4d9ky4XEd2qA"
}
```

Entry 1 has `czd` `MPDiNxD1faWxq_2C16lT1NVnuHCW-CgOr7ZZk0t-ka8`. Entry 2
records it in `prev`:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132600,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/audit",
    "event": "transferred",
    "item": "evidence-7",
    "prev": "MPDiNxD1faWxq_2C16lT1NVnuHCW-CgOr7ZZk0t-ka8"
  },
  "sig": "fg4ZNe-eE44wc7BgGxeFEHkWkxfWCI2oFZa7-yoizix__ZYoy5H7ltvdWNKjNm8qYE3LpEL0FY2rL30gMXmuuA"
}
```

Entry 2 has `czd` `fFtPvq7pn26jiPo3yIEEIt9SLpa7zoBf_0YDs2vQSC0`. Entry 3
records it:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623133200,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/audit",
    "event": "released",
    "item": "evidence-7",
    "prev": "fFtPvq7pn26jiPo3yIEEIt9SLpa7zoBf_0YDs2vQSC0"
  },
  "sig": "Kw1IreqxvUQkGQaK4laIVDFT1FEavPGb9vqaZQ6W5P4hn6BoqR_G_my6IAyygNP3D3Pu8kgbxNHiwSD-rGjxyw"
}
```

To check the chain, verify each entry's signature and compare each `prev`
with the `czd` of the entry before it. `coz meta` prints a coz's `czd`.

## 9. Delegation and wrapped cozies

An authority can sign a user's key to say that the key belongs to that user or
may act for a time. Here the golden key delegates to the example user key:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/key/delegate",
    "key": {
      "alg": "ES256",
      "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
      "pub": "4bghB7Xo12Akjj4fAHlvFTrvhkY3wiG8srFTlAQYRViAbFOTeGkkmZ0OP9p53a_6xHHV2_pAXLv8wEkIMKxsmw"
    },
    "exp": 1625724000
  },
  "sig": "xs3S1ajoVTOoAoOA_dJjtGGFqj2O_yrSbJtGVO19-hx2n-tQEFKhMMwKzIpKGrmfTqfwuIUwDm2-qbMtZE9i9A"
}
```

A coz can also wrap another coz. Here the golden key signs a coz whose pay
contains the user's signed coz, for example to attest that it received or
forwarded it:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132100,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/coz/wrap",
    "coz": {
      "pay": {
        "alg": "ES256",
        "now": 1623132000,
        "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
        "typ": "cyphr.me/msg",
        "msg": "Hello from the user."
      },
      "sig": "XLQ3fhBhP8zhb4P0fYoBlPUFI_aIKzUUUpCctnGzHCMYsmNZyRvX3wUBboVLY313huHvS-I4Jwi1Oa7qViScOg"
    }
  },
  "sig": "rvXoeoAEb-48l0QZ3J4tVZTVH0fFFcgQWUPNDN-WpKlIcgViKlq8CjD4txGHahQMcfFfwvMT7qNFqvwMM9RLkA"
}
```

Verify the outer coz with the golden key, and the inner coz with the example
user key.
