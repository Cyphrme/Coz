# Coz Use Cases

This guide shows common ways to use Coz, with complete signed examples. Every
example is signed with a real key, and may be verified as shown in
[Verifying examples](#verifying-examples). The keys used are listed in
[Keys](#keys).

- [1. Passwordless login](#1-passwordless-login)
- [2. Stateless session bearer token](#2-stateless-session-bearer-token)
- [3. HTTP sessions and cookies](#3-http-sessions-and-cookies)
- [4. User comments](#4-user-comments)
- [5. User votes](#5-user-votes)
- [6. Release and file signing](#6-release-and-file-signing)
- [7. Signed webhooks and API requests](#7-signed-webhooks-and-api-requests)
- [8. IoT and signed device readings](#8-iot-and-signed-device-readings)
- [9. Coz instead of PGP](#9-coz-instead-of-pgp)
- [10. Audit logs and chain of custody](#10-audit-logs-and-chain-of-custody)
- [11. Delegation](#11-delegation)
- [12. Key rotation](#12-key-rotation)
- [13. Wrapped cozies](#13-wrapped-cozies)
- [Keys](#keys)
- [Verifying examples](#verifying-examples)

## 1. Passwordless login

Instead of a password, the user proves they hold a private key. The client
signs a coz with only `alg`, `now`, `tmb`, and `typ` and sends it in one
request, so logging in needs no extra round trip. The server verifies the
signature with the user's registered public key.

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

The user's signed login:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
    "typ": "cyphr.me/user/login/create"
  },
  "sig": "mm_QpAWYvAEf24gJ-snkhZBspzJTcp7k96wvoNNe0G1Faesawcn9o8TXeU5m3byVxDrvzMhapcOrNBPRClZMeQ"
}
```

The authority in `typ`, `cyphr.me`, already binds the coz to the server, so no
separate `aud` field is needed. `now` bounds how fresh the login must be, and
within that window the server can reject a `czd` it has already seen, which
prevents replay. A server-issued nonce can be added when strict
challenge-response is needed.

## 2. Stateless session bearer token

After login, the server issues a bearer token. Using Coz, the server verifies
the login's `sig`, `tmb`, and `now`, then responds with a signed Coz bearer
token, which the client sends with later requests. See [HTTP sessions and
cookies](#3-http-sessions-and-cookies) below.

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/session/create",
    "sub": "user-123",
    "exp": 1623135600,
    "scope": "read"
  },
  "sig": "99cQyDvvGwoUPwnWJZ1dSCS_CR-oqqQnoRghTsy9MMsoW1PyosrSZ4sfZ3My8jRn6b0XxIZoz1E7QgSIgnr1hQ"
}
```

## 3. HTTP sessions and cookies

For transport, minify the coz to one line. As an HTTP bearer token:

```http
Authorization: Bearer {"pay":{"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/session/create","sub":"user-123","exp":1623135600,"scope":"read"},"sig":"99cQyDvvGwoUPwnWJZ1dSCS_CR-oqqQnoRghTsy9MMsoW1PyosrSZ4sfZ3My8jRn6b0XxIZoz1E7QgSIgnr1hQ"}
```

Or as a cookie:

```http
Set-Cookie: session={"pay":{"alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/session/create","sub":"user-123","exp":1623135600,"scope":"read"},"sig":"99cQyDvvGwoUPwnWJZ1dSCS_CR-oqqQnoRghTsy9MMsoW1PyosrSZ4sfZ3My8jRn6b0XxIZoz1E7QgSIgnr1hQ"}; Path=/; Secure; HttpOnly; SameSite=Lax
```

The server verifies the signature, then checks `exp` and `scope`. The `tmb`
tells the server which issuer key to use.

Minified, well-formed ASCII JSON (no newlines or control characters) is valid in
HTTP headers. Browsers also accept it in cookies when no value contains `;`,
though strict RFC 6265 parsers may require percent-encoding.

## 4. User comments

If a user signs their comment, anyone can check that the comment is exactly what
the user wrote. A platform or third party cannot quietly edit it, because any
change breaks the signature. Readers verify the coz
with the author's public key, which can be looked up by `tmb`, which also
identifies the user.

A comment signed by the example user key:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
    "typ": "cyphr.me/comment/create",
    "sub": "pubh2CMNOY55R9GNWrbLR2SU7IpMAp47Sxk6D0TYt3k",
    "msg": "Signed comments cannot be edited without breaking the signature."
  },
  "sig": "wBFYD1Zo9ipQhxi-EMITxBc9aub83pVmHvZmWVhhVLdD-SpoyGJjX1ToHOec553x9p7bRpTrUxtAjUBP-Lft7Q"
}
```

## 5. User votes

Unlike existing websites where voting has to be trusted by third parties, Coz
enables publicly auditable user voting.

A vote by the same user:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
    "typ": "cyphr.me/vote/upsert",
    "sub": "URjY-kRSZ_65I2Nlv1RUNJy3cB8oNv8kZCArGvSMsmI",
    "vote": 1
  },
  "sig": "5n9k4aDU56qPzHIA2qluxG3AWT1rtPE5W-k3ws0YYoFa26icX7T0E8_s0HLfrT4KKJs_W6eVsz7FswYi4eib-Q"
}
```

`sub` is the content-addressed subject: the topic for a comment, and the
comment's `czd` for a vote on that comment.

## 6. Release and file signing

To sign a release file, put the file's digest in `dig` and sign the coz. A
downloader hashes the file and compares it with `dig`, then verifies the
signature. This plays the role of a PGP signature on a release.

`dig` below is the SHA-256 digest of `/docs/img/coz_logo_icon_256.png` in this
repository, the same digest as in the README's binary example:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/release/create",
    "file": "coz_logo_icon_256.png",
    "dig": "oDBDAg4xplHQby6iQ2lZMS1Jz4Op0bNoD5LK3KxEUZo"
  },
  "sig": "FBUqHFAIKPMcTmebxYeJEgCuCjHIehJTQWverSonXpAOd8HzJVC5N_Y8KK_lDJS__pQ4Hku1Eq36vkaCFEFzYQ"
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
    "typ": "cyphr.me/webhook/create",
    "dig": "DDXv8iXIuj_3Y9DpGQf-e1Aw4YE39JDMD1uxLAaF1H4"
  },
  "sig": "jNZMkijhbI7cJBBFNAsIkUaUZ4EHcv5ndNTONyjMFxMu7WgSWwvsOkZrakryO0hQo3gV8ry736BGIOorAgH_Ow"
}
```

The receiver verifies the signature, checks that `dig` matches the body, and
checks that `now` is recent.

## 8. IoT and signed device readings

A small device can sign each reading it reports, so a server or another device
can check where the reading came from and that it was not changed. A coz is
small, readable JSON, and needs no X.509 certificates or ASN.1 encoding, which
suits constrained devices.

Example device key:

```json
{
  "alg": "ES256",
  "now": 1797551679,
  "tag": "Example device key",
  "tmb": "6tl4FiNBwdDxKXMhnIgumvr9_J8t5eVrbhlPaHUzP2k",
  "pub": "hGc9vSP1ERPu--q3KVgwVRsLOzYLqzFHQGxpK774G2fi68gD_dBpFoEq6d-4CXISHGMBX1T3LTzpcaSi9D0T4Q"
}
```

A reading signed by the device:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "6tl4FiNBwdDxKXMhnIgumvr9_J8t5eVrbhlPaHUzP2k",
    "typ": "cyphr.me/sensor/reading/create",
    "device": "sensor-12",
    "temp_c": 21.5
  },
  "sig": "hzmIk_QpcXiioRG-rD1KAyGMfW0DCO6dqUUk7SaeYftbO7u-l3PvwhWSYgxrzV1reXqMXPkdX6gLuKkijIk-Mw"
}
```

The receiver verifies the signature with the device's registered public key and
checks `device` and `now`.

## 9. Coz instead of PGP

Some sites publish a PGP public key so readers can check that later official
messages are authentic. For example, the farewell page of Anna's Archive ends by
publishing a PGP public key "for future official messages". The same pattern
works with Coz: publish a Coz public key, sign notices as cozies, and revoke the
key with `rvk` if it is compromised or no longer used.

Compared with a PGP signed message, a coz is JSON, so it can be read and handled
with ordinary JSON tools. The short `tmb` is easy to compare and publish. The
published public key:

```json
{
  "alg": "ES256",
  "now": 1797467847,
  "tag": "Example Archive key",
  "tmb": "wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk",
  "pub": "H7sywfZegEYEHx7W6Lwr5reJlNFg7p3tZm0hXFjFJ_zfddeD0JwEw0eOJnpxwbxdpbhRDJTl96auODrF3WsJWw"
}
```

A reader checks that the key's `tmb` matches the published one, then verifies
the notice. A signed notice:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1797467847,
    "tmb": "wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk",
    "typ": "archive.example/notice/create",
    "msg": "This is an official notice from the archive."
  },
  "sig": "gW7_xNgxifhrU8YowwbfgdlOzJ3n9XnnJ6LRQ4t9Fo1VYjjbFHZE3QZssSuUpfS-HfK_6iaAvwV7ZSsZL8VfKg"
}
```

If the key is compromised or otherwise discarded, a revoke tells readers to stop
trusting it:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1797467900,
    "tmb": "wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk",
    "typ": "archive.example/key/revoke",
    "rvk": 1797467900,
    "pub": "H7sywfZegEYEHx7W6Lwr5reJlNFg7p3tZm0hXFjFJ_zfddeD0JwEw0eOJnpxwbxdpbhRDJTl96auODrF3WsJWw"
  },
  "sig": "-kvPnnZEHQElQkSvBH4aRvFhL8vT9lMMKXfsuMQi1w5zJ3kqM3so0trKaXFs_ltpmQrxfGVNlA0dj7s3ytxvNg"
}
```

## 10. Audit logs and chain of custody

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
    "typ": "cyphr.me/audit/create",
    "event": "received",
    "item": "evidence-7"
  },
  "sig": "W0G2vuw0aXui2A4AurDVe6oFCluXSIL2_BL2PDXSPYYi_1RaREqG3MKlqxpaYBUK4CjL6yqnm4yW_asyShFBtw"
}
```

Entry 1 has `czd` `bNIB7zBpcNskMswnn4Z2-wMG083ZjLW6e4b4nkCNiyw`. Entry 2
records it in `prev`:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132600,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/audit/create",
    "event": "transferred",
    "item": "evidence-7",
    "prev": "bNIB7zBpcNskMswnn4Z2-wMG083ZjLW6e4b4nkCNiyw"
  },
  "sig": "bhXYv5pVK8knHwGCwuJcrmo4J3CnnF7xacsCjudVgEgpHJy00l_oRVEQ80kaP0wiPL3hHwDPh8prvNWoFf5vtA"
}
```

Entry 2 has `czd` `-7Zc25Uwq-yAvENGyy7KJvwrPnK6qVjIrt52W46_hgE`. Entry 3
records it:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623133200,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/audit/create",
    "event": "released",
    "item": "evidence-7",
    "prev": "-7Zc25Uwq-yAvENGyy7KJvwrPnK6qVjIrt52W46_hgE"
  },
  "sig": "8iZia1c7BY4G3nAayaslA3xNQDg-lvZGMNrGSyV12ocaCue5_x51lsJI_-P7YTA2wXOEwsvDeue13wpOpfVwAQ"
}
```

To check the chain, verify each entry's signature and compare each `prev`
with the `czd` of the entry before it. `coz meta` prints a coz's `czd`.

## 11. Delegation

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
  "sig": "J5P9sqoZiqIz9qfcqbAhBjd2w1xwpvytZ4oE5aKHvDAOQC7Eq_SscG4S-9xxJfQQuKlW3W4aUpq9I2E-HnuKSg"
}
```

## 12. Key rotation

To replace a key, the current key signs a coz that introduces its successor.
Verifiers that trust the current key can then accept the successor. Here the
golden key rotates to the example successor key:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132000,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/key/rotate",
    "key": {
      "alg": "ES256",
      "tmb": "CQcXlt7e7Mx3iQ0EOBiypwN2uZrpQREcbW0HwoDgvMg",
      "pub": "PAuzmP_8U-Bcmjl3Htjb8v0B4wLac_cbACmMm5Vgxw1uPMpuc57AgDo2IN0H9-uUorTZNzyOnM8QOrNGWpaJ3Q"
    }
  },
  "sig": "ON-SgIN6QopRZ8pLhbywGtOvqo_fsM6Mf_mXvxbZgPQ0hDc6csiYKocL19_c0bBE_agwhdfl3NcPCHRj59ptEw"
}
```

Once verifiers accept the new key, the old key can be revoked with `rvk`.

## 13. Wrapped cozies

A coz can wrap another coz. For example, a user signs an agreement, and the
other party countersigns it by wrapping the user's coz in a coz of its own,
with its own `now` and signature:

```json
{
  "pay": {
    "alg": "ES256",
    "now": 1623132100,
    "tmb": "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg",
    "typ": "cyphr.me/agreement/countersign",
    "coz": {
      "pay": {
        "alg": "ES256",
        "now": 1623132000,
        "tmb": "otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0",
        "typ": "cyphr.me/agreement/create",
        "terms": "Deliver 10 units by 2026-12-31."
      },
      "sig": "QO-i6Wfp_bLHcQTAeKrSIQlXBhFrlfhLXzbZTE2MFd1fyfXscbuNsATL3PejvVY-vevt732AIsE3IM_k8QRjgA"
    }
  },
  "sig": "L9gtHEsaiBZXK2eWUfGleMr0bfrRzZ4BXvnwH2uX5FdDKrExrXvQ6pxCjnl2yOO8jMlglg-V3zy_90vKoPCukA"
}
```

Verify the outer coz with the golden key, and the inner coz with the example
user key.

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

More example keys are used where another party or device is needed. Their
public keys are shown in the sections that use them, except the successor key,
which is shown inside the rotation coz:

- The **example user key**, `tmb` `otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0`,
  stands for an end user who holds their own key.
- The **example archive key**,
  `tmb` `wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk`, stands for an
  organization that publishes a key for its announcements.
- The **example device key**,
  `tmb` `6tl4FiNBwdDxKXMhnIgumvr9_J8t5eVrbhlPaHUzP2k`, stands for a device that
  signs its readings.
- The **example successor key**,
  `tmb` `CQcXlt7e7Mx3iQ0EOBiypwN2uZrpQREcbW0HwoDgvMg`, stands for a key that
  replaces an earlier key.

Coz leaves `typ` application-defined. The examples in this guide follow the
`<auth>/<noun>[/<noun>...]/<verb>` grammar. The first unit is the
authority, often a domain. One or more nouns name the resource, and the
last unit is the verb. The examples prefer CRUD verbs such as `create`,
`read`, `update`, `upsert`, and `delete`, and use domain-specific verbs
such as `revoke` or `delegate` when CRUD does not fit.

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
