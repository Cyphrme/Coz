# Coz Use Cases

This guide shows common ways to use Coz, with complete signed examples. Every
example is signed with a real key, and may be verified as shown in
[Verifying examples](#verifying-examples). The keys used are listed in
[Keys](#keys).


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

The server verifies the login's `sig`, `tmb`, and `now`, then responds with a
signed Coz bearer token, which the client sends with later requests. See
[Bearer tokens and stateless sessions](#8-bearer-tokens-and-stateless-sessions)
below.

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

## 2. Signed user comments and votes

If a user signs their comment, anyone can check that the comment is exactly what
the user wrote. A platform or third party cannot quietly edit it, because any
change breaks the signature. The same applies to votes.  Readers verify the coz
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


## 3. Coz instead of PGP for signed notices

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


If the key is compromised, a revoke tells readers to stop trusting it:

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


## 4. Release and file signing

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

## 5. Signed webhooks and API requests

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

## 6. Audit logs and chain of custody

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

## 7. Delegation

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





## 8. Bearer tokens and stateless sessions

A server can issue a coz as a bearer token. The token carries the
session data, such as the user (`sub`), an expiration time (`exp`), and
permissions (`scope`). Any server that has the issuer's public key can verify
the token without looking up a session, which makes sessions stateless.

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

## 9. Signed announcements and message verification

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
    "typ": "cyphr.me/notice/create",
    "msg": "Scheduled maintenance on 2026-12-20."
  },
  "sig": "iaae1yx20HV3b2LH5Q-01eheMpMtC8cnvDZNw_QjKBd1-HfKPjU6A8QOuUx2ZnCu13LmrKIzEXNgXUStODzTnw"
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
  "sig": "VPgQ5wygpFFfJzZ-V7QUeb71UA8eG0YAEAxJ3uHApQdSdQBsdSct04V6_VGnjtcBuF_-2Nr1t3eRo2wLw-zYeA"
}
```

## 10. Wrapped cozies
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
        "typ": "cyphr.me/msg/create",
        "msg": "Hello from the user."
      },
      "sig": "Zstv8GLN3hoQQiv0I6B8YAqMzBw6TjqmLvIMyivQdNsEpPB61r8_rDnY-tvJWvK8gv41ywmhG7In_czMQ7uo6g"
    }
  },
  "sig": "GYBqnygNASOyeo3TzrDvNQdmc56NmiXtYigyCN4MeLFmPwW4nC5SNxU2nRV898qR11BdDoo118FSTA3VetMXOg"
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

Two more example keys are used where a second party is needed. Their public
keys are shown in the sections that use them:

- The **example user key**, `tmb` `otgPkmkLqM4zCrRLYDHDH8Y8g5N8-86s_f2cwNIy-A0`,
  stands for an end user who holds their own key.
- The **example archive key**,
  `tmb` `wawS8v__nm-BpdVcplOL3xAZ2pv6I-88pbdfDL6G8zk`, stands for an
  organization that publishes a key for its announcements.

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
