# Signing JSON Web Tokens

From 1.3.0 on. A program signs its tokens (JWT, compact JWS) with a private key
that never leaves the KMS, and publishes the public keys as a JWK Set (JWKS), so
that whoever receives a token can verify it.

KMIPKit does the two things a JWT library cannot do when the key is in a KMS,
with one type, `JwsKey`:

- **sign**: the signature of a token, as JWS writes it;
- **the public key**: as a JSON Web Key with `kid`, `alg` and `use`, and several
  as a JWK Set.

**It is not a JWT library.** It does not write or read tokens, and it does not
check an expiry date or an audience. The library a program already has does that,
and KMIPKit is its signer:

| Language | How | The example, and the library in it |
|---|---|---|
| Rust | [rust/jwt.md](rust/jwt.md) | [`jwt.rs`](../crates/kmipkit/examples/jwt.rs): the token by hand, verified with josekit |
| C | [c/jwt.md](c/jwt.md) | [`jwt.c`](../crates/kmipkit-ffi/examples/jwt.c): the token by hand |
| Java | [java/jwt.md](java/jwt.md) | [`JwtExample.java`](../bindings/java/examples/JwtExample.java): Nimbus JOSE + JWT |
| C# | [csharp/jwt.md](csharp/jwt.md) | [`JwtExample.cs`](../bindings/csharp/examples/JwtExample.cs): Microsoft.IdentityModel |
| C++ | [cpp/jwt.md](cpp/jwt.md) | [`jwt.cpp`](../bindings/cpp/examples/jwt.cpp): the token by hand |
| Python | [python/jwt.md](python/jwt.md) | [`jwt_tokens.py`](../bindings/python/examples/jwt_tokens.py): PyJWT |
| Go | [go/jwt.md](go/jwt.md) | [`jwt`](../bindings/go/examples/jwt/main.go): go-jose |
| Node.js | [node/jwt.md](node/jwt.md) | [`jwt.ts`](../bindings/node/examples/jwt.ts): the token by hand, verified with `node:crypto` |
| Spring Boot | [java/spring-boot.md](java/spring-boot.md#tokens-signed-by-the-kms) | [`TokensExample.java`](../bindings/java-spring-boot/examples/src/main/java/example/tokens/TokensExample.java): Nimbus, and the address of the JWKS |
| ASP.NET Core | [csharp/aspnetcore.md](csharp/aspnetcore.md#tokens-signed-by-the-kms) | [`Tokens`](../bindings/csharp-aspnetcore/examples/Tokens/Program.cs): Microsoft.IdentityModel, and the address of the JWKS |

From a script, [`kmipkit jwt sign`](cli/tokens.md) (from 1.6.0 on) gives the whole token, and `kmipkit jwt jwks`
the set.

The signer is some twenty lines in each example, to copy. The examples in Rust,
Java, C#, Python, Go and Node.js print this; those in C and C++ print the sets and the
tokens, for another library to verify:

<!-- output: jwt -->
```text
signs with ES256
the receiver reads: ana
an altered token: refused
both are published: ana
the new key signs: luis
without the old key, its token: refused
```

Why it is made so: [decision 0058](decisions/0058-signing-tokens.md).

## Which algorithm

**The key says it, never a token.** The names are those of JOSE:

| Key | `alg` | Defined in |
|---|---|---|
| EC P-256, P-384, P-521 | `ES256`, `ES384`, `ES512` | RFC 7518 |
| RSA, 2048 bits or more | `RS256`; `RS384`, `RS512`, `PS256`, `PS384`, `PS512` if the program asks | RFC 7518 |
| Ed25519, Ed448 | `EdDSA`; `Ed25519`, `Ed448` if the program asks | RFC 8037, RFC 9864 |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | The same name | RFC 9964 |

RSA and the Edwards curves have more than one name, and the program chooses in
its settings, when it reads the key. **If you have no reason for another, use P-256 (`ES256`)**:
every library verifies it and its signatures are small. RFC 9864 replaces
`EdDSA` by the name of the curve, but a library written before it knows only
the old name, so that is what an unset name means.

- **An RSA key of less than 2048 bits is refused**, as RFC 7518 says.
- Any other key is refused too, such as secp256k1, which has a name in JOSE but
  is not meant for this.
- **Use an RSA key with one algorithm.** The `kid` is of the key, so a set with
  the same key under two algorithms has two entries with one `kid`.
- ML-DSA needs a [KMIP 3.0 server](post-quantum.md), OpenSSL 3.5 or later in the
  program (to verify each signature), and a receiver that knows RFC 9964, of 2026:
  see that its library does. A token of ML-DSA-65 has 4,412 characters of signature.

**`HS256` is not here.** It is a MAC: who verifies a token has the key that signs
it, so there is nothing to publish, and the key would have to leave the KMS or the
KMS be asked for each verification. A set is made only of `JwsKey`, which only a
public key gives: **a symmetric or a private key cannot get into it**.

## `kid`

It is the thumbprint of the public key (RFC 7638, SHA-256): 43 characters that
anybody can compute from the key itself, always the same. It is not the *Unique
Identifier*, because a JWKS is public and that would tell strangers how the KMS
names its objects.

## Publishing the JWKS

The program answers `{"keys":[...]}` at an address its receivers know,
`/.well-known/jwks.json` by custom, over HTTPS, as `application/jwk-set+json` (RFC 7517). The
text is made once, when the program starts: publishing asks nothing of the KMS.

**Who can change what that address answers can sign tokens.** The set has no
secret, but protect it as you would the key.

**Give it a `Cache-Control: public, max-age=...`** of minutes, not of days: 10
minutes is a good start. It is a balance:

- longer, and a new key takes longer to be in use;
- shorter, and a receiver notices sooner that the address is down, and asks more.

`max-age` is only what you ask. A receiver may keep the set longer: a library may
read it again on a calendar of its own, or only when it sees a `kid` it does not
know. Find out what yours do, and **count a day if you cannot**.

## Changing the key

The new public key is published **before** it signs, and the old one stays
**until its last token expires**. Four steps, and a wait between them:

| | What the program does | Then wait |
|---|---|---|
| 1 | Make the new pair. Publish both public keys; sign with the old one. | What the receivers keep the set for: `max-age`, or a day if you do not know |
| 2 | Sign with the new key. Publish both. | The life of a token, and five minutes for the clocks |
| 3 | Publish only the new key. | |
| 4 | *Revoke* and *Destroy* the old pair. | |

Skipping the first wait has tokens refused for some minutes: a receiver does not
have the key yet. Skipping the second refuses those still in use.

With several copies of the program, each step ends when all of them have done it:
one that signs with the new key while another still publishes only the old one
is the first mistake again. In the settings, it is two values that change one
at a time: the private key that signs, and the list of public keys that are
published. A `JwsKey` does not change and has nothing to close, so a program that
reads its settings again makes new ones, and the calls in progress end with the
old.

**If a key was stolen or misused**, there is no wait: publish without it and
revoke it at once. Its tokens stop being good when each receiver reads the set
again, which is one more reason for a short `max-age`.

### With the rotation of crypto-agility

[Rotation by name](agility.md) is made for keys that encrypt: the name moves to
the new key **at once**, and here the new key must be published first. So:

- have the program use **identifiers**, not a name, for the key that signs;
- make the new pair with the recipe (*create key* of the package), as in step 1,
  and change the identifier in step 2. The policy still says which algorithm and
  which length, and `rotate_every` still says when it is due;
- do not count on `rotate` with an *Offset* for the wait. The new key is not
  *Active* until it passes, which is right for this, but the name has moved already,
  and a server may stop the old key at once, as Eviden KMS (formerly Cosmian KMS) 5.30.0 does
  ([interop](interop.md#servers-tested)).

## What it costs

**One *Sign* for each token**, and nothing to publish or to verify. Each is a
round trip to the KMS, which can make only so many signatures each second. Reading the public key is one *Get* when the program starts.

That is fine for a sign-in, and often not for a token for each request between
services. Then, in this order:

1. **Use a token more than once.** A token for a service is good until it expires:
   keep it and ask for another shortly before. It is what most need.
2. **Make it last longer**, minutes and not seconds, knowing that a stolen one
   lasts as long.
3. **A key of the program's own**, made in memory, that lives hours, whose public
   half goes into the JWKS as in any change of key. It costs no call, and it
   **gives up what this page is for**: that key is in the memory of the program, and
   whoever takes it signs until it is removed from the set. KMIPKit does not do it.

If the KMS cannot be reached, no token is signed. Those already given go on being
verified.

## What the KMS is asked, and what is checked

A server of KMIP 3.0 may name its keys by a *Reference*, and take nothing else back: give the
identifier as the server gave it, which every language takes from 1.5.0 on.

- **The KMS gets the whole text that is signed**, not its digest, and hashes it.
  *Digested Data* exists in KMIP, but of the first three servers in
  [the reports](interop/README.md) one hashes the digest again (E5 of Utimaco
  ESKM) and the signature of another (PQCToday) is not of the message either. So
  the KMS sees the claims of each token.
- **ECDSA is given as JWS wants it**: R and S, each of the size of the curve.
  A server may answer in DER, with integers that are shorter or longer, or
  with R and S already: both are taken.
- **Each signature is verified in the program before it is given**, with the
  public key it has already read. It costs no call. What fails: a private
  key that is not of that public key (a mistake in the settings), or a server
  that hashed twice or used another salt. The program gets an error, and not a
  token that everybody else refuses. If OpenSSL cannot check it here, the error
  says so (`Configuration`), and there is no token either.

> INTEROP: servers disagree on how the algorithm of a *Sign* is said. For RSA
> PKCS#1 v1.5 and ECDSA the request has both the *Digital Signature Algorithm*
> (the only one Eviden KMS 5.30.0 takes for some) and the *Cryptographic
> Algorithm*, *Hashing Algorithm* and *Padding Method* (what PQCToday 0.17.0
> reads); they say the same thing. PSS has the second form only, with its salt
> and its mask, since Utimaco ESKM 8.54.9 refuses the first. EdDSA and ML-DSA
> have none. Every algorithm of the table above but Ed448 and ML-DSA was tried on Eviden KMS
> 5.30.0 on 2026-12-23, RSA with keys of 2048, 3072 and 4096 bits, and so was it on Utimaco
> ESKM 8.54.9, but for EdDSA. **On PQCToday these requests have not been measured**: they
> come from its report. The four rows `JWS:` of
> [the verifications](../verifications/README.md) measure them on yours.

What those servers can sign with: Eviden KMS, every key of the table above; Utimaco ESKM,
RS256, RS384 and RS512, and ES256, ES384 and ES512 with an EC key that was registered, since it
makes no EC pair. Not PS256, PS384 nor PS512: it signs with a salt of another size than RFC 7518
fixes ([E29](interop/utimaco-eskm-8.54.9.md#e29-the-salt-of-rsassa-pss-is-always-the-longest)), and the library
says that the signature is not one of the key. By its report, PQCToday, RSA and ML-DSA, and neither EC nor EdDSA.

## Errors

| What | Kind |
|---|---|
| Not a public key, one JOSE has no algorithm for, not of the algorithm asked for, or an RSA key that is too short | `Configuration` |
| The signature is not of the public key | `InvalidResponse` |
| The KMS refused (the key is not *Active*, or may not sign), or cannot be reached | Its own, as for [any call](diagnostics.md#error-kinds) |

## What there is not

- Encrypted tokens (JWE), and verifying a token: the JWT libraries verify with the
  JWKS alone.
- Certificates in the set (`x5c`).
- An asynchronous version, but in Node.js, where every call gives a promise. Signing is on the
  synchronous client of each other language, as the [envelope](envelope.md) is: run it where the
  program runs its other blocking calls.
