# 0058. Signing tokens: the signature and the JWK of a key of the KMS, not a JWT library

**Status:** Accepted · 2026-12-22

## Context

A program that signs its tokens with a key of the KMS had *Sign* and nothing else.
The rest is where it goes wrong: ECDSA in DER where JWS wants R and S, PSS with
another salt, a digest hashed twice, a public key to be written as a JWK, a `kid`
to be chosen. And nobody notices in the program: it is the receiver who says that a
token is not valid.

Nearly every language has a JWT library that people already use, and most take a
signer from outside.

## Decision

1. **One type, `JwsKey`, in Rust, C and every binding**: the public key of a pair,
   read with one *Get*. It says `alg`, `kid` and the JWK; it signs what JWS signs, and a
   list of them gives the JWK Set. No writer of tokens, no reader, no verification.
2. **No adapter is shipped for any library.** The signer of each is some twenty lines over
   `JwsKey`, and it is in an example that is run in the tests, to copy:

   | | Its library | How it takes a signer |
   |---|---|---|
   | Java, Spring Boot | Nimbus JOSE + JWT | `JWSSigner` |
   | C#, ASP.NET Core | Microsoft.IdentityModel | `ICryptoProvider` and `SignatureProvider` |
   | Python | PyJWT | A subclass of `Algorithm` |
   | Go | go-jose | `jose.OpaqueSigner`. Not golang-jwt: it has no JWK, and its signing methods are global |
   | Rust, C, C++ | None is used by most, and what they lack here is base64url | The token written by hand |

   The adapters of OpenTelemetry have more in them than that, and each one shipped is a
   dependency to follow for years.
3. **The key says the algorithm.** RSA and the Edwards curves have several names; the
   program chooses one when it reads the key, and the default is what most libraries verify
   (`RS256`, `EdDSA`). Nothing takes an algorithm when it signs. RSA below 2048 bits is
   refused (RFC 7518 §3.3 and §3.5).
4. **ML-DSA is in**: its registration is final (RFC 9964, 2026).
5. **`kid` is the thumbprint** of RFC 7638. The *Unique Identifier* would tell strangers
   a name of the KMS, and says nothing to them.
6. **No symmetric key.** HS256 has nothing to publish and would need the KMS, or the
   key, to verify. The object must be a *Public Key*, and a set takes only `JwsKey`: what
   must not be in a JWKS cannot be written.
7. **The KMS gets the text, not its digest**, because of the three servers in the reports
   only one signs a digest as KMIP says. The claims are seen by the KMS, which is trusted with the key.
8. **Each signature is verified before it is given**, always, with the public key. It
   costs microseconds next to a call, and turns a mistake of settings or a
   server that signs in another way into an error where it happened. There is no setting to
   turn it off. For ECDSA it also decides between DER and two numbers, so nothing is guessed.
9. **It does not change, and in the bindings it has nothing to close.** It holds a public
   key and no connection. In a rotation, threads are signing with a key that has just
   been replaced: closing it there would be a race for every program to solve. In C it is
   freed by hand, as everything.
10. **The address of the JWKS is an example** in Spring Boot and ASP.NET Core. It is some
    lines; a setting would need the names of the keys, the address, its cache and who may
    read it, which is the application's.
11. **Synchronous only**, as the envelope ([0043](0043-envelope-encryption.md)).

## Rotation

Rotation by name ([0039](0039-keys-by-name-rotation-inventory.md)) moves the name
at once. Here the new public key must be seen by strangers before it signs, so the
program names its keys by identifier and changes two settings in steps
([the page](../jwt.md#changing-the-key)). KMIPKit adds no helper: the wait depends on the
caches of others, which only the program's owner knows.

## What was considered and left out

- **A key of the program's own that the KMS certifies**, for those who cannot pay a call
  for each token. It gives up what was asked for: the key that signs would be in memory.
  The page says it and does not do it.
- **Caching signatures or signing in batches**: a token used more than once is that, and
  every program can do it.
- **`x5c`**, and reading the public key from a certificate: nobody asked for it.

## Consequences

- The crate and the packages get no dependency. The tests get one library for each
  language; the example of Go is a module of its own.
- The parameters sent are the union of what three servers read
  ([the page](../jwt.md#what-the-kms-is-asked-and-what-is-checked)). They come from their
  reports and have been measured on none: `verifications/` has four rows for it.
- One RSA key under two algorithms has one `kid`, twice in the set. The page says to use a
  key with one algorithm.
