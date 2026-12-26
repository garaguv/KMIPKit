# Signing JSON Web Tokens in Java

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JwsKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens, and it signs:

```java
JwsKey signer = JwsKey.read(client, "the-public-key-id");
String algorithm = signer.algorithm();    // ES256
String kid = signer.kid();
```

An RSA key signs with RS256; for another algorithm of RSA, say which:
`JwsKey.read(client, id, "PS256")`. An Ed25519 or Ed448 key says `EdDSA`, or its own
name if you ask for it: `"Ed25519"`. A `JwsKey` has nothing to close, and many
threads use one at once, each with a client of the [pool](concurrency.md).

## With Nimbus JOSE + JWT

Nimbus takes any signer that implements its interface `JWSSigner`, whose `sign` is
one line over `JwsKey.sign`: the class `KmsSigner` of
[`JwtExample.java`](../../bindings/java/examples/JwtExample.java), to copy. Then a
`SignedJWT` is signed as always, `token.sign(signer)`. Anything built on Nimbus takes
it too. KMIPKit does not depend on Nimbus.

## With another library, or none

`sign` takes what JWS signs, `base64url(header) + "." + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url:

```java
JwsKey signer = JwsKey.read(client, "the-public-key-id");
var base64url = java.util.Base64.getUrlEncoder().withoutPadding();
String header = "{\"alg\":\"" + signer.algorithm() + "\",\"typ\":\"JWT\",\"kid\":\"" + signer.kid() + "\"}";
String claims = "{\"sub\":\"ana\",\"exp\":1798761600}";
String input = base64url.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
    + base64url.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
byte[] signed = signer.sign(client, "the-private-key-id", input.getBytes(StandardCharsets.US_ASCII));
String token = input + "." + base64url.encodeToString(signed);
```

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published.

```java
JwsKey current = JwsKey.read(client, "the-public-key-id");
JwsKey previous = JwsKey.read(client, "the-old-public-key-id");
String jwks = JwsKey.jwkSet(List.of(current, previous));
```

`current.jwk()` is the JSON of one key, with its `kid`, its `alg` and `"use":"sig"`.
With Spring Boot, [the address is a few lines](spring-boot.md#tokens-signed-by-the-kms).

## Errors

A `KmipException`, of these [kinds](errors.md) besides those of any request:

| `kind()` | What happened |
|---|---|
| `CONFIGURATION` | From `read`: it is not a public key, JOSE has no algorithm for it, it is not of the algorithm asked for, or it is an RSA key of less than 2048 bits. From `sign`: OpenSSL could not check the signature here, and it is not given |
| `INVALID_RESPONSE` | From `sign`: the signature is not right for the public key. The private key is of another pair, or the server signs in another way |

## The whole of it

[`JwtExample.java`](../../bindings/java/examples/JwtExample.java) signs with
Nimbus, verifies with it and changes the key. It needs
`com.nimbusds:nimbus-jose-jwt` on the class path; how to run it is in the
[README of the examples](../../bindings/java/examples/README.md).
