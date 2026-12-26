# Signing JSON Web Tokens in C++

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JwsKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens:

```cpp
const kmipkit::JwsKey signer(client, "the-public-key-id");
const std::string header =
    R"({"alg":")" + signer.algorithm() + R"(","typ":"JWT","kid":")" + signer.kid() + R"("})";
```

An RSA key signs with RS256, and an Ed25519 or Ed448 key with `EdDSA`; for another
algorithm of the key, say which: `kmipkit::JwsKey signer(client, id, "PS256")`, or
`"Ed25519"`, the name of the key. An empty text is none said. `signer.jwk()` is the public key as a JSON Web Key.
A `JwsKey` does not change, its
copies are the same key, and many threads use one at once, each with a client of
the [pool](concurrency.md).

## Sign

`sign` takes what JWS signs, `base64url(header) + "." + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url:

```cpp
const kmipkit::JwsKey signer(client, "the-public-key-id");
const std::string signing_input = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ";
const std::vector<std::uint8_t> signed_with =
    signer.sign(client, "the-private-key-id", signing_input);
```

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published.

```cpp
const kmipkit::JwsKey current(client, "the-public-key-id");
const kmipkit::JwsKey previous(client, "the-old-public-key-id");
const std::string jwks = kmipkit::JwsKey::jwk_set({current, previous});
```

## The whole of it

[`jwt.cpp`](../../bindings/cpp/examples/jwt.cpp) writes the tokens, with their
base64url, and changes the key. How to build and run it is in the
[README of the examples](../../bindings/cpp/examples/README.md).
