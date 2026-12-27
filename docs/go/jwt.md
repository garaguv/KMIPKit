# Signing JSON Web Tokens in Go

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JWSKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens, and it signs:

```go
func header(client *kmipkit.Client, publicKey string) (string, error) {
	signer, err := kmipkit.ReadJWSKey(client, kmipkit.TextID(publicKey), "")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`{"alg":%q,"typ":"JWT","kid":%q}`, signer.Algorithm(), signer.KID()), nil
}
```

An RSA key signs with RS256; for another algorithm of RSA, say which in place of
`""`: `"RS384"`, `"RS512"`, `"PS256"`, `"PS384"` or `"PS512"`. An Ed25519 or Ed448 key
says `EdDSA`, or its own name if you ask for it: `"Ed25519"`. A `JWSKey` has nothing to
close, and many goroutines use one at once, each with a client of the
[pool](concurrency.md).

## With go-jose

go-jose takes any signer that implements its interface `jose.OpaqueSigner`, whose
`SignPayload` is one line over `JWSKey.Sign`: the type `kmsSigner` of
[the example](../../bindings/go/examples/jwt/main.go), to copy. Then
`jwt.Signed(signer).Claims(claims).Serialize()` is the token. The binding does not
depend on go-jose: the example is a module of its own.

go-jose has ML-DSA only when it is built with Go 1.27 or later.

## With another library, or none

`Sign` takes what JWS signs, `base64url(header) + "." + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url:

```go
func token(client *kmipkit.Client, signer *kmipkit.JWSKey, privateKey, header, claims string) (string, error) {
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(header)) + "." + encode([]byte(claims))
	signature, err := signer.Sign(client, kmipkit.TextID(privateKey), []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + encode(signature), nil
}
```

`Sign` takes no `context`: it ends in the time the [settings](settings.md) of the
client give a call.

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published.

```go
func published(current, previous *kmipkit.JWSKey) (string, error) {
	return kmipkit.JWKSet(current, previous)
}
```

The same key given twice is there once. `key.JWK()` is the JSON Web Key of one
alone.

## Errors

An `*Error`, of these [kinds](errors.md) besides those of any request:

| `Kind` | What happened |
|---|---|
| `StatusConfiguration` | From `ReadJWSKey`: it is not a public key, JOSE has no algorithm for it, it is not of the algorithm asked for, or it is an RSA key of less than 2048 bits. From `Sign`: OpenSSL could not check the signature here, and it is not given |
| `StatusInvalidResponse` | From `Sign`: the signature is not right for the public key. The private key is of another pair, or the server signs in another way |

## The whole of it

[The example](../../bindings/go/examples/jwt/main.go) signs with go-jose, verifies
with it and changes the key.

```sh
cd bindings/go/examples/jwt && go run .
```
