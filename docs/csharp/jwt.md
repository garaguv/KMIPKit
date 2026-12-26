# Signing JSON Web Tokens in C#

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JwsKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens, and it signs:

```csharp
JwsKey signer = JwsKey.Read(client, "the-public-key-id");
string algorithm = signer.Algorithm;    // ES256
string kid = signer.Kid;
```

An RSA key signs with RS256; for another algorithm of RSA, say which:
`JwsKey.Read(client, id, "PS256")`. An Ed25519 or Ed448 key says `EdDSA`, or its own
name if you ask for it: `"Ed25519"`. A `JwsKey` has nothing to dispose of, and many
threads use one at once, each with a client of the [pool](concurrency.md).

## With Microsoft.IdentityModel

`JsonWebTokenHandler` signs with any `SigningCredentials`, whose key may bring an
`ICryptoProvider` of its own: the class `KmsSigner` of
[`JwtExample.cs`](../../bindings/csharp/examples/JwtExample.cs), to copy. Then
`SigningCredentials = signer.Credentials` in the `SecurityTokenDescriptor`, and the
rest is as always. KMIPKit does not depend on Microsoft.IdentityModel.

`CacheSignatureProviders = false` matters there: the cache of that library is by
the name of the key, and would go on using the first client.

That library has no EdDSA: use an EC or an RSA key. It has ML-DSA in some versions of .NET,
which has not been tried with this signer.

## With another library, or none

`Sign` takes what JWS signs, `base64url(header) + "." + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url:

```csharp
static string Base64Url(byte[] bytes) =>
    Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static string Token(Client client, JwsKey signer, string privateKey, string claims)
{
    string header = $"{{\"alg\":\"{signer.Algorithm}\",\"typ\":\"JWT\",\"kid\":\"{signer.Kid}\"}}";
    string input = Base64Url(System.Text.Encoding.UTF8.GetBytes(header)) + "."
        + Base64Url(System.Text.Encoding.UTF8.GetBytes(claims));
    byte[] signature = signer.Sign(client, privateKey, System.Text.Encoding.ASCII.GetBytes(input));
    return input + "." + Base64Url(signature);
}
```

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published.

```csharp
JwsKey current = JwsKey.Read(client, "the-public-key-id");
JwsKey previous = JwsKey.Read(client, "the-old-public-key-id");
string jwks = JwsKey.JwkSet(new[] { current, previous });
```

`current.Jwk` is the JSON of one key, with its `kid`, its `alg` and `"use":"sig"`.

With ASP.NET Core, [the address is a few lines](aspnetcore.md#tokens-signed-by-the-kms).

## Errors

A `KmipException`, of these [kinds](errors.md) besides those of any request:

| `Kind` | What happened |
|---|---|
| `Configuration` | From `Read`: it is not a public key, JOSE has no algorithm for it, it is not of the algorithm asked for, or it is an RSA key of less than 2048 bits. From `Sign`: OpenSSL could not check the signature here, and it is not given |
| `InvalidResponse` | From `Sign`: the signature is not right for the public key. The private key is of another pair, or the server signs in another way |

## The whole of it

[`JwtExample.cs`](../../bindings/csharp/examples/JwtExample.cs) signs with
Microsoft.IdentityModel, verifies with it and changes the key. How to run it is in
the [README of the examples](../../bindings/csharp/examples/README.md).
