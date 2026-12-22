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
`JwsKey.Read(client, id, "PS256")`. A `JwsKey` has nothing to dispose of, and many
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

JwsKey signer = JwsKey.Read(client, "the-public-key-id");
string header = $"{{\"alg\":\"{signer.Algorithm}\",\"typ\":\"JWT\",\"kid\":\"{signer.Kid}\"}}";
string claims = "{\"sub\":\"ana\",\"exp\":1798761600}";
string input = Base64Url(System.Text.Encoding.UTF8.GetBytes(header)) + "."
    + Base64Url(System.Text.Encoding.UTF8.GetBytes(claims));
byte[] signed = signer.Sign(client, "the-private-key-id", System.Text.Encoding.ASCII.GetBytes(input));
string token = input + "." + Base64Url(signed);
```

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published.

```csharp
JwsKey current = JwsKey.Read(client, "the-public-key-id");
JwsKey previous = JwsKey.Read(client, "the-old-public-key-id");
string jwks = JwsKey.JwkSet(new[] { current, previous });
```

With ASP.NET Core, [the address is a few lines](aspnetcore.md#tokens-signed-by-the-kms).

## The whole of it

[`JwtExample.cs`](../../bindings/csharp/examples/JwtExample.cs) signs with
Microsoft.IdentityModel, verifies with it and changes the key. How to run it is in
the [README of the examples](../../bindings/csharp/examples/README.md).
