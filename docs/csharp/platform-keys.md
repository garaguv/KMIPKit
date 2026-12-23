# A key of the KMS as an RSA or an ECDsa, in C\#

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## The key

`KmipRsa` is an `RSA`, and `KmipECDsa` an `ECDsa`, whose private key stays in the KMS. What
takes one of those classes to sign takes them:

```csharp
using System.Security.Cryptography;
using KmipKit;

static byte[] Sign(Pool pool, byte[] message)
{
    using KmipRsa key = KmipRsa.Read(pool, "the-private-key-id", "the-public-key-id");
    return key.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
}
```

Use `SignData` and not `SignHash` when you can choose: the KMS hashes the message, and
[some servers](../platform-keys.md#who-hashes) do not sign a digest well. `SignHash` of
`ECDsa` does not say which hash it is, so its length does: 32, 48 or 64 bytes.

`PrivateKeyId` is the identifier of the private key.

`VerifyData` and `Encrypt` are done in the program with the public key. `Decrypt` is
a *Decrypt* of the KMS, with OAEP only. .NET has no class for Ed25519.

## Certificates and requests

```csharp
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using KmipKit;

static byte[] Request(Pool pool)
{
    using KmipECDsa key = KmipECDsa.Read(pool, "the-private-key-id", "the-public-key-id");
    var request = new CertificateRequest("CN=web.example.com", key, HashAlgorithmName.SHA256);
    return request.CreateSigningRequest(); // PKCS#10, for your authority
}
```

For an authority whose key is in the KMS, use the `Create` of `CertificateRequest` that
takes an `X509SignatureGenerator`, made with `X509SignatureGenerator.CreateForECDsa(key)`
or `CreateForRSA(key, padding)`. `CreateSelfSigned`, and the `Create` that takes the
certificate of the authority, want the key joined to a certificate, and do not work.

[The example](../../bindings/csharp/examples/SigningKeyExample.cs) does both, and prints:

<!-- output: signing_key -->
```text
a request for CN=web.example.com
a certificate of CN=web.example.com, issued by CN=Example CA
```

## TLS

**`SslStream`, Kestrel and `HttpClient` cannot use these classes, on any system.** They want
an `X509Certificate2` with its private key, and `CopyWithPrivateKey` makes one by copying
the parameters of the key. With `KmipRsa` or `KmipECDsa` it throws a
`CryptographicException` that says so.

| System | What to use |
|---|---|
| Linux, .NET 9 or later | The PKCS#11 module of KMIPKit with [the provider of OpenSSL](../platform-keys.md#openssl-and-what-uses-it). `SafeEvpPKeyHandle.OpenKeyFromProvider("pkcs11", "pkcs11:token=default;object=web;type=private")` opens the key; an `ECDsaOpenSsl` or `RSAOpenSsl` made with it does go into `CopyWithPrivateKey`. **The project has not tried this.** |
| Linux with .NET 8, Windows and macOS | A proxy in front that ends TLS, such as nginx with the PKCS#11 module. On Windows a key is remote only through a provider of CNG, and KMIPKit has none |

## Errors

What the KMS refuses, or a hash that is not in the table, is a `KmipException`, with its
[kind](errors.md). Asking for the private key (`ExportParameters(true)`,
`ExportPkcs8PrivateKey`) is a `CryptographicException`.
