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
[some servers](../platform-keys.md#who-hashes) do not sign a digest well. A message of
more than 1 MiB is hashed in the program and sent as a digest too. `SignHash` of
`ECDsa` does not say which hash it is, so its length does: 32, 48 or 64 bytes.

`PrivateKeyId` is the identifier of the private key.

`VerifyData` and `Encrypt` are done in the program with the public key. `Decrypt` is
a *Decrypt* of the KMS, with OAEP only (SHA-1, SHA-256, SHA-384 or SHA-512); the mask (MGF1) has the same
hash, because `RSAEncryptionPadding` of .NET has one for both. .NET has no class for Ed25519.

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

**`SslStream`, Kestrel (`UseHttps`) and `HttpClient` cannot use these classes, on any system.**
They want an `X509Certificate2` with its private key, and .NET joins a key to a certificate
only when it is a key of the system (of CNG on Windows, of the keychain on macOS, of
OpenSSL on Linux) or by copying its parameters, which a key of the KMS does not give. With
`KmipRsa` or `KmipECDsa`, `CopyWithPrivateKey` throws a `CryptographicException` that says so.

| System | What to use |
|---|---|
| Windows, macOS and Linux | The TLS of Bouncy Castle, which asks an interface for each signature, [as below](#tls-with-bouncy-castle) |
| Linux, .NET 9 or later | Also `SslStream` and Kestrel, with the PKCS#11 module of KMIPKit, [as below](#tls-on-linux) |
| Any | A proxy in front that ends TLS, such as nginx with the PKCS#11 module |

### TLS with Bouncy Castle

The package `BouncyCastle.Cryptography` has a TLS 1.3 and 1.2 of its own, all in .NET, the
same on every system, and its server takes the key as an interface, `TlsCredentialedSigner`.
[The example](../../bindings/csharp/examples/TlsKeyExample.cs) has the two classes a program
needs, to copy:

- `KmsSigner`, the key: the handshake gives it the whole message, and it calls `SignData` of
  the `KmipECDsa`, so the KMS hashes and **each handshake is one *Sign***.
- `Server`, a `DefaultTlsServer` that gives that key and its certificate.

`new TlsServerProtocol(stream).Accept(server)` does the handshake over any `Stream`, and its
`Stream` is the connection. The example serves an `SslStream` that knows nothing of the KMS,
and prints the line of [the page for every language](../platform-keys.md); it is run on
Linux, Windows and macOS in every change. `SslStream` of macOS does not do TLS 1.3 unless it is asked to, so it prints
`TLSv1.2` there.

It is a `Stream` and not a web server: Kestrel does its own TLS with `SslStream`, and
KMIPKit has no middleware that puts this one in its place.

### TLS on Linux

.NET uses the OpenSSL of the system there. With the package `pkcs11-provider` of the distribution
and the [PKCS#11 module](../pkcs11.md) of KMIPKit:

1. Start the program with `KMIP_CONFIG=/etc/kmipkit/config.yaml` and
   `PKCS11_PROVIDER_MODULE=/usr/local/lib/libkmipkit_pkcs11.so`. .NET opens the provider itself, and does
   not read `openssl.cnf` for it.
2. `SafeEvpPKeyHandle.OpenKeyFromProvider("pkcs11", "pkcs11:token=default;object=web;type=private")` opens
   the key.
3. `certificate.CopyWithPrivateKey(new ECDsaOpenSsl(key))`, or `new RSAOpenSsl(key)`, gives the
   certificate that `SslStream` takes, and Kestrel is over it. The key does not leave the KMS.

An EC key needs the module 1.4.0 or later: the one before does not give .NET the public half of the
key, and `CopyWithPrivateKey` throws a `CryptographicException`. Nothing of the package `KmipKit` is used.
[A whole server](../../crates/kmipkit-pkcs11/tests/servers/server.cs) is tried with .NET 10 in every change of the module, with keys of RSA
and of EC.

## Errors

| What is thrown | When |
|---|---|
| `KmipException` of kind `Configuration` | From `Read`: the public key is not RSA of 2048 bits or more, or not of P-256, P-384 or P-521. When signing: a hash that is not SHA-256, SHA-384 or SHA-512 ([what it signs with](../platform-keys.md#what-it-signs-with)). From `Decrypt`: a padding that is not OAEP, or another hash |
| `KmipException` of kind `InvalidResponse` | The signature is not right for the public key, which is checked before it is given: the private key is of another pair, or the server hashed the digest again |
| `KmipException` of another [kind](errors.md) | What the KMS refuses, or the connection |
| `CryptographicException` | Asking for the private key (`ExportParameters(true)`, `ExportPkcs8PrivateKey`) |
| `NotSupportedException` | `ImportParameters` and `GenerateKey`: the key is the one of the KMS |
