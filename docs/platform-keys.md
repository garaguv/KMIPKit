# A key of the KMS as a private key of the platform

From 1.3.0 on. Most languages have an interface for private keys, and its TLS stack and
its certificate library sign through it. KMIPKit gives a key of that interface whose
private half stays in the KMS: the library that uses it does not know that
KMIP is there, and **each signature is one *Sign***.

| Language | What you get | TLS with it |
|---|---|---|
| [Rust](rust/platform-keys.md) | `SigningKey`, and an example with the traits of rustls to copy | Yes: rustls |
| [C](c/platform-keys.md) | `kmip_signing_key`, for the libraries that sign with a callback | Yes: BoringSSL, AWS-LC, and others that sign through a callback; OpenSSL on Linux, with [PKCS#11](#openssl-and-what-uses-it) |
| [Java](java/platform-keys.md) | A `PrivateKey`, a JCA provider and a `KeyManager` | Yes: `SSLContext` |
| [C#](csharp/platform-keys.md) | `KmipRsa` and `KmipECDsa`, which are an `RSA` and an `ECDsa`; and `KmipEd25519`, a type of its own: .NET has no class for such a key | Yes: the TLS of Bouncy Castle. `SslStream` does not take these classes; on Linux it signs with [PKCS#11](#openssl-and-what-uses-it) |
| [C++](cpp/platform-keys.md) | `KmipKey`, as in C | As in C |
| [Python](python/platform-keys.md) | The private keys of `cryptography`, with `kmipkit[cryptography]` | On Linux, with [PKCS#11](#openssl-and-what-uses-it): `ssl` does not take these objects |
| [Go](go/platform-keys.md) | A `crypto.Signer` and `crypto.MessageSigner`, and of RSA a `crypto.Decrypter` | Yes: `crypto/tls` |
| [Node.js](node/platform-keys.md) | `KmipKey`, a type of its own with a function that signs: Node.js has no interface for such a key | On Linux, with [PKCS#11](#openssl-and-what-uses-it): `node:tls` does not take it |

In all of them certificates, certificate requests and revocation lists can be signed,
if there is a library that makes them. The examples of Rust, C, C++, C#, Java and Go called
`tls_key` (`TlsKeyExample` in C# and Java) are a TLS server, and print this:

<!-- output: tls_key -->
```text
TLSv1.3, and the server says: hello, signed by the KMS
```

For JSON Web Tokens there is [another type](jwt.md), which also writes the public key as
a JWK. Why it is made so: [decision 0060](decisions/0060-platform-keys.md).

## What it signs with

The same in every language:

| Key | Hash | Signature |
|---|---|---|
| RSA, 2048 bits or more, PKCS#1 v1.5 | SHA-256, SHA-384, SHA-512 | As RFC 8017 says |
| RSA, 2048 bits or more, PSS | The same, also for the mask (MGF1), and the salt as long as the hash | As RFC 8017 says |
| EC P-256, P-384, P-521 | SHA-256, SHA-384, SHA-512 | DER; in C#, R and S, which is what `ECDsa` has; in Java, either |
| Ed25519 (in C#, from 1.4.0 on) | None | 64 bytes |

That is what TLS 1.2 and 1.3 and today's certificates use. Anything else is
refused before it is sent: SHA-1, another salt, secp256k1, Ed448, ML-DSA. For those, use
*Sign* itself, which has all that KMIP has.

## Who hashes

**The KMS, whenever the library gives the message**: TLS in every language above (in Go,
from Go 1.26 on), and the certificates of Java, C#, Python and Go (from Go 1.25 on). A message of more than
1 MiB is hashed in the program: a server may limit the size of a request.

**The program, when the library gives only the digest**: `SignHash` in C#, `NONEwithECDSA`
and the like in Java, `Prehashed` in Python, `Sign` in Go, `digested` in Node.js. It is sent as *Digested Data*,
which means "do not hash this again". Not every server heeds it: Utimaco ESKM 8.54.9 hashes
it again
([E5](interop/utimaco-eskm-8.54.9.md#e5-sign-with-digested-data-hashes-again)).
So with it neither those work nor a message of more than 1 MiB. Nor does PSS, whose salt it
makes of another size ([E29](interop/utimaco-eskm-8.54.9.md#e29-the-salt-of-rsassa-pss-is-always-the-longest)):
for TLS, whose version 1.3 signs with PSS if the key is RSA, give it an EC key, which has to be
registered. Tried on 2026-12-23 in Rust, Python and Go.
Eviden KMS (formerly Cosmian KMS) 5.30.0 heeds it, with RSA, P-256, P-384 and P-521 and the three
hashes.

**Every signature is checked in the program with the public key before it is given.** So
a digest hashed twice, a private key of another pair or another salt are an error
where they happen, and never a wrong signature. It costs no call.

## The key

It is made of two identifiers, that of the private key and that of the public one,
which is read once with one *Get*. The private key has to be *Active*, with *Sign*
in its *Cryptographic Usage Mask*. Nothing asks for its material, so it can be, and
should be, *Sensitive* and not *Extractable*.

A server of KMIP 3.0 may name its keys by a *Reference*, and take nothing else back: give the
identifier as the server gave it, which every language takes from 1.5.0 on.

A certificate is not needed to make the key. To have one, sign a request
(PKCS#10) with it and send that to your authority, or have
[the KMS issue it](certificates.md#renewing-one).

## Threads, pools and time

In Java, C#, Python, Go and Node.js the key has a pool, and each signature takes a client of it:
any number of threads, or of calls in Node.js, sign at once, and wait if every connection is in use. In Rust,
C and C++ the call takes a client. The key does not change and has nothing to close (in
C it is freed; in C# it is an `RSA` or an `ECDsa`, to dispose of as any other, which does
not close the pool); **the pool is yours, and has to outlive it**.

A TLS server makes **one *Sign* for each full handshake**, not for each request nor for
a resumed session. So:

- the size of the pool is how many handshakes are signed at once: a few are enough
  for hundreds a second if the KMS answers in milliseconds;
- [the timeouts](configuration.md) of the pool should be shorter than what a client of
  the server waits for;
- while the KMS does not answer there are no new handshakes. The connections that
  are open go on.

A *Sign* whose answer was lost is not sent again by itself, as any operation that is not
only a read. It changes nothing in the server, so a program may allow it:
[the policy of retries](configuration.md), with *Sign* in it.

It is synchronous, but in Node.js, where `sign` gives a promise.

## Decrypting

An RSA key also decrypts, **with OAEP only**, with one *Decrypt* of the KMS. The private key
needs *Decrypt* in its *Cryptographic Usage Mask*, and whoever encrypts needs only the public key.

| Language | How |
|---|---|
| Rust | [`SigningKey::decrypt`](rust/platform-keys.md#decrypting), from 1.4.0 on |
| C | [`kmip_signing_key_decrypt`](c/platform-keys.md#decrypting), from 1.4.0 on |
| Java | [A `Cipher`, or `KmipKey.decrypt`](java/platform-keys.md#decrypting), from 1.4.0 on |
| C# | [`Decrypt` of `KmipRsa`](csharp/platform-keys.md) |
| C++ | [`KmipKey::decrypt`](cpp/platform-keys.md#decrypting), from 1.4.0 on |
| Python | [`decrypt` of the key](python/platform-keys.md) |
| Go | [`Decrypter`](go/platform-keys.md#decrypting) |
| Node.js | [`KmipKey.decrypt`](node/platform-keys.md#decrypting), from 1.4.0 on |

The hash is SHA-1, SHA-256, SHA-384 or SHA-512, and so is that of the mask (MGF1), which can be
another: in C#, whose `RSAEncryptionPadding` has one hash for both, with `DecryptOaep` of
`KmipRsa` (from 1.4.0 on). Both sides have to say the same: what was encrypted with other hashes is an error of the KMS.

PKCS#1 v1.5 is refused: whoever can see whether it failed can decrypt what
others encrypted, one question at a time, and a KMS says whether it failed. TLS
only needs it for the RSA key exchange of TLS 1.2, which you should have turned off.
OAEP with a label is refused too.

## What does not work, and what to use then

### OpenSSL, and what uses it

OpenSSL takes no key from a program: its keys come from a *provider*. Everything over
it is the same: the module `ssl` of Python and pyOpenSSL, `SslStream` of .NET on
Linux, nginx, Node.js, a server in C with `SSL_CTX_use_PrivateKey`.

The way is **the PKCS#11 module of KMIPKit** (`kmipkit-pkcs11`). From 1.4.0 on it is itself a
[provider of OpenSSL](pkcs11.md#as-a-provider-of-openssl), on Linux, macOS and Windows. The key is then
a PEM file that has an address, `pkcs11:token=default;object=web;type=private`, which any program that
reads its key from a file takes without knowing. It has RSA and EC keys, and not Ed25519. It is all
configuration.

.NET and the command `openssl` want the address and not the file. They need
[pkcs11-provider](https://github.com/latchset/pkcs11-provider) between OpenSSL and the module, on Linux,
where it is a package of the distribution. [Which one takes each
program](pkcs11.md#which-provider).

Each guide says how: [Python](python/platform-keys.md#tls), [Node.js](node/platform-keys.md#tls),
[C#](csharp/platform-keys.md#tls-on-linux) and [nginx](pkcs11.md#nginx).

### What needs the key itself

- **Exporting it**, in any form: PEM, PKCS#8, PKCS#12, a `KeyStore` file, `pickle`.
- **.NET, to join it to a certificate** (`CopyWithPrivateKey`): it copies the parameters
  of the private key. [What to do](csharp/platform-keys.md#tls).
- **ECDH and the RSA key exchange of TLS 1.2**: these keys sign, and decrypt OAEP.

If TLS has no way in your language, end it in front of the program, in a proxy that
takes the key by PKCS#11, such as nginx.

## Errors

| What | Kind |
|---|---|
| Not a public key, or one that is not in the table above; a hash, a padding or a salt that is not either; the material of the key | `Configuration` |
| The signature is not of the public key: the private key is of another pair, or the server signs in another way | `InvalidResponse` |
| The signature could not be checked here, because OpenSSL failed: it says nothing of the server, and the signature is not given | `Configuration` |
| The KMS refused (the key is not *Active*, or may not sign), or cannot be reached | Its own, as for [any call](diagnostics.md#error-kinds) |

Each platform wraps them in its own way: Java, in a `SignatureException` whose cause is
the `KmipException`; TLS stacks, in the error of the handshake, and the other side sees
only that it failed. In C#, asking for the material is a `CryptographicException`, as
with any key that cannot be exported.

## Your server

[The verifications](../verifications/README.md#tokens) say whether yours works: the rows
`JWS:` for a message, and the rows `Digested Data` for a digest.
