# 0060. A key of the KMS through the interface each platform has for keys

**Status:** Accepted · 2026-12-22. Point 10 amended by
[0064](0064-openssl-provider.md): a provider of OpenSSL of our own is made

## Context

A program that wanted its TLS certificate, or the certificates it issues, signed by a
key of the KMS had *Sign*, and had to write the rest: the class its platform wants for
a key, which hash and padding each call means, DER or R and S, and what to do when the
library has hashed already. The PKCS#11 module (0055) covers what is configured
and not programmed. Signing tokens (0058) has its own type, because a JWT library asks
for other things.

What each platform allows was looked at before deciding. It is not the same.

## Decision

1. **What the platform itself defines is shipped; what a third-party library defines is an
   example.** As in 0058: an adapter for a library is a dependency to follow for years.

   | | Its interface | What is shipped |
   |---|---|---|
   | Go | `crypto.Signer`, `MessageSigner`, `Decrypter` | `SigningKey` |
   | Java | JCA `Provider`, `PrivateKey`, `X509ExtendedKeyManager` | `KmipProvider`, `KmipKey` |
   | C# | `RSA`, `ECDsa` | `KmipRsa`, `KmipECDsa` |
   | Python | None in the standard library; everybody uses `cryptography` | `kmipkit.cryptography`, behind the extra `kmipkit[cryptography]` |
   | Rust | None in the standard library; rustls has its own | `SigningKey` without traits, and an example with rustls |
   | C, C++ | None; each TLS library has a callback, and OpenSSL a provider | `kmip_signing_key`, `KmipKey` |

   In Java and C++ it is `KmipKey`, because the package of crypto-agility already has a
   `SigningKey` there, which signs policies: with `import` of both packages, or `using
   namespace` of both, a program that compiled would not any more.
2. **The optional dependencies.** `cryptography` in Python, as SQLAlchemy is already: a
   private key there is a subclass of its classes, and twenty lines to copy would not do.
   rustls only for the example of Rust: a feature of the crate would bind the
   major version of rustls that a program may use, and change KMIPKit's with it. It is
   built with *ring*, which needs no CMake; the licences of both are allowed for them alone
   in `deny.toml`. Bouncy Castle in the tests of Java, which has no public class for making a
   certificate.
3. **One function of the C ABI does it for every binding**, over the code that signed
   tokens, which was moved to be shared: the parameters of *Sign*, the check of each
   signature, DER. So the same thing is accepted and refused in every language.
4. **How to sign is said with KMIP's own words**, *Hashing Algorithm* and *Padding Method*,
   and not with a new enumeration. SHA-256, SHA-384 and SHA-512; RSA of 2048 bits or more
   with PKCS#1 v1.5 or PSS; P-256, P-384 and P-521; Ed25519. Not SHA-1. The salt of PSS is
   as long as the hash and its mask uses the same hash, which is all that TLS and the
   certificates use. Another is refused and never changed in silence, also where the
   platform's default is another (Go's longest salt).
5. **The message is sent whole whenever the platform gives it**, and the digest, as
   *Digested Data*, only when that is all there is, or the message has more than 1 MiB. Of
   the three servers in the reports, one hashes a digest again. That is why Go has
   `SignMessage` and C# overrides `SignData`.
6. **Each signature is verified before it is given**, as in 0058, and there is no
   setting to turn it off.
7. **Both identifiers are given**, that of the private and of the public key. The *Link* from one
   to the other is not written by every server, and a program that signs with a wrong
   key is told by the first signature.
8. **In the bindings the key has a pool, not a client.** The platform decides when it
   signs and in which thread, and a client is for one at a time. The pool is of the
   program: the key does not close it. In Rust, C and C++ the call takes a client, since
   there is no interface that prevents it.
9. **RSA decrypts with OAEP only**, with the *Decrypt* that already exists: first
   where the interface has it (Go, C#, Python), and in every language from 1.4.0 on. PKCS#1 v1.5 is refused: the KMS answers whether the padding
   was right, which is Bleichenbacher's oracle. In Go it is a value apart, `Decrypter()`: `crypto/tls`
   refuses, in TLS 1.2, an EC key that has that method. In Java it is a `Cipher`, which
   the JDK of Oracle takes only from a signed jar, and so also a method of the key.
10. **What cannot work is said, and points to the PKCS#11 module**: `SslStream`, because
    `CopyWithPrivateKey` exports the key; the module `ssl` of Python, which reads files; and
    whatever is over OpenSSL. An OpenSSL provider of our own is not made: there is one, over
    PKCS#11.

## What was considered and left out

- **A `KeyStore` for Java.** It would need names, certificates and a way to list them. A
  `KeyManager` for one key is what TLS needs, and `SunPKCS11` has the rest.
- **ML-DSA and Ed448.** No TLS stack of the seven languages signs a handshake with them
  through these interfaces today.
- **ECDH.** It is another operation, and other keys.
- **Asynchronous signing.** None of the interfaces that are shipped has it.
- **Repeating a *Sign* whose answer was lost.** It would change nothing in the server, but it
  is an operation the rules of 0014 do not repeat; the program can say so in its
  policy of retries.

## Consequences

- A TLS server has one call to the KMS for each full handshake, and none while the KMS does
  not answer.
- The tests make a real handshake with the key in the test server in Rust, Java and Go, and
  prove in C# that `CopyWithPrivateKey` still fails: the day it does not, the page changes.
- None of it has been measured on a real server. The verifications get one row, a digest
  signed with PKCS#1 v1.5, which was the only request here that they did not have.
