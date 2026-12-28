# 0064. The PKCS#11 module is also a provider of OpenSSL

**Status:** Accepted · 2026-12-25. Amends
[0060](0060-platform-keys.md) (point 10) and
[0055](0055-pkcs11-module.md) (point 4: the module exports a second symbol)

## Context

The TLS of Python and of Node.js is an OpenSSL that takes no key from the program: a key
comes from a file or from a *provider*. On Linux the project pkcs11-provider, a package of
the distributions, goes between OpenSSL and our PKCS#11 module, and a file with the address
of the key is enough. For Windows and macOS nobody distributes that provider, and so a TLS
server in Python or Node.js could not have its key in the KMS there. 0060 had said that no
provider of our own would be made, because there was one.

It was tried first with a key in memory: the Python of python.org and the Node.js of
nodejs.org load a provider on both systems, and their handshakes use it.

## Decision

1. **The provider is in the file of the PKCS#11 module**, which exports a second function,
   `OSSL_provider_init`. It is the same configuration, the same connections and the same
   check of each signature, and one file less to install. The two do not share a session:
   a program that ends PKCS#11 does not end its TLS.
2. **It reads a key and signs with it, and nothing else.** It has three things of OpenSSL: a
   reader of the PEM file with the address, the keys (RSA, and EC on P-256, P-384 and P-521),
   and their signature. Everything else is of the default provider, which has to be
   first in the configuration.
3. **The file is that of pkcs11-provider**, with the same label and the same address of
   RFC 7512. One made for it is read here, if it names the key with `token`, `object` and
   `id`. Anything more is refused and not passed over: the key might be another. The PIN is
   never in it.
4. **No address on the command line.** `pkcs11:` in place of a file, and `openssl -key FILE`,
   go through another interface of OpenSSL (`OSSL_STORE`), and so does .NET's
   `SafeEvpPKeyHandle.OpenKeyFromProvider`. pkcs11-provider has it, and goes on being what
   they need. To make it here would double the provider for systems where the other exists.
5. **The unsafe code is in a module of its own**, `src/provider/mod.rs`, which only turns
   the types of OpenSSL into those of Rust. What reads the file and what signs has no
   `unsafe`, and its own tests. No panic gets out.
6. **OpenSSL never sees the private key**, nor is told that it is there and cannot be had:
   asked for the private part, the provider says no, and OpenSSL signs with it.
7. **The headers of OpenSSL are not used.** The numbers and the types of the interface are
   written in that file. They are fixed for all of OpenSSL 3 and 4, and the module has an
   OpenSSL of its own inside, whose headers are not those of the program.
8. **It signs only with the keys that its configuration names** (added on 2026-12-28, for 1.6.0). The file of a key
   only says which key of the KMS it is, so who configures the program says which of them it may be: the
   section of `openssl.cnf` that names the module has `keys`, a list of
   addresses, and without it no key may be used. `keys = *` is what 1.4.0 and 1.5.0 did. The list is
   there and not in the configuration of the servers, because it is of the program and not of the
   KMS: two programs with the same client may be allowed different keys. An older module does not look at it.

## What was considered and left out

- **A package of pkcs11-provider for Windows and macOS.** It is a project in C that others
  keep; we would have to build it, sign it and follow its security for two systems.
- **A library of its own.** The same code, with another name to install, publish and document.
- **OpenSSL's older interface, the engines.** OpenSSL 4 has none.

## Consequences

- A Python that has no OpenSSL 3 cannot: that of python.org for 3.10 has 1.1.1.
- A Python or a Node.js built with BoringSSL, or a macOS program that only loads libraries
  signed by its own team, cannot load it either.
- The interface is tried with the OpenSSL that each program has, from 3.0 to 4.1, since
  there is no compiler that checks it.
- On Linux there are now two ways. The [page](../pkcs11.md#which-provider) says which
  program takes which.
