# kmipkit-pkcs11

A PKCS#11 module whose tokens are KMIP servers, 2.0, 2.1 or 3.0. A program that
speaks PKCS#11 (OpenSSL, nginx, SSH, Java) uses the keys of the KMS without
changing its code, and the keys never leave the KMS.

```sh
export KMIP_CONFIG=/etc/kmipkit/config.yaml     # that of the command line kmipkit
pkcs11-tool --module ./libkmipkit_pkcs11.so --list-objects
ssh -o PKCS11Provider=./libkmipkit_pkcs11.so user@host
```

It signs with RSA (PKCS#1 v1.5, PSS) and with the curves P-256, P-384 and P-521, and
encrypts with AES (CBC, GCM). It makes and destroys nothing.

It is also a provider of OpenSSL 3 and 4, for the TLS of Python, Node.js and nginx, on Windows
and macOS too.

The guide, with the configuration of each program:
[docs/pkcs11.md](https://github.com/garaguv/KMIPKit/blob/main/docs/pkcs11.md). Why it
is as it is:
[decision 0055](https://github.com/garaguv/KMIPKit/blob/main/docs/decisions/0055-pkcs11-module.md).
The changes: [CHANGELOG.md](CHANGELOG.md). Licence: Apache-2.0. The released files have
OpenSSL inside, under its own (`LICENSE-OpenSSL.txt`), but for those for Linux named `system-openssl`: they use
the OpenSSL 3 of the system, with its FIPS provider if the system has it on
([which to take](https://github.com/garaguv/KMIPKit/blob/main/docs/pkcs11.md#with-the-openssl-of-the-system)).
