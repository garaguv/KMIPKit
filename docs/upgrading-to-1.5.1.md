# Upgrading from 1.5.0 to 1.5.1

1.5.1 changes the OpenSSL that KMIPKit carries inside: 4.0.4 in place of 3.6.3, whose line has no
support ([why this one](decisions/0087-the-openssl-inside-has-support.md)). No function changes, nor what a
program has to write. **Update every package of KMIPKit that a program uses.**

It is for who uses a package that [has OpenSSL inside](releases.md#openssl-in-the-prebuilt-libraries): the
Python wheels; the Terraform provider, the image for Kubernetes and the PKCS#11 module; on macOS and
Windows, everything prebuilt; and on Linux the packages of Java, C# and Node.js where the system has no OpenSSL 3. The rest
uses the OpenSSL of the system, which has its own updates.
`openssl_version()`, in the form of each language, says which one a program runs with
([configuration](configuration.md#the-library-inside-the-packages)).

## What is not there any more

TLS 1.2 and 1.3 have the same suites, the same signature algorithms and the same defaults as before. What
OpenSSL 4 took out was not in them, and a program meets it only if it asked for it:

| What | In 1.5.1, with OpenSSL inside | What to do |
|---|---|---|
| A list of `groups` that names an old curve of TLS: P-192, P-224, `secp256k1`, `sect283k1` and the others that [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422) took out | Refused before connecting, by its name: `the key exchange group "secp256k1" is not one this OpenSSL has` | Take it out of the list. If the KMS has no other, use a library that links [the system's OpenSSL](configuration.md#the-library-inside-the-packages), while it has them. With the FIPS provider of an OpenSSL 3 the groups are those of that provider, which has P-224 and some `sect` curves still. |
| A private key of the client, in PEM, on an elliptic curve written with its parameters and that is none of the known ones | `the private key cannot be read as PEM` | Make another key. One with the parameters of a known curve, such as P-256, is read as before. |
| SSLv3 | KMIPKit speaks TLS 1.2 and 1.3 only, and never had it | Nothing |

> [!WARNING]
> **A configuration of OpenSSL with a line `engines = ...`** (the file that `OPENSSL_CONF` names). OpenSSL 4 has
> no engines: it stops at that line, says nothing, and does not read what comes after it in the same section. If the
> lines of the FIPS provider or `alg_section` come after, **they no longer count**, and the program goes on
> without them. Take the line out. Then ask with [`fips_state()`](fips.md#asking-the-library), or
> `kmipkit fips-state`, whether the module is in use.

The [FIPS provider](fips.md#what-each-package-can-use) of an OpenSSL 3 works with the OpenSSL 4 inside.
