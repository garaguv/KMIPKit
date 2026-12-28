# Upgrading from 1.5.0 to 1.5.1

1.5.1 changes the OpenSSL that KMIPKit carries inside: 4.0.4 in place of 3.6.3, whose line has no
support ([why this one](decisions/0087-the-openssl-inside-has-support.md)). No function changes, nor what a
program has to write. **Update every package of KMIPKit that a program uses.**

It is for who uses a package that [has OpenSSL inside](releases.md#openssl-in-the-prebuilt-libraries): the
Python wheels; the Terraform provider, the image for Kubernetes and the PKCS#11 module, but for its archives
`-system-openssl`; on macOS and Windows, everything prebuilt; and on Linux the packages of Java, C# and Node.js where the
system has no OpenSSL 3, or with `KMIPKIT_OPENSSL=bundled`. The rest uses the OpenSSL of the system, which has its own updates.
`openssl_version()`, in the form of each language, says which one a program runs with
([configuration](configuration.md#the-library-inside-the-packages)).

## What it corrects

A [listener](configuration.md#listeners) of the program, and a central server of crypto-agility, let in a client that
comes back with a TLS ticket of its last connection, which was refused. They give no tickets now, so every
connection makes a whole handshake. A program changes nothing.

**The fix is in the native libraries.** Who installs `kmipkit_c` or `kmipkit_agility_c` apart, as in C, C++ and Go, or
chooses the file by hand in any language ([`KMIPKIT_LIBRARY` and its like](configuration.md#the-library-inside-the-packages)),
takes 1.5.1 of them too. Those of 1.5.0 have the same ABI: they load, without the fix.

## What a connection offers

The versions of TLS, the suites and the least strength that OpenSSL asks for are the same. A program that does not
set `groups` nor `signature_algorithms` offers what it did, **and four things more**:

| | More than with 3.6.3 |
|---|---|
| Key exchange groups | `SecP256r1MLKEM768` and `curveSM2MLKEM768`, after `X25519MLKEM768`; and `curveSM2`, after P-521 |
| Signature algorithms | `sm2sig_sm3`, the last |

The keys it sends first are of the same two groups, `X25519MLKEM768` and `x25519`. A server that has one of the
new groups and prefers it can choose it: then the TLS details of the client give another group than before. Those
of SM2 have no name there yet, and are a number: `0x11ee` is `curveSM2MLKEM768`, and `0x0029` is `curveSM2`.

To offer the groups that 1.5.0 did, and the same first keys, set `groups` to this, which is what OpenSSL 3.6.3 had
by default (`?` leaves a group out if the provider in use does not have it):

```text
?*X25519MLKEM768/?*x25519:?P-256/?x448:?P-384:?P-521/?ffdhe2048:?ffdhe3072
```

## What is not there any more

What OpenSSL 4 took out was not offered by default, and a program meets it only if it asked for it:

| What | In 1.5.1, with OpenSSL inside | What to do |
|---|---|---|
| A list of `groups` that names an old curve of TLS: P-192, P-224, `secp256k1`, `sect283k1` and the others that [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422) took out | Refused before connecting, by its name: `the key exchange group "secp256k1" is not one this OpenSSL has` | Take it out of the list. If the KMS has no other, use a library that links [the system's OpenSSL](configuration.md#the-library-inside-the-packages), while it has them. With the FIPS provider of an OpenSSL 3 the groups are those of that provider, which has P-224 and some `sect` curves still. |
| A private key of the client, in PEM, on an elliptic curve written with its parameters and that is none of the known ones | `the private key cannot be read as PEM` | Make another key. One with the parameters of a known curve, such as P-256, is read as before. |
| SSLv3 | KMIPKit speaks TLS 1.2 and 1.3 only, and never had it | Nothing |

> [!WARNING]
> **A configuration of OpenSSL with a line `engines = ...`** (the file that `OPENSSL_CONF` names). OpenSSL 4 has
> no engines: it stops at that line, says nothing, and does not read what comes after it in the same section. If the
> lines of the FIPS provider or `alg_section` come after, **they no longer count**, and the program goes on
> without them. Take the line out. Then ask **from inside the program**, with [`fips_state()`](fips.md#asking-the-library) in
> its language, whether the module is in use. The command `kmipkit fips-state` speaks of its own OpenSSL, which on Linux is
> that of the system, and not of the one inside a Python wheel.

The FIPS provider of an OpenSSL 3 works with the OpenSSL 4 inside, with the
[same limits as before](fips.md#what-each-package-can-use): it serves one OpenSSL in each process, a static program loads
none, and the PKCS#11 module with OpenSSL inside reads no configuration.
