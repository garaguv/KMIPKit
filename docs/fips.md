# FIPS 140 and KMIPKit

What to do when a program has to use cryptography validated under FIPS 140,
and what of KMIPKit fits in that and what does not.

> **KMIPKit has no FIPS 140 certificate, and this page does not say that a
> program with it complies.** FIPS 140 certifies a cryptographic *module*, in
> one version and on the platforms it was tested on. KMIPKit has no
> cryptography of its own: OpenSSL does it, and the module that can be
> validated is OpenSSL's *FIPS provider*. Whether a system complies is for its
> auditor to say.

## Which OpenSSL is validated

| Version of the FIPS provider | NIST's page of its certificate | Standard | Ends |
|---|---|---|---|
| 3.5.9, with ML-KEM and ML-DSA | [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586) | FIPS 140-3, level 1 | 12 November 2031 |
| 3.1.2 | [4985](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985) | FIPS 140-3, level 1 | 10 March 2030 |

Seen on 26 December 2026; NIST's pages are what counts. The version of each is
what [OpenSSL](https://openssl-corporation.org/blog/fips-provider-3-5-9-validated-post-quantum-included.html)
[says](https://openssl-library.org/news/fips-cve/index.html): NIST's page of 5586 does not write it.
Certificates of FIPS 140-2 went to NIST's
[historical list](https://csrc.nist.gov/projects/fips-140-3-transition-effort) in September 2026. Some Linux
distributions have certificates for their own OpenSSL: ask yours.

A provider compiled from the same source, by you or by this project's
continuous integration, **is not a validated module**. The certificate's security policy
says how it has to be built, installed and run.

## Running a program with it

1. Install the validated provider as its security policy says, and configure
   OpenSSL to use it and no other:

   ```ini
   # openssl.cnf
   config_diagnostics = 1
   openssl_conf = openssl_init
   .include /usr/local/ssl/fipsmodule.cnf

   [openssl_init]
   providers = provider_sect
   alg_section = algorithm_sect

   [provider_sect]
   fips = fips_sect
   base = base_sect

   [base_sect]
   activate = 1

   [algorithm_sect]
   default_properties = fips=yes
   ```

   `fipsmodule.cnf` is the file `openssl fipsinstall` writes. If the file is
   not the system's own, `OPENSSL_CONF` names it, and `OPENSSL_MODULES` the
   folder of `fips.so`.
2. Check that it is on: `openssl list -providers` names `fips` and `base`
   only, and `openssl md5 /dev/null` fails.
3. In Java, C# and Node.js on Linux, set `KMIPKIT_OPENSSL=system`: the
   package's library that links the system's OpenSSL, and an error if there is
   none, not the other one in silence
   ([configuration](configuration.md#the-library-inside-the-packages)).
4. Give the client's identity in PEM, or in a PKCS#12 archive
   [with PBMAC1](#keys-and-archives-that-cannot-be-read).
5. Leave the TLS suites and groups as they are, or name approved ones. With
   the provider, OpenSSL offers no ChaCha20 and no `x25519` alone; the hybrid
   group `X25519MLKEM768` stays. A suite of TLS 1.3 named that it does not have is refused by its
   name, from 1.5.0 on. For a list such as CNSA 2.0 there are
   [settings, tried](tls-recipes.md).

The program itself can check it, and write it in its log: [below](#asking-the-library).

## Asking the library

From 1.5.0 on, a function says what the library runs with. It is the same, with the
same answer, in every language and in the [command line](cli.md):

| Rust | C | Java | C# | C++ | Python | Go | Node.js | Command line |
|---|---|---|---|---|---|---|---|---|
| `fips_state()` | `kmip_copy_fips_state()` | `Kmip.fipsState()` | `Kmip.FipsState()` | `fips_state()` | `fips_state()` | `FIPSState()` | `fipsState()` | `kmipkit fips-state` |

```console
$ kmipkit fips-state
FIPS module in use: yes
OpenSSL: OpenSSL 3.5.5 27 Jan 2026
fips=yes in the default properties: yes
provider "fips" loaded: yes, OpenSSL FIPS Provider 3.6.3
```

| Field, by its Rust name | What it says |
|---|---|
| `in_use` | Both `fips_by_default` and `provider_loaded`: what KMIPKit asks of OpenSSL goes to the module |
| `openssl_version` | The OpenSSL that the answer is about. In C, `kmip_openssl_version()` |
| `fips_by_default` | Whether the default properties of OpenSSL ask for `fips=yes`. A preference, `?fips=yes`, does not count |
| `provider_loaded` | Whether a provider with the name `fips` is loaded and active |
| `provider_name`, `provider_version` | What that provider says of itself. Its version, not that of OpenSSL, is the one a certificate names |

The [PKCS#11 module](pkcs11.md#safety) writes it in its log when it starts, and the health of
[Spring Boot](java/spring-boot.md#health) and [ASP.NET Core](csharp/aspnetcore.md#health) has `openssl`
and `fips`, the first two.

It gives facts of OpenSSL, and **it does not say that the module is validated nor that
the program complies**: no program can know it. A provider that you compiled gives
the same name and version as the one of a certificate. Compare the version with
[the certificate](#which-openssl-is-validated), and show how the module was built and
installed.

How to read it:

| `fips_by_default` | `provider_loaded` | What happens |
|---|---|---|
| Yes | Yes | The module is in use, also if the default provider is loaded too: OpenSSL takes nothing from it |
| Yes | No | Nothing works: no provider gives what is asked for. The file of the module is not where OpenSSL looks (`OPENSSL_MODULES`), or `fipsmodule.cnf` is not of that file |
| No | Yes | The module is there and nothing makes OpenSSL use it, or only it. Reported as not in use. Add `default_properties = fips=yes` |
| No | No | OpenSSL as it comes. Or a configuration that OpenSSL did not read, or not whole: OpenSSL 4, which the packages have inside from 1.5.1 on, [stops at a line `engines`](upgrading-to-1.5.1.md#what-is-not-there-any-more) |

**Which OpenSSL it is about.** The one of the library, always:

- *The library links the system's OpenSSL*: the system's configuration, or that of
  `OPENSSL_CONF`, as this process read it. Another program of the same machine, with
  other variables, may get another answer. So `kmipkit fips-state` speaks of
  the command line, not of your program: ask from inside your program.
- *The library has OpenSSL inside* (Python wheels, and the packages of Java, C# and
  Node.js where the system's is not used): that copy. It does not read the
  configuration of the system's OpenSSL, and so a system in FIPS mode does not turn the
  module on in it. `OPENSSL_CONF` and `OPENSSL_MODULES` do.
- *The language has an OpenSSL of its own* (the `ssl` module of Python, the `crypto` of Node.js,
  that of .NET on Linux), or its own cryptography (Java, Go): the answer says nothing of it. Ask it
  apart: `crypto.getFips()` in Node.js, for example.
- *Crypto-agility* (`kmipkit-agility`) is a library of its own. With the system's OpenSSL both
  use the same one; with OpenSSL inside, each has its copy, and both read the same
  configuration.
- *The [PKCS#11 module](pkcs11.md) of a release* has OpenSSL inside and reads no
  configuration: the module is never in use there.

OpenSSL reads its configuration once, when a process first uses it.

Tried on 26 December 2026, on Linux, with the provider of OpenSSL 3.6.3: the eight languages and
the command line with the system's OpenSSL 3.5.5; Python and Node.js also with a library that has
OpenSSL 3.6.3 inside. Both have another OpenSSL of their own, and the answer was that of the
library. The day after, the C library with OpenSSL 4.0.4 inside, which is that of 1.5.1, and the same
provider: in use. On macOS and Windows, only the tests without the module.

## What each package can use

"Tried" is what was run for this page, on 26 December 2026, with the provider
of OpenSSL 3.6.3 compiled from its source: the code of a provider, not a
validated module. On 27 December, with that provider alone and OpenSSL 4.0.4 inside: the tests of the
Rust crates `kmipkit` and `kmipkit-agility`, and those of the C library `kmipkit_c`.

| Package | On Linux | On macOS and Windows |
|---|---|---|
| The Rust crate; C and C++ from source | The system's OpenSSL and its provider. Tried: the tests of the crates, with OpenSSL 3.5.5 | The OpenSSL it is built with. Not tried |
| Archives of the C libraries, the command line, the probe | The system's | OpenSSL inside. Not tried |
| Java, C#, Node.js | The system's, with `KMIPKIT_OPENSSL=system`. The one with OpenSSL inside also took the provider that `OPENSSL_CONF` and `OPENSSL_MODULES` name. Tried: both, in npm 1.3.0 only | OpenSSL inside. Not tried |
| Python wheel | OpenSSL inside. Not tried. Or `KMIPKIT_LIBRARY`, with a library that links the system's | OpenSSL inside. Not tried |
| Go | What the C library it is given uses | The same |
| PKCS#11 module, the archives `-system-openssl` of a release, from 1.5.0 on, or built without `vendored-openssl` | The system's ([which file to take](pkcs11.md#with-the-openssl-of-the-system)). Tried, as a PKCS#11 module, with OpenSSL 3.5.5 and 3.0.13. [As a provider of OpenSSL](pkcs11.md#as-a-provider-of-openssl), **no**: with `fips=yes` OpenSSL does not take its keys. Tried | There is no archive. Not tried |
| PKCS#11 module, the other archives | **No.** They have OpenSSL inside and read no configuration of OpenSSL, on purpose ([decision 0055](decisions/0055-pkcs11-module.md)). Tried | **No**, for the same reason |
| Terraform provider, image for Kubernetes | No: on Linux they are static programs, which load no provider. Not tried | OpenSSL inside. Not tried |

An OpenSSL of one version with the provider of another is something OpenSSL
allows and the auditor has to accept. What OpenSSL
[says](https://github.com/openssl/openssl/blob/openssl-4.0.4/README-FIPS.md) of 4.0, which the packages
have inside from 1.5.1 on: a provider built from any validated version may be used with the library of any supported release from
3.0 on, future major ones too. The provider in the source of 4.0 itself has no certificate, and no package brings it.

**One OpenSSL for each process.** A library with OpenSSL inside, in a program that also uses the system's
OpenSSL, makes two of them, and a `fips.so` serves only the first that loads it. The other gets no
algorithm, and its configuration loads without an error (tried, with two copies of OpenSSL 3.5.5). So it
is with `kmipkit_c` and `kmipkit_agility_c` in one program, both with OpenSSL inside: the second that
starts says `cannot initialise OpenSSL` (tried with 4.0.4). It
is a limit of [OpenSSL's provider](decisions/0074-pkcs11-module-with-the-systems-openssl.md#what-was-considered-and-left-out).
Where a program uses FIPS, take the libraries that link the system's OpenSSL.

## What is not an approved service

With the provider on, everything KMIPKit asks of OpenSSL goes through it. That
an algorithm works there does not make each use of it *approved*.

- **Sealing an [envelope](envelope.md) with suite 1**, which is the default. It
  works, and the nonces are made outside the module. From 1.5.0 on there is
  [suite 2](#sealing-an-envelope), which makes them inside.
- **Checking an ECDSA signature, in 1.3.0 and before.** It used a function of
  OpenSSL that computes outside the provider. From 1.4.0 on it does not.
- **A policy signed with SM2 or SM3** ([crypto-agility](agility.md)): the
  provider does not have them, and the policy is refused.
- **A long message signed through Java or .NET** ([platform
  keys](platform-keys.md)): over 1 MiB, the hash is made by Java or .NET, which
  need a module of their own.

What the KMS does with its keys is the module of the KMS, and its certificate.

## Sealing an envelope

An envelope encrypts the data with AES-256-GCM, and
[NIST SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) (section 8.2) has the module itself make
the nonce. The [two suites](envelope.md#the-two-suites) differ in that:

- **Suite 1** makes it outside, from the data key and the number of the segment. It
  never repeats ([the arithmetic](decisions/0054-limits-of-a-reused-data-key.md)): what is missing
  is the approval, not the safety. OpenSSL
  [counts it as not approved](https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/).
- **Suite 2** (from 1.5.0 on) gives no nonce: OpenSSL makes it at random inside the provider, and
  KMIPKit reads which one it was. It derives its keys with KBKDF
  ([NIST SP 800-108](https://doi.org/10.6028/NIST.SP.800-108r1-upd1)), the function for deriving keys from a key.
  It is chosen with one setting, or with `kmipkit encrypt --suite 2`.

`fips_state()` says whether [the module is in use](#asking-the-library), not which suite an
envelope writes. What the FIPS provider of OpenSSL 3.6.3 answers, asked on 2026-12-26 from OpenSSL 3.5.5, with the
provider as `openssl fipsinstall` configures it and with `-pedantic`:

| What was asked | What it said |
|---|---|
| AES-256-GCM without giving a nonce, as suite 2 does: was the nonce made inside? (`iv-generated`) | Yes, 1 |
| The same giving the nonce, as suite 1 does | No, 0 |
| KBKDF, counter mode, HMAC-SHA-256, a key of 32 bytes: approved? (`fips-indicator`) | Yes, 1 |
| AES-256-GCM: approved? (`fips-indicator`) | It has no such answer for GCM: `iv-generated` is all it says |

The tests of the envelope in Rust, both suites and the test vectors of suite 2 among them, passed
with that provider, in both configurations; those of C, with the first. That is all that was measured. The provider
of 3.6.3 is not a validated module, and whether a system with suite 2 is
approved is for its laboratory to say.

What suite 2 does not change:

- **The nonce that encrypts the data key.** The client makes it, with OpenSSL's random
  generator, and sends it to the KMS, in both suites: some servers refuse the request without one. That
  encryption is made by the module of the KMS.
- **Opening** either suite is a decryption, which the rule of the nonce does not reach.
- **The [encrypted columns](field-encryption.md)** and the files of the
  [command line](cli.md) use the envelope, with the suite it is told.
- **What is already sealed** stays in its suite. To change it, open it and seal it again.

**Without an envelope**: *Encrypt* in the KMS (`client.encrypt(...)`), whose own module
can make the nonce. The data travels to the server, and the KMS has to have the certificate.

## Keys and archives that cannot be read

| The client's identity | With the FIPS provider |
|---|---|
| A PEM key without encryption, or `BEGIN ENCRYPTED PRIVATE KEY` | Works |
| A PEM key with `Proc-Type: 4,ENCRYPTED` | Refused: it needs MD5 |
| A PKCS#12 archive as most programs write it | Refused: its integrity check uses a key derivation the provider does not have |
| A PKCS#12 archive with PBMAC1 ([RFC 9579](https://www.rfc-editor.org/rfc/rfc9579)) | Works |

All tried, with the versions above. The error is `the PKCS#12 archive is
protected with an algorithm that the OpenSSL in use does not have` (or `the
encrypted private key`), and its detail names the algorithm. Up to 1.3.0 it
said that the password could be wrong. To write them again, on a machine
without the FIPS provider:

```console
$ openssl pkcs8 -topk8 -v2 aes-256-cbc -in old.key -out client.key
$ openssl pkcs12 -export -pbmac1_pbkdf2 -in client.pem -inkey client.key -out client.p12
```

`-pbmac1_pbkdf2` needs OpenSSL 3.4 or later. The same error comes without the
FIPS provider for an archive of an old program, protected with RC2: the
default provider does not have it either. Export it again.

## Two clauses that cannot both be met

The profiles of KMIP 2.1 (section 3.1.2) make two suites of TLS 1.2 mandatory:
`AES256-SHA256` and `AES128-SHA256`, in OpenSSL's names. In both the client
sends the secret encrypted with RSA and PKCS #1 v1.5, which
[NIST SP 800-131A](https://doi.org/10.6028/NIST.SP.800-131Ar2) disallows after 2023.

Tried with OpenSSL: they work with the provider as `openssl fipsinstall`
configures it, and **fail** with `openssl fipsinstall -pedantic`, which refuses
what is not approved. A program cannot follow that clause and be strict
with FIPS. TLS 1.3, or `ECDHE` with `AES-GCM` in TLS 1.2, works in both.

The clause is only for who offers TLS 1.2. A client set to TLS 1.3 and its two
suites meets the profiles without them:
[the KMIP client profiles](client-profiles.md#the-tls-settings).

## How it is tested

The job `fips` of [`ci.yml`](../.github/workflows/ci.yml) compiles OpenSSL 3.5.9
with its FIPS provider, turns it on, and runs with it the tests of the Rust
crates, of the C libraries and of the PKCS#11 module. It fails if the provider
is not really on. The tests that need a refused algorithm say that they were
not tried: among them the stores of policies and the central server from C, whose
test gives its identity in a PKCS#12 archive without PBMAC1 (those of Rust are
tried). It proves that the library works with that code; the provider compiled
there is not a validated module. The bindings of the other languages are not
tested with it.

The archive of the PKCS#11 module for Linux x86-64 linked to the system's OpenSSL is tried before it is released
([`pkcs11-build.yml`](../.github/workflows/pkcs11-build.yml)), in Debian 13, with a provider compiled the
same way: through its functions, and by `pkcs11-tool`, SSH and Java. That for arm64 is tried without the provider.
