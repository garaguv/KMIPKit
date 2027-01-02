# Licensing

What licence KMIPKit has, what licences come with it, what else is in the
repository, and the facts about cryptography that an export or compliance
review asks for. This page states facts; it is not legal advice.

## Summary

| Question | Answer |
|---|---|
| Licence of KMIPKit | Apache License 2.0, for all of it: the Rust library, the C ABI, the bindings, the tools. One [`LICENSE`](../../LICENSE) at the root. |
| Licences of what the library depends on | MIT or Apache-2.0, every one. No copyleft licence (GPL, LGPL, MPL...) in what is linked. The [Terraform provider](#the-terraform-provider-and-the-image-for-kubernetes), a program apart, has modules under MPL-2.0. |
| Is there a `NOTICE` file? | No. |
| Patents | Apache-2.0 carries a patent grant from each contributor (its section 3). |
| Does it contain cryptography? | No algorithm of its own. TLS and everything cryptographic it does on the client go through OpenSSL: the system's, or, in [many of the files of a release](../releases.md#openssl-in-the-prebuilt-libraries), one built in. |
| Third-party material in the repository | The OASIS test cases and tables extracted from the OASIS specification, under OASIS's terms. They are not part of what a program links. |

## The licence of KMIPKit

Apache License, Version 2.0. Where it is declared:

| Where | What it says |
|---|---|
| [`LICENSE`](../../LICENSE) | The text of the licence, unmodified. |
| `Cargo.toml` (`[workspace.package]`) | `license = "Apache-2.0"`, inherited by every crate. |
| `crates/kmipkit/LICENSE` | A copy of the text, which `cargo package` puts in the crate published on crates.io. |
| `bindings/java/pom.xml` | `<license><name>Apache-2.0</name>`; the build copies the root `LICENSE` into the jar and the sources jar as `META-INF/LICENSE`. |
| `bindings/csharp/src/KmipKit/KmipKit.csproj` | `<PackageLicenseExpression>Apache-2.0</PackageLicenseExpression>`; `dotnet pack` copies the root `LICENSE` into the `.nupkg`. |
| `bindings/cpp/LICENSE` | A copy of the text, which goes in the source archive of a release. |
| `bindings/python/pyproject.toml` | `license = "Apache-2.0"`, with a copy of the text in `bindings/python/LICENSE` |
| `bindings/go/LICENSE` | A copy of the text, where Go's tools look for it. |
| `bindings/node/package.json` | `"license": "Apache-2.0"`, with a copy of the text in `bindings/node/LICENSE` |

What a reviewer will notice, said here first:

- **No `NOTICE` file.** Apache-2.0 asks redistributors to keep one if it
  exists; none does.
- **No copyright line.** The appendix of `LICENSE` is the unfilled
  template, and source files carry no copyright or SPDX header. The
  copyright belongs to the authors of the commits; the bindings' manifests
  name them "The KMIPKit contributors".
- **No contributor licence agreement; a sign-off instead.** There is no
  CLA. Contributions are under Apache-2.0 by its section 5 ("Submission of
  Contributions"), and from commit `300a3a8` (2026-12-10) on, every
  commit is signed off under the [Developer Certificate of Origin
  1.1](https://developercertificate.org), except merge commits and
  Dependabot's; CI checks the commits of each pull request the same way
  ([CONTRIBUTING](../../CONTRIBUTING.md#signing-off-commits-dco);
  [decision 0026](../decisions/0026-branches-and-contributions.md)). The
  commits before it carry no sign-off; every one of them has the
  maintainer as its author ([governance](governance.md#who-maintains-it)).

## The licences of the dependencies

The crates a program links when it uses the library, with the asynchronous
client and profile files included (the 32 of [the dependency tree](supply-chain.md#the-native-library-of-the-other-languages),
on Linux):

```bash
cargo tree -p kmipkit-ffi -e normal --locked --prefix none --format "{p} {l}"
```

| Licence expression | Crates |
|---|---|
| `MIT OR Apache-2.0` (also written `MIT/Apache-2.0`, `Apache-2.0 OR MIT`) | `arraydeque`, `bitflags`, `cfg-if`, `foreign-types`, `foreign-types-shared`, `itoa`, `libc`, `log`, `openssl-macros`, `pin-project-lite`, `proc-macro2`, `quote`, `roxmltree`, `saphyr-parser`, `serde_core`, `serde_json`, `socket2`, `syn` (two versions), `thiserror`, `thiserror-impl`, `tokio-openssl`, `zeroize` |
| `Apache-2.0` | `openssl` |
| `MIT` | `bytes`, `mio`, `nix`, `openssl-sys`, `tokio`, `zmij` |
| `Unlicense OR MIT` | `memchr` |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | `unicode-ident` (used only by the compiler; the Unicode licence covers the character tables it carries) |

Every one can be taken under MIT or Apache-2.0. Without the asynchronous
client, `bytes`, `mio`, `pin-project-lite`, `socket2`, `tokio` and
`tokio-openssl` are not there; without profile files (the Rust library
by default), `arraydeque`, `saphyr-parser`, `thiserror`, `thiserror-impl`
and the second `syn`. `nix` is there on Linux and macOS only.

MIT and Apache-2.0 both ask that their notice travel with copies. If you
ship a binary that contains KMIPKit, your usual tool for collecting the
notices of Rust crates (for example `cargo about` or `cargo license`)
collects these; the project does not ship a ready-made attribution file.

### How CI keeps the licences to this list

[`deny.toml`](../../deny.toml) allows four licences and nothing else:
`Apache-2.0`, `MIT`, `Unicode-3.0` and `Zlib`. A crate that cannot be taken
under one of them fails the `cargo-deny` job
([`dependencies.yml`](../../.github/workflows/dependencies.yml)), which
runs on every change and every day, over the whole workspace: the library,
the tools and the tests.

`Zlib` is there for the repository's tooling, not for the library:
`crates/xtask` reads the OASIS `.docx` files with a zip library. The policy
has nine exceptions, each for one crate, and none of those crates is in the
library:

| Crate | Licence | Where it is |
|---|---|---|
| `libfuzzer-sys` (LLVM's fuzzing engine) | `NCSA` | The fuzzers of `fuzz/` |
| `encoding_rs`, `matchit` | `BSD-3-Clause` | The image for [Kubernetes](../kubernetes.md), which has their text |
| `ar_archive_writer` | `Apache-2.0 WITH LLVM-exception` | Only builds that image |
| `libloading` | `ISC` | The build of the [PKCS#11 module](../pkcs11.md), which does not use it: the linker leaves it out |
| `ring`, `rustls-webpki`, `untrusted` | `ISC` | The tests and the example of a [TLS server whose key is in the KMS](../platform-keys.md) |
| `subtle` | `BSD-3-Clause` | The same |

### OpenSSL

Built from source, KMIPKit links to the OpenSSL of the system it is built
on; it does not contain or redistribute OpenSSL. The exception is the
feature `vendored-openssl`, which builds OpenSSL in. These files of a
release are made so, and contain OpenSSL
([which and why](../releases.md#openssl-in-the-prebuilt-libraries)): the
macOS and Windows archives of the C libraries, of the probe and of the
command line; the Python wheels; the jars, the NuGet packages and the npm
packages; the Terraform provider, the PKCS#11 module (but not its archives
`-system-openssl`, from 1.5.0 on) and the image for Kubernetes. That
OpenSSL comes from the crate `openssl-src` (`MIT/Apache-2.0`), which
carries its source; the version is in `Cargo.lock`, and the `README.txt`
of each macOS and Windows archive of the C libraries names it. OpenSSL 3.0 and later are themselves under
Apache-2.0. If you distribute OpenSSL with your product, inside one of
those files or beside it, its licence is yours to comply with, as for any
program that uses TLS.

### The bindings

No binding has a run-time dependency, so there is no other licence to
list: Java uses the JDK, C# the libraries of .NET, and C++, Python, Go and Node.js
their standard libraries ([what each binding adds](supply-chain.md#what-each-binding-adds)).
The tools that build and test them (Maven's plugins, JUnit, the .NET SDK, xUnit, CMake, hatchling,
pytest, ruff, mypy) are not distributed with the library.

### The Terraform provider and the image for Kubernetes

These two are programs apart, with dependencies of their own that no other
package has:

- **The [Terraform provider](../terraform.md)** is built with HashiCorp's
  modules for providers (`terraform-plugin-framework`, `terraform-plugin-go`
  and what they bring). HashiCorp's own, all but `go-hclog` (MIT), are under
  the Mozilla Public License 2.0, a copyleft licence that covers their files;
  they are used unchanged. All the modules are in
  `bindings/go-terraform/go.mod` and in the SBOM of the release. Its section
  3.2 asks who gives the program to say where the source of those files is:
  `LICENSE-third-party.txt`, in the zip of each platform after 1.3.0, has the
  licence of every Go module and the address of its source.
- **The [image for Kubernetes](../kubernetes.md)** has some two hundred crates
  under the licences `deny.toml` allows; their texts are in the image, in
  `LICENSE-third-party.txt`.

## What is in the repository that is not KMIPKit's

| Path | What it is | Whose, and under what |
|---|---|---|
| `tests/vectors/oasis/` | The 609 XML test cases OASIS publishes with the KMIP *Profiles* and *Test Cases* of 2.0, 2.1 and 3.0, copied unchanged. Used by the tests only. | Copyright © OASIS Open. The OASIS documents allow copying "in whole or in part, without restriction of any kind, provided that the above copyright notice and this section are included"; the [folder's README](../../tests/vectors/oasis/README.md) has the sources. |
| `spec/` | The names and numbers of KMIP's tags, enumerations and masks, as CSV, extracted from the OASIS specifications. The library's constants are generated from them. Two tables more have those of PKCS#11, taken from its headers. | The same documents. `spec/sources.csv` has the SHA-256 of each. The headers of PKCS#11, one of OASIS and one in the public domain, are in [`spec/README.md`](../../spec/README.md). |
| `vendors/cosmian/` | The names and numbers of what Eviden KMS (formerly Cosmian KMS) adds to KMIP, taken from its public repository; each row says where from. | Cosmian's product; see [`vendors/README.md`](../../vendors/README.md) for the rule on what may be published there. |
| `verifications/vendors/` | What the documentation of two servers says they support, rewritten as data: Cosmian's public documentation, and Utimaco's *ESKM User Guide* (Document No. 2021-0046). | A description of each document, with its source. |

The OASIS specification documents themselves are not in the repository.

## KMIP and patents

KMIP is an OASIS standard. Its specification states that it "is provided
under the RF on RAND Terms Mode of the OASIS IPR Policy" and refers to the
KMIP Technical Committee's page for any patent disclosures
(<https://www.oasis-open.org/committees/kmip/ipr.php>). This project is not
a member of that committee and cannot speak for it; whether implementing
KMIP touches anyone's patents is a question for that page and for your
counsel. What the project gives is what Apache-2.0 gives: a patent licence
from its contributors for their contributions.

## Cryptography, for an export or compliance review

The facts, checked in the code:

- **KMIPKit implements no cryptographic algorithm.** There is no cipher,
  hash, signature, key derivation or random number generator written in its
  source: each is OpenSSL's. `grep -rn "openssl::" crates/*/src`
  lists every use of cryptographic code of the crates.
- **What the library calls OpenSSL for**, on the program's own machine:
  - TLS 1.2 and 1.3 connections (as a client, and as a server only in the
    optional listener), and reading X.509 certificates, private keys and
    PKCS#12 archives for them (`transport/`);
  - [envelope encryption](../envelope.md), which encrypts and decrypts data
    in the program: AES-256-GCM, HKDF-SHA-256, KBKDF with HMAC-SHA-256, SHA-256
    and random keys (`envelope.rs`, and `module.rs` for its suite 2);
  - [blind indexes](../blind-index.md): HMAC-SHA-256 and a random key
    (`blind_index.rs`);
  - [signing tokens](../jwt.md) and [signing with a key of the
    KMS](../platform-keys.md): the server signs; the library hashes long
    messages (SHA-256, SHA-384, SHA-512), checks the signature with the
    public key (RSA, ECDSA, EdDSA, ML-DSA) and computes the SHA-256 that names a
    key (`signing.rs`, `jws.rs`);
  - [taking a key to a cloud](../byok.md): reading the cloud's public key;
    the server wraps the key (`byok.rs`);
  - random identifiers (`byok.rs`, `transfer.rs`) and a constant-time
    comparison of two byte strings (`secret.rs`, `envelope.rs`).
- **What "encrypt" means in its interface.** `client.encrypt(...)`,
  `sign(...)`, `create_aes_key(...)` are requests to the KMIP server. The
  computation happens on the server; the library carries the request and
  the answer. Only `Envelope`, `BlindIndex` and what is built on them
  compute on the program's side.
- **Other packages compute too**, with OpenSSL as well:
  [crypto-agility](../agility.md) signs and verifies policies and hashes
  them; the [PKCS#11 module](../pkcs11.md) hashes, verifies signatures and gives
  random bytes;
  the [command line](../cli.md) seals and opens files with the envelope. The
  Java and C# packages hash with Java and .NET a message of more than 1 MiB that
  they [sign with a key of the KMS](../platform-keys.md).
- **Key material passes through it.** A program can ask the server for a
  key (*Get*, *Export*) or send it one (*Register*, *Import*). The library
  then holds that key in memory for as long as the program keeps it
  ([secrets.md](../secrets.md)).
- **Some prebuilt files carry OpenSSL** ([the list](#openssl)); a build
  from source, and the Linux archives of the C libraries, the probe and the
  command line, link the system's.
- **The verification programs are different.** `verifications/` (the
  programs that test a server) do compute with OpenSSL on their own side,
  to check the server's answers. They are test tools, not part of the
  library.

So the library is software that uses cryptography from OpenSSL, for
transport security and to encrypt data in the program, and manages keys held
elsewhere. The project has not
obtained an export classification and has filed no notification with any
authority; if your organisation needs one, the list above is what it
starts from.

What the project is under the European Cyber Resilience Act is in
[Preparing an audit](audits.md#the-cyber-resilience-act).

## Names

KMIPKit is not affiliated with or endorsed by OASIS, nor by any vendor
whose product is named in this repository. Product names are used to say
what was tested.
