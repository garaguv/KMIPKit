# 0087. The OpenSSL inside the packages is one that OpenSSL supports

**Status:** Accepted · 2026-12-27, from KMIPKit 1.5.1 on.

## Context

Where the system has no OpenSSL that a library can use, a package carries one inside
([which](../releases.md#openssl-in-the-prebuilt-libraries)). It is compiled from the source in
the crate `openssl-src`. Up to 1.5.0 it was OpenSSL 3.6.3, and the line 3.6 has had no support since
November 2026. Nothing said so: `cargo-deny` looks for advisories of the crates, and
`openssl-src` [publishes none](https://github.com/alexcrichton/openssl-src-rs/issues/293) for the OpenSSL
in it.

Read on 27 December 2026, on [OpenSSL's page](https://openssl-library.org/source/) and on
[crates.io](https://crates.io/crates/openssl-src/versions):

| Line | Support ends | Newest | In the newest `openssl-src` of the line |
|---|---|---|---|
| 4.1 | 23 November 2027 | 4.1.1, 1 December 2026 | 4.1.0 (`400.1.0`, 9 December) |
| 4.0 | 14 May 2027 | 4.0.4, 1 December 2026 | 4.0.4 (`400.0.3`, the same day) |
| 3.5, LTS | 8 April 2030 | 3.5.10, 1 December 2026 | 3.5.5 (`300.5.5`, 27 January) |

The crate follows the newest line only. Its `300.x` have
[no more versions](https://github.com/alexcrichton/openssl-src-rs/issues/299), and `openssl-sys`
0.9.119 takes `400.x` alone.

## Decision

- **OpenSSL 4.0.4, by `openssl-src` 400.0.3.** It is the newest of a line with support, today. 4.1.0 is
  not: 4.1.1 corrects it.
- **When the next version of OpenSSL comes, the crate's newest line**, if it has that line's newest patch. Then
  4.1, and 4.2, which OpenSSL's [plan](https://openssl-library.org/roadmap/index.html) makes the next
  LTS, in April 2027.
- **It is asked every day.** `cargo xtask openssl` reads the table of releases of OpenSSL's page, and fails if what
  `Cargo.lock` has is of a line that is not there, is not its newest, or the last day of its support has passed; and if the
  lock file of the image for Kubernetes has another. [`openssl.yml`](../../.github/workflows/openssl.yml) runs it
  daily and on every pull request that changes a lock file: an update can bring one that is behind. A release does not wait
  for it, since an urgent fix of KMIPKit may come when the crate has no newer OpenSSL. The hook before a push
  does not run it: it makes no request to the network.
- **The tests run with it.** The same workflow runs the tests of the crates with the OpenSSL inside,
  since that of the machine of each other test is another.
- **The OpenSSL of the system is not touched.** The library still takes any from 3.0 on, and Linux
  uses its own wherever it did.

## What was considered

- **3.5 LTS, compiled by the workflows of a release** from the archive that OpenSSL signs
  (`OPENSSL_DIR`, `OPENSSL_STATIC`). It has the longest support, and does not depend on when the crate comes out. It
  also is a build of our own for each platform of a release (glibc and musl, macOS, Windows with its assembler, the Terraform
  provider, the image for Kubernetes), and who compiles KMIPKit with `vendored-openssl` would still get another
  OpenSSL, that of the crate. **It is the way out**: taken when OpenSSL has published a fix that reaches a client of TLS and, two weeks
  later, the crate has it in no line with support. The daily check says since when.
- **A copy of `openssl-src` of our own, with 3.5.** `openssl-sys` 0.9.119 does not take it, and a crate published
  on crates.io cannot ask for a copy that is not there.
- **To stay in 3.6.3.** It lacks what OpenSSL has corrected since June 2026.

## What OpenSSL 4 changes for KMIPKit

From its [notes](https://github.com/openssl/openssl/blob/openssl-4.0.4/NEWS.md), its
[migration guide](https://docs.openssl.org/4.0/man7/ossl-guide-migration/) and the two sources, compared:

| | With 4.0.4 inside |
|---|---|
| Versions of TLS, suites offered by default (those of TLS 1.2 and three of TLS 1.3), security level (2) | The same as 3.6.3 |
| Groups offered by default | The same, and three more: `SecP256r1MLKEM768`, `curveSM2MLKEM768` and `curveSM2`. The first shares of keys are of the same two |
| Signature algorithms offered by default | The same, and `sm2sig_sm3`, the last |
| Suites that can be asked for | Two more of TLS 1.3, `TLS_SM4_GCM_SM3` and `TLS_SM4_CCM_SM3` |
| Groups of TLS that [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422) took out (P-224, `secp256k1`, `sect*`...) | Gone. They were never offered by default; a list that names one is refused, with its name. A FIPS provider of 3.x brings its own groups, and with it those it has stay |
| An EC key with the parameters of a curve that has no name | Not read. One with those of a known curve is |
| SSLv3 | Gone. The crate had always left it out |
| Engines | Gone. KMIPKit has never used one, but a configuration of OpenSSL (`OPENSSL_CONF`) with a line `engines` is read only as far as that line, without an error: [a warning](../upgrading-to-1.5.1.md#what-is-not-there-any-more) |
| The interface of the providers | The same, with three functions more, which nobody has to have: the [PKCS#11 module as a provider](0064-openssl-provider.md) and a [FIPS provider](../fips.md#what-each-package-can-use) of 3.x go on |

## Consequences

- **It is a PATCH.** No function, setting or default of KMIPKit changes. What goes is of OpenSSL, was
  never on by default, and is refused by its name. What comes is offered beside what there was, and the
  [upgrade page](../upgrading-to-1.5.1.md#what-a-connection-offers) says how to leave it out.
- The tests of macOS already ran with OpenSSL 4, the newest that Homebrew has. Now Linux and Windows have it too.
- Whoever compiles KMIPKit with `vendored-openssl` gets what their own `Cargo.lock` has: a new one takes the crate's
  newest version, 4.1.0 today.
- What was measured with 3.6.3 goes on saying so where it was not measured again.
