# Evaluating KMIPKit

For the people who approve a dependency and will never write a line with
it. Each reviewer's question is answered here in a few lines, with a link
to the evidence: a file, a command you can run, a job of the continuous
integration. Where the project has no answer, this page says so.

Everything here describes the repository as it is at the commit you are
reading; nothing is a plan.

| Page | For |
|---|---|
| This one | Everyone: the answers in short, and the list of what does not exist |
| [Adoption](adoption.md) | Tech lead: scope, fit, cost to learn, cost to leave |
| [Security](security.md) | Application security: threat model, attack surface, fuzzing, `unsafe`, CI checks |
| [Stack](stack.md) | Application security: how much of the caller's stack a call uses, measured |
| [Supply chain](supply-chain.md) | Application security, architecture: the dependency tree, building and verifying |
| [Preparing an audit](audits.md) | Compliance: what PCI DSS, NIS2, DORA, ISO 27001 and the ENS ask, what the library gives and what stays with you; the evidence; what the project is under the Cyber Resilience Act |
| [Licensing](licensing.md) | Legal, open-source office: licences, notices, patents, cryptography |
| [Governance](governance.md) | Third-party risk: maintainer, releases, stability, support, privacy |

## The answers in short

### Tech lead: does it fit, is it mature, what does it cost to learn and to leave?

- **What it is.** A KMIP client for KMIP 2.0, 2.1 and 3.0: every
  operation, TTLV, JSON and XML, over TLS and HTTPS, from Rust, C, Java,
  C#, C++, Python, Go and Node.js. Not a server, not KMIP 1.x, not a cryptographic library
  ([scope](adoption.md#what-it-is-and-what-it-is-not)).
- **Maturity.** The 66 operations of KMIP 2.0, 2.1 and 3.0 are tested in the
  eight languages, with every field, against a server of the tests
  ([how](../testing.md#every-operation-with-every-field)), and the 609 OASIS
  test cases are read and written in Rust. Real servers do not have them all,
  and were tried with fewer. Young in every other way. Version 1.6.1 (the
  first stable release was 1.0.0); history since 2026-12-07, three real
  servers tested ([interop](../interop/README.md)). The interface is settled:
  from 1.0.0 on, only a MAJOR release breaks a program, though [a MINOR may be
  stricter](../releases.md#where-a-minor-may-be-stricter)
  ([stability](governance.md#stability)).
- **Cost to learn.** One call shape for every operation, a guide per
  language that starts from a program that runs, a program per task
  ([adoption](adoption.md#what-it-costs-to-learn)).
- **Cost to leave.** Low. Keys stay in the server as standard KMIP
  objects; identifiers are the server's text. Only data sealed with
  [envelope encryption](../envelope.md) is in a format of the library's,
  which is [documented](../envelope/format.md). A sketch of an interface of your own that hides it is in
  [adoption](adoption.md#keeping-it-behind-an-interface-of-your-own).
- **When not to use it:** [the list](adoption.md#when-not-to-use-it).

### Architecture board: is it coherent with our stack, what does it bring in, does it duplicate something?

- **One core.** The Rust library is the only implementation. C is the
  same library behind a generated header; Java, C#, C++, Python, Go and Node.js call that C
  library with their language's own mechanism. No logic is written twice
  ([diagram](adoption.md#one-core-under-every-language),
  [architecture](../architecture.md)).
- **What it brings in.** OpenSSL: the system's, when built from source and in
  the Linux archives of a release; built in, in the macOS and Windows
  archives and in the packages of the other languages
  ([which and why](../releases.md#openssl-in-the-prebuilt-libraries)). In
  Rust, 15 linked crates (21 with the optional asynchronous client). In
  Java, C#, C++, Python, Go and Node.js: one native library and no other package
  ([the tree, justified](supply-chain.md#the-dependency-tree)).
- **What it does not bring.** No HTTP library, no logging library (its
  logs go to the `log` facade, to the logger the program chooses), no
  serialization framework, no async runtime unless asked for.
- **Duplication.** Built from source, it uses the OpenSSL you already
  have; the [prebuilt files that have it built
  in](../releases.md#openssl-in-the-prebuilt-libraries) carry a copy of their
  own. In a product that is rustls-only it adds OpenSSL, by
  a recorded decision ([0008](../decisions/0008-tls-with-openssl.md)).
- **Platforms.** Tested on Linux, macOS and Windows on every change;
  Rust 1.94+, Java 22+, .NET 8+, C++20, Python 3.10+, Go 1.24+, Node.js 22.13+
  ([platforms](../platforms.md)).

### Application security: vulnerability history, supply chain, attack surface, transitive dependencies?

- **History.** No vulnerability reported; no audit; the history of
  the repository is days old, so the absence proves little
  ([security](security.md#summary)).
- **Disclosure.** Private reporting through GitHub; one maintainer, no
  committed response time ([`SECURITY.md`](../../SECURITY.md)).
- **Attack surface.** What a peer can make it parse: TTLV, JSON, XML,
  HTTP/1.1 and KMIP messages; TLS itself is OpenSSL's. With the feature
  `profile-files`, also the files of profiles and of vendors a program loads. All of it bounded
  in size, depth and time ([what is read](security.md#what-is-read-from-the-network)).
- **Fuzzing.** Twelve fuzzers over all of that, on every change and every
  night ([`fuzz.yml`](../../.github/workflows/fuzz.yml),
  [how](security.md#how-it-is-fuzzed)); the files of crypto-agility, a
  package apart, are not fuzzed.
- **`unsafe`.** Refused by the compiler in the library but in one file (from 1.5.0 on), a few
  calls that the crate `openssl` does not have: the state of the FIPS module, a nonce that the
  module makes, a key derivation, and a revocation list given as text. Confined, besides, to the
  two crates of the C ABI (the library's and that of crypto-agility), where no panic crosses into C and the test program runs
  under sanitizers, and to the PKCS#11 module ([the boundary](security.md#unsafe-and-the-boundary-with-other-languages)).
- **Secrets.** Erased from memory when freed, where the library controls
  it; never in traces or `Debug` output; the limits are listed
  ([secrets.md](../secrets.md)).
- **Supply chain.** crates.io only, lock file committed, `--locked`
  builds, cargo-deny daily against RustSec, Dependabot weekly, actions
  pinned by commit, CodeQL, SonarCloud and zizmor. No secret in any workflow that
  checks a change; the release workflow has those of the registries that
  need one, each in a GitHub environment: four for Maven Central, and, not set
  yet, those of the editors' marketplaces and of the Terraform registries;
  crates.io, PyPI, npm and NuGet take trusted publishing, without a secret
  ([policy](supply-chain.md#the-policy-and-who-enforces-it),
  [CI](security.md#what-ci-checks)).
- **Verifying a build.** Every file of a release has its SHA-256 in
  the checksums of its package and a build provenance attestation signed by
  GitHub, which `gh attestation verify` checks, and every release but those
  of the two editor plugins up to 1.2.0 has an SBOM
  ([checking a download](../releases.md#checking-a-download)); or you
  build the commit you reviewed
  ([how](supply-chain.md#building-from-source-and-checking-what-you-built)).

### Legal and open-source office: licence, attribution, patents, export?

- **Licence.** Apache-2.0 for everything in the project
  ([`LICENSE`](../../LICENSE)).
- **Dependencies.** Those of the library, all available under MIT or
  Apache-2.0; no copyleft in what is linked; enforced by a job
  ([the list](licensing.md#the-licences-of-the-dependencies)). The Terraform
  provider, a program apart, has [modules under
  MPL-2.0](licensing.md#the-terraform-provider-and-the-image-for-kubernetes).
- **Attribution.** No `NOTICE` file and no copyright headers exist;
  collect the dependencies' notices with your usual tool
  ([details](licensing.md#the-licence-of-kmipkit)).
- **Patents.** The Apache-2.0 grant from contributors. KMIP itself is an
  OASIS standard under OASIS's IPR policy, which the project cannot speak
  for ([details](licensing.md#kmip-and-patents)).
- **Export.** It implements no cryptographic algorithm of its own. It uses
  OpenSSL's, for TLS and, on the program's side, for envelope encryption
  (AES-256-GCM), hashes, HMAC and the verification of signatures. No
  classification has been obtained ([the facts](licensing.md#cryptography-for-an-export-or-compliance-review)).
- **Third-party content.** OASIS test cases and tables extracted from the
  OASIS specification are in the repository, under OASIS's terms, and are
  not linked into programs ([what and where](licensing.md#what-is-in-the-repository-that-is-not-kmipkits)).

### Third-party risk: who maintains it, what support, telemetry, privacy?

- **Maintainer.** One person. No organisation named behind it
  ([governance](governance.md#who-maintains-it)). Contributions by pull
  request, signed off, under a code of conduct
  ([how changes are made](governance.md#how-changes-are-made)).
- **Continuity.** Apache-2.0, and everything needed to build, test and
  regenerate the library is in the repository.
- **Support.** The issue tracker, best effort. No contract, no response
  times ([support](governance.md#support)).
- **Releases.** Seventeen packages, and eight of crypto-agility, each with its
  own version, changelog and tag, built and published by CI. Eleven releases of
  five of them (Rust, C, Java, Python and Go), from 0.1.0 to 1.6.0, besides
  fixes; six of the profile probe, and two fixes; seven of C# and C++ and of the
  crypto-agility of Java, C#, C++ and Python, from 1.0.0 on, and six of the
  crypto-agility of Rust, C and Go, which has no 1.4.0; six of the command line, and
  five of the integrations with frameworks, besides fixes, from 1.1.0 on; four
  of the plugins of the editors, 1.1.0, 1.2.0, 1.5.0 and 1.6.0, and a fix; four, from 1.3.0 to
  1.6.0, of Node.js and its crypto-agility and of the PKCS#11 module, and a fix; three,
  1.3.0, 1.5.0 and 1.6.0, and two fixes, of the Terraform provider and the image for Kubernetes. 1.6.0
  is of every package; 1.5.1 before it and the last, 1.6.1, are fixes of all but the plugins of the editors ([releases](governance.md#releases-and-versions)).
- **Telemetry.** None. It connects only to the server it is given, and
  reads and writes only the files it is given
  ([privacy](governance.md#privacy-and-telemetry)).
- **Known to work with.** Three server products, with a report of each in this
  repository and every difference found; a program to produce the same report for yours
  ([interop](../interop/README.md)).

## Known gaps

In one place, so that nobody has to discover it. Each line links to where
the current state is described.

| A reviewer will look for | State today |
|---|---|
| A release, a tag | 1.6.1, of all but the plugins of the editors. Before it, 1.6.0 of every package, 1.5.1, of all but the plugins of the editors, 1.5.0 of every package, and 1.4.0, 1.3.0, 1.2.0 and 1.1.0 of most of them; before those, 1.0.0 of each of the first fifteen, and 0.1.0, 0.2.0, 0.3.0 and 0.4.0 of five (Rust, C, Java, Python and Go), and 0.1.0 and 0.2.0 of the profile probe; C#, C++ and crypto-agility start at 1.0.0; the command line, the integrations with frameworks and the plugins of the editors at 1.1.0; Node.js, the Terraform provider, the image for Kubernetes and the PKCS#11 module at 1.3.0. A short history: all of December 2026. [Governance](governance.md#releases-and-versions) |
| Packages on crates.io, Maven Central, PyPI, NuGet, npm; a Go module tag | Published with each release: the crate `kmipkit`, `io.github.kmipkit:kmipkit`, the Python `kmipkit`, the NuGet `KmipKit`, the npm `kmipkit` (from 1.3.0 on, that one by hand), the Go module by its tag; the C library, and the sources of the C++ binding, as archives on their GitHub releases. No system package (deb, rpm, Homebrew). [Releases](../releases.md#registries) |
| Signed artifacts, checksums, an SBOM, SLSA provenance | Every release has checksums, a build provenance attestation signed by GitHub and an SBOM (the two editor plugins, after 1.2.0); PyPI's files an attestation each; the jars on Maven Central a GPG signature by the project's release key. SLSA Build L2 by the project's own reading. [Supply chain](supply-chain.md#slsa) |
| A second maintainer; an organisation; adopters | None named. [Governance](governance.md#who-maintains-it) |
| Review of every change by a second person | No. Contributions come as pull requests that the maintainer reviews; the maintainer's own changes come as pull requests too, with the checks passed, and nobody else approves them. [Governance](governance.md#how-changes-are-made) |
| Stable or long-term-support branches, backports | None. A release can be stabilised on a `release/` branch (a freeze: fixes, documentation and release preparation only) and a published version fixed from its tag on a `hotfix/` branch, both protected; no long-lived line exists. [Branching](../branching.md) |
| A compatibility promise | SemVer by compatibility: only a MAJOR release breaks a program, though [a MINOR may be stricter](../releases.md#where-a-minor-may-be-stricter); the C library's ABI number says whether binaries fit. [Stability](governance.md#stability) |
| A support contract, response times | None. [Governance](governance.md#support) |
| An external security audit, a bug bounty | None. [Security](security.md#known-gaps) |
| A record of vulnerabilities handled | None yet to show. |
| FIPS 140 validation | None: the module is OpenSSL's. Tests with its FIPS provider, on Linux; what is not an approved service. [FIPS 140](../fips.md) |
| A statement of conformance to a KMIP profile | The project's own, for clients, clause by clause and with the test of each; nobody else has checked it. [The KMIP client profiles](../client-profiles.md) |
| More than two real servers tested | Five: Eviden KMS (formerly Cosmian KMS) 5.31.0, Utimaco ESKM 8.54.9, the PQCToday KMIP server 0.17.0, a laboratory server of KMIP 3.0 only, the server of PyKMIP 0.11.0, of KMIP 2.0, and keytend-kmip-server 0.10.0-rc.1, a server for tests. [Interop](../interop/README.md) |
| Tests against XML, or against KMIP 3.0 over JSON or HTTPS, on a real server | On one, keytend-kmip-server 0.10.0-rc.1, which is a server for tests. The other servers tested offer no XML, and KMIP 3.0, where they have it, only in TTLV over TLS. |
| Benchmarks | On two small machines of AWS (2 processors each): the library's own time, and the transports, profiles, batches, connections and concurrency against a server that answers at once and against Eviden KMS 5.30.0. Not yet for C nor the Java, C#, C++, Python, Go and Node.js bindings, nor on machines big enough to find the library's own limit with many connections. [Performance](../performance.md) |
| A `NOTICE` file, copyright headers, a contributor licence agreement | None; contributions are signed off under the DCO instead. [Licensing](licensing.md#the-licence-of-kmipkit) |
| An export classification | None obtained. [Licensing](licensing.md#cryptography-for-an-export-or-compliance-review) |
| Static analysis of the Java, C, C# and C++ code | CodeQL covers Rust and the workflows; SonarCloud covers Rust, Python, Go, TypeScript and the workflows. What SonarCloud does with the C# and the C++ has not been checked. [Security](security.md#sonarcloud) |
| Hosted API documentation | Rust: docs.rs builds it from the published crate. Go: pkg.go.dev, from the module. Java: the Javadoc is a jar on Maven Central, not a site of the project. C, C#, C++, Python and Node.js: none hosted apart from their guides, which are on [the website](https://garaguv.github.io/KMIPKit/) with the rest of the documentation; and `cargo doc` in a clone. [API references](../README.md#api-references) |

## Checking it yourself

In a clone, with Rust and OpenSSL installed. Each command is the evidence
for a line above:

| To check | Run |
|---|---|
| What the library links | `cargo tree -p kmipkit -e normal,no-proc-macro --locked` |
| The licence of each crate | `cargo tree -p kmipkit-ffi -e normal --locked --prefix none --format "{p} {l}"` |
| That the library has `unsafe` in one file only | `grep -rnw "unsafe" crates/kmipkit/src` (`module.rs`, and comments), `unsafe_code = "deny"` in `crates/kmipkit/Cargo.toml`, and `cargo xtask check`, which refuses a second file |
| Every use of cryptographic code | `grep -rn "openssl::" crates/*/src`; Java and .NET hash the long messages they sign ([licensing](licensing.md#cryptography-for-an-export-or-compliance-review)) |
| That nothing is typed by hand that should be generated | `cargo xtask check`, `cargo xtask codegen --check`, `cargo xtask ffi --check` |
| That it works on your system | `cargo test --workspace --locked` |
| Who wrote it, and when | `git shortlog -sn`, `git log --reverse --format=%ad --date=short` |
| What a server of yours does with it | `cargo run -p kmipkit-verify -- --host <server> --ca ... --cert ... --key ...` ([`verifications/`](../../verifications/README.md)) |
