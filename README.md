# KMIPKit

The documentation in **English** ·
[Español](https://garaguv.github.io/KMIPKit/es/) ·
[Français](https://garaguv.github.io/KMIPKit/fr/) ·
[Italiano](https://garaguv.github.io/KMIPKit/it/) ·
[Deutsch](https://garaguv.github.io/KMIPKit/de/) ·
[Português (Brasil)](https://garaguv.github.io/KMIPKit/pt-BR/) ·
[Русский](https://garaguv.github.io/KMIPKit/ru/) ·
[简体中文](https://garaguv.github.io/KMIPKit/zh-Hans/) ·
[日本語](https://garaguv.github.io/KMIPKit/ja/) ·
[한국어](https://garaguv.github.io/KMIPKit/ko/)

A client library for **KMIP**, the OASIS Key Management Interoperability
Protocol: the protocol key managers and HSMs speak, so that an application
can create, find, use and retire keys that never leave the server
([what KMIP is, in one page](docs/kmip.md)).

One library written in Rust, and the same library from **C**, **Java**, **C#**,
**C++**, **Python**, **Go** and **Node.js**.

> **Status: version 1.6.0; the first stable release was 1.0.0.**
> Each package (Rust, C, Java, C#, C++, Python, Go, Node.js) has its own version, changelog and tag, and CI builds and
> publishes its releases ([versions and releases](docs/releases.md)); 1.3.0 is the first of Node.js. Every
> operation of KMIP 2.0, 2.1 and 3.0 is implemented and tested, and the OASIS
> test cases are read and written: they cover 56 of the 64 a client sends
> ([testing](docs/testing.md)); three real servers have been tested so far (Cosmian KMS
> 5.31.0, Utimaco ESKM 8.54.9, and the PQCToday KMIP server 0.17.0, of KMIP 3.0). The interface
> is settled: only a MAJOR version breaks a program, though
> [a MINOR may be stricter](docs/releases.md#where-a-minor-may-be-stricter); 1.5.0 is the one that went further
> ([why](docs/decisions/0084-one-way-in-the-eight-languages.md), [what to change](docs/upgrading-to-1.5.0.md)).
> [What exists and what does not](docs/evaluating/README.md) is written
> down for those who have to approve it.

## What it does

| | |
|---|---|
| KMIP versions | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). The client speaks the first version in the server's list, its order of preference, that it also has. KMIP 1.x is not supported. |
| Operations | Every one in the specification: the 64 a client sends (*Create*, *Get*, *Locate*, *Encrypt*, *Sign*, *Re-key*, *Certify*...), and answering the 5 a server can send (*Notify*, *Put*, *Query*, *Discover Versions*, *Set Endpoint Role*). |
| Encodings | TTLV (binary), JSON and XML. |
| Transports | TLS on port 5696, and HTTPS. TLS is OpenSSL's: TLS 1.2 and 1.3, mutual TLS, PEM and PKCS#12. |
| Client | Blocking, and asynchronous on tokio. Reconnects, by default repeats only requests that only read, pools of connections, batches. |
| Envelope encryption | From 1.1.0 on: bytes, fields of a database and files sealed in the program with a key of their own that a KMS key protects, bound to a context; the KMS key rotated without encrypting the data again. From 1.2.0 on, [columns of a database](docs/field-encryption.md) sealed and opened by JPA, Entity Framework Core, SQLAlchemy or `database/sql`; from 1.3.0 on, their rows [found by an exact value](docs/blind-index.md), and what that reveals. A documented format with test vectors ([envelope encryption](docs/envelope.md)). |
| Post-quantum keys | Over KMIP 3.0: sign with ML-DSA and share a secret with ML-KEM, the private keys never leaving the server, with [an example in every language](docs/post-quantum.md). |
| JSON Web Tokens | From 1.3.0 on: signed with a key that never leaves the KMS, through the JWT library the program already has where it takes a signer, and the public keys as a JWK Set, with [an example in every language](docs/jwt.md). |
| Keys for TLS and certificates | From 1.3.0 on: a private key that never leaves the KMS, as the platform wants one: `crypto.Signer` in Go, a JCA provider in Java, `RSA` and `ECDsa` in C# (and, from 1.4.0 on, a type for Ed25519), `cryptography` in Python, and [how in every language](docs/platform-keys.md), with what does not work. |
| Keys for a cloud | From 1.3.0 on: a key of the KMS wrapped by the KMS itself in the form that AWS KMS, Azure Key Vault and Google Cloud KMS import ([bring your own key](docs/byok.md)). The import itself has not been tried in any of them. |
| Keys of tapes | From 1.6.0 on: the barcode and the key identifier of a tape as attributes of its key, as the *Tape Library Client* profile of KMIP asks ([the keys of tapes](docs/tape.md)). |
| Another server | From 1.3.0 on: every key of a KMIP server moved to another, wrapped on the way, in a run that can be rehearsed and stopped, with a report and the table of new identifiers ([moving keys](docs/transfer.md)). Of the real servers, it has been run on Cosmian KMS and Utimaco ESKM. |
| Certificates | From 1.3.0 on (1.2.0 of crypto-agility for Rust, C and Go): which of those in the KMS end soon, with an exit status for a monitor, and their renewal for the same key or a new one, the old one kept ([certificates](docs/certificates.md)). |
| When it fails | Every error says whether the server refused (`KMIP server: ...`) or the library had no answer to act on (`KMIPKit: ...`), its kind and, when the library can tell, a hint of what to check. Requests can be validated and previewed before they are sent; traces show every message without its secrets; the library's logs, off by default, show what it does ([diagnostics](docs/diagnostics.md)). |
| Servers that are not strict | The default is what KMIP says. What a particular server needs beyond that is a setting, off unless asked for, of the connection or of one call; a server's **profile** (`profiles::cosmian_kms("5.30.0")`) sets those one product at one version needs; `client.detect_profile()` asks the server which profile it needs, without applying it, and a profile for a server the library does not have can be loaded from a file ([profiles](docs/profiles.md), [the format](docs/profiles/format.md)). Each vendor's additions are tables of their own. |

It is a client. It is not a KMIP server or a proxy, and it contains no
cryptographic algorithm of its own: keys are made and used by the server,
and TLS is OpenSSL's. [Scope, and when not to use it](docs/evaluating/adoption.md).

## Languages

| Language | It needs | Install | Guide |
|---|---|---|---|
| Rust | Rust 1.94 or later, OpenSSL 3 with its headers | `cargo add kmipkit` ([crates.io](https://crates.io/crates/kmipkit)) | [docs/rust.md](docs/rust.md) |
| C | A C11 compiler | A prebuilt archive of the [release `v1.6.0`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0) | [docs/c-abi.md](docs/c-abi.md) |
| Java | Java 22 or later (no JNI) | `io.github.kmipkit:kmipkit` (Maven Central); from 1.1.0 on the C library is inside | [docs/java.md](docs/java.md) |
| C# (.NET) | .NET 8 (LTS) or later (NativeAOT compatible) | `dotnet add package KmipKit` ([NuGet](https://www.nuget.org/packages/KmipKit)); from 1.1.0 on the C library is inside | [docs/csharp.md](docs/csharp.md) |
| C++ | A C++20 compiler, CMake 3.21+ | The sources of the [release `v1.6.0`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0), built with CMake, and the C library (`-DKMIPKIT_CPP_FETCH_C=ON` fetches it, from 1.1.0 on) | [docs/cpp.md](docs/cpp.md) |
| Python | Python 3.10 or later | `pip install kmipkit` ([PyPI](https://pypi.org/project/kmipkit/)) | [docs/python.md](docs/python.md) |
| Go | Go 1.24 or later, with cgo | `go get github.com/garaguv/KMIPKit/bindings/go@v1.6.0`, and the C library (`go run .../cmd/kmipkit-library` fetches it, from 1.1.0 on) | [docs/go.md](docs/go.md) |
| Node.js | Node.js 22.13 or later; ES modules or CommonJS, with the types of TypeScript | `npm install kmipkit` (npm), new in 1.3.0; the C library is inside ([which systems](docs/node/install.md#from-npm)) | [docs/node.md](docs/node.md) |

Every language has every operation of KMIP with all its fields, its own guide
and examples, and the same verification of a server. Of the rest of the Rust
library each has nearly all: [what each language has](docs/languages.md)
says it, row by row. C, Java, C#, C++, Python, Go
and Node.js call one native library, `kmipkit_c`, which is the Rust library behind a C
header; none of them adds a dependency beyond its language's standard
library.

The C library is published as archives on GitHub, for Linux (x86-64,
arm64), macOS (arm64, x86-64) and Windows (x86-64); the Python wheels for
those five platforms carry it inside. Elsewhere, or for a commit that is
not released, the library is built from this repository, which needs a
Rust toolchain and OpenSSL with its headers.
[Platforms and requirements](docs/platforms.md) has the systems and
versions that are tested; [versions and releases](docs/releases.md#what-a-release-contains)
what each release contains and how to check a download.

[Crypto-agility](docs/agility.md), policies about keys and algorithms that are
kept outside the program, is a package of its own in each of the eight
languages, `kmipkit-agility`. It is optional.

## The KMIP profiles it covers

A profile says which part of KMIP a client or a server has, and OASIS publishes test cases for
each. These are the client profiles of *KMIP Profiles* 2.0, 2.1 and 3.0, and how many of the
mandatory cases of each pass: the library sends the requests of the case with its own typed calls, over
TLS, and reads the answers.

<!-- The table below is written by `cargo xtask client-profiles`. -->

| Client profile | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 |
|---|---|---|---|
| Baseline Client | 13 of 13 | 13 of 13 | 21 of 21 |
| HTTPS Client | 1 of 1 | 1 of 1 | 1 of 1 |
| XML Client | 1 of 1 | 1 of 1 | 1 of 1 |
| JSON Client | 1 of 1 | 1 of 1 | 1 of 1 |
| Symmetric Key Lifecycle Client | 3 of 3 | 3 of 3 | 3 of 3 |
| Basic Symmetric Key Foundry Client | 4 of 4 | 4 of 4 | 4 of 4 |
| Intermediate Symmetric Key Foundry Client | 4 of 4 | 4 of 4 | 4 of 4 |
| Advanced Symmetric Key Foundry Client | 4 of 4 | 4 of 4 | 4 of 4 |
| Asymmetric Key Lifecycle Client | 3 of 3 | 3 of 3 | 3 of 3 |
| Basic Cryptographic Client | 21 of 21 | 21 of 21 | 22 of 22 |
| Advanced Cryptographic Client | 18 of 18 | 18 of 18 | 18 of 18 |
| RNG Cryptographic Client | 1 of 1 | 1 of 1 | 1 of 1 |
| Opaque Managed Object Store Client | 1 of 1 | 1 of 1 | 1 of 1 |
| Storage Array with Self-Encrypting Drives Client | 3 of 3 | 3 of 3 | 3 of 3 |
| Tape Library Client | 3 of 3, [with the attributes of tapes](docs/client-profiles.md#tape-library-client) | 3 of 3, [with the attributes of tapes](docs/client-profiles.md#tape-library-client) | 3 of 3, [with the attributes of tapes](docs/client-profiles.md#tape-library-client) |
| AES XTS Client | 2 of 2 | 2 of 2 | 2 of 2 |
| Quantum Safe Client | 2 of 2 | 2 of 2 | 2 of 2, with OpenSSL 3.5 or later |
| PKCS#11 Client | in part, 1 of 1 | in part, 1 of 1 | in part, 1 of 1 |

<!-- End of the table of the client profiles. -->

- **It is what the tests of this project show, and not a certificate**: nobody else has checked it.
- It is with [these TLS settings](docs/client-profiles.md#the-tls-settings). By default the client
  also offers cipher suites that the profiles do not list.
- *In part*: something that the profile asks for is not there, or is for the program to do:
  [what, and why](docs/client-profiles.md#what-is-not-claimed).
- The profiles of a server are not here: the library is a client.

[Clause by clause, with the test of each](docs/client-profiles.md).

## A first request

Connect with mutual TLS, have the server make an AES key, and encrypt with
it. The key never leaves the server:

```rust
use kmipkit::Client;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};
use kmipkit::transport::tls::TlsConfig;

// The server is verified with ca.pem; the client proves who it is with a
// certificate of its own.
let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
let mut client = Client::builder("kms.example.com").tls(tls).connect()?;

let key = client
    .create_aes_key(256)
    .name("payments")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?
    .unique_identifier;
client.activate(&key).send()?;

let gcm = CryptographicParameters::new()
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96) // in bits
    .tag_length(16) // in bytes: GCM needs both
    .random_iv(true); // the server makes the IV
let encrypted = client.encrypt(&key, b"the data to protect").parameters(gcm).send()?;
```

No tags, no TTLV, no batch items: every operation of the specification has
a call of this shape. A first program in [C](docs/c-abi.md),
[Java](docs/java.md), [C#](docs/csharp.md), [C++](docs/cpp.md), [Python](docs/python.md), [Go](docs/go.md)
and [Node.js](docs/node.md) is at the top of each guide.

### Try it now, without a KMIP server

The repository has the small server its own tests use. It answers *Create*,
*Register*, *Get*, *Get Attributes*, *Locate*, *Activate*, *Revoke*,
*Deactivate*, *Destroy*, the four attribute operations, *Re-key*, *Re-key Key
Pair*, *Encrypt*
and *Decrypt* (a XOR with the key, not cryptography), *Discover Versions*
and *Query*
([how](docs/testing.md#the-fake-server)), and keeps its keys in memory:
enough for a first request, not a server to keep keys in. You need Rust and OpenSSL's headers (on Debian and
Ubuntu, the packages `libssl-dev` and `pkg-config`).

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

```text
ready 38221 39661
```

It wrote certificates in `/tmp/kmipkit-certs` and listens on the first port
it printed (yours will be another) until its input is closed. In a second
terminal, in the same directory, run
[`quickstart.rs`](crates/kmipkit/examples/quickstart.rs), a whole program
that connects, creates a key, reads it back and destroys it:

```bash
export KMIP_PORT=38221
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
cargo run -p kmipkit --example quickstart
```

```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

Against your own server, set `KMIP_HOST` and the three files to its own.
From there:

- The guide of your language starts from a program like this one and goes
  on to everything else: [Rust](docs/rust.md), [C](docs/c-abi.md),
  [Java](docs/java.md), [C#](docs/csharp.md), [C++](docs/cpp.md), [Python](docs/python.md), [Go](docs/go.md),
  [Node.js](docs/node.md).
- Complete programs, one per task (connecting, the life of a key,
  encrypting, signing, exporting a wrapped key, certificates, pools,
  diagnostics), are in
  [`crates/kmipkit/examples/`](crates/kmipkit/examples/README.md), and in
  [C](crates/kmipkit-ffi/examples/README.md),
  [Java](bindings/java/examples/README.md),
  [C#](bindings/csharp/examples/README.md),
  [C++](bindings/cpp/examples/README.md),
  [Python](bindings/python/examples/README.md),
  [Go](bindings/go/examples/README.md) and
  [Node.js](bindings/node/examples/README.md).

## Where to go next

| You | Start at |
|---|---|
| Write Rust | [docs/rust.md](docs/rust.md) |
| Write C, or a binding for another language | [docs/c-abi.md](docs/c-abi.md) |
| Write Java, C#, C++, Python, Go or JavaScript | [docs/java.md](docs/java.md), [docs/csharp.md](docs/csharp.md), [docs/cpp.md](docs/cpp.md), [docs/python.md](docs/python.md), [docs/go.md](docs/go.md), [docs/node.md](docs/node.md) |
| Look for one operation | Its page, with a basic and an advanced example, in [Rust](docs/rust/operations.md), [C](docs/c/operations.md), [Java](docs/java/operations.md), [C#](docs/csharp/operations.md), [C++](docs/cpp/operations.md), [Python](docs/python/operations.md), [Go](docs/go/operations.md) or [Node.js](docs/node/operations.md) |
| Have never used KMIP | [What KMIP is](docs/kmip.md) and the [glossary](docs/glossary.md) |
| Have to approve it as a dependency (security, legal, architecture, risk) | [docs/evaluating/](docs/evaluating/README.md): each question answered in a few lines, with the evidence |
| Want to know what has passed against a real server, check by check, in your language | [The table of the verifications](docs/verification-table.md) |
| Want to know what a server really does | [`verifications/`](verifications/README.md): some 620 checks against any KMIP server, written as a report. [The one of Cosmian KMS 5.31.0](docs/interop/cosmian-kms-5.31.0.md) |
| Use it in Spring Boot or ASP.NET Core | [The starter](docs/java/spring-boot.md): `kmipkit.*` in `application.yml`, a pool, health; [`KmipKit.AspNetCore`](docs/csharp/aspnetcore.md): `AddKmipKit`, health, the Data Protection key ring sealed with a KMS key |
| Manage the keys of a KMS as infrastructure | [Terraform](docs/terraform.md): the provider `kmipkit/kmip`, for Terraform and OpenTofu, on any KMIP server |
| Give pods keys and secrets of a KMS, or declare its keys in a cluster | [Kubernetes](docs/kubernetes.md): an operator, and a provider for the Secrets Store CSI Driver |
| Have OpenSSL, nginx, SSH or Java use the keys of a KMS | [PKCS#11](docs/pkcs11.md): a module that turns PKCS#11 into KMIP; the keys never leave the KMS |
| Keep the root key of your data in AWS in your own KMIP server | [An external key store of AWS KMS](docs/aws-external-key-store.md), with the sample proxy of AWS and the PKCS#11 module |
| Write policies and code with help in the editor | [Editors](docs/editors.md): JSON Schemas for any editor, plugins for VS Code and the JetBrains IDEs |
| Take a password, a token or a certificate of the configuration from the KMS | [Secrets in a program's configuration](docs/config-secrets.md): Spring Boot, .NET, Python, Go, Node.js, or any program with `kmipkit run` |
| Manage keys, encrypt files or check policies from a terminal or a script | [`kmipkit`](docs/cli.md), the command line: `kmipkit key create --name k --activate`, `--json` for scripts |
| Have a server KMIPKit has no profile for | [`kmipkit-probe`](docs/probe.md): measures what it needs and writes its profile. A command and a function, in every language |
| Want to change KMIPKit | [CONTRIBUTING.md](CONTRIBUTING.md), [docs/architecture.md](docs/architecture.md) and [docs/branching.md](docs/branching.md); everyone follows the [code of conduct](CODE_OF_CONDUCT.md) |
| Found a vulnerability | [SECURITY.md](SECURITY.md) |

Everything else is in the index, [docs/README.md](docs/README.md). The
whole documentation, with a sidebar and search, is also a website, in English
and in nine other languages: <https://garaguv.github.io/KMIPKit/>. English is the source, and
no native reader has reviewed the translations yet.

## What is in the repository

| Path | Contents |
|---|---|
| `crates/kmipkit` | The Rust library. |
| `crates/kmipkit-ffi` | The C ABI: the library `kmipkit_c`, its headers (generated from the Rust source) and the C examples. |
| `crates/kmipkit-probe` | The [probe](docs/probe.md), which measures what a server needs and writes its profile: a crate and a program, and part of the C library. |
| `crates/kmipkit-cli` | The [command line](docs/cli.md) `kmipkit`, for administrators and scripts. |
| `crates/kmipkit-pkcs11` | The [PKCS#11 module](docs/pkcs11.md). |
| `crates/kmipkit-kubernetes` | The [operator and the CSI provider](docs/kubernetes.md) for Kubernetes. |
| `crates/kmipkit-agility`, `crates/kmipkit-agility-ffi` | [Crypto-agility](docs/agility.md): policies kept outside the program, a package of its own, and its C ABI. |
| `bindings/` | The Java, C#, C++, Python, Go and Node.js bindings, on the C ABI, those of crypto-agility, the Spring Boot starter, the package for ASP.NET Core and the [Terraform provider](docs/terraform.md) (`go-terraform`). |
| `ides/` | The [plugins](docs/editors.md) for VS Code and the JetBrains IDEs. |
| `verifications/` | Programs that verify what a KMIP server does and write it as a report: one per language, the same checks. |
| `spec/` | Tables extracted from the OASIS specification: the one source of every protocol number, in every language. |
| `vendors/` | Tables of what each vendor's product adds to KMIP. |
| `profiles/` | The server profiles: what settings each product, at each version, needs, and why. |
| `fuzz/` | Fuzzers for everything the library reads from the network. |
| `tests/vectors/oasis/` | The 609 test cases OASIS publishes with KMIP, unchanged. |
| `crates/xtask`, `crates/kmipkit-test-server` | The repository's tooling (code generation, checks) and the server of the tests. |
| `crates/kmipkit-bench` | How fast the library is: the program behind [docs/performance.md](docs/performance.md). |
| `crates/kmipkit-oasis-player` | Plays the OASIS test cases against a server and says which pass ([docs/oasis-player.md](docs/oasis-player.md)). |
| `docs/` | The guides, the pages for evaluators, the developer documentation and the decision records; `docs/website/`, how they become [the website](https://garaguv.github.io/KMIPKit/). |

To build and test everything Rust in it (Rust 1.94 or later, OpenSSL):

```bash
cargo build --workspace --locked
```

```bash
cargo test --workspace --locked
```

[docs/testing.md](docs/testing.md) says what the tests check and how each
binding is tested.

## License

[Apache License, Version 2.0](LICENSE). The licenses of what it depends on,
and what it contains itself, are in
[docs/evaluating/licensing.md](docs/evaluating/licensing.md).
