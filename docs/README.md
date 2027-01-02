# KMIPKit documentation

Everything written about KMIPKit, by who reads it. The
[README](../README.md) at the root is the one-minute version. The same
pages, with a sidebar and search, are on the website:
<https://garaguv.github.io/KMIPKit/> ([how it is made](website/README.md)). It has
them in nine other languages too: the menu of the bar changes from one to
another ([translating](translating.md)). English is the source, and its pages are the ones
that count: no native reader has reviewed the translations yet.

From `2.0.0` onwards, the website keeps each `MAJOR.MINOR` line at its own
address (`/KMIPKit/v2.0/`, `/KMIPKit/v2.1/`, ...), serves the latest stable
line at `/KMIPKit/` as well, and publishes `main` at `/KMIPKit/dev/`, with a
version menu in the top bar of every page. Within each `vX.Y` line, its
[release notes](release-notes/README.md) cover every `X.Y.Z` patch release of
that line, while pending unreleased changes on `main` live in the changelogs and
in [the files of `docs/changes`](releases.md#writing-down-a-change). For pre-2.0
releases (`1.6.1` and earlier), open their tags on GitHub
([all of them](releases.md#each-package-has-its-own-version)).

The website has the same order: **Introduction**, a guide for each language
(with its own introduction, the **basic** tasks, a page for each
**operation** and the **advanced** ones), what is advanced and the same in
every language, and **others**: the servers tested, evaluating, releases,
contributing. Straight to what is yours:

| You | Start here |
|---|---|
| write a program that uses keys of a server | [Your language's guide](#i-use-it), and its [page for each operation](#every-operation) |
| run the server, or have to make it and the library agree | [What a server does](#i-want-to-know-what-a-server-does) |
| decide whether to use it: architecture, security, legal | [Evaluating it](#i-am-evaluating-it) |
| want to change it or fix something | [Working on it](#i-work-on-it) |

## I am new to KMIP

| Read | For |
|---|---|
| [What KMIP is, and why a client library](kmip.md) | The protocol in ten minutes: servers, objects, operations, versions, encodings. |
| [Glossary](glossary.md) | Every word of KMIP and of this project, one line each. |

## I use it

Each guide starts from a program that runs and goes on to every task:
first the basic ones (connecting, the life of a key, encrypting and signing,
certificates, attributes), then the advanced ones (batches, pools,
asynchronous use, answering a server, profiles, the probe).

| From | Guide | Examples | In the repository |
|---|---|---|---|
| Rust | [rust.md](rust.md) | [`crates/kmipkit/examples/`](../crates/kmipkit/examples/README.md) | `crates/kmipkit` |
| C, or to write a binding for another language | [c-abi.md](c-abi.md) | [`crates/kmipkit-ffi/examples/`](../crates/kmipkit-ffi/examples/README.md) | `crates/kmipkit-ffi` |
| Java | [java.md](java.md) | [`bindings/java/examples/`](../bindings/java/examples/README.md) | `bindings/java` |
| C# (.NET) | [csharp.md](csharp.md) | [`bindings/csharp/examples/`](../bindings/csharp/examples/README.md) | `bindings/csharp` |
| C++ | [cpp.md](cpp.md) | [`bindings/cpp/examples/`](../bindings/cpp/examples/README.md) | `bindings/cpp` |
| Python | [python.md](python.md) | [`bindings/python/examples/`](../bindings/python/examples/README.md) | `bindings/python` |
| Go | [go.md](go.md) | [`bindings/go/examples/`](../bindings/go/examples/README.md) | `bindings/go` |
| Node.js | [node.md](node.md) | [`bindings/node/examples/`](../bindings/node/examples/README.md) | `bindings/node` |

### Every operation

Each operation of KMIP has a page in each language: what it is for, a basic
and an advanced example, its fields and what can go wrong. They are in two
groups: what the client sends to the server, and what the server sends to the
client.

| | Sent by the client | Sent by the server |
|---|---|---|
| Rust | [operations](rust/operations.md) | [Put, Notify, Query...](rust/operations.md#sent-by-the-server) |
| C | [operations](c/operations.md) | [Put, Notify, Query...](c/operations.md#sent-by-the-server) |
| Java | [operations](java/operations.md) | [Put, Notify, Query...](java/operations.md#sent-by-the-server) |
| C# | [operations](csharp/operations.md) | [Put, Notify, Query...](csharp/operations.md#sent-by-the-server) |
| C++ | [operations](cpp/operations.md) | [Put, Notify, Query...](cpp/operations.md#sent-by-the-server) |
| Python | [operations](python/operations.md) | [Put, Notify, Query...](python/operations.md#sent-by-the-server) |
| Go | [operations](go/operations.md) | [Put, Notify, Query...](go/operations.md#sent-by-the-server) |
| Node.js | [operations](node/operations.md) | [Put, Notify, Query...](node/operations.md#sent-by-the-server) |

### Advanced, in every language

What a program can do with the library beyond the basic, which is the same
in every language, is written once, in the pages below;
each language's guide has the code, and its own page for each topic. Where
these pages name a setting or a type, they use the Rust name, and each
guide says how its language spells it.

| Read | For |
|---|---|
| [platforms.md](platforms.md) | What each language needs, and the systems and versions that are tested. |
| [languages.md](languages.md) | What each language has and has not, row by row: the operations of KMIP and everything else in the library. |
| [shortcuts.md](shortcuts.md) | The short way to write the requests people write most (`create_aes_key(256, KeyPurpose::Encrypt)?.name("k")`), in every language, and what each fills. |
| [configuration.md](configuration.md) | Every setting of a client, its default and when to change it. |
| [connections.md](connections.md) | What happens when a connection drops, what is sent again and what never is, pools, threads, asynchronous code. |
| [diagnostics.md](diagnostics.md) | Why something fails: whether the server refused or the library had no answer, the sixteen kinds of error, hints, validating and previewing a request, traces, the library's logs (`KMIPKIT_LOG`). |
| [vendors.md](vendors.md) | Using what a vendor's product adds to KMIP. |
| [profiles.md](profiles.md) | Every point where servers differ, its default and its setting; the profile of each known server, and which setting wins; asking a server which profile it needs, and loading a profile from a file at run time. |
| [profiles/format.md](profiles/format.md) | The format of a profile file (YAML), what a reader refuses, and its JSON Schema. |
| [envelope.md](envelope.md) | Envelope encryption: data sealed in the program with a key of its own that a KMS key protects; when to use it, rotating the KMS key, and [its format](envelope/format.md). |
| [blind-index.md](blind-index.md) | Finding a row by the exact value of an encrypted column, with a second column of keyed fingerprints: what it reveals, when not to use it, its key, and how to add it or change its key without stopping. |
| [field-encryption.md](field-encryption.md) | Encrypted columns of a database: sealed on write and opened on read through JPA, Entity Framework Core, SQLAlchemy or `database/sql`; what is stored, why it cannot be searched, and rotating the KMS key. |
| [config-secrets.md](config-secrets.md) | A password, a token or a certificate of the KMS in a program's configuration: Spring Boot and ASP.NET Core, a function to copy in every language, or any program with `kmipkit run`; how it is named, what is refused, how a new value arrives. |
| [post-quantum.md](post-quantum.md) | Post-quantum keys in the server: sign and verify with ML-DSA, share a secret with ML-KEM; what needs KMIP 3.0 and what happens with 2.x. |
| [jwt.md](jwt.md) | Signing JSON Web Tokens with a key that never leaves the KMS, and publishing its public key as a JWK Set: which algorithm, how the key is changed, how long the set may be cached, and what each token costs. |
| [platform-keys.md](platform-keys.md) | A key that never leaves the KMS as a private key of each platform, for its TLS stack and its certificates: what it signs with, who hashes, what does not work and what to use then. |
| [byok.md](byok.md) | Taking a key of the KMS to AWS KMS, Azure Key Vault or Google Cloud KMS, wrapped by the KMS: what each takes, its commands before and after, what a KMS has to support, what does not work. |
| [tape.md](tape.md) | The keys of tapes, as the *Tape Library Client* profile asks: the barcode and the key identifier (KAD) as attributes of the key, the formats and their limits, and what is left to the program. |
| [transfer.md](transfer.md) | Moving the keys of a KMIP server to another: a rehearsal, a run that can be stopped, what each way loses, the key that wraps the others, the table of old and new identifiers, what does not work. |
| [certificates.md](certificates.md) | The certificates of the KMS: which end soon, from a program, a monitor or a metric; having them issued again for the same key or a new one, what to do with each problem, and with a server that cannot. |
| [agility.md](agility.md) | Crypto-agility: policies outside the program that say how keys are made and what is refused, in every language. |
| [java/spring-boot.md](java/spring-boot.md), [csharp/aspnetcore.md](csharp/aspnetcore.md) | KMIPKit in Spring Boot (settings in `application.yml`, a pool, health, the envelope, policies, secrets of the KMS in any setting) and in ASP.NET Core (`AddKmipKit`, health, the key ring of Data Protection sealed with a KMS key, secrets of the KMS in the configuration). |
| [terraform.md](terraform.md) | The Terraform provider `kmipkit/kmip`: symmetric keys, key pairs and secrets as resources; what `destroy` does and how to avoid it, drift, import, and what is in the state. |
| [kubernetes.md](kubernetes.md) | An operator and a provider for the Secrets Store CSI Driver: keys declared as objects of the cluster, Secrets kept in step with the KMS, and files in a pod; what each may read, and what happens on deletion. |
| [pkcs11.md](pkcs11.md) | A PKCS#11 module whose tokens are KMIP servers: how to set up OpenSSL, nginx, Python, Node.js, SSH and Java with keys of the KMS; its functions and mechanisms, and what each error means. |
| [aws-external-key-store.md](aws-external-key-store.md) | An external key store of AWS KMS (XKS) with the key in a KMIP server: AWS's sample proxy and the PKCS#11 module, how to try it without AWS, how fast it was, what happens when something is down. |
| [editors.md](editors.md) | Help in the editor: JSON Schemas of policies, profiles and the tool's configuration for any editor; the plugins for VS Code and the JetBrains IDEs (snippets, validation of a policy as you save). |
| [cli.md](cli.md) | The command line `kmipkit`: keys, certificates, secrets and their attributes, files sealed with envelope encryption, cryptography done by the server, its administration and crypto-agility policies from a terminal or a script, and a program run with secrets of the KMS; its configuration file, `--json`, exit status and safety. |
| [probe.md](probe.md) | `kmipkit-probe`: measuring what a server needs, setting by setting, and writing its profile; what it leaves on the server; where it is in each language. |
| [verifying-your-server.md](verifying-your-server.md) | For the maker of a KMS: which suite to run against it, how to read the result and what to do with a failure. |
| [adding-a-server.md](adding-a-server.md) | From a server nobody has tried to its profile, its report and its analysis, step by step, and what usually goes wrong. |
| [interop.md](interop.md) | Servers that are not strict: the options that adapt the library, and the servers tested. |

## API references

The reference of every type, function and constant, where each language
keeps it. The guides above say how to use them; these list everything.

| Language | Reference |
|---|---|
| Rust | [docs.rs/kmipkit](https://docs.rs/kmipkit), built for every version published on crates.io, with every feature |
| C | The header, [`kmipkit.h`](../crates/kmipkit-ffi/include/kmipkit.h), and its guide: [every operation and its function](c/operations.md), [every option](c/options.md) |
| Java | The Javadoc, published with each version of the jar as `kmipkit-<version>-javadoc.jar` [on Maven Central](https://repo1.maven.org/maven2/io/github/kmipkit/kmipkit/), which an IDE attaches by itself ([reading it in a browser](java.md#reference)) |
| C# | XML documentation (`KmipKit.xml`) bundled inside the `KmipKit` NuGet package for Visual Studio, Rider, and VS Code ([reference](csharp.md#reference)) |
| C++ | The headers under [`bindings/cpp/include/kmipkit/`](../bindings/cpp/include/kmipkit/kmipkit.hpp) and the guide: [every operation and its method](cpp/operations.md), [every setting](cpp/settings.md) |
| Python | The guide: [every operation and its method](python/operations.md); the package is typed, so an editor shows the rest |
| Go | [pkg.go.dev](https://pkg.go.dev/github.com/garaguv/KMIPKit/bindings/go), for every tagged version, and `go doc` |
| Node.js | The guide: [every operation and its method](node/operations.md); the package brings its TypeScript declarations, so an editor shows the rest |

## I want to know what a server does

| Read | For |
|---|---|
| [adding-a-server.md](adding-a-server.md) | The whole way, if it is a server KMIPKit does not know: preparing it, the probe, the verification, reading what they say. |
| [`verifications/`](../verifications/README.md) | The program that tries everything KMIP defines against a server and writes a report. One command. Other suites try what KMIPKit does with the server, and what a product adds to KMIP; which language has each. |
| [vendor-cases.md](vendor-cases.md) | How to write a case of your own for a KMS, a file with requests and right answers, without code. |
| [oasis-player.md](oasis-player.md) | The program that sends the test cases OASIS publishes to a server and says which it passes, and what an answer may differ in. |
| [Tested KMS servers](interop/README.md) | A page for each server KMIPKit has been run against, [Eviden KMS (formerly Cosmian KMS) 5.31.0](interop/cosmian-kms-5.31.0.md), [Utimaco ESKM 8.54.9](interop/utimaco-eskm-8.54.9.md), [the PQCToday KMIP server 0.17.0](interop/pqctoday-kmip-0.17.0.md), [PyKMIP 0.11.0](interop/pykmip-0.11.0.md) and [keytend-kmip-server 0.10.0-rc.1](interop/keytend-kmip-server-0.10.0-rc.1.md): what works with it, table by table, its profile, and the analysis of every difference. |
| [verification-table.md](verification-table.md) | Every check of the verification programs, in the eight languages: which have passed against a real server, which one and when. |
| [interop.md](interop.md) | Quick tests of the library against a real server, and the record of each server tested. |

## I am evaluating it

For those who approve a dependency: security, legal, architecture, risk.

| Read | For |
|---|---|
| [evaluating/](evaluating/README.md) | **Start here.** Each reviewer's question answered in a few lines, with the evidence, and the list of what does not exist. |
| [evaluating/adoption.md](evaluating/adoption.md) | Scope and non-goals, when not to use it, how to wrap it, how to leave. |
| [performance.md](performance.md) | How fast it is: the library's own time, the transports, batches, connections and concurrency, measured with `kmipkit-bench`. |
| [evaluating/security.md](evaluating/security.md) | Threat model, what is parsed from the network, fuzzing, `unsafe`, what CI checks. |
| [secrets.md](secrets.md) | What is erased from memory and when, and what is not. |
| [fips.md](fips.md) | Running a program with OpenSSL's FIPS provider: which are validated, what each package can use, what is not an approved service. |
| [tls-recipes.md](tls-recipes.md) | The TLS settings for CNSA 2.0, the European ACM, BSI TR-02102 and ANSSI, each tried with a connection. |
| [client-profiles.md](client-profiles.md) | Which client profiles of KMIP 2.0, 2.1 and 3.0 the library meets, clause by clause, with which TLS settings and which test shows it. |
| [evaluating/stack.md](evaluating/stack.md) | How much of the caller's stack each call uses, measured, and how. |
| [evaluating/supply-chain.md](evaluating/supply-chain.md) | The dependency tree and why each crate; what each binding adds; building and verifying. |
| [evaluating/licensing.md](evaluating/licensing.md) | Apache-2.0, the dependencies' licences, third-party content, cryptography. |
| [evaluating/governance.md](evaluating/governance.md) | Who maintains it, releases and stability, support, privacy. |
| [releases.md](releases.md) | The versions of each package, the ABI of the C library, what a release contains and how to check a download. |
| [upgrading-to-1.5.0.md](upgrading-to-1.5.0.md) | What a program written for 1.4.0 has to change, by language. |
| [upgrading-to-1.5.1.md](upgrading-to-1.5.1.md) | What changes with the OpenSSL 4 that 1.5.1 has inside. |
| [upgrading-to-1.6.0.md](upgrading-to-1.6.0.md) | The limits and the refusals of 1.6.0, and what to do if a program meets one. |
| [upgrading-to-2.0.0.md](upgrading-to-2.0.0.md) | What a program written for 1.6 has to change, and what no compiler says. |
| [branching.md](branching.md) | The branches and their names, where each may be merged, how changes are reviewed, and what is protected. |
| [`SECURITY.md`](../SECURITY.md) | How to report a vulnerability. |

## I work on it

| Read | When |
|---|---|
| [`CONTRIBUTING.md`](../CONTRIBUTING.md) | Before the first change: setting up, the rules, the checks to run, the sign-off, how a pull request is reviewed. |
| [branching.md](branching.md) | Which branch to work on and what to name it (`feature/`, `fix/`, `doc/`, `chore/`); where each may be merged; stabilising a release, fixing a released version; what checks the names and what GitHub enforces. |
| [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md) | How everyone who takes part behaves, and how to report what does not. |
| [architecture.md](architecture.md) | You want to know where something lives and how a request flows. |
| [versioning.md](versioning.md) | You touch anything that differs between KMIP 2.0, 2.1 and 3.0 (almost everything): how one code base handles the three. |
| [codegen.md](codegen.md) | You need a tag, enumeration or mask, or the specification's tables change. |
| [adding-an-operation.md](adding-an-operation.md) | You implement or change a KMIP operation. |
| [vendors.md](vendors.md) | You add what a vendor's product adds to KMIP. |
| [secrets.md](secrets.md) | You add a field that can hold a key, a password or plaintext. |
| [c-abi.md](c-abi.md), [java.md](java.md), [csharp.md](csharp.md), [cpp.md](cpp.md), [python.md](python.md), [go.md](go.md), [node.md](node.md) | You change what the library exports to C, or one of the bindings: each guide says how it is made and tested. |
| [`bindings/`](../bindings/README.md) | You want the rules every binding follows. |
| [testing.md](testing.md) | You write or run tests; you want to know what CI does. |
| [`fuzz/`](../fuzz/README.md) | You run a fuzzer, or one failed. |
| [interop.md](interop.md) | You test against a real server, or write code for one. |
| [releases.md](releases.md) | You make a release, or change a version or the C ABI. |
| [decisions/](decisions/README.md) | You wonder *why* something is done a certain way. |

## The documents that define KMIP

The OASIS documents this project implements, published at
<https://docs.oasis-open.org/kmip/>:

| Version | Specification | Profiles | Test cases |
|---|---|---|---|
| 2.0 | KMIP Specification v2.0 (OASIS Standard) | KMIP Profiles v2.0 (OASIS Standard) | KMIP Test Cases v2.0 (Committee Note Draft 02) |
| 2.1 | KMIP Specification v2.1 (OASIS Standard) | KMIP Profiles v2.1 (OASIS Standard) | KMIP Test Cases v2.1 (Committee Note 01) |
| 3.0 | KMIP Specification v3.0 (draft) | KMIP Profiles v3.0 (Committee Specification Draft 02) | KMIP Test Cases v3.0 (Committee Note Draft 01) |

The tables every protocol number comes from are in [`spec/`](../spec/README.md),
with the SHA-256 of each specification file; the test cases are in
[`tests/vectors/oasis/`](../tests/vectors/oasis/README.md).
