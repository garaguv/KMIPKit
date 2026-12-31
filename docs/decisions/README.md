# Architecture decision records

Each record explains one decision: the context, what was decided, and its
consequences. Records are never rewritten to change a decision; a new
record supersedes the old one and both stay. So a record says what was true
when it was written: where the repository has moved on since, the note
under the table says so.

| # | Decision | Status |
|---|---|---|
| [0001](0001-rewrite-from-the-specification.md) | Rewrite from the specification | Accepted |
| [0002](0002-scope.md) | Scope: a complete KMIP 2.0/2.1/3.0 client | Accepted |
| [0003](0003-repository-layout.md) | Repository layout | Accepted |
| [0004](0004-generic-enums-with-version-metadata.md) | One type per concept, with version metadata | Accepted |
| [0005](0005-no-hardcoded-protocol-constants.md) | No hand-written protocol constants | Accepted |
| [0006](0006-request-response-per-operation.md) | One Request and Response type per operation | Accepted |
| [0007](0007-synchronous-first-io-free-core.md) | Synchronous first, I/O-free core | Accepted |
| [0008](0008-tls-with-openssl.md) | TLS with OpenSSL | Accepted |
| [0009](0009-commit-directly-to-master.md) | Commit directly to `master` | Superseded by [0026](0026-branches-and-contributions.md) |
| [0010](0010-https-and-text-encodings-in-the-transport.md) | HTTPS and the text encodings live in the transport | Accepted |
| [0011](0011-erase-secrets-with-zeroize.md) | Secrets are erased from memory with `zeroize` | Accepted |
| [0012](0012-vendor-extensions.md) | Vendor extensions are tables per vendor, named by type | Accepted |
| [0013](0013-standard-first-flexible-on-request.md) | The standard is the default; flexibility is an option | Accepted |
| [0014](0014-connections-reconnect-retry-pool.md) | The client reconnects; it repeats only what only reads | Accepted |
| [0015](0015-async-is-a-second-client.md) | Async is a second client over the same core | Accepted, implemented |
| [0016](0016-verification-is-its-own-project.md) | Verifying a server is a project of its own, for any server | Accepted |
| [0017](0017-client-decisions-are-settings.md) | What the client decides has a default and a setting | Accepted |
| [0018](0018-errors-have-a-kind-with-a-number.md) | An error has a kind, and the kind has a number | Accepted |
| [0019](0019-the-c-abi.md) | The C ABI: a function per operation, generated from the Rust source | Accepted |
| [0020](0020-the-bindings.md) | The bindings: a generated layer and a small runtime over the C ABI | Accepted |
| [0021](0021-versions-and-releases.md) | Versions and releases: one line per package, an ABI number, tags made by CI | Accepted |
| [0022](0022-server-profiles-and-settings-precedence.md) | Server profiles, and the settings of a call before the connection's | Accepted |
| [0023](0023-listener-close-sized-outputs-non-exhaustive.md) | A listener can be closed and waits 5 minutes; every structure starts with its size; types that grow are non-exhaustive | Accepted |
| [0024](0024-keeping-an-answer-that-cannot-be-read.md) | An answer that cannot be read can be kept in the error, on request | Accepted |
| [0025](0025-publishing-to-registries.md) | Publishing to the registries: after the release, with an approval, the files of the release | Accepted |
| [0026](0026-branches-and-contributions.md) | Branches and contributions: `main`, branches named for a package's release, pull requests, the DCO | Accepted |
| [0027](0027-branch-names-and-merges.md) | Branch names: seven prefixes, the merges each allows, enforced by a check | Accepted |
| [0028](0028-shortcuts-in-every-binding.md) | The shortcuts of the Rust client, in every binding, in the idiom of each | Accepted |
| [0029](0029-a-response-names-the-object-of-its-request.md) | A response must name the object its request named: compared by the client, on by default, a setting | Accepted |
| [0030](0030-the-documentation-website.md) | The documentation website: mdBook, from the Markdown of the repository | Accepted |
| [0031](0031-discovering-and-loading-server-profiles.md) | Discovering server profiles, and loading them at run time: hints, a detection that only suggests, one YAML file per profile | Accepted |
| [0032](0032-where-an-error-comes-from-and-the-librarys-logs.md) | Where an error comes from (the library or the server), messages that say it, and the library's logs, off by default | Accepted |
| [0033](0033-the-profile-probe.md) | The profile probe: what it measures, and no trace on the server | Accepted |
| [0034](0034-the-stack-of-the-callers-thread.md) | The stack of the caller's thread is made ready by each function of the C ABI, on Windows | Accepted |
| [0035](0035-the-documentation-by-language-and-level.md) | The documentation: by language, then by level, with a page for each operation | Accepted |
| [0036](0036-crypto-agility-a-package-of-its-own.md) | Crypto-agility: a package of its own, driven by policies kept outside the application | Accepted |
| [0037](0037-the-central-server-who-gets-what.md) | The central server, version 2: each client gets its own policies, and nothing is deleted | Accepted |
| [0038](0038-the-central-server-asks-what-a-kms-can-do.md) | The central server asks its programs what their KMS can do: a *Query* and the measured tables, only information | Accepted |
| [0039](0039-keys-by-name-rotation-inventory.md) | Keys by name, rotation with *Re-key* and an inventory, as the policy says | Accepted |
| [0040](0040-migration-and-dual-signatures.md) | Another algorithm for a key, its data encrypted again, and two signatures | Accepted |
| [0041](0041-the-asynchronous-pool-changes-and-takes-a-transport.md) | The asynchronous pool can be changed, and takes a transport | Accepted |
| [0042](0042-the-c-library-inside-the-packages.md) | The C library inside the Java and C# packages, with both kinds of OpenSSL on Linux, and a command for Go and C++ | Accepted |
| [0043](0043-envelope-encryption.md) | Envelope encryption: a format of its own, sealed here, the data key wrapped by the KMS | Accepted |
| [0044](0044-the-command-line.md) | The command line `kmipkit`: a crate over the library, for administrators and scripts | Accepted |
| [0045](0045-integrations-with-frameworks.md) | Integrations with Spring Boot and ASP.NET Core: thin packages of their own | Accepted |
| [0046](0046-help-in-the-editor.md) | Help in the editor: schemas, and two thin plugins | Accepted |
| [0047](0047-metrics-and-traces.md) | Metrics and traces: one more event of the trace, and an optional adapter per language | Accepted |
| [0048](0048-no-more-native-async-in-python-and-java.md) | No more native async in Python and Java: the asynchronous pool already is it | Accepted |
| [0049](0049-field-encryption.md) | Encrypted columns: an adapter over the envelope where each ecosystem converts values | Accepted |
| [0050](0050-terraform-provider.md) | A Terraform provider over the Go binding: one file per platform, and `destroy` destroys | Accepted |
| [0051](0051-the-oasis-case-player.md) | The OASIS case player: a crate of its own, in Rust only, over raw trees | Accepted |
| [0052](0052-policies-for-standards-are-files.md) | Policies for standards (PCI DSS, NIST SP 800-57, CNSA 2.0, ENS) are files to copy, not names in the library | Accepted |
| [0053](0053-kubernetes.md) | Kubernetes: an operator and a CSI provider in one Rust program, without a Secret until it is let in | Accepted |
| [0054](0054-limits-of-a-reused-data-key.md) | The limits of a data key that is kept: how much it seals, for how long, and what lets it go | Accepted |
| [0055](0055-pkcs11-module.md) | A PKCS#11 module over the Rust crate: it signs and encrypts in the KMS, and makes and destroys nothing | Accepted |
| [0056](0056-blind-index.md) | A blind index: an equality fingerprint with a key of its own, sealed by the envelope | Accepted |
| [0057](0057-secrets-in-configuration.md) | Secrets in a program's configuration: named in it, read at the start, never by default without them | Accepted |
| [0058](0058-signing-tokens.md) | Signing tokens: the signature and the JWK of a key of the KMS, not a JWT library | Accepted |
| [0059](0059-certificates-expiry-and-renewal.md) | Certificates: read to know when they end, renewed in steps that can be repeated | Accepted |
| [0060](0060-platform-keys.md) | A key of the KMS through the interface each platform has for keys | Accepted |
| [0061](0061-bring-your-own-key.md) | Bring your own key: the KMS wraps it for the cloud, in one function without options | Accepted |
| [0062](0062-moving-keys-between-servers.md) | Moving the keys of a server to another: a transfer, in one function of the core | Accepted |
| [0063](0063-the-node-binding.md) | The Node.js binding: an addon in C that loads the C library, and promises | Accepted |
| [0064](0064-openssl-provider.md) | The PKCS#11 module is also a provider of OpenSSL | Accepted |
| [0065](0065-a-type-for-every-structure.md) | A type for every structure of KMIP, generated, in every language | Accepted |
| [0068](0068-the-context-of-a-request.md) | The span of a call is under the span of the program, in every language | Accepted |
| [0070](0070-the-same-failure-in-every-language.md) | The same failure in every language | Accepted |
| [0071](0071-envelope-suite-2.md) | Envelope suite 2: nonces made inside the cryptographic module | Accepted |
| [0072](0072-the-state-of-the-fips-module.md) | Whether the FIPS module is in use is asked of OpenSSL, and is not a certificate | Accepted |
| [0074](0074-pkcs11-module-with-the-systems-openssl.md) | A second file of the PKCS#11 module for Linux, linked to the system's OpenSSL | Accepted |
| [0076](0076-signature-algorithms-of-tls.md) | The signature algorithms of TLS are a setting | Accepted |
| [0077](0077-revocation-of-the-servers-certificate.md) | Whether the KMS's certificate was revoked: a list the program gives | Accepted |
| [0078](0078-one-release-for-every-package.md) | One release for every package | Accepted |
| [0079](0079-the-connection-of-a-store-is-asked-for.md) | The connection of a policy store is asked for, each time: a function of the program describes it | Accepted |
| [0080](0080-the-safe-way-beside-the-old-one.md) | The safe way beside the old one, until the next major version | Superseded by [0084](0084-one-way-in-the-eight-languages.md) |
| [0081](0081-one-list-of-tests-for-every-language.md) | One list of tests for every language | Accepted |
| [0082](0082-the-verification-in-suites.md) | The verification in suites: every function of KMIPKit against a server, a result for each, and nothing of the server changed | Accepted |
| [0083](0083-the-verification-with-the-published-packages.md) | The verification with the published packages: the program of the same tag, out of the repository, and a job after each release | Accepted |
| [0084](0084-one-way-in-the-eight-languages.md) | One way in the eight languages, and 1.5.0 is the minor version that breaks | Accepted |
| [0085](0085-revocation-lists-from-memory.md) | Revocation lists from memory, and the settings of TLS checked before connecting | Accepted |
| [0086](0086-one-behaviour-of-crypto-agility.md) | Crypto-agility does the same in the eight languages | Accepted |
| [0087](0087-the-openssl-inside-has-support.md) | The OpenSSL inside the packages is one that OpenSSL supports, and it is asked every day | Accepted |
| [0088](0088-the-client-reuses-tls-sessions.md) | The client reuses TLS sessions: on by default, for five minutes, and never with revocation lists | Accepted |
| [0089](0089-who-a-listener-lets-in.md) | Who a listener lets in, and how many at once | Accepted |
| [0090](0090-the-name-of-the-server.md) | The name of the server, in the same places with every OpenSSL | Accepted |
| [0091](0091-the-documentation-in-several-languages.md) | The documentation in several languages: English counts, the others are catalogues | Accepted |
| [0092](0092-calls-of-several-requests.md) | Calls of several requests: what they say when they stop, and what is sent once | Accepted |
| [0093](0093-a-plan-before-destroying.md) | A plan before destroying an object and all trace of it | Accepted |
| [0094](0094-the-oldest-version-of-each-language.md) | The oldest version of each language | Accepted |
| [0095](0095-the-name-of-the-server-as-rfc-9525-says.md) | The name of the server, only where RFC 9525 says | Accepted |

[0026](0026-branches-and-contributions.md) supersedes
[0009](0009-commit-directly-to-master.md) as a whole: the default branch is
`main`, contributions come as pull requests, and releases are made from
`main` and from `release/` and `hotfix/` branches; it amends
[0021](0021-versions-and-releases.md) and
[0025](0025-publishing-to-registries.md) on where releases come from and
which branches the registries' environments accept (they say `master`).
[0027](0027-branch-names-and-merges.md) amends
[0026](0026-branches-and-contributions.md) on the names of branches: a
pull request comes only from `release/`, `hotfix/<package>-X.Y.Z`,
`fix/`, `feature/`, `chore/`, `doc/` or `dependabot/`, each into the
branches that take it; `fix/` is no longer named for a version; a
`release/` branch of another name than `release/<package>-X.Y.Z`
releases several packages.
[0028](0028-shortcuts-in-every-binding.md) amends
[0019](0019-the-c-abi.md) on the fluent conveniences of Rust: every
binding now has the same shortcuts (24 starts and their refinements), each
in the idiom of its language, and C has functions for those that fill more
than their arguments.
[0025](0025-publishing-to-registries.md) supersedes the point "No registry
yet" of [0021](0021-versions-and-releases.md): the release workflow now
publishes to the registries: crates.io, PyPI and Maven Central then, and
since, NuGet, npm and the others of [releases](../releases.md#registries). [0022](0022-server-profiles-and-settings-precedence.md)
amends [0017](0017-client-decisions-are-settings.md): a call may make the
decisions that concern only its own message; and
[0013](0013-standard-first-flexible-on-request.md): masks are written by
name in JSON by default, and the two other accommodations it kept are
settings, still on by default.
[0023](0023-listener-close-sized-outputs-non-exhaustive.md) amends
[0019](0019-the-c-abi.md) and [0021](0021-versions-and-releases.md)
(every structure a pointer is passed to starts with `size`: responses,
`kmip_buffer`, the lent structures, `kmip_retry`, `kmip_vendor`,
`kmip_transport` and `kmip_handler` too),
rule 4 of [0015](0015-async-is-a-second-client.md) (more types are
`#[non_exhaustive]`) and a consequence of
[0022](0022-server-profiles-and-settings-precedence.md) (`codec::Naming` is
made from `default()`, not written as a literal), and applies [0017](0017-client-decisions-are-settings.md)
to the listener's accept timeout (5 minutes by default).
[0031](0031-discovering-and-loading-server-profiles.md) amends
[0022](0022-server-profiles-and-settings-precedence.md): a profile is one
YAML file (`profiles/<product>/profile.yaml`), not two CSV tables, may be
loaded at run time, and says how the server names itself in *Query*; the
hints also say how to detect a server's profile.
[0033](0033-the-profile-probe.md) amends
[0031](0031-discovering-and-loading-server-profiles.md): the format of a
profile file is settled (`format: 1`), and the hints name `kmipkit-probe`;
and [0021](0021-versions-and-releases.md) and
[0025](0025-publishing-to-registries.md): the probe is a sixth package, a
version without a dated section in its changelog is never released, and the
first publish of a crate is made by hand.
[0034](0034-the-stack-of-the-callers-thread.md) adds to
[0033](0033-the-profile-probe.md) and [0019](0019-the-c-abi.md).
[0035](0035-the-documentation-by-language-and-level.md) adds to
[0030](0030-the-documentation-website.md).
[0036](0036-crypto-agility-a-package-of-its-own.md) adds to
[0021](0021-versions-and-releases.md) (the packages `kmipkit-agility`, in
every language) and to [0026](0026-branches-and-contributions.md) (the
work on crypto-agility comes by pull request, as everything does since
2026-12-26).
[0037](0037-the-central-server-who-gets-what.md) amends points 4 and 5 of
[0036](0036-crypto-agility-a-package-of-its-own.md): the central server
sends each client only its own policies, and policies are deprecated, not
deleted.
[0038](0038-the-central-server-asks-what-a-kms-can-do.md) completes the
"capabilities" of [0036](0036-crypto-agility-a-package-of-its-own.md), and
[0039](0039-keys-by-name-rotation-inventory.md) is its phase 2, and
[0040](0040-migration-and-dual-signatures.md) its phase 3.
[0041](0041-the-asynchronous-pool-changes-and-takes-a-transport.md) adds to
[0015](0015-async-is-a-second-client.md) and [0019](0019-the-c-abi.md).
[0042](0042-the-c-library-inside-the-packages.md) adds to
[0008](0008-tls-with-openssl.md) and [0025](0025-publishing-to-registries.md).
[0043](0043-envelope-encryption.md) adds to
[0018](0018-errors-have-a-kind-with-a-number.md) and [0019](0019-the-c-abi.md).
[0044](0044-the-command-line.md) adds to
[0025](0025-publishing-to-registries.md) and [0033](0033-the-profile-probe.md).
[0045](0045-integrations-with-frameworks.md) adds to
[0025](0025-publishing-to-registries.md), [0036](0036-crypto-agility-a-package-of-its-own.md) and [0043](0043-envelope-encryption.md).
[0046](0046-help-in-the-editor.md) adds to
[0025](0025-publishing-to-registries.md), [0031](0031-discovering-and-loading-server-profiles.md) and [0044](0044-the-command-line.md).
[0047](0047-metrics-and-traces.md) adds to
[0019](0019-the-c-abi.md) and [0032](0032-where-an-error-comes-from-and-the-librarys-logs.md).
[0048](0048-no-more-native-async-in-python-and-java.md) adds to
[0015](0015-async-is-a-second-client.md) and [0041](0041-the-asynchronous-pool-changes-and-takes-a-transport.md).
[0049](0049-field-encryption.md) adds to
[0043](0043-envelope-encryption.md) and [0045](0045-integrations-with-frameworks.md).
[0050](0050-terraform-provider.md) adds to
[0025](0025-publishing-to-registries.md) and [0045](0045-integrations-with-frameworks.md).
[0051](0051-the-oasis-case-player.md) adds to
[0016](0016-verification-is-its-own-project.md).
[0052](0052-policies-for-standards-are-files.md) adds to
[0036](0036-crypto-agility-a-package-of-its-own.md) and [0044](0044-the-command-line.md).
[0053](0053-kubernetes.md) adds to
[0025](0025-publishing-to-registries.md) and [0043](0043-envelope-encryption.md).
[0054](0054-limits-of-a-reused-data-key.md) adds to
[0043](0043-envelope-encryption.md) and [0047](0047-metrics-and-traces.md).
[0055](0055-pkcs11-module.md) adds to
[0025](0025-publishing-to-registries.md) and [0017](0017-client-decisions-are-settings.md).
[0056](0056-blind-index.md) adds to
[0049](0049-field-encryption.md).
[0057](0057-secrets-in-configuration.md) adds to
[0044](0044-the-command-line.md) and [0045](0045-integrations-with-frameworks.md).
[0063](0063-the-node-binding.md) applies
[0020](0020-the-bindings.md) and [0042](0042-the-c-library-inside-the-packages.md)
to Node.js.
[0064](0064-openssl-provider.md) amends
[0060](0060-platform-keys.md) on a provider of OpenSSL of our own, which is
now made (its point 10 says that it is not), and
[0055](0055-pkcs11-module.md) on what the module exports: two functions,
and not one.
[0065](0065-a-type-for-every-structure.md) adds to
[0019](0019-the-c-abi.md) and [0021](0021-versions-and-releases.md).
[0068](0068-the-context-of-a-request.md) changes
[0047](0047-metrics-and-traces.md).
[0074](0074-pkcs11-module-with-the-systems-openssl.md) adds to
[0055](0055-pkcs11-module.md) a file of the module that links the system's OpenSSL.
[0076](0076-signature-algorithms-of-tls.md) and
[0077](0077-revocation-of-the-servers-certificate.md) add to
[0008](0008-tls-with-openssl.md) two settings of TLS.
[0085](0085-revocation-lists-from-memory.md) replaces the point "No list from
memory" of [0077](0077-revocation-of-the-servers-certificate.md).

## By question

| If you ask | Read |
|---|---|
| What is in scope, and what will never be? | [0002](0002-scope.md) |
| Why OpenSSL and not rustls? Why no HTTP library? | [0008](0008-tls-with-openssl.md), [0010](0010-https-and-text-encodings-in-the-transport.md) |
| Where do the protocol's numbers come from? | [0001](0001-rewrite-from-the-specification.md), [0005](0005-no-hardcoded-protocol-constants.md), [0004](0004-generic-enums-with-version-metadata.md) |
| How are three KMIP versions one code base? | [0004](0004-generic-enums-with-version-metadata.md), [0006](0006-request-response-per-operation.md) |
| What does the library do with a server that is not strict? | [0013](0013-standard-first-flexible-on-request.md), [0022](0022-server-profiles-and-settings-precedence.md), [0031](0031-discovering-and-loading-server-profiles.md), [0012](0012-vendor-extensions.md), [0016](0016-verification-is-its-own-project.md) |
| How does a program find out which profile its server needs, or use one the library does not have? | [0031](0031-discovering-and-loading-server-profiles.md) |
| What happens to a request when the connection drops? | [0014](0014-connections-reconnect-retry-pool.md) |
| How does the client know a response is the one to its request? | [0029](0029-a-response-names-the-object-of-its-request.md) |
| Which span is the parent of the span of a call, and how does it get there? | [0068](0068-the-context-of-a-request.md) |
| How does JavaScript reach a C library, and what never waits on its thread? | [0063](0063-the-node-binding.md) |
| What must every language do with the same mistake of a program? | [0070](0070-the-same-failure-in-every-language.md) |
| How is it known that the eight languages do the same? | [0081](0081-one-list-of-tests-for-every-language.md) |
| Which suite of the verification tries each function, why has a function none, and what is never sent to a server? | [0082](0082-the-verification-in-suites.md) |
| How is it known that what the registries serve works, and which program goes with which package? | [0083](0083-the-verification-with-the-published-packages.md) |
| Why does 1.5.0 break programs, and what does a zero mean in each language? | [0084](0084-one-way-in-the-eight-languages.md) |
| What do the packages of crypto-agility do in the same way in every language: names of keys, cancelled tasks, stores, modes? | [0086](0086-one-behaviour-of-crypto-agility.md) |
| How is the documentation translated, what stays in English, and what happens when a page changes? | [0091](0091-the-documentation-in-several-languages.md) |
| What does a call of several requests say when it stops half way, and what is never sent twice? | [0092](0092-calls-of-several-requests.md) |
| Why does it take two calls to destroy an object and all trace of it, and what can neither promise? | [0093](0093-a-plan-before-destroying.md) |
| Which release of GitHub has the files of a package? | [0078](0078-one-release-for-every-package.md) |
| How does a policy store get a password or a certificate that changes, in every language? | [0079](0079-the-connection-of-a-store-is-asked-for.md) |
| Why are there two files of the PKCS#11 module for Linux? | [0074](0074-pkcs11-module-with-the-systems-openssl.md) |
| How does a program know which setting of TLS is wrong before it connects? | [0085](0085-revocation-lists-from-memory.md) |
| Why does the library not download a revocation list, nor ask an OCSP server? | [0077](0077-revocation-of-the-servers-certificate.md) |
| How does a structure of KMIP become a type in each language, and what if a server sends one that is not as expected? | [0065](0065-a-type-for-every-structure.md) |
| Does a server pass the test cases OASIS publishes, and what may its answers differ in? | [0051](0051-the-oasis-case-player.md) |
| How should a program encrypt fields and files with a KMS key, and rotate that key without encrypting them again? | [0043](0043-envelope-encryption.md) |
| Which suite does an envelope write, and what is suite 2 for? | [0071](0071-envelope-suite-2.md) |
| How much may one data key seal, and what happens to it when the KMS key is revoked? | [0054](0054-limits-of-a-reused-data-key.md) |
| How is an encrypted column searched, and what does that reveal? | [0056](0056-blind-index.md) |
| How does a program get its passwords from the KMS, and what if the KMS is down? | [0057](0057-secrets-in-configuration.md) |
| How does a program sign its JWT with a key of the KMS, and who publishes the public key? | [0058](0058-signing-tokens.md) |
| Who says that a certificate of the KMS is about to end, and how is it renewed? | [0059](0059-certificates-expiry-and-renewal.md) |
| How does a TLS server, or a library that makes certificates, sign with a key of the KMS without knowing KMIP? | [0060](0060-platform-keys.md), [0064](0064-openssl-provider.md) |
| How is a key of the KMS taken to AWS, Azure or Google without being in clear? | [0061](0061-bring-your-own-key.md) |
| How are the keys of a server moved to another, and what is lost? | [0062](0062-moving-keys-between-servers.md) |
| How does an administrator or a script manage keys and policies without writing a program? | [0044](0044-the-command-line.md) |
| How does a Spring Boot or ASP.NET Core application get its client, its health check and its key ring sealed? | [0045](0045-integrations-with-frameworks.md) |
| How can a program change its algorithms, or move to post-quantum ones, without changing its code? | [0036](0036-crypto-agility-a-package-of-its-own.md), [0037](0037-the-central-server-who-gets-what.md) |
| How is a key rotated without changing the program, and which keys are no longer as the policy says? | [0039](0039-keys-by-name-rotation-inventory.md) |
| How is a key replaced by one of another algorithm, and what happens to its data? How is something signed with two algorithms? | [0040](0040-migration-and-dual-signatures.md) |
| Can my KMS make the keys a policy asks for? | [0038](0038-the-central-server-asks-what-a-kms-can-do.md) |
| How does a program stop a listener? | [0023](0023-listener-close-sized-outputs-non-exhaustive.md) |
| How are secrets handled in memory? | [0011](0011-erase-secrets-with-zeroize.md), [0024](0024-keeping-an-answer-that-cannot-be-read.md) |
| How do I see an answer the library cannot read? | [0024](0024-keeping-an-answer-that-cannot-be-read.md) |
| How do the asynchronous client, C and the other languages relate to the Rust library? | [0007](0007-synchronous-first-io-free-core.md), [0015](0015-async-is-a-second-client.md), [0019](0019-the-c-abi.md), [0020](0020-the-bindings.md), [0028](0028-shortcuts-in-every-binding.md) |
| What is stable? | [0018](0018-errors-have-a-kind-with-a-number.md), [0017](0017-client-decisions-are-settings.md), [0021](0021-versions-and-releases.md), [0023](0023-listener-close-sized-outputs-non-exhaustive.md), and [governance](../evaluating/governance.md#stability) |
| How are versions numbered, and how is a release made? | [0021](0021-versions-and-releases.md), [0026](0026-branches-and-contributions.md), [0027](0027-branch-names-and-merges.md), [releases](../releases.md) |
| What is published to the registries, and how? | [0025](0025-publishing-to-registries.md), [releases](../releases.md#registries) |
| How is the website of the documentation made, and why mdBook? | [0030](0030-the-documentation-website.md), [the website](../website/README.md) |
| How are changes made and reviewed? Which branches are there, and where may each be merged? | [0026](0026-branches-and-contributions.md), [0027](0027-branch-names-and-merges.md), [branching](../branching.md) |

## Where the repository has moved on

Not changes of a decision, but things an old record could not know:

- [0002](0002-scope.md) names C, Java and Python after Rust. All three
  exist, and Go was added with them ([0020](0020-the-bindings.md)), and C#,
  C++ and Node.js ([0063](0063-the-node-binding.md)) later. Its
  last paragraph says the library will be tested against the KMIP profiles
  to state which it meets: no such statement has been made
  ([adoption](../evaluating/adoption.md#what-it-is-and-what-it-is-not)).
- [0003](0003-repository-layout.md) marks `crates/kmipkit-ffi` and
  `bindings/` as future. They exist, and the layout has since gained
  `verifications/` ([0016](0016-verification-is-its-own-project.md)),
  `vendors/` ([0012](0012-vendor-extensions.md)), `fuzz/` and
  `crates/kmipkit-test-server`. [architecture.md](../architecture.md) has
  the layout as it is.
- [0008](0008-tls-with-openssl.md) leaves open whether the default TLS 1.2
  cipher suites follow the profile strictly. It is still open: the default
  is OpenSSL's, and a program can set its own
  ([configuration.md](../configuration.md#what-is-accepted)).
- [0018](0018-errors-have-a-kind-with-a-number.md) counts twelve kinds.
  There are fifteen: `ListenerClosed` (13) was added with
  [0023](0023-listener-close-sized-outputs-non-exhaustive.md),
  `Refused` (14) with the request hook of
  [0036](0036-crypto-agility-a-package-of-its-own.md), and `Integrity` (15)
  with envelope encryption,
  [0043](0043-envelope-encryption.md), each with the next number, as 0018
  says.
- [0018](0018-errors-have-a-kind-with-a-number.md) is amended by
  [0032](0032-where-an-error-comes-from-and-the-librarys-logs.md): every
  kind also has an origin, the library or the server, and every message
  starts with it; and the library now has logs, off by default.
- [0014](0014-connections-reconnect-retry-pool.md) says the timeout is
  never per request. One call or batch can now have its own limit for the
  whole exchange (`Call::timeout`, `Batch::timeout`:
  [configuration.md](../configuration.md#timeouts)); the rest is still
  the connection's.
- [0077](0077-revocation-of-the-servers-certificate.md) says that the
  certificates shown to the listener are not looked for in any list. They are,
  if it is given lists ([0089](0089-who-a-listener-lets-in.md)).
- [0016](0016-verification-is-its-own-project.md) describes one
  verification program. There are eight, one per language
  ([`verifications/`](../../verifications/README.md)).

## Adding a record

Copy the structure of an existing one, take the next number, and add it to
the first table. A record that replaces another says so in its status, and
the old one gets "Superseded by" with a link; neither is deleted.
The numbers 0066, 0067 and 0069 were never used.
