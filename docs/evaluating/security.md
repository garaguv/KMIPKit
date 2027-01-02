# Security

What KMIPKit is trusted with, who it defends against and how, what it
reads from the network, where its `unsafe` code is, and what checks run on
every change. To report a vulnerability, see
[`SECURITY.md`](../../SECURITY.md).

## Summary

| Question | Answer |
|---|---|
| Vulnerability history | None reported, no advisory published. The history of the repository starts on 2026-12-07, so that says little yet. |
| Has it been audited? | No. No external security audit, no penetration test, no bug bounty. |
| What does it parse from the network? | KMIP messages in TTLV (its own decoder), JSON (`serde_json`), XML (`roxmltree`, no DTDs), and HTTP/1.1 responses (its own reader). TLS records are OpenSSL's. |
| Is that fuzzed? | Yes, all that `kmipkit` reads: twelve fuzzers, twenty seconds each on every pull request and every push to `main`, `release/*` and `hotfix/*`, and ten minutes each every night. |
| `unsafe` code | Refused by the compiler in the Rust library, but in one file with the few calls to OpenSSL that the crate `openssl` does not have. Allowed in three crates, the C ABIs of the library and of crypto-agility and the PKCS#11 module, which are `unsafe` by nature. |
| Secrets in memory | Overwritten with zeros when freed, where the library controls the memory. A reduction, not a guarantee; the limits are listed. |
| Secrets in logs | The library's own logs are off by default, and never carry a key, a password or the data of a cryptographic operation: a test runs a key's whole life at the most detailed level and looks for each secret, in every language. What it gives a program to log (traces, previews, `Debug` output, error messages) hides keys, passwords and every byte string. The logs do carry host names and the identifiers and names of objects ([diagnostics](../diagnostics.md#the-librarys-logs)). |
| TLS defaults | TLS 1.2 or later; the server's certificate and name are verified. Turning verification off is a method with `insecure` in its name. |
| Telemetry | None. The library connects to the server it is told and to nothing else. |
| Dependencies | [Supply chain](supply-chain.md): 15 crates linked, checked daily against the RustSec advisories. |

## What it is trusted with

A KMIP client sits between an application and the server that holds its
keys. What passes through KMIPKit, and so what an attacker would want from
it:

- **Key material**, when the application asks for a key (*Get*, *Export*)
  or sends one (*Register*, *Import*), and the **plaintext** of what it
  asks the server to encrypt, decrypt or sign.
- **Credentials**: the private key of the client's TLS certificate, and
  any password or ticket sent in a request.
- **The authority to act**: whoever can send requests as this client can
  use, revoke or destroy the keys the server lets it touch.

## Who it defends against

| Threat | What the library does | What it does not do |
|---|---|---|
| **Someone on the network** reading or changing the traffic, or posing as the server | Every connection is TLS (OpenSSL), 1.2 or later; KMIP allows nothing older and nothing older is offered. The server's certificate chain and host name are verified against the authorities given, or the system's. The library's own transports have no plaintext mode. | It does not pin certificates. It does not look whether the server's certificate was revoked unless it is given the revocation lists (`TlsConfig::crl_file`, from 1.5.0 on), and it never downloads one. From 1.6.0 on, a connection may reuse the TLS session of an earlier one with the same settings, for five minutes at most and never with revocation lists; the certificate is not checked again in it ([what is kept](../tls-recipes.md#reusing-sessions)). It uses OpenSSL's default cipher suites unless told others (`TlsConfig::cipher_list`, `cipher_suites`). `insecure_skip_verification()` exists, for tests, and turns the check off for who calls it. |
| **A server that is hostile, compromised or just wrong**, sending anything at all | Nothing read from the other end makes the library panic or read out of bounds: it ends in an error. Decoders are strict (lengths, padding sizes, UTF-8, nesting, no trailing bytes) and bounded: a response larger than 16 MiB, nested deeper than 64 levels or of more than 262,144 items, which bounds the memory it takes once it is read, is refused (and no setting lets one nest deeper than 128, so that none can overflow the stack: [what each call uses](stack.md)), the depth, the items, the attributes and the namespaces of an XML are looked at before it is parsed, the text of a trace is cut at 1 MiB, the answer to a request of the server is no larger than a message may be, an HTTP line longer than 8 KiB or more than 100 headers is refused, every read has a timeout (30 seconds by default), and so has every exchange as a whole (120 seconds by default, `exchange_timeout`), so that a server that answers a byte at a time cannot hold a call for ever. [Fuzzing](#how-it-is-fuzzed) looks for the exceptions. | It cannot know that a well-formed answer is a lie. A hostile server can return the wrong key or say "destroyed" and keep it. Trust in the server is the premise of KMIP. |
| **Someone who gets the process's memory later**: a core dump, swap, a bug elsewhere that reads freed memory | Keys, passwords, plaintext and whole messages are overwritten with zeros when dropped ([secrets.md](../secrets.md)). | It does not protect a running process from someone who can read its memory. OpenSSL's buffers, the JSON and XML parsers' copies and the copies the application makes are outside its control; [secrets.md](../secrets.md#what-is-not-erased) lists them. |
| **Secrets leaking through logs and error messages** | The library writes to no log, file or standard stream unless it is told to: its logs are off by default, turned on by the program or by `KMIPKIT_LOG`, and leave out every secret (a test in each language runs a key's whole life at `trace` and looks for each secret as text, hexadecimal and base64); `KMIPKIT_LOG_FILE` is created readable by its owner only. The `Debug` output of keys and credentials shows `<redacted>`. Traces and previews hide every byte string and big integer, and passwords ([diagnostics.md](../diagnostics.md#what-a-trace-never-shows)). | Names and identifiers of objects, and host names, do appear in traces and logs. A response's raw message (`raw_ttlv`...) is the message, key included: it is erased when dropped, and it is the program's to keep out of logs. |
| **A request performed twice** because a connection dropped | A request is sent again only if it only reads, if the program named its operation in `Retry` (`also`), or if the connection failed while opening, when nothing had been sent ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)). | |
| **An incoming connection from anyone**, when the program listens for server-to-client requests | The listener is off unless the program starts one. It must be given a certificate and the authority of the servers it accepts; accepting any peer is `insecure_accept_anyone()`. It can be told the names of its servers (`ListenerConfig::server_name`) and the revocation lists to look in (`crl_file`), from 1.6.0 on. Who has not shown a certificate has 30 seconds at most for it, holds no other, and is one of 64 at once, 16 from one address. | Without names, every certificate of that authority is accepted: also the one of another client, if the authority signs them too. Whoever has a certificate that is accepted holds its connection for as long as the times of the listener let it: how many connections are served at once is the program's to limit. |

Outside what the library defends: the security of the KMIP server; a
host that is already compromised; the application's own handling of what
it receives; timing and other side channels of the server's operations;
vulnerabilities in OpenSSL, which is the system's to patch (except in the
files of a release that carry OpenSSL built in, which a new release of KMIPKit
patches: [which they are](../releases.md#openssl-in-the-prebuilt-libraries)).

**The caller is trusted.** The application, and in C the caller of the
ABI, is inside the trust boundary: the library validates what comes from
the network, not that a C program kept the rules of the header.

## What is read from the network

Everything a peer can make the library read, and what reads it:

| Input | Read by | Notes |
|---|---|---|
| TLS records and certificates | OpenSSL | Not KMIPKit's code. |
| The framing of a message on a TLS stream | `ttlv::message_length` | The 8-byte header says the length; a length over the limit is refused before anything is allocated for it. |
| TTLV | `ttlv::decode`, written for this library | Fixed lengths per type, sizes that are multiples of eight, booleans 0 or 1, valid UTF-8, children that end where their structure ends. |
| JSON | `serde_json`, into `codec::json` | The depth and the number of items are checked before the text is parsed, and no tree of the JSON is made: each item is read into its place in the message. Anything the KMIP Profiles do not allow (unknown members, fractional numbers) is an error. |
| XML | `roxmltree`, then `codec::xml` | DTDs are refused, and the parser has no external entities to resolve. Unknown attributes and stray text are errors. |
| HTTP/1.1 responses (and requests, in the listener) | `transport/https.rs`, written for this library | Status line, headers, `Content-Length` and chunked bodies. Bounded lines and header counts. A head that two readers could understand in two ways is refused. No redirects, no cookies, no compression. |
| KMIP messages, payloads, attributes, objects | `protocol` | Every field is checked against the version of the message; a field that is not understood is an error, not skipped. Unknown enumeration values and vendors' items are kept as they are, not interpreted. |

A server profile file is not read from the network, but a program may
load one it was handed (`profiles::load_file`, feature `profile-files`,
off by default), and the file of a vendor too (`vendors::load_file`):
`saphyr-parser` reads their YAML as events, and
`profiles/format.rs` refuses anchors, aliases, tags, keys given twice,
more than four levels (five for a vendor), lists of more than 256 items, files over 64 KiB and
every key and value the format does not have, with the line and the key. What the file of a
vendor says of itself goes in the comments of generated code, so the reader takes only the
characters that end no comment and no text in any language
([what each value may be](../../vendors/README.md#what-each-value-may-be)).
A profile never sets TLS, credentials or where the server is
([format](../profiles/format.md#what-a-profile-never-sets)).

Two parsers are dependencies (`serde_json`, `roxmltree`), and a third
with `profile-files` (`saphyr-parser`); the rest is in
`crates/kmipkit/src`. A program that only uses TTLV over TLS never reaches
the JSON, XML or HTTP code.

## How it is fuzzed

[`fuzz/`](../../fuzz/README.md) has twelve fuzzers
([cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), libFuzzer) that
cover every row of the table above that is KMIPKit's:

| Fuzzer | What it feeds |
|---|---|
| `ttlv`, `json`, `xml` | Any bytes or text to each decoder; what is read is written and read again. |
| `messages` | Any tree as a request and as a response message. |
| `payloads` | Any structure as the payload of every operation, request and response, in KMIP 2.0, 2.1 and 3.0. |
| `client` | The whole client against a server that answers anything. |
| `serve` | The client answering a server that sends anything. |
| `http`, `stream` | HTTP as the transport and the listener read it; where a message ends on a stream. |
| `profiles` | Any text as a server profile file and as the file of a vendor (feature `profile-files`). |
| `envelope` | Any bytes as sealed data of [envelope encryption](../envelope.md). |
| `address` | Any bytes as the file with the address of a key, which the [PKCS#11 module](../pkcs11.md#as-a-provider-of-openssl) reads as a provider of OpenSSL. |

They start from the OASIS test cases, so that the fuzzer mutates real
messages. [`fuzz.yml`](../../.github/workflows/fuzz.yml) runs each for
twenty seconds on every pull request and every push to `main`, `release/*`
and `hotfix/*`, and for ten minutes every night, each run from the corpus the last nightly run kept (a cache only
the nightly run writes, so a pull request cannot change it), with inputs
up to 16 KiB; an input that makes one fail is kept with the run.
`cargo xtask check` fails if an operation is added without adding it to
`payloads`.

The files of crypto-agility (`kmipkit-agility`, a package apart) are not
fuzzed: policies, which can also arrive from a KMS or a central server, and
the central server's `clients.yaml`. Their YAML is read as events by
`saphyr-parser`, as a profile's is, and their messages by the parsers above.

What that is not: the project is not in OSS-Fuzz, there is no continuous
fuzzing beyond those minutes, and no coverage figure is published. The
fuzzers exercise the Rust library; the C ABI's own conversions are tested
by the C program below, not fuzzed.

## Envelope encryption

[Envelope encryption](../envelope.md) (from 1.1.0 on) encrypts data in the
program, so for it the program's own host holds plaintext and data keys.
Its threat model:

| Threat | What it does | What it does not do |
|---|---|---|
| **Someone who can read or change the stored data** (a database, a bucket, a backup) | The data is AES-256-GCM with a key of its own per message, in segments whose number, position and end are authenticated. A changed, cut, reordered or extended message, or one copied to another place (its context differs), does not open: one error, kind `Integrity`, that does not say which. | It does not hide the size of the data (it is known from the size of what is sealed), nor which KMS key protects it: the header says it. It does not stop data from being deleted or replaced by an older copy sealed with the same context. |
| **Someone who can write sealed data and names a KMS key of their choice** | The identifier in the data is not trusted: an envelope opens only with its own key and those it accepts. A key commitment, checked in constant time before anything is decrypted, ties the data to one data key. | `accept_any_key` gives that choice back, for a program that asks for it. |
| **Someone who gets one message's keys** | Each message derives its payload key from a fresh 32-byte salt; with no reuse, its data key opens only it. | With `reuse_data_key`, one leaked data key opens every message it sealed; with `cache_data_keys`, opened data keys stay in memory until they expire. Both off by default, both bounded by a count and a time, and the first by bytes too ([the limits](../decisions/0054-limits-of-a-reused-data-key.md)). |
| **A KMS key that must be rotated or revoked** | `rewrap` moves data to a new KMS key without decrypting it; revoking the old key in the KMS stops new data being sealed with it. | Revoking it does not by itself stop opens: KMIP lets a *Deactivated* key decrypt. They stop when the KMS refuses *Decrypt* with it, when it is destroyed, or when no envelope accepts it any more. With `reuse_data_key` or `cache_data_keys`, a data key kept still seals or opens until its time passes, or `clear_data_keys` (from 1.3.0 on); data already opened is the program's. |
| **Plaintext left behind** | Opened bytes are a `Secret` (Rust) or a buffer erased when freed (C, and what each binding hands over). A file is opened to a new file readable by its owner only (Unix), renamed only once the last segment is verified, and removed on failure. If only writing that rename to the disk fails, the error says that the file was replaced. | The copies a program or a language runtime makes (Java's `byte[]`, Python's `bytes`, a C# array) are theirs to erase. `open_stream` writes data before the end is verified: the caller must discard it on an error. A removed file's blocks stay on the disk until overwritten. On Windows the new file gets its directory's permissions. |
| **Someone who reads a column with a [blind index](../blind-index.md)** (from 1.3.0 on) | The fingerprint is an HMAC-SHA-256 with a key of its own, sealed by the envelope, from 1.6.0 on for that column alone: without that key no guess can be computed. | It shows which rows have equal values and how often: a column of few or uneven values can be read from that alone. Who may also write through the program can confirm a guess, and who has its key can try them all. |
| **The KMS** | It sees 32 random bytes per message and the bound part of the header, never the data or the context. | A KMS that is hostile can keep the data keys it was asked to wrap: the data's confidentiality rests on it, as KMIP's always does. |

The cryptography is OpenSSL's AES-GCM, HKDF or KBKDF ([the two
suites](../envelope.md#the-two-suites)) and random generator, written
once in Rust; every language reaches it through the C ABI. The format and
its test vectors are in [format.md](../envelope/format.md), and its parser
is fuzzed (`envelope`, [above](#how-it-is-fuzzed)).

## `unsafe` and the boundary with other languages

**The Rust library has one file with `unsafe` code**, from 1.5.0 on:
[`crates/kmipkit/src/module.rs`](../../crates/kmipkit/src/module.rs). It calls what OpenSSL has
and the crate `openssl` does not offer, for the first four of these things, and the system for the last:

- **the state of the FIPS module**: which one is loaded, and whether it is used by default
  ([decision 0072](../decisions/0072-the-state-of-the-fips-module.md));
- **the nonce made inside the module**: an encryption with AES-GCM whose nonce OpenSSL makes, and
  the reading of it;
- **the key derivation KBKDF**. This and the nonce are what
  [suite 2](../envelope.md#the-two-suites) of the envelope needs
  ([decision 0071](../decisions/0071-envelope-suite-2.md#unsafe-in-the-library-in-one-file));
- **a revocation list that is not in a file**: adding it to the store of the certificates that a
  connection trusts ([decision 0085](../decisions/0085-revocation-lists-from-memory.md)). The list is read by
  the crate `openssl`;
- **whether the program has more rights than who started it** (from 1.6.0 on), to read
  [nothing of its environment](governance.md) then: `getauxval` on Linux, `issetugid` on the other Unix.

Its functions take nothing, slices or values of the crate `openssl`, and give values of Rust: no pointer leaves the file, and each
block says why it is sound (a lint fails without it). The test program of the C ABI calls them
under the sanitizers.

It cannot spread by accident: `unsafe_code = "deny"` in the crate makes it a compile error
in every other file, and `cargo xtask check` fails if a second one allows it to itself. In the
probe, in `kmipkit-agility`, in the tools and in the verification program, the workspace's
`unsafe_code = "forbid"` allows none. Up to 1.4.0 the library had none either.
The rest of its memory safety is the compiler's, plus that of its dependencies.

**Two crates are made of it: `crates/kmipkit-ffi`, the C ABI, and
`crates/kmipkit-agility-ffi`, that of crypto-agility, made in the same
way.** A C interface is pointers, so it cannot be otherwise. What bounds the
risk, with the figures of the first:

- It adds no behaviour. Each of its functions converts what C gives into
  the Rust types, calls the library and converts the answer back
  ([decision 0019](../decisions/0019-the-c-abi.md)). About 24,000 lines
  of code, blank lines, comments and tests left out; 9,800 of them, in
  `src/generated.rs`, generated from the Rust source by `cargo xtask ffi`.
- The contract is short and stated once, at the top of the header: who
  owns what and for how long ([c-abi.md](../c-abi.md)).
- `unsafe_op_in_unsafe_fn` is denied: every unsafe operation is in a
  block of its own.
- **No panic crosses into C.** Every function of the ABI runs inside
  `catch_unwind` (a test of `crates/kmipkit-ffi/src/status.rs` fails if
  one does not), but `kmip_probe_stop_now`, which only sets a flag, so that
  a signal handler can call it. A function that returns a status returns
  `KMIP_STATUS_INTERNAL`; one that returns a pointer, a number or a
  `bool` returns null, 0 or `false`; a `_free` stops where it was, leaving
  the rest unfreed; a request lost by the asynchronous pool calls its
  completion with `KMIP_STATUS_INTERNAL` ([C safety](../c/safety.md#what-a-program-can-make-the-library-do)).
- Memory handed to C that may hold a secret is erased before it is freed.
- It is tested from C, as C: `crates/kmipkit-ffi/tests/c/abi.c` is
  compiled with every warning as an error and with the address and
  undefined-behaviour sanitizers, and run against a server on every change;
  on Linux a leak is a failure ([testing.md](../testing.md#the-c-abi)).

**The PKCS#11 module** (`crates/kmipkit-pkcs11`, from 1.3.0 on) is the third crate
that allows it: PKCS#11 is an interface of C too. The pointers of a program are
followed in one file, `src/memory.rs`, which checks each for null and each length
before, and what comes out are values of Rust; the functions of C and the pointer to the
module of the process are the other two places. No panic crosses either. The program
is trusted no more than its pointers have to be: `tests/hostile.rs` gives the module
null pointers, lengths that lie, handles of nothing and calls out of order, and ends it
while other threads use it ([its safety](../pkcs11.md#safety)).
From 1.4.0 on it is also a provider of OpenSSL, whose interface is in one file more,
`src/provider/mod.rs`. What reads the file with the address of the key (`file.rs`) and
what signs (`key.rs`) have no `unsafe`. The tests that fill the memory of OpenSSL were run
under [Miri](https://github.com/rust-lang/miri) on 2026-12-25, by hand and not in the CI, and
`tests/provider.rs` makes handshakes in the OpenSSL of real programs.

**The bindings** reach that ABI with what each language has for it: the
Foreign Function & Memory API in Java, `[LibraryImport]` P/Invoke in C#,
the header itself in C++, `ctypes` in Python, cgo in Go, Node-API in Node.js. Java, C# and Python
have no native glue code of their own to audit; Go has the C of
`bindings/go/shim.c`, Node.js that of `bindings/node/native`, and the whole C++ binding is native code, compiled into
the program (`bindings/cpp/src` and its headers). Values are copied out of
native memory, which lives inside one call; only connections are handles
([decision 0020](../decisions/0020-the-bindings.md)). A mistake in a
binding's hand-written runtime can still crash the process, as with any
foreign call; each binding's tests run on Linux, macOS and Windows.

## Secrets in memory

[secrets.md](../secrets.md) is the full account: which fields are secrets,
what is erased and when, and what is not. In two lines: a field whose KMIP
tag can hold a key, a password or plaintext is a `Secret`, which is erased
on drop, prints as `<redacted>` and compares in constant time; and every
byte string of every message tree is erased, because a tree cannot tell a
key from a certificate.

## What CI checks

Eighteen workflows in [`.github/workflows/`](../../.github/workflows) check
changes: thirteen of them any change (one, `docs.yml`, also publishes the
website; another, `branches.yml`, looks only at the branches of a pull
request), and five only a change of what they check. `interop.yml`
verifies Eviden KMS (formerly Cosmian KMS) every night, never on a change, `release.yml` makes
the releases, and `interop-published.yml` tries what each one published ([all of them](../testing.md#continuous-integration)). "Every
change" below is every pull request and every push to `main`, `release/*` and
`hotfix/*`, but a pull request with the file of a vendor alone, which is data, has only
`vendors.yml` and is not merged as it is ([vendors](../vendors.md#what-happens-next)). The
ones that matter here:

| Workflow | What it checks | When |
|---|---|---|
| `dependencies.yml` | [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) with [`deny.toml`](../../deny.toml): no known vulnerability or unmaintained crate, only the allowed licences, only crates.io. | Every change, and daily. |
| `openssl.yml` | That the OpenSSL inside the packages is of a line that OpenSSL supports and the newest of it, and the tests of the crates with it ([decision 0087](../decisions/0087-the-openssl-inside-has-support.md)). | A change of a lock file, and daily. |
| `fuzz.yml` | The twelve fuzzers. | Every change (twenty seconds each), and nightly (ten minutes each). |
| `codeql.yml` | GitHub's CodeQL static analysis of the Rust code and of the workflows. | Every change but a pull request from a fork (which has no permission to publish findings), and weekly. |
| `zizmor.yml` | [zizmor](https://github.com/zizmorcore/zizmor) audits the workflows themselves: permissions, unpinned actions, injection. | Every change, and weekly. On a pull request from a fork, which has no permission to publish findings, they are in the log and one of low severity or more fails the job. |
| `ci.yml` | Clippy with warnings as errors; the tests on Linux, macOS and Windows; the C test program under the sanitizers; that generated code and headers are what the sources generate; that no protocol number is typed by hand. | Every change, and weekly. |
| `java.yml`, `csharp.yml`, `cpp.yml`, `python.yml`, `go.yml`, `node.yml` | Each binding's tests on the three systems; Go also under the race detector. | Every change, and weekly. |
| `terraform.yml`, `kubernetes.yml`, `pkcs11.yml`, `ides.yml`, `vendors.yml` | The tests of the Terraform provider, of what runs in Kubernetes, of the PKCS#11 module and of the plugins of the editors; the files of the vendors, and that what is made from them compiles. | A change of the files each one names. |

The rules the workflows themselves keep
([testing.md](../testing.md#continuous-integration)):

- every action is named by its commit hash, with the version in a comment
  (and the repository's settings refuse an action that is not);
- `permissions` are `contents: read`, or nothing; only the two analysis
  jobs may write, and only security findings; in the release workflow,
  only the job that makes the tags and releases (`publish`) writes them, and
  only `ghcr` writes a package (`packages: write`), the image for Kubernetes;
  and `deploy`
  of `docs.yml` may publish the website (`pages: write`, below), nothing
  else;
- `id-token: write`, which lets a job ask GitHub for an OpenID Connect
  token that names the workflow and the commit, is given to seven jobs:
  six of the release workflow, `publish` (the build provenance
  attestations, with `attestations: write`), `crates-io` (crates.io's
  trusted publishing), `pypi` (PyPI's trusted publishing and the
  attestations of its files), `npm` (npm's trusted publishing), `nuget`
  (NuGet's trusted publishing) and `ghcr` (the attestation of the image, with
  `attestations: write`); and
  `deploy` of `docs.yml`, with
  `pages: write`, which GitHub Pages requires to publish the website.
  That job runs only on `main`, after the site is built and checked, and
  checks out nothing. No job that checks a change has it;
- checkouts do not keep the token (`persist-credentials: false`);
- no workflow that checks a change uses a secret: the only secrets are
  the registries', given to the release workflow's registry jobs in their
  environments, after the maintainer's approval
  ([releases](../releases.md#environments-and-secrets));
- a pull request, from a fork too, runs with a read-only token and no
  secret (`pull_request`), and the first one of a new contributor waits
  for the maintainer's approval. No workflow runs on `pull_request_target`;
- cargo runs with `--locked`.

### SonarCloud

[SonarCloud](https://sonarcloud.io/project/overview?id=NeverWe1come_KMIPKit-Final2)
also analyses the repository, outside the workflows: its automatic
analysis reads `main` and every pull request, with no workflow and no
token in the repository. It covers the Rust, Python, Go and TypeScript code and the
workflows, not the Java or the C; what it does with the C# and the C++ has
not been checked. Its quality gate is on the code that is
new since the previous version.

Two files are left out of its search for duplicated code, and of nothing else
([`.sonarcloud.properties`](../../.sonarcloud.properties)): the YAML reader of
crypto-agility, adapted on purpose from the one of the core, and the operations of
the Python package, which `cargo xtask python` writes from one table with the typed
parameters of each call in its blocking, asynchronous and batch forms.

A finding is fixed, unless it is not a fault. Then it is kept from being
reported, and the reason is written down:

- When the finding is on a line that can hold a comment, that line ends
  in `NOSONAR`, with the rule and the reason in a comment above it. This
  covers the weak algorithms and the test passphrase that the Python
  battery uses on purpose, to check a server's 3DES, SHA-1 and PBKDF2
  (`verifications/runners/python/src/kmipkit_verify/`), three lines of the Node.js
  code (a file that who runs an example names, the `cargo` of the tests, an
  object identifier taken for an address), and the installs of the
  repository's own Python packages from the checkout in `python.yml`.
- Otherwise the rule is ignored for that one file in the project's
  settings on SonarCloud (Analysis Scope, "Ignore Issues on Multiple
  Criteria"), and every such entry is listed below. Automatic analysis does
  not read issue exclusions from the repository (`.sonarcloud.properties`
  holds only the scope of the analysis). The scanner that would read them
  runs in a workflow with a token, and no workflow that checks a change
  has one.

| Rule | Where | Why it is not a fault |
|---|---|---|
| `githubactions:S7631`, untrusted code from a fork | `.github/workflows/release.yml`, its checkouts | The workflow runs on `workflow_run` only after a push to `main`, `release/` or `hotfix/` of this repository: the `if` of `plan` checks it, and every other job needs `plan`. A pull request, from a fork or not, starts nothing. The comment at the trigger says so; it cannot go on the checkout lines, whose comment Dependabot rewrites. |
| `text:S8565`, no lock file | `bindings/python/pyproject.toml` | The package has no dependency (`dependencies = []`). What builds and tests it is locked, with SHA-256, in `requirements-build.txt` and `requirements-dev.txt`, which the rule does not count. |
| `text:S8566`, no `go.sum` | `verifications/runners/go/go.mod` | Its requirements are the binding and its package of crypto-agility, replaced by directories of this repository. Go keeps no checksum for a directory, so `go.sum` would be empty. |

What is not checked: CodeQL analyses Rust and the workflows, and
SonarCloud analyses Rust, Python, Go, TypeScript and the workflows. Neither analyses
the Java or the C in the repository; CodeQL does not analyse the C# or the
C++ either, and whether SonarCloud does has not been checked. `main` changes only by pull
request with the required checks passed, the maintainer's changes too, but no
second person reviews those
([governance](governance.md#how-changes-are-made)). The `release/`
and `hotfix/` branches and the release tags are protected too
([what GitHub enforces](../branching.md#what-github-enforces)).

## Known gaps

- An external audit, a penetration test or a bug bounty.
- A history of handled vulnerabilities to judge the response by.
- Published security advisories (none has been needed).
- A long release history: every release so far is of December 2026. The release
  workflow
  attaches checksums and a build provenance attestation to every file, and
  an SBOM to the release of every package (from 1.2.0 on, of every package
  in every language, not only of the Rust crates, the C libraries and the
  programs; of the two editor plugins, after 1.2.0). The project has one signing key, a GPG key
  ([`docs/release-signing-key.asc`](../release-signing-key.asc)), and it
  signs only the files published to Maven Central; that of the Terraform
  Registry is not made yet
  ([the key](../releases.md#a-signature-from-maven-central),
  [supply chain](supply-chain.md#known-gaps)).
- FIPS 140 validation. The cryptography is OpenSSL's, and so is the module that
  can be validated. With OpenSSL's FIPS provider the Rust, C and PKCS#11 crates are tested, on
  Linux; sealing an envelope with suite 1, the default, is not an approved service
  ([FIPS 140](../fips.md#sealing-an-envelope)). The
  OpenSSL [built into files of a
  release](../releases.md#openssl-in-the-prebuilt-libraries) brings no FIPS
  provider.
- Revocation of the server's certificate by OCSP, stapled or not, and lists that the library fetches by
  itself: it only reads the ones it is given, and by default none
  ([why](../decisions/0077-revocation-of-the-servers-certificate.md)). The same holds for the certificate of
  whoever connects to the listener (`ListenerConfig::crl_file`, from 1.6.0 on).
- Memory protection beyond erasing: no `mlock`, no guard pages.
- Envelope encryption has not been reviewed by anyone outside the project,
  and no other tool reads its format yet.
