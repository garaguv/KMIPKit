# kmipkit-verify-c

The verification battery of KMIPKit, written in C on the C ABI
(`crates/kmipkit-ffi`). It is the counterpart of `verifications/runners/rust`: the same
command line, the same claims files (`verifications/vendors`), the same
catalogue of checks and the same report, so that the two reports of one server
can be compared line by line. What the battery is and how to read its report
is in [`../../README.md`](../../README.md).

Its second purpose is to prove the C ABI: every check the Rust battery makes
with the Rust API is made here with the functions of `kmipkit.h`, and those of
the package of crypto-agility with `kmipkit_agility.h`
(`crates/kmipkit-agility-ffi`).

## Building

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi   # the libraries, in target/debug
make -C verifications/runners/c             # ./kmipkit-verify-c
make -C verifications/runners/c SANITIZE=1  # the same, with ASan and UBSan
make -C verifications/runners/c KMIPKIT_LIB=/another/dir   # another build of the libraries
```

On macOS, with OpenSSL 3 from Homebrew:

```sh
make -C verifications/runners/c OPENSSL_PREFIX="$(brew --prefix openssl@3)"
```

Linux and macOS are the targets (gcc and clang). Windows is not: the sources
use POSIX (`getpid`, `mkdir`) and the Makefile is for a Unix toolchain.

It needs a C11 compiler, the two KMIPKit libraries and their headers, and OpenSSL 3
(`libcrypto` and its headers). OpenSSL is what the battery computes with on
its own side, to compare with what the server answers (a signature the server
makes is verified here, a key the server wraps is unwrapped here); the Rust
battery uses the `openssl` crate for the same. The KMIP client itself is only
the C ABI.

## Running

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects.
>
> - **Constraints or defaults that the server has of its own change the results**: it may
>   refuse or fill in what a check sends, so a failure may be theirs. The program asks for
>   them before the first check, and warns on the screen and at the top of the report.
> - **`--server-settings` changes them for every client** while some checks run. They are
>   put back after each check, but not if the run is stopped (Ctrl-C). Without the option
>   they are not touched.
> - If at the end they are not those of before, the program says which there were, and ends
>   with 1. It does not show a value that may say something of somebody: write yours down
>   first, with *Get Constraints*, and *Query* with *Query Defaults Information*.

```sh
C=/path/to/certs
verifications/runners/c/kmipkit-verify-c \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output reports
```

`--help` lists every option; they are those of the Rust battery but for what
only it has, and each one
can also come from the environment (`KMIPKIT_INTEROP_<OPTION>`). The report is
written to `<output>/<name>-results.md`. The program ends with 0 when the
battery ran, whatever the server answered, and with 1 when it could not
run (wrong options, no connection), it left objects on the server, or the constraints or
the defaults of the server are not those of before.

`--suite` says what is tried, and `--list-suites` what there is: `kmip`, what the
standard defines, is the default. Each suite has its own result, and a check that needs an
option or an operation that is not there is *not run*, which is no failure. The suites
`oasis`, `security`, `load` and `tools` are only in the program of Rust
([why](../../../docs/decisions/0082-the-verification-in-suites.md)).

```sh
verifications/runners/c/kmipkit-verify-c --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --suite data,client
```

`--profile FILE` gives a [server profile](../../../docs/profiles/format.md),
such as the one [`kmipkit-probe`](../../../docs/probe.md) writes. The flexible
way is then the settings of that profile, at its newest version, and
nothing else: a check that passes shows that the profile is enough for it.
The report says which profile it was.

With `SANITIZE=1`, run it with `ASAN_OPTIONS=detect_leaks=1` to have leaks
reported at the end.

## The sources

| File | What it holds | In Rust |
|---|---|---|
| `main.c` | The run: configurations, the report file | `main.rs` |
| `options.c` | The command line and its environment variables | `options.rs` |
| `claims.c` | The claims file of a server | `claims.rs` |
| `catalogue.c` | The suites, the tables of the report and their rows | `catalogue.rs` |
| `settings.c` | The constraints and the defaults of the server, before the checks and after | `settings.rs` |
| `relay.c`, `relay.h` | The relay on this machine that cuts a connection, for the checks of what is sent again | `checks/client.rs` |
| `tls.c`, `tls.h` | The TLS server on this machine whose key is in the KMS, with the PKCS#11 module (`--pkcs11-module`) as a provider of OpenSSL | `checks/signing.rs` |
| `harness.c` | The session, the standard and the flexible way, outcomes, clean-up | `harness.rs` |
| `connection.c` | Connecting, identification of the server, what a failed call means | `harness.rs` |
| `checks_connection.c` | TLS 1.2, TLS 1.3, the key exchange X25519MLKEM768 and IPv6 | `checks/connection.rs` |
| `kit.c`, `kit.h` | Steps many checks share: create, register, read, compare | `kit.rs` |
| `local.c`, `local.h` | Cryptography on this side, with OpenSSL | `local.rs` |
| `report.c` | The report | `report.rs` |
| `checks_operations.c` | One check or more for every operation | `checks/operations.rs` |
| `checks_messages.c` | Batches, the Asynchronous Indicator and the Maximum Response Size | `checks/messages.rs` |
| `checks_objects.c` | Object types, key formats, transparent keys | `checks/objects.rs` |
| `checks_algorithms.c` | Algorithms: generation, encryption, signature, MAC, hash, derivation, wrapping | `checks/algorithms.rs` |
| `checks_attributes.c` | Every attribute, set by the client and by the server | `checks/attributes.rs` |
| `checks_versions.c` | What each KMIP version defines of its own: links and groups in each, the additions of 2.1, and those of 3.0 (users, groups, credentials, key encapsulation) | `checks/versions.rs` |
| `checks_agility.c` | Crypto-agility: Re-key and where the Name goes, finding the key in use, re-encrypting in one batch, replacement links, Rotate Automatic, Quantum Safe, and whether Protect Stop Date and Set Constraints are applied, and where the Application Specific Information that kmipkit-agility writes in each object is kept | `checks/agility.rs` |
| `checks_policies.c` | The package of crypto-agility, `kmipkit_agility.h`, against the server: keys by recipe, what rules refuse, fill in and report, the mark, the inventory, a new version from a folder, rotation, migration, encrypting again and two signatures ([what these rows are](../../README.md#the-package-of-crypto-agility)) | `checks/policies.rs` |
| `checks_policy_places.c` | Where the policies of the package are kept: in the KMS, in a folder and signed, and in a central server that the program starts on this machine | `checks/policy_places.rs` |
| `checks_envelope.c` | Envelope encryption against the server: seal and open, a changed byte or another context refused, rewrap to a second key, `rewrap_files` of a folder, the two suites, a data key used again, streams that come in pieces or fail, a large file ([what these rows are](../../README.md#envelope-encryption)) | `checks/envelope.rs` |
| `checks_data.c` | The columns of a database, the blind index, and a secret of a configuration | `checks/data.rs` |
| `checks_signing.c` | A key of the KMS as what other libraries sign and decrypt with, and the keys of tokens over a change | `checks/signing.rs` |
| `checks_transfer.c` | Keys moved to another server, wrapped for a cloud, and used after the move | `checks/transfer.rs` |
| `checks_client.c` | What the library does between the program and the server: pools, cancelling, batches, what is sent again after a lost connection, hooks, telemetry, the log, errors, calls the program writes, the listener and the profile of the server | `checks/client.rs` |
| `checks_vendor.c` | The suite `vendor`: what Eviden KMS (formerly Cosmian KMS) adds that no other check is near to. The rest of its rows are beside those of KMIP. The cases in files are only in Rust | `checks/vendor.rs` |
| `util.c`, `verify.h`, `checks.h` | Text, lists, and what the files share | |

[`verifications/runners/cpp`](../cpp/README.md) compiles `main.c`, `options.c`,
`claims.c`, `catalogue.c`, `harness.c`, `settings.c`, `relay.c`, `tls.c`, `local.c`, `report.c` and
`util.c` too:
they make no request, and must not need `kit.h` or `checks.h`. What they ask of
the server goes through the functions `connection_*` of `verify.h`, which each
program has.

A check is a function `bool body(session *s, const void *argument)` given to
`check()`. It never frees anything: what it asks the library or the session
for is kept by the session until the attempt ends. A step that fails records
why and returns false, and the body returns false in turn.

## Where it differs from the Rust battery

The catalogue is the same, check for check, and so are the outcomes: against
Eviden KMS 5.30.0 the two reports have the same numbers in every
configuration, and the same lines but for the notes
([`docs/interop.md`](../../../docs/interop.md)). What differs is how a note
prints a value, because the C ABI gives it differently:

- **Notes that print a value** show it as the ABI describes it
  (`State: Active`), not as Rust's `Debug` does (`State(Known(Active))`).
