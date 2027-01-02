# kmipkit-verify-cpp

The verification battery of KMIPKit, written in C++20 on the C++ binding
(`bindings/cpp`, `kmipkit::cpp`) and its package of crypto-agility
(`bindings/cpp-agility`, `kmipkit::agility_cpp`). It is the counterpart of `verifications/runners/rust`:
the same command line, the same claims files (`verifications/vendors`), the same
catalogue of checks and the same Markdown report, so that reports from every
language can be compared row by row. What the battery is and how to read its
report is in [`../../README.md`](../../README.md).

Its second purpose is to exercise the C++ binding end to end against real KMIP
servers: every request a check makes goes through it, never through the C API.

## Building

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi --locked
cmake -S verifications/runners/cpp -B verifications/runners/cpp/build
cmake --build verifications/runners/cpp/build
```

With AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake -S verifications/runners/cpp -B verifications/runners/cpp/build -DKMIPKIT_VERIFY_SANITIZE=ON
cmake --build verifications/runners/cpp/build
```

It needs a C++20 compiler with `std::format` (CI builds it with the GCC of `ubuntu-latest`), a C11
compiler, CMake 3.21+, the KMIPKit C libraries (`kmipkit_c` and
`kmipkit_agility_c`), and OpenSSL 3
(`libcrypto` and headers) for local cryptographic cross-checking.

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
verifications/runners/cpp/build/kmipkit-verify-cpp \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output reports
```

`--help` lists every option; each one can also be passed via the environment
(`KMIPKIT_INTEROP_<OPTION>`). The report is written to
`<output>/<name>-results.md`. The program ends with 0 when the
battery ran, whatever the server answered, and with 1 when it could not
run (wrong options, no connection), it left objects on the server, or the constraints or
the defaults of the server are not those of before.

`--suite` says what is tried, and `--list-suites` what there is: `kmip`, what the
standard defines, is the default. Each suite has its own result, and a check that needs an
option or an operation that is not there is *not run*, which is no failure. The suites
`oasis`, `security`, `load` and `tools` are only in the program of Rust
([why](../../../docs/decisions/0082-the-verification-in-suites.md)).

```sh
verifications/runners/cpp/build/kmipkit-verify-cpp --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --suite data,client
```

## Sources

What makes no KMIP request is not written again: `CMakeLists.txt` compiles the
files of [`verifications/runners/c`](../c/README.md#the-sources) that hold it, so the
options, the records and the report are the same by construction.

| From `../c` | Purpose |
|---|---|
| `main.c` | Entry point, transport and version loop, writing the report |
| `options.c` | Command-line flags and `KMIPKIT_INTEROP_*` environment variables |
| `claims.c` | Claims file parser (`verifications/vendors/*/claims/*.claims`) |
| `catalogue.c` | The suites, the tables of the report and all their rows |
| `harness.c` | Standard and flexible ways, outcomes, records, clean-up |
| `settings.c` | The constraints and the defaults of the server, before the checks and after |
| `relay.c` | The relay on this machine that cuts a connection, for the checks of what is sent again |
| `tls.c` | The TLS server on this machine whose key is in the KMS, with the PKCS#11 module (`--pkcs11-module`) as a provider of OpenSSL |
| `local.c` | Local OpenSSL 3 cryptography, to check what the server answers |
| `report.c`, `util.c` | The Markdown report, and texts |

| Here | Purpose |
|---|---|
| `harness.hpp`, `harness.cpp` | `Session` and `Fail`, and the connection: the functions `connection_*` that `../c/verify.h` asks of each program |
| `kit.hpp`, `kit.cpp` | Steps many checks share: create, activate, register, read, compare |
| `settings.cpp` | Reading the constraints and the defaults, and putting them back |
| `checks.hpp` | What the files of checks use of each other |
| `checks_*.cpp` | The checks: connection, messages, operations, objects, algorithms, attributes, versions, crypto-agility, the package of crypto-agility (`checks_policies.cpp`: [what its rows are](../../README.md#the-package-of-crypto-agility)), where its policies are kept (`checks_policy_places.cpp`: in the KMS, signed, and in a central server that the program starts), envelope encryption (`checks_envelope.cpp`: [what its rows are](../../README.md#envelope-encryption)), the columns of a database, the blind index and the secrets of a configuration (`checks_data.cpp`), signing with a key of the KMS (`checks_signing.cpp`), keys moved to another server or wrapped for a cloud (`checks_transfer.cpp`), and what the library does between the program and the server: pools, cancelling, batches, lost connections, hooks, the log, errors, the listener and the profile (`checks_client.cpp`), and what a product adds to KMIP (`checks_vendor.cpp`; the cases in files are only in Rust). Each is the counterpart of the C file of the same name, with the same checks in the same order |

A check is a function `void body(Session&)` given to `Session::check()`. It
passes if it returns; a step that fails throws `Fail`, which says why.
