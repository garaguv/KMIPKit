# kmipkit-verify-cpp

The verification battery of KMIPKit, written in C++20 on the C++ binding
(`bindings/cpp`, `kmipkit::cpp`) and its package of crypto-agility
(`bindings/cpp-agility`, `kmipkit::agility_cpp`). It is the counterpart of `verifications/rust`:
the same command line, the same claims files (`verifications/claims`), the same
catalogue of checks and the same Markdown report, so that reports from every
language can be compared row by row. What the battery is and how to read its
report is in [`../README.md`](../README.md).

Its second purpose is to exercise the C++ binding end to end against real KMIP
servers: every request a check makes goes through it, never through the C API.

## Building

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi --locked
cmake -S verifications/cpp -B verifications/cpp/build
cmake --build verifications/cpp/build
```

With AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake -S verifications/cpp -B verifications/cpp/build -DKMIPKIT_VERIFY_SANITIZE=ON
cmake --build verifications/cpp/build
```

It needs a C++20 compiler with `std::format` (CI builds it with the GCC of `ubuntu-latest`), a C11
compiler, CMake 3.21+, the KMIPKit C libraries (`kmipkit_c` and
`kmipkit_agility_c`), and OpenSSL 3
(`libcrypto` and headers) for local cryptographic cross-checking.

## Running

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects, and it changes what is of the whole server:
>
> - A server that has *Set Constraints* or *Set Defaults* ends the run **with none, also
>   if it had its own**. While the run lasts, every client gets those of the checks. If
>   the server has any, write them down first: *Get Constraints*, and *Query* with
>   *Query Defaults Information*.
> - Constraints or defaults that were there before the run also change its results: a
>   check may fail because the server refuses or fills in what it sends.
> - One that does *Re-Provision* may refuse the credential of the run from then on.

```sh
C=/path/to/certs
verifications/cpp/build/kmipkit-verify-cpp \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims verifications/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.30.0 --output reports
```

`--help` lists every option; each one can also be passed via the environment
(`KMIPKIT_INTEROP_<OPTION>`). The report is written to
`<output>/<name>-results.md`.

## Sources

What makes no KMIP request is not written again: `CMakeLists.txt` compiles the
files of [`verifications/c`](../c/README.md#the-sources) that hold it, so the
options, the records and the report are the same by construction.

| From `../c` | Purpose |
|---|---|
| `main.c` | Entry point, transport and version loop, writing the report |
| `options.c` | Command-line flags and `KMIPKIT_INTEROP_*` environment variables |
| `claims.c` | Claims file parser (`verifications/claims/*.claims`) |
| `catalogue.c` | The tables of the report and all their rows |
| `harness.c` | Standard and flexible ways, outcomes, records, clean-up |
| `local.c` | Local OpenSSL 3 cryptography, to check what the server answers |
| `report.c`, `util.c` | The Markdown report, and texts |

| Here | Purpose |
|---|---|
| `harness.hpp`, `harness.cpp` | `Session` and `Fail`, and the connection: the functions `connection_*` that `../c/verify.h` asks of each program |
| `kit.hpp`, `kit.cpp` | Steps many checks share: create, activate, register, read, compare |
| `checks.hpp` | What the files of checks use of each other |
| `checks_*.cpp` | The checks: connection, messages, operations, objects, algorithms, attributes, versions, crypto-agility, the package of crypto-agility (`checks_policies.cpp`: [what its rows are](../README.md#the-package-of-crypto-agility)), and envelope encryption (`checks_envelope.cpp`: [what its rows are](../README.md#envelope-encryption)). Each is the counterpart of the C file of the same name, with the same checks in the same order |

A check is a function `void body(Session&)` given to `Session::check()`. It
passes if it returns; a step that fails throws `Fail`, which says why.
