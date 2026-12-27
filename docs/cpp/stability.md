# Stability

Part of the [C++ guide](../cpp.md). See also [versions and releases](../releases.md).

## Version line

`kmipkit-cpp` has its own version line (`cpp-vX.Y.Z`), independent of the Rust
crate and other bindings. The version is declared in `bindings/cpp/CMakeLists.txt`
and exposed at compile time as `kmipkit::kBindingVersion`.

The first release is 1.0.0. From it on, Semantic Versioning says what a
program can rely on ([what a version number says](../releases.md#what-a-version-number-says)):

- **PATCH (`1.0.Z`)**: fixes only.
- **MINOR (`1.Y.0`)**: additions, such as an operation, a setting or a field. A
  program builds again without a change. Name the fields when you make a
  request (`.unique_identifier = id`), so that one added later does not matter.
- **MAJOR (`2.0.0`)**: the only one that may remove, rename or change what a
  program uses. What is deprecated is said one MINOR before.

1.5.0 is the one MINOR that breaks a program
([why](../decisions/0084-one-way-in-the-eight-languages.md)).

The promise is about the source: the binding is compiled into the program, so
build the program again with each release. The text of an error, a hint, a line
of the logs or a report may change in any release: decide by the kind and the
result reason.

## C ABI compatibility

`kmipkit::cpp` checks compatibility against `kmipkit_c` via
`kmipkit::kExpectedAbiVersion` (`1`) and `kmipkit::check_abi()`. It runs with
the `kmipkit_c` whose headers it was built with, or a newer one of the same ABI.

An older one of the same ABI may lack functions, or not know an option ([the
rules](../releases.md#the-abi-of-the-c-library)):

- **A function added after 1.0.0** is looked up when it is called instead of
  linked, so the binding still builds and runs with the older library, and only
  that call throws `LibraryError`. It cannot be looked up in a `kmipkit_c`
  linked statically: there the call throws too.

  | `kmipkit_c` | What it brought |
  |---|---|
  | 1.1.0 | `openssl_version` and the envelope |
  | 1.2.0 | `Envelope::rewrap_files` and the `in_use` of the pools |
  | 1.3.0 | `Transfer`, `Byok`, `KmipKey`, `JwsKey`, `BlindIndex`, and `reuse_data_key_bytes` and `clear_data_keys` of the envelope |
  | 1.4.0 | `AsyncPool::tls_details`, `Listener::incoming` and `address`, `KmipKey::decrypt`, `vendor_tags` and `vendor_values`, `Item::decode_with`, `Item::describe(const Naming&)`, `send_operation`, `Batch::add_operation`, `any_order` and `extensions`, `message_length`, the structures of `kmipkit::types`, and `from_poll` of every response |
  | 1.5.0 | `AsyncPool::get` and `AsyncClient`, `Client::exchange` and `AsyncPool::exchange`, the number of an operation of KMIP in `send_operation` and `Batch::add_operation`, `Envelope::suite` and `fips_state` |

  Three do not throw: `Error::values()` is none with a library older than 1.4.0 or linked statically;
  the span of a call of an `AsyncPool` has no parent with one older than 1.4.0
  ([metrics and traces](telemetry.md#the-parent-of-a-span)); and
  `Connection::close()`, with one older than 1.2.0 or linked statically,
  waits for the `serve()` in progress
  ([stopping](server-requests.md#stopping)).
- **An option the library does not know**: from 1.2.0 on, `kmipkit_c` refuses
  it, and the call throws `InvalidArgumentError` with `the structure sets a
  field this library does not know`. A `kmipkit_c` 1.0 or 1.1 ignores it
  without a word, so the binding itself refuses with them (`LibraryError`) the
  TLS settings and the message timeout of a listener,
  `ClientOptions::credentials`, of 1.4.0, and `signature_algorithms`,
  `crl_file` and `crl_pem`, of 1.5.0.

## Supported compilers and platforms

- **C++ standard**: C++20 (`cxx_std_20`).
- **Compilers**: one of C++20 with its standard library (the headers use
  `std::span` and `std::stop_token`). Every pull request builds and tests it
  with the GCC of `ubuntu-latest`, the Apple Clang of `macos-latest` and the
  MSVC of `windows-latest`; no older compiler is tested.
- **CMake**: 3.21+.
- **Operating systems**: Linux, macOS and Windows, on those three runners of
  GitHub ([where it is tested](install.md#where-it-is-tested)). `kmipkit_c` is
  released for Linux (x86-64, aarch64), macOS (arm64, x86-64) and Windows
  (x86-64): on the two that the runners are not, the binding is not tested.
