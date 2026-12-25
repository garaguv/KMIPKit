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

The promise is about the source: the binding is compiled into the program, so
build the program again with each release. The text of an error, a hint, a line
of the logs or a report may change in any release: decide by the kind and the
result reason.

## C ABI compatibility

`kmipkit::cpp` checks compatibility against `kmipkit_c` via
`kmipkit::kExpectedAbiVersion` (`1`) and `kmipkit::check_abi()`. It runs with
the `kmipkit_c` whose headers it was built with, or a newer one of the same ABI.
An older one of the same ABI may lack functions, or not know an option ([the
rules](../releases.md#the-abi-of-the-c-library)): the TLS and the message
timeout of a listener, of 1.2.0, then throw `LibraryError`, and any other is
ignored. What was added
after 1.0.0 (`openssl_version` and the envelope in 1.1.0; `rewrap_files` and
the `in_use` of the pools in 1.2.0; transfers, `Byok`, `KmipKey`, `JwsKey`,
`BlindIndex`, and `reuse_data_key_bytes` and `clear_data_keys` of the envelope in
1.3.0; the structures of `kmipkit::types` in 1.4.0) is looked up when it is called instead of
linked, so the binding still builds and runs with the older library, and only
that call throws `LibraryError`. It cannot be looked up in a `kmipkit_c` linked
statically: there the call throws too. `Connection::close()` never throws for this:
with a library older than 1.2.0, or linked statically, it waits for the `serve()` in
progress ([stopping](server-requests.md#stopping)).

## Supported compilers and platforms

- **C++ standard**: C++20 (`cxx_std_20`).
- **Compilers**: GCC 11+, Clang 15+, Apple Clang 15+, MSVC 19.30+ (Visual Studio 2022).
- **CMake**: 3.21+.
- **Operating systems**: Linux (x86-64, aarch64), macOS (arm64, x86-64), Windows (x86-64).
