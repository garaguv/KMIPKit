# How it is made and tested

Part of the [C++ guide](../cpp.md).

## Architecture

`bindings/cpp` is split into two layers, matching the rest of KMIPKit's
bindings ([decision 0020](../decisions/0020-the-bindings.md)):

1. **Generated layer** (`cargo xtask cpp`, implemented in `crates/xtask/src/cpp.rs`):
   reads `spec/`, `vendors/`, and the C ABI operation metadata to generate 11
   files covering all 66 KMIP operations, every tag/enumeration/mask, vendor
   constants, the structures of KMIP (from the types of Rust), `Client` /
   `AsyncPool` / `Batch` operation methods, and C-to-C++ symbol translation tables for error hints:
   - `include/kmipkit/generated/constants.hpp`
   - `include/kmipkit/generated/operations.hpp`
   - `include/kmipkit/generated/client_ops.inc`
   - `include/kmipkit/generated/async_pool_ops.inc`
   - `include/kmipkit/generated/batch_ops.inc`
   - `src/generated/constants.cpp`
   - `src/generated/operations.cpp`
   - `include/kmipkit/generated/types.hpp`
   - `src/generated/types.cpp`
   - `tests/types_fields.hpp`
   - `tests/operations_fields.hpp`
   - `src/generated/c_names.cpp`
2. **Hand-written C++20 runtime** (`include/kmipkit/*.hpp`, `src/*.cpp`,
   `src/detail/{arena,convert,state}.hpp`): RAII handles, `Secret`, typed exceptions,
   `Item`, `Attributes`, `Structures`, `Client`, `Pool`, `AsyncPool`, `Batch`,
   `Listener`, `Probe`, the logs, `RequestHook`, `Envelope`, `BlindIndex`, `JwsKey`,
   `KmipKey`, `Byok`, `Transfer`, and the fluent shortcuts.

`cargo xtask cpp --check` runs in CI to guarantee generated files never drift
from `spec/` or `crates/kmipkit-ffi`.

A trace or a request hook of an `AsyncPool` can be replaced while requests may
still call it (`detail::Replaceable`). Each one refers to the one that replaced it,
and each request in flight to the one the pool had when it was sent. So one that was
replaced is destroyed with the last request that could call it, and no list of them
grows.

## Testing

- **CTest integration suite** (`bindings/cpp/tests/`): the programs
  (`test_client`, `test_async_pool`, `test_async_changes`, `test_shortcuts`, `test_profiles_probe`,
  `test_serve_diagnostics`, `test_items_safety`, `test_request_hook`, `test_envelope`,
  `test_kmip_key`, `test_byok`, `test_transfer`, `test_jws` and `test_post_quantum`, which also run
  the example of each, `test_types` (every structure of `kmipkit::types` is built from
  `crates/kmipkit-ffi/tests/types.txt`, gives the bytes Rust writes and is read back field by
  field), `test_operations`
  ([every operation with every field](../testing.md#every-operation-with-every-field)),
  `test_hints` (every hint of
  `crates/kmipkit-ffi/tests/hints.txt`, with no name of C left), `test_windows_macros`, which
  only compiles the headers after the macros of `windows.h`, and `test_types_header`, which
  includes `types.hpp` alone) compiled with `-Wall -Wextra
  -Wpedantic -Werror` (`/W4 /WX` on MSVC) and run against `kmipkit-test-server`; `fetch` (not on
  Windows), which tries `KMIPKIT_CPP_FETCH_C` against releases made of files; and `guide`, which
  compiles every block of C++ of the guide (`docs/cpp.md`, `docs/cpp/`) and of the binding's
  README against its headers. `guide_blocks.cpp` takes them out of the pages, and
  `guide_given.hpp` declares what a fragment takes as given; an error names the page and its
  line. A block after `<!-- cpp-example: path -->` is that file, to the letter.
- **Runnable examples** (`bindings/cpp/examples/`): all are built as part of the CMake build,
  and `test_examples` runs ten of them and reads what they print; the programs above, others.
- **Verification battery** (`verifications/runners/cpp/`): the full multi-transport,
  multi-version interoperability battery (`kmipkit-verify-cpp`), compared row-for-row
  against Rust, C, Java, C#, Python, Go and Node.js via `cargo xtask verify`. It shares with the C
  one everything that makes no request, the catalogue of the report among it.
- **The package of crypto-agility** ([`bindings/cpp-agility`](../../bindings/cpp-agility/README.md))
  has suites of its own, against the same server; one runs its examples, and one compiles the
  C++ of [its guide](agility.md).
- **Repository checks** (`cargo xtask check`): verifies ASCII-only literals in
  `bindings/cpp/include` and `bindings/cpp/src` (and in those of `bindings/cpp-agility`), version agreement between `CMakeLists.txt`
  and `version.hpp`, and license parity.
