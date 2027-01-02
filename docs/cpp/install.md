# Installing and building

Part of the [C++ guide](../cpp.md). `kmipkit::cpp` is a C++20 static library
(`libkmipkit_cpp.a` / `kmipkit_cpp.lib`) that links against `kmipkit_c` of ABI 3:
the one whose headers it is built with, or a newer one.

## Prerequisites

- **A C++20 compiler with its standard library**: the headers use
  `std::span` and `std::stop_token`. It is built and tested with the GCC of
  `ubuntu-latest`, the Apple Clang of `macos-latest` and the MSVC of
  `windows-latest` ([below](#where-it-is-tested)); no older compiler is
  tested.
- **CMake 3.21** or later.
- **`kmipkit_c` (ABI 3)** headers (`kmipkit.h`, `kmipkit_constants.h`, `kmipkit_operations.h`) and shared or static library (`libkmipkit_c.so`, `libkmipkit_c.dylib`, or `kmipkit_c.dll.lib` + `kmipkit_c.dll`).

No other C++ libraries are required at compile time or runtime.

## Fetching the C library with CMake

From 1.1.0 on, the option `KMIPKIT_CPP_FETCH_C` (off by default) lets CMake
get `kmipkit_c` when it does not find it: it downloads the archive of the C
release this binding was released with, for this platform, from GitHub over
HTTPS, checks it against the SHA-256 that the checksums of the release give
(`file(DOWNLOAD ... EXPECTED_HASH)`), checks that no entry or link leaves
the archive's directory, and unpacks it under the build directory
(`_kmipkit/`); its header and library are then used, and the programs get an
rpath to it. With the C++ source archive:

```bash
tar -xzf kmipkit-cpp-1.6.1.tar.gz
cmake -S kmipkit-cpp-1.6.1 -B build -DCMAKE_BUILD_TYPE=Release -DKMIPKIT_CPP_FETCH_C=ON
cmake --build build --parallel 4
```

or in a project that adds the binding with `add_subdirectory` or
`FetchContent`, `set(KMIPKIT_CPP_FETCH_C ON)` before it. A library already
found (`KMIPKIT_C_LIBRARY`, the repository's `target/`, the system's) is
used instead. On Linux the archive's library uses the system's OpenSSL 3
(`libssl.so.3`), which must be installed; on Windows its `bin/` must be in
`PATH` when the program runs. `cmake --install` does not install the C
library: for an installed binding, copy it to the `lib` folder of the same
prefix (from `build/_kmipkit/`, or from the archive below), or name it with
`-DKMIPKIT_C_LIBRARY` when the program is configured.
`kmipkit::openssl_version()` says which OpenSSL the program runs with; [FIPS
140](../fips.md) says how to run it with a FIPS provider.
`KMIPKIT_AGILITY_CPP_FETCH_C` does the same for
[crypto-agility](agility.md), and in a clone for the core's library too.

## From a release archive

Download the C library archive for your platform from the GitHub release
[`v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1) and the C++ source archive `kmipkit-cpp-1.6.1.tar.gz` from
the same one:

```bash
tar -xzf kmipkit_c-1.6.1-linux-x86_64.tar.gz
tar -xzf kmipkit-cpp-1.6.1.tar.gz

cmake -S kmipkit-cpp-1.6.1 -B build \
    -DCMAKE_BUILD_TYPE=Release \
    -DKMIPKIT_C_INCLUDE_DIR="$PWD/kmipkit_c-1.6.1-linux-x86_64/include" \
    -DKMIPKIT_C_LIBRARY="$PWD/kmipkit_c-1.6.1-linux-x86_64/lib/libkmipkit_c.so"
cmake --build build --parallel 4
cmake --install build --prefix /usr/local
cp kmipkit_c-1.6.1-linux-x86_64/lib/libkmipkit_c.so* /usr/local/lib/   # not installed by the line above
```

Verify downloads against their checksums as described in
[releases.md](../releases.md#checking-a-download).

## From a repository clone

Inside the repository, CMake automatically discovers
`crates/kmipkit-ffi/include` and `target/{debug,release}/libkmipkit_c.*`:

```bash
cargo build -p kmipkit-ffi -p kmipkit-test-server --release --locked
cmake -S bindings/cpp -B bindings/cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build bindings/cpp/build --parallel 4
ctest --test-dir bindings/cpp/build --output-on-failure
cmake --install bindings/cpp/build --prefix /usr/local
```

### CMake options

| Option | Default | Purpose |
|---|---|---|
| `KMIPKIT_C_INCLUDE_DIR` | auto-detected | Directory containing `kmipkit.h`. |
| `KMIPKIT_C_LIBRARY` | auto-detected | Path to `libkmipkit_c.so` / `.dylib` / `kmipkit_c.dll.lib`. |
| `KMIPKIT_CPP_FETCH_C` | `OFF` | From 1.1.0 on: download the release archive of `kmipkit_c` when it is not found ([above](#fetching-the-c-library-with-cmake)). |
| `KMIPKIT_CPP_BUILD_TESTS` | `ON` when top-level | Build CTest integration suites under `tests/`. |
| `KMIPKIT_CPP_BUILD_EXAMPLES` | `ON` when top-level | Build the examples under `examples/`. |
| `KMIPKIT_CPP_OPENTELEMETRY` | `OFF` | From 1.4.0 on: build the example and the test of the [adapter for OpenTelemetry](telemetry.md#opentelemetry), which need opentelemetry-cpp. |
| `KMIPKIT_CPP_WARNINGS_AS_ERRORS` | `ON` | Compile with `-Werror` / `/WX`. |

## Using `kmipkit::cpp` in your project

### CMake (`find_package`)

```cmake
cmake_minimum_required(VERSION 3.21)
project(my_kms_app LANGUAGES CXX)

find_package(kmipkit-cpp CONFIG REQUIRED)

add_executable(my_kms_app main.cpp)
target_link_libraries(my_kms_app PRIVATE kmipkit::cpp)
```

If installed to a custom prefix, pass `-DCMAKE_PREFIX_PATH=/path/to/prefix`.
The package looks for `kmipkit_c` in its own prefix and in those; elsewhere,
pass `-DKMIPKIT_C_LIBRARY=/path/to/libkmipkit_c.so`. The installed package may
be moved.

### CMake (`add_subdirectory` / `FetchContent`)

Set `KMIPKIT_C_INCLUDE_DIR` and `KMIPKIT_C_LIBRARY` before calling
`add_subdirectory(bindings/cpp)`, then link `kmipkit::cpp`.

### `pkg-config`

`kmipkit-cpp.pc` requires the C library's `kmipkit.pc`, which neither `cargo
build` nor the install above writes: it comes in the C release archive, or with
`make install` in `crates/kmipkit-ffi` ([building](../c/building.md)).

```bash
export PKG_CONFIG_PATH=/usr/local/lib/pkgconfig
c++ -std=c++20 main.cpp $(pkg-config --cflags --libs kmipkit-cpp)
```

### Runtime library path

Because `kmipkit::cpp` links against `kmipkit_c`:

- **Linux**: install `libkmipkit_c.so` into a standard library path, pass
  `-Wl,-rpath,<dir>`, or set `LD_LIBRARY_PATH=<dir>`.
- **macOS**: set `DYLD_LIBRARY_PATH=<dir>` or add `-Wl,-rpath,<dir>`.
- **Windows**: place `kmipkit_c.dll` (and OpenSSL DLLs if dynamically linked)
  next to your `.exe` or on `PATH`.

## Where it is tested

Every pull request and every push to `main` builds the binding, runs its
CTest suites and `cmake --install` on:

- `ubuntu-latest` (Linux x86-64, GCC)
- `macos-latest` (macOS arm64, Apple Clang)
- `windows-latest` (Windows x86-64, MSVC)

and builds the verification battery `verifications/runners/cpp` on Linux. The
battery runs against Eviden KMS (formerly Cosmian KMS) 5.31.0 every night, with those of the
other languages ([interop](../interop.md)).
