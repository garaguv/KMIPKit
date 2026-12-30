# Building, installing and linking

Part of the [C guide](../c-abi.md). Each release of the C library
(`c-vX.Y.Z`, the latest `c-v1.6.0`) carries a prebuilt archive per platform
with what `make dist` makes: unpacked, it needs no build
([from a release archive](#from-a-release-archive)). This page is also how
to build the library from a clone of the repository, with cargo, and how a
C program links to either. No system package (deb, rpm, Homebrew) and no C
package manager has it ([releases](../releases.md#c)).

## Requirements

| | Needed | For |
|---|---|---|
| Rust | 1.94 or later, with cargo | Building the library. Not needed with a release archive, nor afterwards: a program that uses the library needs no Rust. |
| OpenSSL | 3.0 or later, with its headers | TLS. The library links to the system's OpenSSL, unless it is built with OpenSSL inside ([below](#openssl-built-into-the-library)). The macOS and Windows archives of a release carry it; the Linux ones use the system's ([why](../platforms.md#openssl-installed-apart-or-inside)). |
| A C compiler | `cc`, `gcc`, `clang` or MSVC | Your program, and the build of the `openssl-sys` crate. |
| pkg-config | On Linux and macOS | The build finds OpenSSL with it; your program can find KMIPKit with it. |
| make, or CMake 3.21 or later | Optional | `make install`, and building the examples. |

On Debian and Ubuntu:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

plus Rust from <https://rustup.rs>. What each system needs, and which
systems the continuous integration builds on, is in
[platforms.md](../platforms.md).

The header is plain C99. The repository's own C is compiled as C11 with
`-Wall -Wextra -Wpedantic -Werror`, and a test includes the header from
C++11 and C++17 with the same warnings ([C++](#from-c)).

## The files

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build --release -p kmipkit-ffi
```

| | Linux | macOS | Windows |
|---|---|---|---|
| Shared library | `target/release/libkmipkit_c.so` | `target/release/libkmipkit_c.dylib` | `target\release\kmipkit_c.dll`, with its import library `kmipkit_c.dll.lib` |
| Static library | `target/release/libkmipkit_c.a` | `target/release/libkmipkit_c.a` | `target\release\kmipkit_c.lib` |
| Headers | `crates/kmipkit-ffi/include/kmipkit.h`, which includes `kmipkit_operations.h` and `kmipkit_constants.h` from the same directory | | |

A program includes only `kmipkit.h`. Without `--release` the same files
are in `target/debug`, larger and slower; the examples and the tests use
those.

## Installed, with pkg-config

The `Makefile` of [`crates/kmipkit-ffi`](../../crates/kmipkit-ffi/Makefile)
builds the library for release and installs it where C programs look. On
Linux and macOS:

```bash
make -C crates/kmipkit-ffi install PREFIX=$HOME/.local
```

It installs:

| File | What |
|---|---|
| `include/kmipkit.h`, `kmipkit_operations.h`, `kmipkit_constants.h` | The headers. |
| `include/kmipkit_otel.h` | The optional [adapter for OpenTelemetry](telemetry.md#opentelemetry), with its source. From 1.4.0 on. |
| `lib/libkmipkit_c.so.2` | The shared library, named for its ABI (`KMIP_ABI_VERSION`, `2`), not its version. It is also its soname: what programs look for when they run. On macOS, `libkmipkit_c.2.dylib`, whose install name is `$(LIBDIR)/libkmipkit_c.2.dylib`. |
| `lib/libkmipkit_c.so` | A link to it, which the linker looks for. On macOS, `libkmipkit_c.dylib`. |
| `lib/libkmipkit_c.a` | The static library. |
| `lib/pkgconfig/kmipkit.pc` | What pkg-config reads. |

| Variable of `make` | Default | Meaning |
|---|---|---|
| `PREFIX` | `/usr/local` | Where to install. |
| `LIBDIR`, `INCLUDEDIR` | `$(PREFIX)/lib`, `$(PREFIX)/include` | The two directories, when they are not those. |
| `DESTDIR` | empty | Put before the others, for who builds a package. |
| `FEATURES` | `async probe` | The optional parts: without one of them, the library is built [without the asynchronous pool or the probe](#without-the-asynchronous-pool-or-the-probe); `FEATURES="async probe vendored-openssl"` builds [OpenSSL into the library](#openssl-built-into-the-library). |
| `CARGO`, `INSTALL` | `cargo`, `install` | The two programs. |
| `TARGET` | `target` of the repository | Where cargo builds. |
| `RUST_TARGET` | empty | A target of Rust to build for, another than the machine's (`x86_64-apple-darwin` on an arm64 Mac). |
| `DISTDIR` | none | For `make dist` only: the directory it fills ([below](#a-relocatable-tree-make-dist)). |

`make -C crates/kmipkit-ffi uninstall` with the same variables removes
what was installed.

`make install` runs the build first. To install into a directory that
needs `sudo`, build as yourself and install without building again:

```bash
make -C crates/kmipkit-ffi
sudo make -C crates/kmipkit-ffi install CARGO=true
```

(`CARGO=true` makes the build step do nothing, so cargo does not run as
root.)

A program is then built with what pkg-config says:

```bash
export PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig     # if the prefix is not a system one
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -o program
```

`pkg-config --cflags --libs kmipkit` gives `-I<prefix>/include
-L<prefix>/lib -lkmipkit_c`.

Two releases of one ABI install the same file and replace each other;
a program built for another ABI keeps finding its own
([the ABI](../releases.md#the-abi-of-the-c-library)). `make uninstall`
removes what `make install` put there.

### A relocatable tree: make dist

```bash
make -C crates/kmipkit-ffi dist DISTDIR=$PWD/dist/kmipkit_c
```

installs the same files under `DISTDIR`, as a tree that can be moved or
unpacked anywhere: its `kmipkit.pc` finds the rest from where it is
(pkg-config's `${pcfiledir}`), and on macOS the library's install name is
`@rpath/libkmipkit_c.2.dylib`, so a program finds it through its rpath.
It is what the archive of a release holds.

### From a release archive

The archive of a release is that tree, with `LICENSE`, the
`CHANGELOG.md` and a `README.txt` beside it
([what it holds](../releases.md#what-a-release-contains)). They are the
files of [the GitHub release](../releases.md#one-release-for-every-package),
`https://github.com/garaguv/KMIPKit/releases/latest` (up to 1.3.0,
`releases/tag/c-vX.Y.Z`), one per platform:

| Platform | Archive | OpenSSL |
|---|---|---|
| `linux-x86_64`, `linux-aarch64` | `kmipkit_c-X.Y.Z-<platform>.tar.gz` | The system's OpenSSL 3 (`libssl.so.3`), which must be installed |
| `macos-arm64`, `macos-x86_64` | `kmipkit_c-X.Y.Z-<platform>.tar.gz` | Built into the library |
| `windows-x86_64` | `kmipkit_c-X.Y.Z-windows-x86_64.zip`: `bin/kmipkit_c.dll`, `lib/kmipkit_c.dll.lib`, `lib/kmipkit_c.lib`, no `kmipkit.pc` ([Windows](#windows)) | Built into the library |

The systems each runs on are in
[releases](../releases.md#what-a-release-contains); why the OpenSSL
differs, in [OpenSSL in the prebuilt libraries](../releases.md#openssl-in-the-prebuilt-libraries).
Unpack it anywhere and point pkg-config at it:

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.0/kmipkit_c-1.6.0-linux-x86_64.tar.gz
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.0/SHA256SUMS-c-1.6.0
sha256sum --check --ignore-missing SHA256SUMS-c-1.6.0      # on macOS: shasum -a 256 -c --ignore-missing SHA256SUMS-c-1.6.0
tar -xzf kmipkit_c-1.6.0-linux-x86_64.tar.gz       # into kmipkit_c-1.6.0-linux-x86_64/
KMIPKIT=$PWD/kmipkit_c-1.6.0-linux-x86_64
export PKG_CONFIG_PATH=$KMIPKIT/lib/pkgconfig
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -Wl,-rpath,$KMIPKIT/lib -o program
```

`gh release download v1.6.0 --repo garaguv/KMIPKit --pattern
'kmipkit_c-1.6.0-linux-x86_64.tar.gz' --pattern SHA256SUMS-c-1.6.0` fetches the
same two files; `gh attestation verify` says which workflow run built the
archive ([checking a download](../releases.md#checking-a-download)).

Its `kmipkit.pc` gives where the headers and the library are, not where the
program finds the library when it runs: pkg-config files do not carry an
rpath, so `--libs` adds none. Without `-Wl,-rpath,<archive>/lib` the
program links and then stops when it starts, as below; any fix of the
next section works, with `<archive>/lib` as the directory. A program that
is shipped carries the library with it (next to it, with
`-Wl,-rpath,'$ORIGIN'` on Linux or `@executable_path` on macOS) or installs
it where the system's loader looks.

### Finding the shared library when the program runs

Linking is not enough: when it starts, the program looks for
`libkmipkit_c.so.2`, the library of the ABI it was built for. If the
prefix is not where the system's loader looks, the program stops with

```text
./program: error while loading shared libraries: libkmipkit_c.so.2: cannot open shared object file: No such file or directory
```

Any of these fixes it:

| | |
|---|---|
| The prefix is a system one (`/usr/local`) | `sudo ldconfig` once after installing (Linux). |
| Write the directory into the program | Add `-Wl,-rpath,$HOME/.local/lib` to the command that links it. |
| Say it when running | `LD_LIBRARY_PATH=$HOME/.local/lib ./program` (on macOS, `DYLD_LIBRARY_PATH`). |

## Static linking

The static library puts KMIPKit inside your program. OpenSSL and the
system's libraries are still linked the usual way. `pkg-config --static`
lists them, but it does not choose the static library for you: with both
`libkmipkit_c.so` and `libkmipkit_c.a` in the directory, `-lkmipkit_c`
takes the shared one. Name the archive:

```bash
cc -std=c11 program.c $(pkg-config --cflags kmipkit) \
    $HOME/.local/lib/libkmipkit_c.a -lssl -lcrypto -lpthread -ldl -lm -o program
```

Those are the libraries of Linux (`Libs.private` in `kmipkit.pc`). On
macOS the file says `-lssl -lcrypto -framework Security -framework
CoreFoundation`.

| | Shared | Static |
|---|---|---|
| The program needs the library at run time | Yes | No |
| A fix in KMIPKit reaches the program by | Installing the new library | Linking the program again |
| Built by the continuous integration | Yes | Yes. A test links a program with it and runs it on Linux; on macOS and Windows no test links it |

Either way OpenSSL is the system's shared library, unless the library was
built with it inside ([below](#openssl-built-into-the-library)): the static
library then needs only the system's own libraries (`Libs.private` in
`kmipkit.pc` then has no `-lssl -lcrypto`).

## From the repository, without installing

```bash
cargo build --release -p kmipkit-ffi
cc -std=c11 program.c -I crates/kmipkit-ffi/include \
    -L target/release -lkmipkit_c -Wl,-rpath,$PWD/target/release -o program
```

This is how the examples and the tests are built. Use `cargo build` for
this, not the `Makefile`: the library `make` builds is named to be
installed (`libkmipkit_c.so.2`), and a program linked to it in `target/`
does not find it there.

## OpenSSL built into the library

```bash
make -C crates/kmipkit-ffi install PREFIX=$HOME/.local FEATURES="async probe vendored-openssl"
cargo build --release -p kmipkit-ffi --features vendored-openssl   # or with cargo
```

The feature `vendored-openssl` builds OpenSSL from source (the version
`Cargo.lock` pins) and links it into the library, instead of linking the
system's. The library then needs no OpenSSL where it runs; the build needs
Perl rather than OpenSSL's headers. The price: a fix of
OpenSSL reaches the program only through a new build of the library. To run
with a FIPS provider: [FIPS 140](../fips.md). The
macOS and Windows archives of a release are built this way, the Linux ones
are not
([why](../releases.md#openssl-in-the-prebuilt-libraries)).

## macOS

The same commands as Linux. OpenSSL is Homebrew's (`brew install
openssl@3 pkg-config`); the build finds it by itself. The continuous
integration builds the library, the examples with `make` and with CMake,
and a program against the installed library with pkg-config, on macOS on
arm64.

## Windows

The archive of a release, `kmipkit_c-X.Y.Z-windows-x86_64.zip`, needs no
build: `include\` has the headers, `bin\kmipkit_c.dll` the library, with
OpenSSL built in, and `lib\` its import library `kmipkit_c.dll.lib` and
the static `kmipkit_c.lib`, built with MSVC. A program is built as the
four lines below show, with the headers from `include`, the import library
from `lib` and the DLL copied from `bin` (the examples' CMake file expects
the DLL and its import library in one directory, as cargo leaves them).

To build it, the build is told where OpenSSL is with two environment variables. These
are the ones the continuous integration sets, for the OpenSSL its runner
has:

```text
set OPENSSL_LIB_DIR=C:\Program Files\OpenSSL\lib\VC\x64\MD
set OPENSSL_INCLUDE_DIR=C:\Program Files\OpenSSL\include
cargo build --release -p kmipkit-ffi
```

A program links `kmipkit_c.dll.lib` and needs `kmipkit_c.dll` next to it,
or on `PATH`, when it runs. The `Makefile` and pkg-config are for Linux
and macOS; on Windows the
[`CMakeLists.txt` of the examples](../../crates/kmipkit-ffi/examples/CMakeLists.txt)
is the model to copy. From the root of the repository:

```text
cargo build -p kmipkit-ffi
cmake -S crates/kmipkit-ffi/examples -B build/examples
cmake --build build/examples
```

What that file does for each program is four lines:

```cmake
add_executable(program program.c)
target_include_directories(program PRIVATE "${KMIPKIT_INCLUDE_DIR}")
target_link_libraries(program PRIVATE "${KMIPKIT_LIB_DIR}/kmipkit_c.dll.lib")
add_custom_command(TARGET program POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${KMIPKIT_LIB_DIR}/kmipkit_c.dll" "$<TARGET_FILE_DIR:program>")
```

On Windows the continuous integration builds the library and the examples
(MSVC, through CMake). It does not run them, and the C tests of the
repository run only on Linux and macOS
([what is tested where](../platforms.md#where-it-is-tested)).

There is no CMake package (`find_package(kmipkit)`) and no `vcpkg` or
Conan recipe.

## Without the asynchronous pool or the probe

Two parts of the library can be left out, each a feature of the crate that
is on by default:

| Feature | What it brings | Without it, define |
|---|---|---|
| `async` | The `kmip_async_*` functions, and with them the tokio runtime. | `KMIP_NO_ASYNC` |
| `probe` | The `kmip_probe_*` functions ([the probe](probe.md)). | `KMIP_NO_PROBE` |

```bash
cargo build --release -p kmipkit-ffi --no-default-features    # neither; or: make FEATURES=""
cargo build --release -p kmipkit-ffi --no-default-features --features async    # or: make FEATURES=async
```

A program that uses such a library defines the name of the table before
including the header, which then declares none of those functions:

```bash
cc -std=c11 -DKMIP_NO_ASYNC -DKMIP_NO_PROBE program.c $(pkg-config --cflags --libs kmipkit)
```

Without the definition the program still compiles, and fails to link if
it calls one of them. Everything else is the same: the pool for threads
(`kmip_pool`) does not need `async`.

## From C++

The header is included as it is; it declares its functions `extern "C"`
itself.

```cpp
#include "kmipkit.h"

kmip_options options = KMIP_OPTIONS_INIT;
kmip_get_request request = KMIP_GET_REQUEST_INIT;
kmip_get_response response = KMIP_GET_RESPONSE_INIT;
```

The `_INIT` macros are written for both languages (in C++ they need
C++11). Classes and RAII are in the [C++ binding](../cpp.md); a program that uses
the header alone and wants `std::unique_ptr` gives it the `_free` function of
each object as its deleter.

## Checking what you built

```c
printf("KMIPKit %s\n", kmip_library_version());
```

prints `KMIPKit 1.6.0`. The version is the C library's own
(`crates/kmipkit-ffi/Cargo.toml`, released as `c-vX.Y.Z`);
`kmip_abi_version()` gives the number of its binary interface, `2`, which
a program can compare with `KMIP_ABI_VERSION` of the header it was
compiled with. A build from a clone of what is not released is
identified by the commit of the clone ([stability](stability.md),
[releases](../releases.md)).

If something on this page does not work, see
[troubleshooting](troubleshooting.md#building-and-linking).
