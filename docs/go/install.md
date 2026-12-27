# Installing and building

Part of the [Go guide](../go.md). What the package needs, how to add it to
a module, how the native library is found when building and when
running, and what cgo means for cross-compiling, static binaries and the
race detector.

## Requirements

| | Needed | Why |
|---|---|---|
| Go | 1.24 or later (`go.mod` says `go 1.24`) | `runtime.AddCleanup`, which frees what a forgotten client holds, appeared in 1.24. CI tests 1.24 and the newest Go. |
| cgo and a C compiler | `gcc` or `clang`; on Windows, MinGW-w64's GCC | The package calls the native library through cgo. Without a C compiler Go turns cgo off by itself, and the package does not build ([what is seen](troubleshooting.md#kmipkit-needs-cgo-cgo-is-off)). |
| The native library | `kmipkit_c` and its headers, of the ABI the package is built for (`kmipkit.ABI`): the archive of a release of the C library, which the command `kmipkit-library` fetches from 1.1.0 on ([how](#with-the-command-kmipkit-library)), or built from this repository ([how](#from-source)) | It is the client: the Go package is its interface. Building it from source needs Rust 1.94 or later and OpenSSL 3 with its headers ([platforms.md](../platforms.md#what-every-language-needs)). |
| pkg-config | on Linux and macOS, unless the tag `kmipkit_manual` is used | How the package finds the library and its headers ([below](#how-the-native-library-is-found)). |
| At run time | `libkmipkit_c` (unless linked statically), of the same ABI, and OpenSSL 3's `libssl` and `libcrypto` (unless the library carries OpenSSL, as the macOS and Windows archives of a release do: nothing to install there, [why](../platforms.md#openssl-installed-apart-or-inside)) | What the program loads when it starts. |

The package imports nothing outside the standard library: `go.mod` has no
`require`.

## Installing

<a id="installing-today"></a>

The module is released by tags `bindings/go/vX.Y.Z` (the form Go requires
of a module in a subdirectory of its repository); the first was
`bindings/go/v0.1.0`, the latest is `bindings/go/v1.3.0`. Two things are
needed: the Go package, which `go get` fetches, and the native library
`kmipkit_c`, which `go get` does not fetch (a Go module cannot carry it
without making every download of the repository heavy). From 1.1.0 on one
command fetches it:

```bash
go get github.com/garaguv/KMIPKit/bindings/go@v1.3.0
eval "$(go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@v1.3.0)"
go run .
```

On Linux the library uses the system's OpenSSL 3 (`libssl.so.3`), which
must be installed; on macOS and Windows it carries its own. To run with a
FIPS provider: [FIPS 140](../fips.md).
`kmipkit.OpenSSLVersion()` returns which OpenSSL the program runs with, or an
error if the library cannot say it (one linked statically, or older than 1.1.0).

### The native library

#### With the command kmipkit-library

From 1.1.0 on, `kmipkit-library`, a command of the module, downloads the
archive of the C library's release for this platform from GitHub over
HTTPS, checks it against the checksums of the release, unpacks it (an entry
out of the archive's directory, or a link out of it, stops it) under the
user's cache directory (`~/.cache/kmipkit` on Linux,
`~/Library/Caches/kmipkit` on macOS, `%LocalAppData%\kmipkit` on Windows),
and prints, for a POSIX shell, what to set:

```text
export PKG_CONFIG_PATH='/home/me/.cache/kmipkit/kmipkit_c-1.3.0-linux-x86_64/lib/pkgconfig'"${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CGO_LDFLAGS='-Wl,-rpath,/home/me/.cache/kmipkit/kmipkit_c-1.3.0-linux-x86_64/lib'"${CGO_LDFLAGS:+ $CGO_LDFLAGS}"
```

`PKG_CONFIG_PATH` is for `go build`; the rpath lets the program find the
library when it runs, without `LD_LIBRARY_PATH`. On Windows (Git Bash) it
prints the tag `kmipkit_manual` in `GOFLAGS`, `CGO_CFLAGS`, `CGO_LDFLAGS`
and `PATH` instead ([on Windows](#on-windows)). What it says goes to the
standard error, the commands to the standard output, so `eval "$(...)"`
takes only these. A second run finds the directory and downloads nothing.
After changing where the library comes from, build once with `go build -a`
([the build cache](#the-build-cache-and-kmipkitpc)).

| Flag | What |
|---|---|
| `-agility` | Also `kmipkit_agility_c`, for [the module of crypto-agility](agility.md). |
| `-dir <directory>` | Unpack there instead of the cache. |
| `-version X.Y.Z` | Another version of `kmipkit_c` (by default the one the module was released with), of the same ABI. |
| `-agility-version X.Y.Z` | The same for `kmipkit_agility_c`. |
| `-release X.Y.Z` | From 1.4.0 on: [the release of KMIPKit](../releases.md#one-release-for-every-package) that has those versions, when its number is not theirs. |

It is written with the standard library only, and builds without cgo and
without the C library. What it does by hand is the next section.

#### From a release archive

Each release of the C library, `c-vX.Y.Z` (the latest is `c-v1.3.0`), has
an archive per platform on its
[GitHub release](https://github.com/garaguv/KMIPKit/releases):
`kmipkit_c-1.3.0-<platform>.tar.gz` for `linux-x86_64`, `linux-aarch64`,
`macos-arm64` and `macos-x86_64`, and `kmipkit_c-1.3.0-windows-x86_64.zip`
([what it holds](../releases.md#what-a-release-contains),
[how to check a download](../releases.md#checking-a-download)). The
archives of 1.3.0 are of ABI 1, the ABI the module 1.3.0 is built for;
the module 1.3.0 does not compile against the headers of an older one,
so take the library 1.3.0 or newer with it.
No Rust, cargo or clone is needed:

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/c-v1.3.0/kmipkit_c-1.3.0-linux-x86_64.tar.gz
tar -xzf kmipkit_c-1.3.0-linux-x86_64.tar.gz      # the directory kmipkit_c-1.3.0-linux-x86_64
```

Unpack it anywhere, and point pkg-config at its `lib/pkgconfig`. Its
`kmipkit.pc` finds the headers and the library from where it is, but adds
no rpath, so the program must also be told where the library is when it
runs: with an rpath written into it when it is linked, or, on Linux, with
`LD_LIBRARY_PATH` each time it runs. On macOS the library is named
`@rpath/libkmipkit_c.2.dylib`, so the rpath is the way. With `<archive>`
the directory it was unpacked into:

```bash
export PKG_CONFIG_PATH=<archive>/lib/pkgconfig           # for go build
export CGO_LDFLAGS="-Wl,-rpath,<archive>/lib"           # the program finds the library there
go build ./...
```

or, on Linux, without the rpath:

```bash
export PKG_CONFIG_PATH=<archive>/lib/pkgconfig           # for go build
go build -o app .
LD_LIBRARY_PATH=<archive>/lib ./app                       # each time it runs
```

The Linux archives link the system's OpenSSL 3 (`libssl.so.3`), which
must be installed; the macOS and Windows archives carry OpenSSL. The
Windows archive has no `kmipkit.pc`: build with the tag `kmipkit_manual`,
as [on Windows](#on-windows), with its `include/` in `CGO_CFLAGS`, its
`bin/kmipkit_c.dll` in `CGO_LDFLAGS` and `bin/` in `PATH` (not tried with
the archive; CI builds the library on Windows with cargo). After changing
where the library comes from, build once with `go build -a`
([the build cache](#the-build-cache-and-kmipkitpc)).

#### From source

For a platform without an archive, a library with other features, or a
change not released yet: build it from a clone, at the tag of a release
(`c-v1.3.0`) or at `main`. It needs Rust 1.94 or later and OpenSSL 3 with
its headers ([platforms.md](../platforms.md#what-every-language-needs)).

```bash
git clone --branch c-v1.3.0 https://github.com/garaguv/KMIPKit
make -C KMIPKit/crates/kmipkit-ffi install PREFIX=$HOME/.local
```

`make install` builds the library for release with cargo and installs the
headers, the shared library named for its ABI (`libkmipkit_c.so.2`, and
the link `libkmipkit_c.so`; macOS `libkmipkit_c.2.dylib` and
`libkmipkit_c.dylib`), `libkmipkit_c.a`, and `lib/pkgconfig/kmipkit.pc`
([the C guide](../c/building.md) has the details). With the default
`PREFIX=/usr/local` (and `sudo`), pkg-config and the system's loader
already look there; under another prefix, say where:

```bash
export PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig    # for go build
export LD_LIBRARY_PATH=$HOME/.local/lib              # for running, on Linux
```

### The package, with go get

```bash
go get github.com/garaguv/KMIPKit/bindings/go@v1.3.0
```

The path `github.com/garaguv/KMIPKit/bindings/go` is that of 1.0.0 and the
versions after it. Version 0.4.0 and the older ones have
`github.com/NeverWe1come/KMIPKit/bindings/go`: the GitHub account was renamed
after them. A program that moves from one to the other changes its imports
([how](stability.md#from-04-to-10)).

`@v1.3.0` is the tag `bindings/go/v1.3.0`, published with 1.3.0. When it
made the tag, the release workflow asked proxy.golang.org for the version,
so that the proxy keeps it and pkg.go.dev lists it
([releases](../releases.md#go)). With no version, `go get` takes the
newest release. `@main`, or `@<commit>`, takes a commit that is not
released, as a pseudo-version (for a commit after the tag,
`v1.3.1-0.<date and time>-<commit>`), and needs a native library built
from the same commit.

`go get` brings only the Go package: until the native library is
installed, `go build` stops with `Package kmipkit was not found in the
pkg-config search path`
([troubleshooting](troubleshooting.md#pkg-config-does-not-find-the-library)).

How the module is fetched has been tried each way, from an empty module
cache and an empty `GOPATH`, with Git 2.53, then building a program that
calls the library against a library built from source (before the first
tag, so `go get` resolved a pseudo-version of the default branch):

| Go | How the module is fetched | Result |
|---|---|---|
| 1.24.13 | the default proxy (`GOPROXY=https://proxy.golang.org,direct`) | Works. |
| 1.27.5 | the default proxy | Works. |
| 1.24.13 | from Git itself (`GOPROXY=direct`) | Works. |
| 1.27.5 | from Git itself (`GOPROXY=direct`) | Works. |
| 1.24.13 | from Git itself, because of `GOPRIVATE=github.com/garaguv` | Works. |

So `go get` works through the public proxy and where Go fetches from Git
itself ([what was tried](../decisions/0025-publishing-to-registries.md#record-before-the-first-release));
1.25 and 1.26 were not tried, and neither was a company proxy.

### The package, from a clone

To work on the binding, or to use a change that is not released yet,
with the clone next to the module that uses it: a `replace` directive in
that module's `go.mod` points the import path at the clone. The version
in `require` is a placeholder (`v0.0.0`): the `replace` decides what is
built.

<!-- go-module: replace -->
```text
module example.com/app

go 1.24

require github.com/garaguv/KMIPKit/bindings/go v0.0.0

replace github.com/garaguv/KMIPKit/bindings/go => ../KMIPKit/bindings/go
```

or, to keep `go.mod` free of a local path, a workspace (`go work init .`,
then `go work use ../KMIPKit/bindings/go`), whose `go.work` is:

<!-- go-work: workspace -->
```text
go 1.24

use (
	.
	../KMIPKit/bindings/go
)
```

A `go.work` is usually not committed; the `replace` is the one to commit
when every developer and the build machine have the clone in the same
place. The tests of the binding compile the quickstart (`go vet`) in a module of each
kind, with the text above as it is, so neither can go stale.

This is how [`verifications/go`](../../verifications/go/README.md), the
battery written with the package, uses it.

## How the native library is found

### When building

The package says `#cgo pkg-config: kmipkit` (in
[`link_pkgconfig.go`](../../bindings/go/link_pkgconfig.go)): cgo asks
pkg-config for the flags of `kmipkit.pc`, and pkg-config looks for it in
`PKG_CONFIG_PATH` and its own directories. Four `.pc` files exist:

| `kmipkit.pc` | Written by | Points at | Rpath |
|---|---|---|---|
| `$PREFIX/lib/pkgconfig/kmipkit.pc` | `make -C crates/kmipkit-ffi install` | the installed library | no |
| `bindings/go/.pkgconfig/kmipkit.pc` | `make` in `bindings/go` (any target) | `target/debug` of the clone, or `KMIPKIT_LIB` | yes |
| `<archive>/lib/pkgconfig/kmipkit.pc` | the archive of a release of the C library | the unpacked library, wherever it is | no |
| your own | you | where your build system puts the library | your choice |

The second is for working in the repository: it adds
`-Wl,-rpath,<the directory>`, so the programs built with it run without
`LD_LIBRARY_PATH`. `make KMIPKIT_LIB=$PWD/../../target/release` points it
at a release build (then build with `-a` once: [below](#the-build-cache-and-kmipkitpc)).

```bash
cd bindings/go
make                 # cargo build -p kmipkit-ffi, .pkgconfig/kmipkit.pc, go build, go vet
make test            # also builds the test server; go test ./...
make examples        # the examples, in ./bin
export PKG_CONFIG_PATH=$PWD/.pkgconfig     # for go commands run by hand
```

**By hand, with the build tag `kmipkit_manual`**, the package says nothing
about where the library is, and `CGO_CFLAGS` and `CGO_LDFLAGS` do:

```bash
export CGO_CFLAGS="-I$PWD/crates/kmipkit-ffi/include"
export CGO_LDFLAGS="-L$PWD/target/release -lkmipkit_c -Wl,-rpath,$PWD/target/release"
go build -tags kmipkit_manual ./...
```

That is the way when pkg-config is not available (Windows), or when a build
system already knows the paths.

### The build cache and kmipkit.pc

**Go's build cache does not see a change of `kmipkit.pc`.** Pointing
`PKG_CONFIG_PATH` at another `.pc` (the repository's, then the installed
one) or editing the one in use leaves the package built with the flags of
the first: tried with Go 1.27.5, the program kept the rpath of the old
`.pc`, and once a linker line that named a directory since deleted. After
changing where the library comes from, build once with `go build -a` or
clear the cache (`go clean -cache`). `CGO_CFLAGS` and `CGO_LDFLAGS` are
part of the cache key, so the tag `kmipkit_manual` does not have the
problem. A tag given with `-tags` holds for that
command; in `GOFLAGS=-tags=kmipkit_manual` it holds for every go command,
tests that run the go command themselves included.

### When running

A program linked with the shared library loads `libkmipkit_c.so`
(`libkmipkit_c.dylib`, `kmipkit_c.dll`) when it starts. If it is not found
it does not start:

```text
./app: error while loading shared libraries: libkmipkit_c.so.2: cannot open shared object file: No such file or directory
```

The `2` is the library's ABI: the program asks the loader for a library of
the ABI it was built for. One that is found but has another ABI stops the
program when it starts
([troubleshooting](troubleshooting.md#the-library-has-another-abi)).

| The library is | It is found because |
|---|---|
| in `/usr/local/lib` after `make install` | the system's loader looks there (run `sudo ldconfig` once on Linux) |
| under another prefix, on Linux | `LD_LIBRARY_PATH` names the directory |
| installed with `make install`, on macOS | the library's install name is its full path under the prefix (`make install` sets it), and the linker copies that into the program |
| in `target/` of the clone | the rpath the repository's `.pc` adds |
| fetched by `kmipkit-library` | the rpath it prints in `CGO_LDFLAGS` ([how](#with-the-command-kmipkit-library)) |
| unpacked from the archive of a release, on Linux or macOS | the program was linked with an rpath to its `lib/`, `CGO_LDFLAGS="-Wl,-rpath,<archive>/lib"`, or, on Linux, `LD_LIBRARY_PATH` names that `lib/` (its `lib/pkgconfig/kmipkit.pc`, which works wherever the archive is unpacked, adds no rpath): [from a release archive](#from-a-release-archive) |
| next to the program | an rpath of `$ORIGIN` (Linux), given when building: below |
| on Windows | its directory, and OpenSSL's, are in `PATH` |

To ship the library next to the program, link with an rpath of `$ORIGIN`:

```bash
export CGO_CFLAGS="-I$HOME/.local/include"
export CGO_LDFLAGS="-L$HOME/.local/lib -lkmipkit_c -Wl,-rpath,\$ORIGIN"
go build -tags kmipkit_manual -o dist/app .
cp $HOME/.local/lib/libkmipkit_c.so.2 dist/
```

The program then finds `libkmipkit_c.so.2` in its own directory wherever
`dist/` is copied (`readelf -d dist/app` shows `RUNPATH [$ORIGIN]`). On
macOS the install name decides instead (`otool -L app` shows it); moving
the library next to the program there means changing it
(`install_name_tool`), which was not tried.

### On Windows

Windows has no pkg-config, so the tag `kmipkit_manual` is the way. cgo on
Windows needs MinGW-w64's GCC, and `cargo build` there makes
`kmipkit_c.dll` with Microsoft's toolchain. The GNU linker links the DLL
itself, named whole (the import library `kmipkit_c.dll.lib` is Microsoft's
and GCC does not read it), and the DLL, with OpenSSL's, must be in `PATH`
when the program runs. In Git Bash, from the clone:

```bash
cargo build -p kmipkit-ffi
export CGO_ENABLED=1
export CGO_CFLAGS="-I$PWD/crates/kmipkit-ffi/include"
export CGO_LDFLAGS="$PWD/target/debug/kmipkit_c.dll"
export PATH="$PWD/target/debug:/c/Program Files/OpenSSL/bin:$PATH"
cd bindings/go && go test -tags kmipkit_manual ./...
```

That is what the Windows job of
[`go.yml`](../../.github/workflows/go.yml) does, every step on its own so
that a failure says which one did not hold.

## The build tags

| Tag | What it does | When |
|---|---|---|
| `kmipkit_manual` | Leaves out `#cgo pkg-config: kmipkit`: `CGO_CFLAGS` and `CGO_LDFLAGS` say where the header and the library are. | No pkg-config (Windows), a build system that knows the paths, a static link. |
| `kmipkit_no_async` | Leaves out `AsyncPool`, `Pending` and everything that uses the `kmip_async_*` functions. | The library was built without its asynchronous pool: `cargo build -p kmipkit-ffi --no-default-features`, or `make install FEATURES=""`. Such a library has no tokio in it. |
| `kmipkit_no_probe` | Leaves out `Probe`, `ProbeCleanup`, `ProbeCommand` and the command `kmipkit-probe` ([the probe](probe.md)). | The library was built without the probe: the same two ways, or `FEATURES=async`. |

A library built with `--no-default-features` needs both tags: `-tags
kmipkit_no_async,kmipkit_no_probe`. Built with `kmipkit_no_async`, a program that names `kmipkit.AsyncPool` does
not compile; one that does not is the same. The other way round (the tag
missing for a library without the pool) fails when linking, with
`undefined reference to kmip_async_pool_new`. CI builds and vets the package
both ways.

## What cgo costs

The questions a reviewer asks of any cgo dependency, answered for this one.

### `CGO_ENABLED=0`

The package cannot be built without cgo: it is the native library. With
cgo off (explicitly, by cross-compiling, or because Go found no C compiler)
the files that use it are left out, and the one file left in their place
([`nocgo.go`](../../bindings/go/nocgo.go)) stops the build with
`kmipkit needs cgo: set CGO_ENABLED=1 and install a C compiler`. A program that must build with `CGO_ENABLED=0` (for a
`scratch` image, say) cannot use this package
([when not to use it](../evaluating/adoption.md#when-not-to-use-it)).

### Cross-compiling

Not tested. With cgo, cross-compiling takes what any cgo package takes,
and one thing more:

- `CGO_ENABLED=1`, which Go does not set when `GOOS` or `GOARCH` differ from
  the host's, and `CC` naming a C compiler for the target
  (`aarch64-linux-gnu-gcc`).
- The native library built for the target, `cargo build -p kmipkit-ffi
  --target aarch64-unknown-linux-gnu`, which needs that Rust target, a
  linker for it, and OpenSSL's headers and libraries for the target
  ([how cargo finds OpenSSL](../rust/troubleshooting.md#the-build-does-not-find-openssl)).
- The tag `kmipkit_manual` with `CGO_CFLAGS` and `CGO_LDFLAGS` pointing at
  that build (or a `.pc` for the target and `PKG_CONFIG_SYSROOT_DIR`).

Building on the target system (or in a container of it) is simpler and is
what CI does for each of its three systems.

### Static linking

`libkmipkit_c.a` can be linked into the program, so that only OpenSSL and
the C library of the system are loaded at run time. Tried on Linux with the
library `make install` installed:

```bash
export CGO_CFLAGS="-I$HOME/.local/include"
export CGO_LDFLAGS="$HOME/.local/lib/libkmipkit_c.a -lssl -lcrypto -lpthread -ldl -lm"
go build -tags kmipkit_manual -o app .
ldd app        # libssl.so.3, libcrypto.so.3, libgcc_s, libc: no libkmipkit_c
```

The `.a` is named whole: with `-lkmipkit_c`, a linker that finds the
`.so` too prefers it. macOS adds `-framework Security -framework
CoreFoundation` (what `Libs.private` of the installed `kmipkit.pc` lists).

**A fully static binary** (`-ldflags '-linkmode external -extldflags
"-static"'`) was not obtained: Ubuntu's static `libcrypto.a` wants static
libraries of jitterentropy, zlib and zstd that its packages do not install,
and glibc warns about static programs that resolve host names. KMIPKit does
not build its own OpenSSL ([platforms](../platforms.md#what-is-not-tested)).
Static musl builds (Alpine) have not been tried.

### The race detector

`go test -race` works, and CI runs the package's tests with it on Linux.
What it watches is Go memory: the C copies the binding makes for a call,
and the library's own threads, are outside its view. The package's own
synchronisation is Go's (`sync.Mutex`), so a program that shares a `Client`,
a `Pool` or an `AsyncPool` between goroutines is checked as any Go program
is. `-race` needs cgo itself, so it costs nothing more here.

### Goroutines in C, and the size of the program

Each call that reaches the server holds an operating system thread for as
long as it waits, as every cgo call does; [goroutines, pools and
contexts](concurrency.md#what-blocks-in-c) says which calls and how to keep
the number of threads bounded.

A program linked with the shared library ships that library next to it;
with the library linked statically it is one file, and a larger one. The
library holds the client, the tables of the specification
and, unless built without it, the tokio runtime of the asynchronous pool;
OpenSSL stays a shared library of the system.

## What to ship

A program built against the shared library needs, on the machine where it
runs:

- `libkmipkit_c.so.2` (macOS: `libkmipkit_c.2.dylib`; Windows:
  `kmipkit_c.dll`), of the ABI the program was built for and as new as the
  headers it was built against, found as [above](#when-running), or
  nothing if it was [linked statically](#static-linking);
- OpenSSL 3: `libssl.so.3` and `libcrypto.so.3` (on Windows, OpenSSL's
  DLLs), unless the library carries it (the macOS and Windows archives of
  a release). Most Linux images have them; a `distroless/base` or
  `debian-slim` image does, `scratch` and `distroless/static` do not.

No configuration file and nothing else: the library reads what `Options`
gives it and the certificate files named there. The two environment
variables it knows, `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE`, turn its logs on
([configuration](../configuration.md#tracing-and-diagnostics)).

## Where it is tested

[`go.yml`](../../.github/workflows/go.yml), on every change and every week:

| Job | Systems | Go | What |
|---|---|---|---|
| generated code, gofmt, vet | Linux | newest | `cargo xtask go --check`; `gofmt -l`; `go vet` of the package, the examples and the battery; the package built and vetted with `kmipkit_no_async` and `kmipkit_no_probe` against a library without the pool and the probe. |
| test | Linux, macOS, Windows | 1.24 and newest | `go test ./...` against the test server; on Linux also `go test -race ./...` and the examples built; on Windows with `kmipkit_manual` and MinGW-w64. |
| battery | Linux, macOS | newest | [`verifications/go`](../../verifications/go/README.md) built and started. |

The runners are GitHub's `ubuntu-latest`, `macos-latest` (arm64) and
`windows-latest` ([platforms](../platforms.md#where-it-is-tested)). Linux on
arm64, 32-bit systems, musl and the BSDs are not tested.
