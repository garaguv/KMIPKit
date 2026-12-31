# Installing and running

The package `kmipkit` is pure Python; what it calls is a native library,
`kmipkit_c`, which is the Rust library of this project behind its C ABI.
Both are on PyPI: `pip install kmipkit` takes the wheel of the platform,
which carries the library ([from PyPI](#from-pypi)). Elsewhere pip takes
the sdist, which has no library, and the library is installed apart. A
clone of the repository is the way to a commit that is not released.

| To | Read |
|---|---|
| Know what is needed | [Requirements](#requirements) |
| Install the package from PyPI | [From PyPI](#from-pypi) |
| Build the native library | [Building the library](#building-the-library) |
| Put the package in a project from a clone or from Git | [Installing the package](#installing-the-package) |
| Know where the library is looked for, and point at it | [How the library is found](#how-the-library-is-found) |
| Know which library a package can use | [The package and the library](#the-package-and-the-library) |
| Ship the library inside the package | [Wheels](#wheels) |
| Install a wheel file you have | [Installing a wheel file you have](#installing-a-wheel-file-you-have) |
| Know what is tested | [Where it is tested](#where-it-is-tested) |

## Requirements

| | Needed | For |
|---|---|---|
| Python | 3.10 or later | The package. It has no dependency outside the standard library. |
| Rust | 1.94 or later | Building the native library, once, when it does not come in a wheel. Not at run time. |
| OpenSSL | 3.0 or later, with its headers (and `pkg-config` on Linux and macOS) | Building the library, which links to the system's OpenSSL; at run time, its shared libraries (`libssl`, `libcrypto`). A wheel needs neither: its library has OpenSSL built in ([wheels](#installing-a-wheel-file-you-have)). |
| A C compiler | `cc`, `clang` or MSVC | The build of the `openssl-sys` crate. |

With a wheel from PyPI, only the first line applies: OpenSSL is inside the
wheel, on every system ([why](../platforms.md#openssl-installed-apart-or-inside)).
On Debian and Ubuntu that is
`sudo apt install build-essential pkg-config libssl-dev python3-venv` and
Rust from <https://rustup.rs>. On macOS, OpenSSL is Homebrew's. What each
system needs in detail is in [platforms.md](../platforms.md); if the build
does not find OpenSSL, see
[the Rust troubleshooting](../rust/troubleshooting.md#the-build-does-not-find-openssl).

## From PyPI

Into the virtual environment of a project:

```bash
python -m pip install kmipkit          # or: uv pip install kmipkit, uv add kmipkit
```

The release workflow publishes the package to PyPI with each release
`python-vX.Y.Z`, the first being 0.1.0 and the latest 1.6.1 ([releases](../releases.md#pypi)):
the sdist and five wheels. pip takes the wheel of the machine when there is
one:

| System | Wheel tag |
|---|---|
| Linux x86-64, glibc 2.34 or newer | `manylinux_2_34_x86_64` |
| Linux arm64, glibc 2.34 or newer | `manylinux_2_34_aarch64` |
| macOS 11 or newer, Apple silicon | `macosx_11_0_arm64` |
| macOS 11 or newer, Intel | `macosx_11_0_x86_64` |
| Windows 10 or newer, x86-64 | `win_amd64` |

Each wheel is `py3-none-<tag>`: one for every Python from 3.10 on. It
carries `kmipkit_c` in `kmipkit/_lib/`, with OpenSSL built in: nothing else
is installed, no cargo, no OpenSSL, no `KMIPKIT_LIBRARY`
([wheels](#wheels)). The library inside is `kmipkit_c` built from the
same commit as the package; `kmipkit.library_version()` and
`kmipkit.abi_version()` give its version and ABI.

The wheel's OpenSSL is the one built into its library, fixed only by a new
release of the package; `kmipkit.openssl_version()` (from 1.1.0 on) says
which it is. A wheel cannot carry a library linked to the system's OpenSSL,
as the jars and the NuGet packages do on Linux: the `manylinux` rules do not
let it link `libssl`. To use the system's OpenSSL (its updates, its
configuration, [a FIPS provider](../fips.md)), point `KMIPKIT_LIBRARY` at a library that links it, as the Linux
archive of a C release or one built from source does: it comes before the
wheel's ([how the library is found](#how-the-library-is-found)).

Anywhere else (Linux with musl, a glibc older than 2.34, another
processor), pip takes the sdist, `kmipkit-X.Y.Z.tar.gz`. It installs the
package and no library: `import kmipkit` works, and the first `Client` or
`load_library()` raises `OSError` until a `kmipkit_c` of the package's ABI
is [found](#how-the-library-is-found). The archives of a C release are
built for the same systems as the wheels, so there the library is built
from source ([below](#building-the-library)), from the release's tag
(`c-v1.6.1` for the package 1.6.1), and `KMIPKIT_LIBRARY` names the file
([the package and the library](#the-package-and-the-library)).

## Building the library

In a clone of the repository:

```bash
cargo build -p kmipkit-ffi --release
```

| System | File | Where |
|---|---|---|
| Linux | `libkmipkit_c.so` | `target/release/` |
| macOS | `libkmipkit_c.dylib` | `target/release/` |
| Windows | `kmipkit_c.dll` | `target\release\` |

Without `--release` it goes to `target/debug/`: what the tests use, larger
and slower. On Windows the build is told where OpenSSL is, as the
continuous integration does with the runner's OpenSSL:

```bash
export OPENSSL_LIB_DIR='C:\Program Files\OpenSSL\lib\VC\x64\MD'
export OPENSSL_INCLUDE_DIR='C:\Program Files\OpenSSL\include'
cargo build -p kmipkit-ffi --release
```

and, because Python does not look for the DLLs a library needs in `PATH`,
`libcrypto-3-x64.dll` and `libssl-3-x64.dll` are copied next to
`kmipkit_c.dll` (the package adds that directory to the DLL search when it
loads the library).

`cargo build -p kmipkit-ffi --release --no-default-features` builds a
library without its asynchronous pool and [the probe](probe.md). The package
loads it as well; only `AsyncPool` and `kmipkit.probe` then raise
`RuntimeError` (`the KMIPKit library was built without its asynchronous
pool`, `the KMIPKit library was built without the probe`).

## Installing the package

For a commit that is not released, into the virtual environment of a
project, from the clone:

```bash
python -m pip install ./bindings/python          # or: uv pip install ./bindings/python
```

What else has been tried:

| How | Works | Notes |
|---|---|---|
| `pip install path/to/KMIPKit/bindings/python` | yes | A copy of the package; install again after pulling. |
| `pip install -e path/to/KMIPKit/bindings/python` | yes | Editable: the clone is what is imported. What the tests and the examples use. |
| A line `./KMIPKit/bindings/python` in `requirements.txt` | yes | pip takes a directory as a requirement. |
| `pip install "kmipkit @ git+https://github.com/garaguv/KMIPKit#subdirectory=bindings/python"` | yes | Tried with pip 26.3 (Python 3.15, Git 2.53), in an empty virtual environment. pip clones with the system's `git`. It installs the package only: `import kmipkit` works, and the first `Client` or `load_library()` raises `OSError` (`the KMIPKit C library (kmipkit_c) cannot be loaded; ...`) until the native library is [built with cargo](#building-the-library) and [found](#how-the-library-is-found). |
| The same with `uv pip install`, or `uv add` (a `git` source in `[tool.uv.sources]`) | yes | Tried with uv 0.13.13. The same: the package only. |
| The same address with a commit, `...KMIPKit@<commit>#subdirectory=bindings/python` | yes | Installs that commit. Tried with uv 0.13.13. |
| The same address with a release's tag, `...KMIPKit@python-v1.6.1#subdirectory=bindings/python` | expected | Not tried: a tag is a Git reference as a commit is. PyPI is the simpler way to a release. |

Installed this way, a version is a commit: the package still says the
version of the last release in its `pyproject.toml` until the next one is
prepared. Note which commit (`git rev-parse HEAD` in the clone), or name it
in the Git address (`@<commit>`; `uv add` records it in `uv.lock`), and
move it on purpose ([stability](stability.md)). A package installed from
Git and a library built from a clone come from two places: build the
library at the commit of the package
([the package and the library](#the-package-and-the-library)).

### The package and the library

The package is generated for one binary interface of the library, its ABI
(`2` today). When it loads the library, it checks:

- that the library's ABI (`kmip_abi_version()`) is the package's, and
  refuses one of another (`<file>: it has ABI 1 of the KMIPKit library, and
  this package needs ABI 2: use a release of kmipkit_c with ABI 2
  (docs/releases.md), or kmipkit.load_library(check_abi=False) to load it
  anyway`);
- that every function the package needs is there, and refuses a library that
  lacks one: `... has no function kmip_...: it is not
  the KMIPKit library this package was generated for`.

A package and a library work together when they have the same ABI and the
library is the release the package was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)). The versions of the
two are their own and need not be equal. A wheel of a release carries such
a library; for the sdist, `kmipkit_c` 1.6.1 (the C release `c-v1.6.1`, ABI
2) fits the package 1.6.1. From a clone, building both from the same
checkout is the simple way to have that. The check cannot see a
library that claims the package's ABI and lays out a structure otherwise
(one built apart from a modified source): build both from one clone.

## How the library is found

The library is loaded the first time something needs it (the first
`Client`, `Item`, `Attributes`...), once per process. It is looked for in
this order. A path that was given (1 or 2) is the only one tried; without
one, the first of 3 and 4 that loads is used:

1. The path given to `kmipkit.load_library(path)`, called before anything
   else of the package.
2. The path in the environment variable `KMIPKIT_LIBRARY`.
3. A copy inside the package, `kmipkit/_lib/` (what a [wheel](#wheels) for
   one platform carries).
4. One installed on the system, by its file name, the one of the package's ABI
   first (`libkmipkit_c.so.2` and `libkmipkit_c.so`, `libkmipkit_c.2.dylib` and
   `libkmipkit_c.dylib`, `kmipkit_c.dll`; the number is the package's ABI, the
   name `make install` gives the library). On Linux the loader looks for it
   where it always does (`LD_LIBRARY_PATH`, the directories of the system), and
   on Windows next to `python.exe` and in `System32`, not in `PATH`. On macOS it
   is the one in `/usr/local/lib`.

The system is only looked at if no copy of 3 loads. Without a path, one of
another ABI is passed over for the next, and the error, if none loads, says
each. From 2.0.0 on nowhere else is searched: to use a library of another
place (a directory of `PATH` on Windows, `~/lib` or `/opt/homebrew/lib` on
macOS), name it (1 or 2).

The working directory is not searched, on any system. A program with more
rights than who started it (setuid, setgid, or a Python with capabilities)
does not read `KMIPKIT_LIBRARY`, nor `KMIPKIT_AGILITY_LIBRARY`: who started it
wrote its environment. It gives the path to `load_library`. On macOS, from 2.0.0 on, it
uses `/usr/local/lib` only if that directory is root's and nobody else may
write in it, which is not so where Homebrew is installed there.

When none loads, the error says what was tried and why each failed
([what that looks like](troubleshooting.md#the-library-is-not-found)).

`load_library()` with no argument loads it now from where it is looked for,
so that a program finds out at start rather than at its first request; with
a path, it uses that file and nothing else. Once loaded, the library stays
for the life of the process: `load_library(path)` again raises
`RuntimeError` (`the KMIPKit library is already loaded`), and
`load_library()` again does nothing.

<!-- python-example: bindings/python/tests/guide.py#library-version -->
```python
import kmipkit

kmipkit.load_library()  # finds and loads the C library now, or raises OSError
print("package", kmipkit.__version__, "library", kmipkit.library_version())
```

<!-- python-output: guide#library-version -->
```text
package 1.6.1 library 1.6.1
```

`kmipkit.__version__` is the version of the package (the one in
`pyproject.toml`), `library_version()` that of the library, and
`abi_version()` the library's ABI. The two versions are equal here because
both are at `1.6.1`; they are released apart and need not be.

On Windows, the directory of the library is in the DLL search path
(`os.add_dll_directory`) while it is loaded, and from 2.0.0 on only then: the
DLLs next to it (OpenSSL's) are found. A `kmipkit_agility_c.dll` that is there
too is named with `KMIPKIT_AGILITY_LIBRARY`. On Linux and macOS the library
finds OpenSSL as any program does.

A bare name given in 1 or 2 (`kmipkit_c.dll`) is looked for where the last of 4
says, and not in the working directory: give a path for that (`./kmipkit_c.dll`).

## Wheels

A wheel for one platform carries the library in `kmipkit/_lib/`, where step
3 above finds it: `pip install` of the wheel is then all a program needs,
with no cargo and no OpenSSL to install. The release workflow
([`release.yml`](../../.github/workflows/release.yml)) builds them for a
Python release: the sdist (no library), and one wheel per platform, tagged
`manylinux_2_34_x86_64`, `manylinux_2_34_aarch64`, `macosx_11_0_arm64`,
`macosx_11_0_x86_64` and `win_amd64`. The library inside each has OpenSSL
built in, as Python's packaging expects of a wheel
([OpenSSL in the prebuilt libraries](../releases.md#openssl-in-the-prebuilt-libraries)).
The sdist and the wheels are published to PyPI, where `pip install kmipkit`
chooses the wheel of the platform ([from PyPI](#from-pypi)); the same files
are in [the GitHub release](../releases.md#one-release-for-every-package), and a wheel can be installed from
there with `pip install <url of the wheel>` ([releases](../releases.md#pypi)).

A wheel built by hand from the clone works the same way: the library is
copied to `src/kmipkit/_lib/` (listed in `.gitignore`), and `hatchling`
includes that directory. `uv build --wheel` then tags the wheel
`py3-none-any`, which says it fits every system while the library inside
fits one; the release workflow gives it its platform's tag with
`wheel tags --platform-tag`, and whoever builds one by hand has to do the
same before sharing it.

### Installing a wheel file you have

A wheel is one file (`kmipkit-1.6.1-py3-none-manylinux_2_34_x86_64.whl`):
from a release, from the workflow's artifacts, or built as above. Install
it into the project's virtual environment by its path:

```bash
pip install ./kmipkit-1.6.1-py3-none-manylinux_2_34_x86_64.whl
```

(`uv pip install <file>.whl` and `uv add <file>.whl` do the same.) pip
refuses a wheel whose platform tag is not the machine's ("is not a
supported wheel on this platform"): take the one of your system.

The wheel brings its own native library, `kmipkit/_lib/libkmipkit_c.so`
(`.dylib`, `.dll`), and that library has its own OpenSSL inside: it is
built with the feature `vendored-openssl` of `kmipkit-ffi`, so it does not
load the system's `libssl` and needs nothing installed besides Python. No
cargo, no `KMIPKIT_LIBRARY`. A `KMIPKIT_LIBRARY` left set from working
with a clone still comes first ([how the library is found](#how-the-library-is-found)):
unset it to use the wheel's. To see which library was loaded:

```bash
python -c "import kmipkit; kmipkit.load_library(); print(kmipkit.library_version(), kmipkit.abi_version())"
```

## Where it is tested

The workflow [`python.yml`](../../.github/workflows/python.yml) runs on
every pull request, on every push to `main` and to a release branch, and
every week:

| Job | Systems | Python | What |
|---|---|---|---|
| `checks` | Linux | 3.10 | `cargo xtask python --check` (the generated modules are up to date); `ruff check`, `ruff format --check` and `mypy --strict` over the package, its tests and examples, and over the battery. |
| `test` | Linux, macOS, Windows | 3.10 and 3.15 | The library built with cargo (on Windows, against the runner's OpenSSL, with its DLLs copied next to it); the package installed editable with `uv`; `pytest`: every test of the package, against the test servers. |
| `verifier` | Linux | 3.10 | The battery of [`verifications/python`](../../verifications/python/README.md) installed, its own tests, its command line read, and its failure without a server checked. |

Every package CI takes from PyPI is a wheel (`--only-binary :all:`, so
that no setup script runs) at the version of a requirements file, checked
against its SHA-256 there:

- pytest, ruff and mypy, and what they need: `requirements-dev.txt` (one
  in `bindings/python`, one in `verifications/python`), installed with
  `uv pip install --require-hashes --only-binary :all: -r requirements-dev.txt`;
- the battery's `cryptography`, and what it needs:
  `verifications/python/requirements.txt`, installed the same way;
- the build backend, hatchling, and what it needs:
  `bindings/python/requirements-build.txt`, given to the editable install
  of the package with `--build-constraints`, which installs nothing else
  (`--no-deps`).

The command that made each file is at its top; Dependabot proposes their
updates.

For a release, the release workflow also reads each Linux wheel with
`auditwheel` and stops unless the wheel is consistent with its
`manylinux_2_34` tag: no glibc symbol newer than 2.34, and no shared
library that manylinux does not allow (as `libssl`). It installs the
x86-64 one in a fresh virtual environment and imports it.

The runners are GitHub's `ubuntu-latest` (x86-64), `macos-latest` (arm64)
and `windows-latest` (x86-64). What is not tested (other processors, musl,
other TLS libraries, PyPy) is listed in
[platforms.md](../platforms.md#what-is-not-tested); PyPy is not run either.
The tests are described in [How the package is made and tested](internals.md).
