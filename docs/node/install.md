# Installation

Part of the [Node.js guide](../node.md).

The package has three pieces: the JavaScript with its type declarations, the
native library `kmipkit_c` (the Rust library of this project behind its C
ABI), and a small addon, `kmipkit.node`, that lets the first call the second.
All three are in the npm package, for the systems below.

## Requirements

| | |
|---|---|
| Node.js | 22.13 or later. CI tests 22, 24 and 26. |
| Linux | x86-64 or arm64, glibc 2.34 or newer (RHEL 9, Debian 12, Ubuntu 22.04 and newer) |
| macOS | 11 or newer, Apple silicon or Intel |
| Windows | 10 or newer, x86-64 |

Nothing else: no compiler, no Python, no `node-gyp`. Any other system needs
the package built [from a clone](#from-a-clone).

## From npm

The first version is 1.3.0:

```bash
npm install kmipkit
npm install kmipkit-agility     # only for crypto-agility; it needs kmipkit and nothing else
```

- **No script runs** when it is installed: `npm install --ignore-scripts`
  gives the same result.
- **One package for every system.** It is about 35 MB to download and has the
  libraries of the five platforms, so a lock file, a cache or a
  `node_modules` made on one system serves on another
  ([why](../decisions/0063-the-node-binding.md)). An image for one platform
  may delete the other folders of `node_modules/kmipkit/prebuilt/`.
- **The file of a release** can be installed as well, without a connection to
  npm or to check where it was made: `npm install ./kmipkit-1.6.1.tgz`,
  downloaded from the GitHub release [`v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1)
  ([how to check it](../releases.md#checking-a-download)). It is the same file.
  That of `kmipkit-agility` is there too.

## ES modules and CommonJS

The package is an ES module. A CommonJS program loads it with `require`,
which Node.js allows from 22.12 on:

```js
const { Client } = require('kmipkit');
```

There is one copy of the package whichever way it is loaded, so an error is
an instance of the same class in both. In TypeScript, use
`"module": "nodenext"` (or `"node20"`): with it the compiler reads the
`exports` of the package.

| Import | What it has |
|---|---|
| `kmipkit` | Everything but what follows |
| `kmipkit/constants` | The tags and enumerations only, which `kmipkit` has too: it does not load the native library |
| `kmipkit/operations`, `kmipkit/types`, `kmipkit/vendors` | The request and response classes, the structures of KMIP by their fields (`types` in `kmipkit`), the vendor extensions; `kmipkit` has them too |
| `kmipkit/probe` | [The probe](probe.md) |
| `kmipkit/telemetry` | [Metrics and traces](telemetry.md); it needs `@opentelemetry/api` |
| `kmipkit/internal` | What `kmipkit-agility` uses. Not for programs: it changes without notice |

## How the library is found

The library is loaded the first time something needs it, once per process.
It is looked for in this order:

1. The path given to `loadLibrary(path)`, called before anything else.
2. The path in the environment variable `KMIPKIT_LIBRARY`.
3. The one in the package, `prebuilt/<platform>-<arch>/`. On Linux there are
   two: the one linked to the system's OpenSSL 3 is tried first, so that the
   updates and the configuration of the system apply
   ([with a FIPS provider](../fips.md)); the one with OpenSSL
   built in is used where the first does not load. macOS and Windows have the
   second only.
4. One that an administrator installed. Linux: `libkmipkit_c.so.3`, then
   `libkmipkit_c.so`, where the system's loader looks (`LD_LIBRARY_PATH`,
   the folders of `ldconfig`). macOS: `libkmipkit_c.3.dylib`,
   then `libkmipkit_c.dylib`, in `/usr/local/lib`. Windows: `kmipkit_c.dll` next
   to `node.exe` or in `System32`. Neither the working folder nor, on
   Windows, `PATH` is searched.

A program with more rights than who started it (setuid, setgid, or a Node.js
with capabilities) does not read `KMIPKIT_LIBRARY`, `KMIPKIT_AGILITY_LIBRARY`
nor `KMIPKIT_OPENSSL`: who started it wrote its environment. It gives the path
to `loadLibrary`. On macOS, from 2.0.0 on, step 4 is for such a program only if
`/usr/local/lib` is root's and nobody else may write in it.

The first two name one file, and only that file is tried. When none loads,
the `LibraryError` says each file that was tried and why it failed
([troubleshooting](troubleshooting.md#the-library-is-not-found)).
`KMIPKIT_OPENSSL=system` or `bundled` takes only that one of step 3
([configuration](../configuration.md#the-library-inside-the-packages)).

`loadLibrary()` with no argument loads it now, so that a program finds out at
start rather than at its first request:

<!-- node-example: bindings/node/tests/guide.ts#library-version -->
```ts
loadLibrary(); // finds and loads the native library now, or throws
console.log('the library', libraryVersion());
```

<!-- node-output: guide#library-version -->
```text
the library 1.6.1
```

`libraryPath()` is the file it was loaded from, and `opensslVersion()` the
OpenSSL it uses. It is never the one inside Node.js: the two are apart, and
the options and variables of the OpenSSL of Node.js (`--openssl-config`) do
nothing here.

### The package and the library

The package is made for one binary interface of the library, its ABI (`3`
today). A library of another ABI is refused, with an error that names both
numbers; `loadLibrary(path, { checkAbi: false })` loads it anyway, at your
own risk. One that lacks a function of this package is refused too. A library built
without the asynchronous pool or the probe is accepted: using what it lacks
rejects with a `LibraryError` of code `ERR_KMIP_LIBRARY_FEATURE`.

## Containers

An image with glibc 2.34 or newer works as it is: `node:22-slim`,
`node:24-bookworm-slim`. `node:*-alpine` does not, because Alpine uses musl:
take a Debian image, or build the library there [from a
clone](#from-a-clone), which this project does not test.

A `-slim` image has no `libssl.so.3`: the library with OpenSSL built in is
used, and its fixes come with a new version of the package. To have the
system's instead, install `libssl3` in the image; `opensslVersion()` says
which one is used.

## Bundlers

A bundler (esbuild, webpack, Rollup, Vite for a server) puts JavaScript in
one file. This package reads its addon and its library from the folder it is
in, so it has to stay a package: mark it as external and install it next to
the bundle.

```bash
esbuild server.ts --bundle --platform=node --format=esm --external:kmipkit --external:kmipkit-agility
```

## From a clone

For a commit that is not released, or a system without a library in the
package. It needs Rust 1.94 or newer, a C compiler and OpenSSL 3 with its
headers ([what that is on each system](../platforms.md)):

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release       # target/release/libkmipkit_c.so
cd bindings/node
npm ci --ignore-scripts
npm run build:addon                        # prebuilt/<platform>-<arch>/kmipkit.node
npm run build                              # dist/
```

and in the project:

```bash
npm install --ignore-scripts ../KMIPKit/bindings/node
export KMIPKIT_LIBRARY=/path/to/KMIPKit/target/release/libkmipkit_c.so
```

(`libkmipkit_c.dylib` on macOS, `kmipkit_c.dll` on Windows.) The library may
also be copied to `prebuilt/<platform>-<arch>/`, as
`libkmipkit_c-system.so` (Linux), `libkmipkit_c-bundled.dylib` or
`kmipkit_c-bundled.dll`, and then the variable is not needed. Build the
package and the library from the same commit.

A library built without its asynchronous pool and [the probe](probe.md)
(`cargo build -p kmipkit-ffi --no-default-features`) loads too: only
`AsyncPool` and `kmipkit/probe` are refused then.

## Where it is tested

[`node.yml`](../../.github/workflows/node.yml), on every change:

| Job | Systems | Node.js | What |
|---|---|---|---|
| `checks` | Linux | 24 | The generated modules are up to date (`cargo xtask node --check`); the compiler, ESLint and Prettier over the two packages, their tests and examples, and the battery; a program compiled with the declarations of the built packages |
| `test` | Linux, macOS, Windows | 22 and 26, and 24 on Linux | The library and the addon built, and every test of the two packages, against the test servers |
| `verifier` | Linux | 24 | The [battery](../../verifications/node/README.md): its command line, its tests, and its failure without a server |

The runners are x86-64 (Linux, Windows) and arm64 (macOS). Each release also
installs the packages in an empty project, with the oldest Node.js supported,
on Linux x86-64 and arm64, macOS arm64 and Windows, before it publishes them.
**Not tried**: Bun, Deno, musl, Windows on arm64, Electron.
