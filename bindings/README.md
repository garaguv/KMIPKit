# Language bindings

KMIPKit in other languages. Each binding has every operation of KMIP with all
its fields, and nearly everything else the Rust library has
([what it has not](#what-only-rust-has)), with its guide, its examples and its
verification of a server.

| | Guide | Calls C with | Needs | Examples | Verification |
|---|---|---|---|---|---|
| [`java/`](java/README.md) | [docs/java.md](../docs/java.md) | The Foreign Function & Memory API: no JNI | Java 22 or later | [`java/examples`](java/examples/README.md) | [`verifications/java`](../verifications/java/README.md) |
| [`csharp/`](csharp/README.md) | [docs/csharp.md](../docs/csharp.md) | Source-generated `[LibraryImport]` P/Invoke (NativeAOT compatible) | .NET 8 or later | [`csharp/examples`](csharp/examples/README.md) | [`verifications/csharp`](../verifications/csharp/README.md) |
| [`cpp/`](cpp/README.md) | [docs/cpp.md](../docs/cpp.md) | Direct C ABI (`extern "C"` inside `.cpp` units) | C++20 compiler, CMake 3.21+ | [`cpp/examples`](cpp/examples/README.md) | [`verifications/cpp`](../verifications/cpp/README.md) |
| [`python/`](python/README.md) | [docs/python.md](../docs/python.md) | `ctypes`: pure Python | Python 3.10 or later | [`python/examples`](python/examples/README.md) | [`verifications/python`](../verifications/python/README.md) |
| [`go/`](go/README.md) | [docs/go.md](../docs/go.md) | cgo | Go 1.24 or later, a C compiler | [`go/examples`](go/examples/README.md) | [`verifications/go`](../verifications/go/README.md) |
| [`node/`](node/README.md) | [docs/node.md](../docs/node.md) | An addon in C, through Node-API | Node.js 22.13 or later | [`node/examples`](node/examples/README.md) | [`verifications/node`](../verifications/node/README.md) |

C uses the C ABI directly ([docs/c-abi.md](../docs/c-abi.md)), in
[`crates/kmipkit-ffi`](../crates/kmipkit-ffi).

Next to each is its package of [crypto-agility](../docs/agility.md),
`<language>-agility/`, with its own version, changelog and tag
(`java-agility-vX.Y.Z`...).

Over the Java and C# bindings, two integrations with frameworks:
[`java-spring-boot/`](java-spring-boot/README.md), the Spring Boot starter
([docs/java/spring-boot.md](../docs/java/spring-boot.md)), and
[`csharp-aspnetcore/`](csharp-aspnetcore/README.md), `KmipKit.AspNetCore`
([docs/csharp/aspnetcore.md](../docs/csharp/aspnetcore.md)). Over the Go
binding, [`go-terraform/`](go-terraform/README.md), the Terraform provider
([docs/terraform.md](../docs/terraform.md)).

## What only Rust has

C has none of these either, but where it says so: the bindings can do what the
C library can.

| In Rust only | In the other languages |
|---|---|
| Reading a *Message Extension* in a request the server sends (`Handler::on_message_extensions`) | One that is not critical is ignored; a critical one refuses the message. |
| A message built by hand, sent with `Transport::exchange`: the header fields no client sets, such as *Maximum Response Size*, and an operation of a vendor | A transport of the program's own, which opens the connection itself. |
| A type for every structure and attribute | The most used have one; the others are items, by tag. |
| The answer of *Poll* as the response of the operation polled | Its fields, as items. |
| Any credential in the options of a connection | A user name and a password; others are added to the client once connected. |
| Cancelling a request that is under way | The time limit of the exchange. |
| The policies of crypto-agility read from a KMS, and a KMS checked by the central server, over any client | TTLV over TLS with PEM files. |
| Rotating, migrating and re-encrypting keys, the inventory and the certificates, with the asynchronous client | C, Go and Node.js have it. In Java, C#, C++ and Python, the synchronous client in a thread. |
| Every detail of an error as a field | Those that are not a field are in the text of the error. |
| Accepting a connection apart from its TLS handshake; the TLS details of an asynchronous connection; the list of a vendor's tags | Nothing. |

## What they share

All six are built the same way
([decision 0020](../docs/decisions/0020-the-bindings.md)):

- **On the C ABI and nothing else.** A binding loads the native library
  `kmipkit_c` and calls it. None reads the Rust crate or reimplements any
  of it: what the ABI cannot do is added to the ABI, for all.
- **No dependency** outside the language's standard library, and no glue
  code to compile except what cgo needs: the addon of Node.js comes built
  in its package
  ([supply chain](../docs/evaluating/supply-chain.md#what-each-binding-adds)).
- **What KMIP defines is generated**: the request and the response of each
  operation, the tags, the enumerations, the masks and the vendors'
  constants, by `cargo xtask java`, `csharp`, `cpp`, `python`, `go` and
  `node`, from the C headers and `spec/`. Nothing of KMIP is
  typed by hand in a binding.
- **What is written by hand is a small runtime** in the idiom of the
  language: finding the library, clients and pools that close, errors as
  the language's own, the asynchronous pool as `CompletableFuture`,
  `Task<T>`, `std::future`, `asyncio`, channels and promises.
- **The names are Rust's**, in the case of each language: `validate_request`,
  `validateRequest`, `ValidateRequest`.
- **Values are copied out of C.** Native memory lives inside one call, and
  what held a secret is erased. Only what stays open (a connection, a pool,
  an envelope) is a handle, which the program closes; in Python and Node.js an
  `Item` is one too, freed when it is collected.
- **One ABI, checked when the library is loaded.** Each binding is
  generated for one binary interface of `kmipkit_c` (`KMIP_ABI_VERSION`)
  and refuses a library of another, naming the file and both numbers. A
  binding works with the release of the library it was generated against,
  or a newer one of the same ABI
  ([releases](../docs/releases.md#the-abi-of-the-c-library)).

## Installing

Each has its own version, changelog and tag (`java-vX.Y.Z`,
`csharp-vX.Y.Z`, `cpp-vX.Y.Z`, `python-vX.Y.Z`, `bindings/go/vX.Y.Z`, `node-vX.Y.Z`), released by CI. The
latest release of each is 1.3.0 ([registries](../docs/releases.md#registries)):

| Binding | Published as | The native library |
|---|---|---|
| Java | `io.github.kmipkit:kmipkit:1.3.0` on Maven Central | Inside the jar, for the same five platforms as Python's wheels; elsewhere, an archive of the C release [`c-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/c-v1.3.0), or built from source |
| C# | `KmipKit` 1.3.0 on NuGet | Inside the package, for the same five platforms; elsewhere, an archive of the C release [`c-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/c-v1.3.0), or built from source |
| C++ | `kmipkit-cpp-1.3.0.tar.gz`, sources for CMake and `pkg-config`, on the GitHub release [`cpp-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/cpp-v1.3.0) | An archive of the C release [`c-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/c-v1.3.0), or built from source |
| Python | `kmipkit` 1.3.0 on PyPI | Inside the wheel on Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows (x86-64); elsewhere pip takes the sdist, and the library is built from source |
| Go | `github.com/garaguv/KMIPKit/bindings/go@v1.3.0` | An archive of the C release, or built from source, found with pkg-config |
| Node.js | [`kmipkit`](https://www.npmjs.com/package/kmipkit) on npm, from 1.3.0 on ([install](../docs/node/install.md#from-npm)); the same file, `kmipkit-1.3.0.tgz`, is on the GitHub release [`node-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/node-v1.3.0) | Inside the package, for the same five platforms; elsewhere, built from source, with the addon |

Each guide has the details: [Java](../docs/java/install.md),
[C#](../docs/csharp/install.md), [C++](../docs/cpp/install.md), [Python](../docs/python/install.md),
[Go](../docs/go/install.md), [Node.js](../docs/node/install.md).

## Building

To work on a binding, or to use a commit that is not released, each is
used from this repository, with the native library built first:

```bash
cargo build -p kmipkit-ffi
```

That leaves `libkmipkit_c.so` (`.dylib` on macOS, `kmipkit_c.dll` on
Windows) in `target/debug/`; add `--release` for `target/release/`. It
needs Rust and OpenSSL ([docs/platforms.md](../docs/platforms.md)). How a
binding finds the library, and how it is built and tested, is in its
guide.

## Changing a binding

- The generated files are never edited: change the generator in
  `crates/xtask` and run it. `cargo xtask java --check`, `csharp --check`, `cpp --check`,
  `python --check`, `go --check` and `node --check` fail when a generated file is not what its
  sources generate; CI runs them.
- After `cargo xtask ffi`, run all six: an operation or a constant
  reaches every binding without writing a line. A new function of the ABI
  gets a wrapper in each runtime, with its test.
- The tests of every binding run against the same program,
  `kmipkit-test-server`
  ([docs/testing.md](../docs/testing.md#the-bindings)).
