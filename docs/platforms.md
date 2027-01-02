# Platforms and Requirements

System, toolchain, and OpenSSL requirements for running KMIPKit across supported languages and operating systems.

<a id="what-every-language-needs"></a>

## Language and Toolchain Requirements

All bindings wrap the native C library (`kmipkit_c`) with zero third-party runtime dependencies beyond each language's standard library:

| Language | Minimum Version | Runtime & Build Notes | Guide |
|---|---|---|---|
| **Rust** | Rust 1.94+ | Optional `tokio` feature for the async client; links OpenSSL 3.0+ | [Rust guide](rust.md) |
| **C** | C11 | Header compatible with C11, C++11, and C++17 | [C guide](c-abi.md) |
| **Java** | Java 25+ | Foreign Function & Memory (FFM) API; no JNI; `kmipkit_c` bundled in JAR | [Java guide](java.md) |
| **C# (.NET)** | .NET 10+ (LTS) | Source-generated `[LibraryImport]`; NativeAOT compatible; `kmipkit_c` bundled in NuGet | [C# guide](csharp.md) |
| **C++** | C++20 | CMake 3.21+ (`find_package(kmipkit-cpp)` or `pkg-config`) | [C++ guide](cpp.md) |
| **Python** | Python 3.11+ | Standard `ctypes`; `kmipkit_c` bundled in PyPI wheels | [Python guide](python.md) |
| **Go** | Go 1.26+ | Requires `cgo` and a C compiler (MinGW-w64 GCC on Windows) | [Go guide](go.md) |
| **Node.js** | Node.js 22.13+ | ESM and CommonJS with TypeScript declarations; `kmipkit_c` bundled on npm | [Node.js guide](node.md) |

**Building from source** (always used for the Rust crate, and optional on platforms without prebuilt binaries) requires:

- **Rust 1.94+** (`stable`),
- **OpenSSL 3.0+** with development headers (`libssl-dev` and `pkg-config` on Debian/Ubuntu, Homebrew `openssl@3` on macOS, or `OPENSSL_LIB_DIR` / `OPENSSL_INCLUDE_DIR` on Windows; alternatively `vendored-openssl` with `perl`),
- A **C compiler** (`cc`, `clang`, or MSVC).

<a id="where-it-is-tested"></a>
<a id="what-is-not-tested"></a>

## Supported Architectures

Prebuilt release binaries (`kmipkit_c`, language packages, `kmipkit` CLI, `kmipkit-probe`, and `kmipkit-pkcs11`) are published for **64-bit** platforms:

| OS | Architectures | Baseline |
|---|---|---|
| **Linux** | `x86_64`, `aarch64` (`arm64`) | `glibc` 2.34+ and OpenSSL 3+ (Ubuntu 22.04+, Debian 12+, RHEL 9+) |
| **macOS** | `arm64` (Apple Silicon), `x86_64` | macOS 11+ |
| **Windows** | `x86_64` | Windows 10 / Server 2019+ |

> **Notes:**
> - Bindings (Java, C#, C++, Go, Node.js) target **64-bit** environments only.
> - Platforms outside the prebuilt matrix (such as Alpine/`musl` or `*BSD`) require building `kmipkit` / `kmipkit_c` from source with Rust 1.94+ and OpenSSL 3+.
> - Alternative TLS stacks (LibreSSL, BoringSSL, AWS-LC) and OpenSSL 1.1.1 are not supported.

<a id="openssl-installed-apart-or-inside"></a>

## OpenSSL Linking

TLS 1.2 and 1.3 connections are handled by OpenSSL 3+:

| Distribution | Linux | macOS | Windows |
|---|---|---|---|
| **Java, C#, Node.js packages** | Uses system OpenSSL 3 when present, falling back automatically to a bundled build (`KMIPKIT_OPENSSL=system\|bundled` overrides) | Bundled | Bundled |
| **Python wheels (PyPI)** | Bundled (`manylinux`) | Bundled | Bundled |
| **C release archives, Go, C++, CLI & Probe** | System OpenSSL 3 required | Bundled | Bundled |
| **PKCS#11 module** | Bundled by default; `-system-openssl` archive available for system/FIPS OpenSSL ([FIPS 140](fips.md)) | Bundled | Bundled |
| **Terraform provider & Kubernetes image** | Bundled | Bundled (Terraform) | Bundled (Terraform) |
| **Rust crate (`kmipkit`)** | Links system OpenSSL 3 by default (or add `openssl = { version = "0.10", features = ["vendored"] }` to bundle) | System or `vendored` | System or `vendored` |
