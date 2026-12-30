# Platforms & Requirements

All eight language bindings wrap the same Rust core (`kmipkit_c`) and provide **full parity** across all KMIP 2.0, 2.1, and 3.0 operations, server profiles, batches, pools, envelope encryption, and optional crypto-agility policies. Only framework/ORM integrations (Spring Boot, ASP.NET Core, JPA, EF Core, SQLAlchemy, `database/sql`) are ecosystem-specific.

## Language matrix

| Language | Minimum version | Install | Runtime dependencies | API reference |
|---|---|---|---|---|
| **Rust** | Rust 1.94+ | `cargo add kmipkit` | System OpenSSL 3+ (or `openssl/vendored`) | [docs.rs/kmipkit](https://docs.rs/kmipkit) |
| **Python** | Python 3.10+ | `pip install kmipkit` | None (wheels bundle `kmipkit_c` + OpenSSL) | Typed (`py.typed`) |
| **Go** | Go 1.24+ (cgo) | `go get github.com/garaguv/KMIPKit/bindings/go@v1.6.0` | Stdlib + `kmipkit_c` (`kmipkit-library` helper) | [pkg.go.dev](https://pkg.go.dev/github.com/garaguv/KMIPKit/bindings/go) |
| **Java** | Java 22+ (FFM, no JNI) | `io.github.kmipkit:kmipkit:1.6.0` | `java.base` (`kmipkit_c` bundled in JAR) | [Maven Central Javadoc](https://repo1.maven.org/maven2/io/github/kmipkit/kmipkit/) |
| **C# (.NET)** | .NET 8+ (NativeAOT) | `dotnet add package KmipKit` | .NET BCL (`kmipkit_c` bundled in NuGet) | Bundled `KmipKit.xml` |
| **Node.js** | Node.js 22.13+ | `npm install kmipkit` | None (native addon + `kmipkit_c` bundled) | Bundled `.d.ts` types |
| **C++** | C++20, CMake 3.21+ | Release source archive + `-DKMIPKIT_CPP_FETCH_C=ON` | C++20 stdlib + `kmipkit_c` | [`kmipkit.hpp`](../../../bindings/cpp/include/kmipkit/kmipkit.hpp) |
| **C** | C99/C11 | Prebuilt archive from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) | OpenSSL 3+ on Linux (bundled on macOS/Windows) | [`kmipkit.h`](../../../crates/kmipkit-ffi/include/kmipkit.h) |

## Prebuilt binaries & supported OS targets

Prebuilt native libraries, CLI binaries, Python wheels, JARs, NuGet packages, and npm packages are published for five 64-bit targets:

- **Linux**: `x86_64` and `aarch64` (glibc 2.34+: Ubuntu 22.04+, Debian 12+, RHEL 9+)
- **macOS**: `arm64` (Apple Silicon) and `x86_64` (macOS 11+)
- **Windows**: `x86_64`

> [!NOTE]
> **64-bit only for bindings.** Java, Node.js, C#, C++, and Go bindings target 64-bit systems. Alpine/musl is supported for the standalone Terraform provider and Kubernetes image; other targets can be compiled from source.

## OpenSSL: system vs. bundled

TLS and local envelope cryptography use OpenSSL 3+ / 4.x:

| Package | Linux | macOS & Windows |
|---|---|---|
| **Java, C#, Node.js** | Uses system OpenSSL 3 if present; falls back to bundled OpenSSL. Override with `KMIPKIT_OPENSSL=system` or `bundled`. | Bundled |
| **Python wheels** | Bundled (manylinux requirement) | Bundled |
| **C archives, Go, C++, CLI, Probe** | System OpenSSL 3 (`libssl.so.3`) | Bundled |
| **Rust crate** | System OpenSSL 3 with headers (or add `openssl = { version = "0.10", features = ["vendored"] }`) | System OpenSSL 3 (or `vendored`) |

Check which OpenSSL your process loaded at runtime with `kmipkit::openssl_version()` (or `openssl_version()` / `OpenSslVersion` in your language).

## Building from source

Needed only if you target an unsupported platform or want to build directly from `main`:

- **Rust 1.94+**, a **C compiler**, **OpenSSL 3.0+ headers**, and **`pkg-config`**.
- **Debian / Ubuntu**: `sudo apt install build-essential pkg-config libssl-dev`
- **macOS**: `brew install openssl@3`
- **Windows**: Install OpenSSL 3 and set `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`.

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build --workspace --locked
```

## Trying KMIPKit locally without a KMS

The repository includes an in-memory test server (`kmipkit-test-server`) that generates throwaway mTLS certificates and handles common KMIP operations so you can run every quickstart locally in seconds:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
# prints: ready <tls-port> <https-port>
```

> [!WARNING]
> `kmipkit-test-server` is strictly for local development and tests — its *Encrypt* / *Decrypt* uses XOR rather than real encryption and keys are stored in memory only.
