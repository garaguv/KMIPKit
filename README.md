# KMIPKit

A complete client library for **KMIP** (OASIS Key Management Interoperability Protocol) **2.0, 2.1, and 3.0** — built once in Rust and shipped natively for **Rust, Python, Go, Java, C#, Node.js, C++, and C**.

**[Documentation Website](https://garaguv.github.io/KMIPKit/)** · **[Releases](https://github.com/garaguv/KMIPKit/releases)** · **[Examples](crates/kmipkit/examples/README.md)**

---

## Highlights

- **Full KMIP 2.0, 2.1 & 3.0 coverage**: All 64 client-to-server operations and 5 server-to-client handlers over **TTLV, JSON, and XML** via direct **mTLS** or **HTTPS** (OpenSSL TLS 1.2/1.3).
- **One core, zero binding dependencies**: Python, Go, Java (FFM, no JNI), C# (NativeAOT), C++20, Node.js (Node-API), and C call one shared native library (`kmipkit_c`) with zero third-party runtime dependencies.
- **Standard-first, server-profile ready**: Speaks strict OASIS KMIP by default, with opt-in profiles (Cosmian KMS, Utimaco ESKM, custom YAML) and `kmipkit-probe` to auto-detect quirks on unfamiliar servers.
- **Beyond raw protocol**: Local **envelope encryption** + encrypted database columns (JPA, EF Core, SQLAlchemy, `database/sql`) & blind indexes, **post-quantum** ML-DSA/ML-KEM (KMIP 3.0), **JWT/JWKS** & native TLS signing keys, **key transfer**, **certificate renewal**, and optional **crypto-agility policies**.
- **Ops ecosystem included**: `kmipkit` CLI, Terraform provider, Kubernetes Operator & CSI provider, PKCS#11 / OpenSSL provider, and VS Code / JetBrains plugins.

## Languages & Install

| Language | Requirement | Install | Guide |
|---|---|---|---|
| **Rust** | Rust 1.94+, OpenSSL 3 | `cargo add kmipkit` | [Quickstart](docs/guide/rust/quickstart.md) |
| **Python** | Python 3.10+ | `pip install kmipkit` | [Quickstart](docs/guide/python/quickstart.md) |
| **Go** | Go 1.24+ (cgo) | `go get github.com/garaguv/KMIPKit/bindings/go@v1.6.0` | [Quickstart](docs/guide/go/quickstart.md) |
| **Java** | Java 22+ | `io.github.kmipkit:kmipkit:1.6.0` (Maven Central) | [Quickstart](docs/guide/java/quickstart.md) |
| **C# (.NET)** | .NET 8+ | `dotnet add package KmipKit` | [Quickstart](docs/guide/csharp/quickstart.md) |
| **Node.js** | Node.js 22.13+ | `npm install kmipkit` | [Quickstart](docs/guide/node/quickstart.md) |
| **C++** | C++20, CMake 3.21+ | [Release archive](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0) (`-DKMIPKIT_CPP_FETCH_C=ON`) | [Quickstart](docs/guide/cpp/quickstart.md) |
| **C** | C99 / C11 | [Prebuilt archive](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0) | [Quickstart](docs/guide/c/quickstart.md) |

## Quick Example (Rust)

Connect with mutual TLS, create and activate a key-encryption key on the KMS, and seal/open application data locally using envelope encryption:

```rust
use kmipkit::Client;
use kmipkit::envelope::Envelope;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::tls::TlsConfig;

let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
let mut client = Client::builder("kms.example.com").tls(tls).connect()?;

let kek = client
    .create_aes_key(256)
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?
    .unique_identifier;
client.activate(&kek).send()?;

// The KMS only wraps the 32-byte data key; application payload stays local.
let envelope = Envelope::new(&kek);
let sealed = envelope.seal(&mut client, b"customer secret", b"orders.token")?;
let opened = envelope.open(&mut client, &sealed, b"orders.token")?;
assert_eq!(&*opened, b"customer secret");
```

### Try it locally without a KMS

Run the built-in in-memory test server and execute the `quickstart` example against it:

```bash
# Terminal 1: starts the test server and generates throwaway mTLS certs
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs

# Terminal 2: point to the first port printed above
export KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
cargo run -p kmipkit --example quickstart
```

## OASIS KMIP Client Profiles

<details>
<summary>Verified against OASIS KMIP 2.0, 2.1 & 3.0 mandatory client profile test cases (click to expand)</summary>

<!-- The table below is written by `cargo xtask client-profiles`. -->

| Client profile | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 |
|---|---|---|---|
| Baseline Client | 13 of 13 | 13 of 13 | 21 of 21 |
| HTTPS Client | 1 of 1 | 1 of 1 | 1 of 1 |
| XML Client | 1 of 1 | 1 of 1 | 1 of 1 |
| JSON Client | 1 of 1 | 1 of 1 | 1 of 1 |
| Symmetric Key Lifecycle Client | 3 of 3 | 3 of 3 | 3 of 3 |
| Basic Symmetric Key Foundry Client | 4 of 4 | 4 of 4 | 4 of 4 |
| Intermediate Symmetric Key Foundry Client | 4 of 4 | 4 of 4 | 4 of 4 |
| Advanced Symmetric Key Foundry Client | 4 of 4 | 4 of 4 | 4 of 4 |
| Asymmetric Key Lifecycle Client | 3 of 3 | 3 of 3 | 3 of 3 |
| Basic Cryptographic Client | 21 of 21 | 21 of 21 | 22 of 22 |
| Advanced Cryptographic Client | 18 of 18 | 18 of 18 | 18 of 18 |
| RNG Cryptographic Client | 1 of 1 | 1 of 1 | 1 of 1 |
| Opaque Managed Object Store Client | 1 of 1 | 1 of 1 | 1 of 1 |
| Storage Array with Self-Encrypting Drives Client | 3 of 3 | 3 of 3 | 3 of 3 |
| Tape Library Client | 3 of 3, [with the attributes of tapes](docs/client-profiles.md#tape-library-client) | 3 of 3, [with the attributes of tapes](docs/client-profiles.md#tape-library-client) | 3 of 3, [with the attributes of tapes](docs/client-profiles.md#tape-library-client) |
| AES XTS Client | 2 of 2 | 2 of 2 | 2 of 2 |
| Quantum Safe Client | 2 of 2 | 2 of 2 | 2 of 2, with OpenSSL 3.5 or later |
| PKCS#11 Client | in part, 1 of 1 | in part, 1 of 1 | in part, 1 of 1 |

<!-- End of the table of the client profiles. -->

Self-tested against OASIS test vectors (not third-party certified). Clause-by-clause details: [docs/client-profiles.md](docs/client-profiles.md).

</details>

## Building & Contributing

```bash
cargo build --workspace --locked
cargo test --workspace --locked
```

- **Documentation**: [https://garaguv.github.io/KMIPKit/](https://garaguv.github.io/KMIPKit/) · [docs/README.md](docs/README.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security**: [SECURITY.md](SECURITY.md) · [THREAT-MODEL.md](THREAT-MODEL.md)
- **License**: [Apache License, Version 2.0](LICENSE)
