# KMIPKit

A client library for **KMIP** ([what KMIP is](docs/kmip.md)), the OASIS Key Management Interoperability Protocol spoken by key managers and HSMs to create, manage, use, and retire cryptographic keys without taking them off the server.

Implemented once in **Rust**, with native bindings (zero third-party runtime dependencies) for **C**, **Java**, **C#**, **C++**, **Python**, **Go**, and **Node.js**.

## Languages

| Language | Install | Guide |
|---|---|---|
| Rust | `cargo add kmipkit` ([crates.io](https://crates.io/crates/kmipkit)) | [Rust guide](docs/rust.md) |
| C | Prebuilt `kmipkit_c` archive ([GitHub Releases](https://github.com/garaguv/KMIPKit/releases)) | [C guide](docs/c-abi.md) |
| Java | `io.github.kmipkit:kmipkit` (Maven Central) | [Java guide](docs/java.md) |
| C# (.NET) | `dotnet add package KmipKit` ([NuGet](https://www.nuget.org/packages/KmipKit)) | [C# guide](docs/csharp.md) |
| C++ | CMake source archive (`-DKMIPKIT_CPP_FETCH_C=ON`) | [C++ guide](docs/cpp.md) |
| Python | `pip install kmipkit` ([PyPI](https://pypi.org/project/kmipkit/)) | [Python guide](docs/python.md) |
| Go | `go get github.com/garaguv/KMIPKit/bindings/go` | [Go guide](docs/go.md) |
| Node.js | `npm install kmipkit` (npm) | [Node.js guide](docs/node.md) |

See [Platforms and requirements](docs/platforms.md) for supported OSes and toolchain versions, [What each language has](docs/languages.md) for feature parity across bindings, and [`kmipkit-agility`](docs/agility.md) for the optional external key-policy package in each language.

## A first request

Connect over mutual TLS, create and activate an AES-256 key on the KMS, and encrypt with it:

```rust
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::Client;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};
use kmipkit::transport::tls::TlsConfig;

// The server is verified with ca.pem; the client proves who it is with a
// certificate of its own.
let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
let mut client = Client::builder("kms.example.com").tls(tls).connect()?;

let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .name("payments")
    .send()?
    .unique_identifier;
client.activate(&key).send()?;

let gcm = CryptographicParameters::new()
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96) // in bits
    .tag_length(16) // in bytes: GCM needs both
    .random_iv(true); // the server makes the IV
let encrypted = client.encrypt(&key, b"the data to protect").parameters(gcm).send()?;
```

Equivalent quickstarts and runnable examples are available for [Rust](crates/kmipkit/examples/README.md), [C](crates/kmipkit-ffi/examples/README.md), [Java](bindings/java/examples/README.md), [C#](bindings/csharp/examples/README.md), [C++](bindings/cpp/examples/README.md), [Python](bindings/python/examples/README.md), [Go](bindings/go/examples/README.md), and [Node.js](bindings/node/examples/README.md).

## Key features

- **Complete KMIP 2.0, 2.1, and 3.0 protocol:** All 64 client-to-server operations and 5 server-to-client operations over TLS (port 5696) and HTTPS, in TTLV, JSON, and XML.
- **Production client transport:** Blocking and `tokio` async clients, connection pools, batches, automatic reconnection, and safe retries for read-only operations ([connections](docs/connections.md)).
- **Server profiles & vendor extensions:** Strict KMIP by default, adaptable via built-in or YAML [server profiles](docs/profiles.md), automatic server probing ([`kmipkit-probe`](docs/probe.md)), and [vendor extension tables](docs/vendors.md).
- **Application cryptography workflows:** [Envelope encryption](docs/envelope.md), [encrypted database columns](docs/field-encryption.md) with [blind indexes](docs/blind-index.md), [JWT signing](docs/jwt.md), [platform TLS/signing keys](docs/platform-keys.md), [post-quantum keys](docs/post-quantum.md) (ML-DSA, ML-KEM), [cloud BYOK](docs/byok.md), [certificate monitoring & renewal](docs/certificates.md), and [server-to-server key transfer](docs/transfer.md).
- **Crypto-agility:** External policies governing key creation, rotation, and migration in all eight languages ([`kmipkit-agility`](docs/agility.md)).
- **Tools & integrations:** [`kmipkit` CLI](docs/cli.md), [PKCS#11 module](docs/pkcs11.md), [Kubernetes operator & CSI provider](docs/kubernetes.md), [Terraform provider](docs/terraform.md), [Spring Boot starter](docs/java/spring-boot.md), [`KmipKit.AspNetCore`](docs/csharp/aspnetcore.md), [configuration secrets](docs/config-secrets.md), and [IDE plugins](docs/editors.md).
- **Diagnostics & observability:** Structured error kinds and actionable hints, pre-send validation, secret-redacted message traces, and OpenTelemetry metrics/spans ([diagnostics](docs/diagnostics.md), [telemetry](docs/telemetry.md)).

KMIPKit is strictly a client library (not a KMIP server or proxy) and relies on the KMS for key operations and OpenSSL for TLS ([scope and non-goals](docs/evaluating/adoption.md)).

## The KMIP profiles it covers

Mandatory OASIS test cases passing per client profile across *KMIP Profiles* 2.0, 2.1, and 3.0 (tested with [profile-compliant TLS settings](docs/client-profiles.md#the-tls-settings); project self-assessment, not an external certification):

<!-- The table below is written by `cargo xtask client-profiles`. -->

| Client profile | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 |
|---|---|---|---|
| Baseline Client | 13/13 | 13/13 | 21/21 |
| HTTPS Client | 1/1 | 1/1 | 1/1 |
| XML Client | 1/1 | 1/1 | 1/1 |
| JSON Client | 1/1 | 1/1 | 1/1 |
| Symmetric Key Lifecycle Client | 3/3 | 3/3 | 3/3 |
| Basic Symmetric Key Foundry Client | 4/4 | 4/4 | 4/4 |
| Intermediate Symmetric Key Foundry Client | 4/4 | 4/4 | 4/4 |
| Advanced Symmetric Key Foundry Client | 4/4 | 4/4 | 4/4 |
| Asymmetric Key Lifecycle Client | 3/3 | 3/3 | 3/3 |
| Basic Cryptographic Client | 21/21 | 21/21 | 22/22 |
| Advanced Cryptographic Client | 18/18 | 18/18 | 18/18 |
| RNG Cryptographic Client | 1/1 | 1/1 | 1/1 |
| Opaque Managed Object Store Client | 1/1 | 1/1 | 1/1 |
| Storage Array with Self-Encrypting Drives Client | 3/3 | 3/3 | 3/3 |
| Tape Library Client ([with the attributes of tapes](docs/client-profiles.md#tape-library-client)) | 3/3 | 3/3 | 3/3 |
| AES XTS Client | 2/2 | 2/2 | 2/2 |
| Quantum Safe Client | 2/2 | 2/2 | 2/2, with OpenSSL 3.5 or later |
| PKCS#11 Client ([in part](docs/client-profiles.md#what-is-not-claimed)) | 1/1 | 1/1 | 1/1 |

<!-- End of the table of the client profiles. -->

See [The KMIP client profiles](docs/client-profiles.md) for the clause-by-clause breakdown and test links.

## Documentation

- [Documentation overview](docs/README.md) — full topic index across languages and integrations.
- [Tested KMS servers](docs/interop/README.md) & [verification battery](verifications/README.md) — compatibility results against real servers.
- [Evaluating KMIPKit](docs/evaluating/README.md) — security, [FIPS 140](docs/fips.md), [supply chain](docs/evaluating/supply-chain.md), [performance](docs/performance.md), and [licensing](docs/evaluating/licensing.md).
- [Contributing](CONTRIBUTING.md), [Architecture](docs/architecture.md), and [Security policy](SECURITY.md).

## License

[Apache License, Version 2.0](LICENSE).
