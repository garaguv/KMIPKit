# Security & Memory Handling

KMIPKit is designed for handling cryptographic keys and credentials safely across language boundaries. Here is what the library guarantees — and its boundaries.

## Secrets in memory

- **Automatic zeroization**: In the Rust core (`kmipkit`), key material, passwords, PKCS#12 passphrases, plaintexts, and derived secrets are wrapped in `Secret` types backed by [`zeroize`](https://crates.io/crates/zeroize), overwriting buffers with zeros as soon as they are dropped.
- **No secret leakage in diagnostics**: `Debug` formatting, request traces, previews, error messages, OpenTelemetry spans, and `KMIPKIT_LOG` outputs never include key bytes, passwords, credentials, or plaintext payloads.
- **Boundaries in managed runtimes**: In C, `kmip_response_free` zeroes native buffers before freeing; in garbage-collected runtimes (Python, Java, C#, Go, Node.js), once your code copies key bytes into a managed `bytes`/`byte[]`/`string`/`Buffer`, the runtime's GC controls when that managed copy is reclaimed. Keep keys inside the KMS (server-side *Encrypt*/*Sign* or envelope encryption) whenever possible so raw key bytes never enter application memory.

## Bounded parsing & fuzzing

Everything parsed from an untrusted peer or file (TTLV, JSON, XML, HTTP/1.1, KMIP messages, YAML profiles/vendors) is strictly bounded in:
- **Message size**: `16 MiB` default (`max_message_size`)
- **Nesting depth**: `64` default, hard-capped at `128` (`Limits::DEEPEST`) to prevent stack overflow
- **Item count**: `262,144` items default (`max_message_items`) to bound decoded heap allocation
- **Time**: `30s` per socket I/O and `120s` per full exchange (`exchange_timeout`)

Twelve fuzz targets cover the wire codecs, protocol parsers, and profile/vendor loaders continuously in CI.

## `unsafe` code boundary

- `kmipkit` (the core Rust crate) forbids `unsafe` (`unsafe_code = "deny"`), with a single audited exception file (`module.rs`) for four OpenSSL FFI calls not yet wrapped by the `openssl` crate (FIPS provider state, module nonce generation, KDF, and in-memory CRLs).
- Remaining `unsafe` code is confined strictly to the C ABI boundary (`kmipkit-ffi`, `kmipkit-agility-ffi`, `kmipkit-pkcs11`), where no Rust panic is allowed to unwind across FFI and C tests run under AddressSanitizer and UndefinedBehaviorSanitizer.

## Supply chain & verification

- **License**: Apache-2.0 across all crates and bindings (no copyleft dependencies in the client libraries).
- **Zero third-party binding dependencies**: Python, Go, Java, C#, C++, and Node.js bindings depend only on their standard library + `kmipkit_c`.
- **Verifying releases**: Every GitHub Release includes `SHA256SUMS-*`, an SBOM, and a GitHub-signed build provenance attestation verifiable via `gh attestation verify <file> --owner garaguv`.

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories as described in [`SECURITY.md`](../../../SECURITY.md). For code reviewers, the concise attack-surface map is in [`THREAT-MODEL.md`](../../../THREAT-MODEL.md).
