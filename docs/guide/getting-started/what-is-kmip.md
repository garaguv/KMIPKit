# What is KMIP?

**KMIP** (Key Management Interoperability Protocol) is the OASIS standard for talking to a Key Management System (KMS) or Hardware Security Module (HSM) over the network. Instead of storing encryption keys next to your data — or writing vendor-specific API glue for every HSM — your application asks a KMIP server to create, store, rotate, use, and retire keys centrally under its own access control and audit log.

```mermaid
flowchart LR
    App["Your Application<br/>(KMIPKit)"] -- "KMIP over mTLS / HTTPS" --> KMS["KMIP Server<br/>(KMS or HSM)"]
    KMS -- "Responses" --> App
    KMS --- Store[("Keys, Certificates,<br/>Secrets")]
```

## Core concepts

A KMIP session is a request/response exchange over TLS (usually port `5696`) using mutual TLS (mTLS) client certificates:

- **Managed objects**: Symmetric keys, asymmetric key pairs, certificates, secret data (passwords/seeds), split keys, and opaque objects. Every object gets a server-assigned *Unique Identifier*.
- **Attributes**: Metadata attached to an object — algorithm, key length, *Cryptographic Usage Mask* (e.g. `Encrypt | Decrypt`), names, activation/expiration dates, and lifecycle state.
- **Key lifecycle**: Objects start *Pre-Active*, move to *Active* (via *Activate*) so they can be used, then *Deactivated* or *Compromised* (via *Revoke* / *Deactivate*), and finally *Destroyed* (or *Obliterated* in KMIP 3.0).
- **Operations**:
  - **Lifecycle & storage**: *Create*, *Create Key Pair*, *Register*, *Get*, *Locate*, *Activate*, *Re-key*, *Revoke*, *Destroy*, and attribute management.
  - **Server-side cryptography**: *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *Hash*, *Derive Key*, and post-quantum *Encapsulate* / *Decapsulate* (the key never leaves the server).
  - **Server discovery**: *Discover Versions* and *Query*.
- **Batches**: Multiple operations bundled into a single network round trip, optionally referencing the previous item's object via the *ID Placeholder*.

## Protocol versions, encodings, and transports

KMIP servers differ in which version, encoding, and transport they expose. KMIPKit supports all modern combinations:

| Dimension | Supported by KMIPKit | Default |
|---|---|---|
| **KMIP versions** | 2.0, 2.1, and 3.0 (draft). KMIP 1.x is not supported. | Negotiated via *Discover Versions* (server preference) |
| **Encodings** | TTLV (binary), JSON, XML | TTLV |
| **Transports** | Direct TLS (port 5696), HTTPS (`POST /kmip`) | Direct TLS on port 5696 |

## What KMIPKit is — and isn't

- **One core, eight languages.** KMIPKit is written once in Rust and exposed to C, Python, Go, Java, C#, C++, and Node.js through a shared C ABI (`kmipkit_c`), with zero third-party runtime dependencies in the bindings.
- **Standard-first, profile-aware.** By default KMIPKit speaks strict OASIS KMIP. When a specific KMS vendor expects non-standard quirks, opt-in [server profiles](../concepts/server-profiles.md) adapt cleanly without changing your application code.
- **Client only.** KMIPKit is not a KMIP server or proxy, and it does not implement its own cryptographic primitives — server operations execute on the KMS, and local TLS / envelope encryption delegate to OpenSSL.

> [!TIP]
> Ready to write your first request? Pick your language in the sidebar, or inspect the [Platforms & Requirements](platforms.md) table first.
