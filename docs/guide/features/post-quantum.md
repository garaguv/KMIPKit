# Post-Quantum Keys (ML-DSA & ML-KEM)

KMIPKit supports NIST post-quantum algorithms over **KMIP 3.0**, keeping private keys and shared secrets inside the KMS:

- **ML-DSA** (FIPS 204): Post-quantum digital signatures (*Create Key Pair*, *Sign*, *Signature Verify*).
- **ML-KEM** (FIPS 203): Post-quantum key encapsulation (*Create Key Pair*, *Encapsulate*, *Decapsulate*, *Derive Key*).

> [!NOTE]
> ML-DSA, ML-KEM, *Encapsulate*, and *Decapsulate* require **KMIP 3.0**. On a KMIP 2.0 or 2.1 connection, KMIPKit refuses these requests locally before sending anything.

## Key differences from classical keys

- **No key length**: Parameter sets like `ML-DSA-65` and `ML-KEM-768` fix the sizes — omit *Cryptographic Length* when creating the key pair.
- **Usage masks**: Use `Sign` / `Verify` for ML-DSA, and `Key Agreement` for ML-KEM.
- **Both keys start Pre-Active** and must be activated before use.

## Signing with ML-DSA

Call *Sign* with the private key and *Signature Verify* with the public key — no extra *Cryptographic Parameters* are needed. Check that `validity_indicator` equals `Valid` (tampered data returns `Invalid` rather than an error).

## Key agreement with ML-KEM

1. **Sender** calls *Encapsulate* using the receiver's public key → KMS stores the shared secret as *Secret Data* and returns its identifier plus the ciphertext bytes to send.
2. **Receiver** calls *Decapsulate* with the private key and ciphertext bytes → receiver's KMS derives the identical shared secret.
3. **Both sides** call *Derive Key* (e.g. HMAC-SHA-256) with the same derivation data to produce a symmetric encryption key (such as AES-256-GCM).

> [!IMPORTANT]
> ML-KEM is **unauthenticated** (anyone holding the public key can encapsulate) and silently yields a different secret on altered ciphertext. Pair it with an authenticated cipher (AES-GCM) and sign the encapsulated bytes (e.g. with ML-DSA) when sender authenticity matters.

## Hybrid post-quantum TLS

Protecting the KMIP transport itself against harvest-now-decrypt-later attacks is separate from KMIP 3.0 objects. With **OpenSSL 3.5+**, enable hybrid post-quantum key exchange on `TlsConfig`:

```rust
let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key")
    .groups("X25519MLKEM768");
```

See [FIPS 140 & TLS Recipes](../security/fips-and-tls.md) for CNSA 2.0 and European hybrid TLS configurations.

## Runnable examples

Complete end-to-end ML-DSA-65 + ML-KEM-768 examples are included for every language:
[Rust](../../../crates/kmipkit/examples/post_quantum.rs) ·
[Python](../../../bindings/python/examples/post_quantum.py) ·
[Go](../../../bindings/go/examples/post_quantum/main.go) ·
[Java](../../../bindings/java/examples/PostQuantumExample.java) ·
[C#](../../../bindings/csharp/examples/PostQuantumExample.cs) ·
[Node.js](../../../bindings/node/examples/post-quantum.ts) ·
[C++](../../../bindings/cpp/examples/post_quantum.cpp) ·
[C](../../../crates/kmipkit-ffi/examples/post_quantum.c)
