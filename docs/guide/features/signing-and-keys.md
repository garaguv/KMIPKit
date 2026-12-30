# Signing JWTs & Platform Private Keys

KMIPKit lets your application sign tokens and terminate TLS using asymmetric keys that **never leave the KMS** — plugging directly into each language's standard cryptography interfaces.

## JSON Web Tokens (JWT) & JWKS

KMIPKit is not a full JWT claims library; instead it handles the two operations a regular JWT library cannot perform when the signing key lives in an HSM/KMS:

1. **Signing compact JWS tokens** (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA`) via the KMS and verifying each signature locally with the public key before returning it.
2. **Exporting a JWK Set (JWKS)** containing the active (and recently rotated) public keys with deterministic `kid` values so verifiers can validate tokens offline.

### Safe key rotation flow

1. Generate the new signing key pair on the KMS and publish **both** old and new public keys in your JWKS endpoint.
2. Wait at least your JWKS cache TTL so verifiers pick up the new public key.
3. Switch token signing to the new key.
4. After all tokens signed by the old key have expired, remove the old key from JWKS and retire it.

**Runnable JWT examples:**
[Rust](../../../crates/kmipkit/examples/jwt.rs) ·
[Python](../../../bindings/python/examples/jwt_tokens.py) ·
[Go](../../../bindings/go/examples/jwt/main.go) ·
[Java](../../../bindings/java/examples/JwtExample.java) ·
[C#](../../../bindings/csharp/examples/JwtExample.cs) ·
[Node.js](../../../bindings/node/examples/jwt.ts) ·
[C++](../../../bindings/cpp/examples/jwt.cpp) ·
[C](../../../crates/kmipkit-ffi/examples/jwt.c)

## Platform private keys (TLS, X.509 & standard crypto APIs)

Use a KMS-backed private key anywhere your platform expects a native signing key:

| Language | Native integration | Supported uses |
|---|---|---|
| **Rust** | `kmipkit::signing::SigningKey` (wraps `rustls::sign::SigningKey` / CSR signing) | `rustls` TLS servers, X.509 signing |
| **Go** | Implements `crypto.Signer` and `crypto.Decrypter` | `crypto/tls`, `crypto/x509`, `net/http` servers |
| **Java** | JCA `KmipProvider` (`Signature`, RSA-OAEP `Cipher`) | `SSLContext`, `KeyManager`, JWT libraries, CSRs |
| **C# (.NET)** | `KmipRsa` (`RSA`), `KmipECDsa` (`ECDsa`), `KmipEd25519` | `CertificateRequest`, JWT signing, RSA-OAEP decrypt |
| **Python** | Adapter for `cryptography` asymmetric private keys | X.509 CSRs/certs, PyJWT, signing |
| **Node.js / C++ / C** | Typed `SigningKey` signer helper | Custom signing & verification flows |

> [!TIP]
> Need legacy services like **nginx**, **OpenSSL**, or **OpenSSH** (which cannot embed a library) to use KMS keys? Use KMIPKit's [PKCS#11 module & OpenSSL provider](../tools/pkcs11.md).
