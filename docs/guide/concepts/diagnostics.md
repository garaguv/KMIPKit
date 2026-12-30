# Diagnostics & Troubleshooting

Every KMIPKit error clearly distinguishes whether **the KMIP server refused** (`KMIP server: ...`) or **the client library had no valid answer** (`KMIPKit: ...`), classifies the failure into a stable error kind, and attaches an actionable `hint` whenever the cause can be inferred.

## Reading errors effectively

Always log both the error message and its `hint()` — the hint usually points straight to the fix:

```rust
use kmipkit::{ErrorKind, Origin};

if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
    match error.origin() {
        Origin::Server => { /* KMS returned a KMIP Result Status / Reason */ }
        _ => match error.kind() {
            ErrorKind::Connection | ErrorKind::Timeout => { /* transient network issue */ }
            ErrorKind::Configuration | ErrorKind::Tls => { /* check certs / options */ }
            _ => {}
        },
    }
}
```

## Validating, previewing & tracing requests

Before sending anything over the network, you can check a request locally or print its human-readable structure:

```rust
let call = client.create_aes_key(256).name("backups");
call.validate()?;                  // checks required fields and KMIP version rules locally
println!("{}", call.preview()?);   // human-readable request tree (secrets are redacted)
```

For live traffic debugging:

- **Request tracing**: Attach a `.trace(|event| ...)` callback on the client builder to inspect every outgoing request and incoming response with all key material, passwords, and plaintexts automatically redacted.
- **Library logs**: Set `KMIPKIT_LOG=debug` (or in Rust, `RUST_LOG=kmipkit=debug` with your `log` backend such as `env_logger` or `tracing`). Logs are off by default and never print secrets.
- **Unreadable responses**: If a non-standard server returns a malformed payload, enable `keep_unread_answer(bytes)` on a call or builder to capture the raw bytes inside the error for inspection.

## Common issues & quick fixes

| Symptom | Likely cause | Fix |
|---|---|---|
| `the certificate of the other end was not accepted (self-signed certificate...)` | KMS uses a private CA not in the OS trust store. | Pass `ca_file("ca.pem")` (or `ca_pem`). Verify with `openssl s_client -connect host:5696 -showcerts`. |
| `IP address mismatch` or `hostname mismatch` | Connecting by IP address or through a tunnel whose name isn't in the cert SAN. | Set `server_name("kms.example.com")` to match the certificate's SAN. |
| `alert certificate required` / `alert unknown ca` / `alert bad certificate` | Server requires mTLS and rejected (or did not receive) the client certificate. | Provide `identity_files("client.pem", "client.key")` or `identity_pkcs12(...)` signed by a CA the KMS trusts. |
| `the private key is encrypted` | PEM client key is passphrase-protected. | Provide `key_passphrase(...)` (KMIPKit never prompts on stdin). |
| First request hangs or returns `404 Not Found` | Wrong transport or port (e.g. talking raw TLS to an HTTPS endpoint, or vice versa). | Check whether the server expects `ttlv-tls` (port 5696) or `https` (e.g. Cosmian port 9998). |
| `... does not exist in KMIP 2.1` | Calling a KMIP 3.0 operation/algorithm (like `Obliterate` or `ML-DSA-65`) on a 2.x connection. | Check `client.version()` — the server negotiated 2.0 or 2.1 instead of 3.0. |
| `Operation Failed` / key cannot encrypt or sign | Newly created KMIP keys start in **Pre-Active** state, or lack the required usage bit. | Call `activate(&key)` before use, and include `Encrypt | Decrypt` (or `Sign | Verify`) in `usage` at creation time. |
| `InvalidResponse` / `UnreadableAttributes` | Server uses non-standard JSON/XML/TTLV formatting. | Apply the server's [profile](server-profiles.md), or run `kmipkit-probe` to generate one. |
| `Could not find directory of OpenSSL installation` (building from source) | Missing OpenSSL 3 development headers. | Install `libssl-dev pkg-config` (Debian/Ubuntu), `brew install openssl@3` (macOS), or set `OPENSSL_DIR`. |
| `no connection of the pool was free` | All connections in `Pool` are busy past `pool_wait`. | Increase pool size, raise `pool_wait`, or ensure callers drop/close borrowed clients promptly. |
