# Configuration & Connections

Every client decision has a sensible default and an explicit setting. Defaults are identical across all eight languages — only field casing follows each language's convention (`snake_case` in Rust/Python/C/C++, `camelCase` in Java/Node.js, `PascalCase` in Go/C#).

With just a host and TLS certificates, KMIPKit gives you: **port 5696**, **TTLV over TLS 1.2+**, **automatic KMIP version negotiation**, a **persistent connection** with reconnect, a **30s I/O timeout**, a **120s total exchange timeout**, and **1 retry on read-only operations**.

## Connection & identity

| Setting | Default | Description |
|---|---|---|
| `host` | *(required)* | Hostname, IPv4, or bare IPv6 address (no brackets, no `:port`). |
| `port` | `5696` | Server port (both TLS and HTTPS). |
| `ca_file` / `ca_pem` | System CA store | PEM CA certificate(s) trusted to sign the server certificate. Pass multiple files/calls to trust several CAs. |
| `identity_files` / `identity_pem` / `identity_pkcs12` | None | Client mTLS certificate + private key (PEM files, PEM bytes, or PKCS#12 archive + password). |
| `key_passphrase` | None | Passphrase for an encrypted PEM private key. KMIPKit never prompts interactively on stdin. |
| `server_name` | `host` | Expected hostname/SAN in the server certificate (useful when connecting by IP or tunnel). |
| `credential` | None | Optional KMIP header credential (e.g. username/password or device credential) sent on every request. |
| `insecure_skip_verification` | `false` | Disables server certificate verification. **Test environments only.** |

## Transport, encoding & KMIP version

| Setting | Default | Description |
|---|---|---|
| `encoding` | `Ttlv` | Wire format: `Ttlv` (fastest, required by all KMIP servers), `Json`, or `Xml`. |
| `https` / `https_path` | Direct TLS (`/kmip`) | Send KMIP messages as HTTPS `POST` requests instead of raw TLS. Setting a path enables HTTPS automatically. |
| `versions` | `[2.0, 2.1, 3.0]` | Allowed KMIP versions during *Discover Versions* negotiation (server preference wins). |
| `version` | Negotiated | Pin a single KMIP version without sending *Discover Versions*. |
| `connection` | `Persistent` | Keep the TLS connection open across requests (`Persistent`), or open a fresh connection per request (`PerRequest`) for servers that close after each response. |

## Timeouts & message limits

| Setting | Default | Description |
|---|---|---|
| `timeout` | `30s` | Per-operation socket read/write timeout and TLS handshake timeout. |
| `connect_timeout` | Same as `timeout` | TCP connection timeout per resolved IP address. |
| `exchange_timeout` | `120s` | Total wall-clock limit for one full request + response exchange (protects against trickle responses). Can also be overridden per call or per batch. |
| `pool_wait` | Unlimited | Maximum wait time for a free connection from a `Pool` / `AsyncPool` before failing with `PoolTimeout`. |
| `limits` | `16 MiB`, depth `64`, `262,144` items | Bounds decoded responses (`max_message_size`, `max_depth` capped at `128`, `max_message_items`). Increase `max_message_size` only if a *Locate* returns huge object lists. |

## Retries & reconnection

When a persistent connection drops or times out, KMIPKit automatically reconnects and retries **only safe read-only operations** by default (*Discover Versions*, *Query*, *Ping*, *Get*, *Get Attributes*, *Get Attribute List*, *Locate*, *Check*, *Validate*, *Get Constraints*, *Query Asynchronous Requests*).

State-changing operations (*Create*, *Encrypt*, *Sign*, *Revoke*, *Destroy*, etc.) are **never retried automatically** because the server may have already executed the request before the socket dropped.

| Setting | Default | Description |
|---|---|---|
| `retry` (`attempts`, `delay`, `backoff`, `max_delay`) | `1` retry, no delay, backoff `2x`, max `30s` | Retry policy for dropped/timed-out requests. Set `0` (`Retry::never()`) to disable. |
| `retry.also` | None | Extra operations your application knows are idempotent/safe to retry. |
| `connect_retry` | `0` (one attempt) | Retries when initially connecting to a server that may still be starting up. |

> [!TIP]
> If a write operation fails with a connection or timeout error, check `error.nothing_was_sent()` before retrying. If it is `true`, no bytes left the client and retrying is completely safe.

## Pools & concurrency

A single `Client` holds one connection and runs one request at a time. Never wrap a `Client` in a global mutex for multi-threaded services — use a pool instead:

- **Blocking `Pool(size)`**: Thread-safe pool of up to `size` persistent connections opened lazily on demand. Borrowed clients return automatically when dropped/closed, and any per-borrow customizations are reset.
- **`AsyncPool(size)`** (or Tokio `aio::Pool` in Rust): Non-blocking pool for `async`/`await`, `CompletableFuture`, `Task`, `Promise`, or goroutines.

```rust
use std::time::Duration;
use kmipkit::Client;
use kmipkit::client::{Connection, Retry};

let pool = Client::builder("kms.example.com")
    .tls(tls)
    .timeout(Some(Duration::from_secs(10)))
    .connect_timeout(Some(Duration::from_secs(3)))
    .retry(Retry::times(3).delay(Duration::from_millis(100)))
    .connection(Connection::Persistent)
    .pool_wait(Some(Duration::from_secs(5)))
    .pool(8)?;
```

## TLS hardening settings

| Setting | Default | Description |
|---|---|---|
| `minimum_version` / `maximum_version` | TLS 1.2 / newest | Restrict accepted TLS protocol versions (KMIP forbids anything below TLS 1.2). |
| `cipher_list` / `cipher_suites` | OpenSSL defaults | OpenSSL cipher lists for TLS 1.2 (`cipher_list`) and TLS 1.3 (`cipher_suites`). |
| `groups` | OpenSSL defaults | Key exchange groups, e.g. `X25519MLKEM768` or `SecP384r1MLKEM1024` (OpenSSL 3.5+). |
| `signature_algorithms` | OpenSSL defaults | Allowed handshake signature algorithms. |
| `crl_file` / `crl_pem` | None | PEM Certificate Revocation Lists checked on every new connection. |
| `require_subject_alt_name` | `false` | Require the server hostname in the certificate's SAN (disallow legacy CN fallback). |
| `disable_tls_session_reuse` | `false` | Force a full TLS handshake on every connection instead of resuming TLS sessions. |

See [FIPS 140 & TLS Recipes](../security/fips-and-tls.md) for ready-to-use CNSA 2.0, ECCG ACM, BSI, and ANSSI TLS configurations.

## Native library environment variables (bindings)

For C, Python, Go, Java, C#, C++, and Node.js bindings:

- `KMIPKIT_LIBRARY` / `KMIPKIT_AGILITY_LIBRARY`: Explicit path to a custom `libkmipkit_c` / `libkmipkit_agility_c`.
- `KMIPKIT_OPENSSL=system|bundled`: On Linux (Java, C#, Node.js), force linking the system OpenSSL 3 or the bundled copy.
- `KMIPKIT_LOG=debug|info|warn|error`: Enable library diagnostic logs (off by default).
