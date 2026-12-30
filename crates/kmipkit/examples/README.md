# Examples

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. The guide that explains them is
[docs/rust.md](../../../docs/rust.md).

| Example | What it shows |
|---|---|
| [`quickstart.rs`](quickstart.rs) | The first request: connect, have the server make a key, read it back, destroy it. It uses nothing of the other examples, so it can be copied as the `src/main.rs` of a new project. |
| [`connect.rs`](connect.rs) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first against a real server.** |
| [`key_lifecycle.rs`](key_lifecycle.rs) | Create a key, find it by name, activate it, rotate it, and retire it with `client.retire` (revoked only if Active, then destroyed). |
| [`encrypt.rs`](encrypt.rs) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign.rs`](sign.rs) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`config_secret.rs`](config_secret.rs) | A password of the program's settings that lives in the KMS: a function to copy, that reads it when the program starts ([the guide](../../../docs/config-secrets.md)). |
| [`wrap_export.rs`](wrap_export.rs) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate.rs`](certificate.rs) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool.rs`](pool.rs) | Share a pool of connections between threads; retries. |
| [`async_pool.rs`](async_pool.rs) | The asynchronous client (tokio): tasks that share a pool of connections. Run it with `cargo run -p kmipkit --features tokio --example async_pool`. |
| [`batch.rs`](batch.rs) | Several requests in one message: a request that uses the object of the one before it, and a batch that goes on after a failure. |
| [`envelope.rs`](envelope.rs) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/rust/envelope.md)). |
| [`reencrypt.rs`](reencrypt.rs) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one. |
| [`profiles.rs`](profiles.rs) | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. |
| [`diagnostics.rs`](diagnostics.rs) | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, turn the library's logs on (`KMIPKIT_LOG=debug`). |
| [`request_hook.rs`](request_hook.rs) | A rule for the keys the program asks the server to create, in one place: a function that sees each request before it leaves refuses a *Create* that is not of AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass ([the guide](../../../docs/rust/request-hook.md)). |
| [`telemetry.rs`](telemetry.rs) | Metrics and spans of every call through OpenTelemetry: calls per operation, duration, failures by kind and reason, the connections of a pool ([the guide](../../../docs/rust/telemetry.md)). Run it with `--features opentelemetry`. From 1.2.0 on. |
| [`post_quantum.rs`](post_quantum.rs) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/rust/post-quantum.md)). It needs a KMIP 3.0 server; from 1.2.0 on |
| [`jwt.rs`](jwt.rs) | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: tokens of its own, verified by josekit ([the guide](../../../docs/rust/jwt.md)). From 1.3.0 on |
| [`tls_key.rs`](tls_key.rs) | A TLS server whose private key never leaves the KMS: the two traits of rustls over a `SigningKey`, to copy, and a client with OpenSSL that connects ([the guide](../../../docs/rust/platform-keys.md)). From 1.3.0 on |
| [`byok.rs`](byok.rs) | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/rust/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on |
| [`transfer.rs`](transfer.rs) | A key moved to another KMIP server without being in clear: the same wrapping key put in both, a rehearsal, the transfer, its report and its table ([the guide](../../../docs/rust/transfer.md)). It needs a second server, `KMIP_TARGET_HOST`. From 1.3.0 on |
| [`tape.rs`](tape.rs) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/rust/tape.md)). From 1.6.0 on |
| [`probe.rs`](../../kmipkit-probe/examples/probe.rs), of the crate `kmipkit-probe` | Measure what a server needs beyond the standard from the program's own code ([the guide](../../../docs/rust/probe.md)); stop it with Ctrl-C and leave nothing on the server. Run it with `cargo run -p kmipkit-probe --example probe`; its own variables are at its beginning. |
| [`listener.rs`](listener.rs) | The other direction: listen for a server that connects to push objects (*Put*) and notices (*Notify*). It has its own variables, [below](#the-listener). |

## Running them

The server is named with environment variables. `connect.rs` and `quickstart.rs`
make their own client: they do not read `KMIP_TRACE` nor `KMIP_CONNECTION`, and
`connect.rs` does not read `KMIP_PROFILE` either.

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_CONNECTION` | `per-request`: a connection for each request, for a server that closes it after each answer; or `persistent`. | `persistent` |
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server ([profiles](../../../docs/rust/connecting.md)): every example connects with it, and `certificate.rs` then sends the subject in Eviden KMS's own structure. For `profiles.rs`: the profile of the second server; the first has none. | none, standard KMIP (`profiles.rs`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `profiles.rs`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON). | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `profiles.rs`, built with the feature `profile-files`: a profile to load first, from a file in [the format of a profile](../../../docs/profiles/format.md), which `KMIP_PROFILE` can then name. | none |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
cargo run --example connect
```

```bash
cargo run --example key_lifecycle
```

Every example that runs to its end removes what it created; one that stops
on an error may leave an object on the server. When one fails it prints
the error and, when the library can tell, a hint of what to check.

[`common/mod.rs`](common/mod.rs) holds what they share (reading those
variables, reporting an error, removing an object); it is not an example.
`quickstart.rs` and `listener.rs` do not use it.

### Without a KMIP server

The server the tests of this repository use answers *Create*, *Register*,
*Get*, *Get Attributes*, *Locate*, *Activate*, *Revoke*, *Deactivate*,
*Destroy*, the four attribute operations, *Re-key*, *Re-key Key Pair*,
*Encrypt* and *Decrypt* (a XOR with the key),
*Discover Versions* and *Query* (without saying which product it is)
([how](../../../docs/testing.md#the-fake-server)). That is enough for
`quickstart`, `connect`, `batch`, `profiles`, `pool`, `async_pool`,
`diagnostics`, `request_hook`, `reencrypt` and `telemetry`. The others stop
against this one: `sign` and `certificate` at
*Create Key Pair*, `key_lifecycle` at the *Short Unique Identifier* it
sends as a Text String on purpose, `encrypt` and `envelope` because it
returns no IV nor tag, `wrap_export` because it does not wrap the key.

The same program has other servers for most of those. It prints the port of
each on a line that starts with its name:

| Examples | The server |
|---|---|
| `encrypt`, `envelope`, `sign` | `identity`, started with the argument `--identity 'acme\|Acme KMS\|1.0.0'` |
| `jwt`, `tls_key` | `signing`, started by the line `signing` on its standard input |
| `post_quantum` | `post-quantum`, by the line `post-quantum`; it needs the program `openssl` 3.5 or later |
| `byok` | `wraps`, by the line `wraps well`, which also writes `wrapping-key.pem`, the file for `WRAPPING_KEY`, beside the certificates |
| `transfer` | `transfer`, by the line `transfer import`: two ports, for `KMIP_PORT` and `KMIP_TARGET_PORT` |

`key_lifecycle`, `certificate` and `wrap_export` need a real server.

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

It writes `ca.pem`, `client.pem` and `client.key` into that directory,
prints `ready` and two ports (KMIP over TLS, then HTTPS), and runs until
its standard input is closed. In another terminal, with the first port:

```bash
export KMIP_PORT=38797
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
cargo run -p kmipkit --example quickstart
```

`profiles` takes its second port, HTTPS, as the second server:

```bash
KMIP_PROFILE_PORT=<HTTPS port> KMIP_PROFILE_HTTPS=1 cargo run -p kmipkit --example profiles
```

### The listener

`listener.rs` is a server for the five operations a KMIP server may send to
a client, so its variables are other:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_LISTEN` | The address and port to listen on. | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | The name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the certificate this program presents and its private key. | required |
| `KMIP_CA` | PEM file with the authority that signed the certificates of the servers allowed to connect. | required |

```bash
KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=listener.pem KMIP_KEY=listener.key KMIP_CA=ca.pem \
    cargo run --example listener
```

It runs until it is stopped (Ctrl+C): five minutes with no server is an
accept timeout, after which it accepts again. Nothing in it closes the
listener; a program that does (`listener.close()` from another thread) ends
the loop on `transport::Error::ListenerClosed`, as
[Stopping](../../../docs/rust/server-requests.md#stopping) shows.
[Answering the server](../../../docs/rust/server-requests.md)
explains it.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Eviden KMS 5.30.0, TTLV over TLS, KMIP 2.1 | `connect`, `key_lifecycle`, `encrypt`, `sign`, `wrap_export`, `certificate`, `pool`, `async_pool` and `diagnostics` pass; `certificate` needs `KMIP_VENDOR=cosmian`, which `KMIP_PROFILE="Cosmian KMS 5.30.0"` replaced on 2026-12-10 (the server reads the subject only from a structure of its own: discrepancy D13 of [`docs/interop/`](../../../docs/interop/README.md)). |
| 2026-12-09 | The test server of this repository (`kmipkit-test-server`), TTLV over TLS, KMIP 2.1 | `quickstart` and `batch` pass. They were written after the run above and have not been run against a real server. |
| 2026-12-10 | The test server of this repository, TTLV over TLS, KMIP 2.1 | `quickstart`, `batch`, `pool`, `async_pool` and `diagnostics` pass. |
| 2026-12-09 | The test server of this repository, its TLS port and its HTTPS port (JSON) as the second server | `profiles` passes. Written after the run against Eviden KMS: not run against a real server yet. |
| 2026-12-09 | The library's own client, sending *Put* and *Notify* | `listener` receives and answers both. No real server that pushes to clients has been tried. |
| 2026-12-24 | The servers of `kmipkit-test-server`, TTLV over TLS, KMIP 2.1 and 3.0 | The ten examples and the eight of the table of [Without a KMIP server](#without-a-kmip-server) pass. |

`certificate` and `connect` changed on 2026-12-09, and `encrypt` on 2026-12-24
(it now asks the server for the IV with *Random IV*): no run of them against a
real server since then is written here. What the library was tested against,
with the dates, is in
[the servers tested](../../../docs/interop.md#servers-tested).
