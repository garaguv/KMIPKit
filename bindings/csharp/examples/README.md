# Examples in C#

Complete, runnable examples, one per task, that run against any KMIP server.
They mirror the Rust, C, Java, C++, Python, Go and Node.js examples.
`Common.cs` has what they share (the options read from the environment, how a
failure is reported, the removal of what an example made) and is not an
example. The full guide is [`docs/csharp.md`](../../../docs/csharp.md).

| Example | What it shows |
|---|---|
| [`Quickstart.cs`](Quickstart.cs) | First request: connect, create a key, read it back, destroy it. |
| [`Connect.cs`](Connect.cs) | Mutual TLS connection; query supported KMIP versions, operations, and object types; print the TLS version, cipher suite and key exchange group agreed on. |
| [`KeyLifecycle.cs`](KeyLifecycle.cs) | Create, locate by name, activate, rotate (Re-key), and retire with `client.Retire`. |
| [`Encrypt.cs`](Encrypt.cs) | Server-side AES-GCM encryption and decryption with AAD. |
| [`Sign.cs`](Sign.cs) | Create an RSA key pair, sign with RSASSA-PSS on the server, and verify. |
| [`ConfigSecretExample.cs`](ConfigSecretExample.cs) | A password of the program's settings that lives in the KMS: a function to copy, that reads it when the program starts ([the guide](../../../docs/config-secrets.md)). |
| [`WrapExport.cs`](WrapExport.cs) | Wrap and export a key using AES Key Wrap. |
| [`Certificate.cs`](Certificate.cs) | Issue an X.509 certificate for a key pair, write PEM, and use a vendor extension. |
| [`PoolExample.cs`](PoolExample.cs) | Share a synchronous `Pool` across threads with retries. |
| [`AsyncPoolExample.cs`](AsyncPoolExample.cs) | Non-blocking `AsyncPool` with concurrent `Task<T>` requests. |
| [`BatchExample.cs`](BatchExample.cs) | Multiple operations in one message with `Id.Placeholder()` and error continuation. |
| [`EnvelopeExample.cs`](EnvelopeExample.cs) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/csharp/envelope.md)). |
| [`ReencryptExample.cs`](ReencryptExample.cs) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one. |
| [`Profiles.cs`](Profiles.cs) | Standard KMIP vs a server profile (`Cosmian KMS 5.30.0`), profile detection, and per-call overrides. |
| [`Diagnostics.cs`](Diagnostics.cs) | Tracing, `ValidateRequest`, `PreviewRequest`, server vs library exceptions, hints, details, and native logs. |
| [`ProbeExample.cs`](ProbeExample.cs) | Measure a server with `Probe.Run` and clean up automatically on cancellation or exit. |
| [`RequestHookExample.cs`](RequestHookExample.cs) | A rule for the keys the program asks the server to create: a function that sees each request before it leaves refuses a *Create* that is not of AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass (`ClientOptions.RequestHook`, [the guide](../../../docs/csharp/request-hook.md)). |
| [`TelemetryExample.cs`](TelemetryExample.cs) | Metrics of every call: calls per operation, duration, failures by kind and reason, the connections of a pool (`Telemetry.Record`, [the guide](../../../docs/csharp/telemetry.md)). From 1.2.0 on. |
| [`PostQuantumExample.cs`](PostQuantumExample.cs) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/csharp/post-quantum.md)). It needs a KMIP 3.0 server. From 1.2.0 on. |
| [`JwtExample.cs`](JwtExample.cs) | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: with Microsoft.IdentityModel.JsonWebTokens, which it needs ([the guide](../../../docs/csharp/jwt.md)). From 1.3.0 on. |
| [`SigningKeyExample.cs`](SigningKeyExample.cs) | A certificate request and a certificate, each signed with a key that never leaves the KMS, with `CertificateRequest` ([the guide](../../../docs/csharp/platform-keys.md)). From 1.3.0 on. |
| [`TlsKeyExample.cs`](TlsKeyExample.cs) | A TLS server whose private key never leaves the KMS, on Windows, macOS and Linux: with the TLS of Bouncy Castle, which it needs (`BouncyCastle.Cryptography`), since `SslStream` does not take such a key ([the guide](../../../docs/csharp/platform-keys.md#tls-with-bouncy-castle)). |
| [`ByokExample.cs`](ByokExample.cs) | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/csharp/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on. |
| [`TapeExample.cs`](TapeExample.cs) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/csharp/tape.md)). From 1.6.0 on. |
| [`TransferExample.cs`](TransferExample.cs) | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/csharp/transfer.md)). It needs a second server, `KMIP_TARGET_HOST`, and the wrapping key by its identifier in each, `KMIP_WRAPPING_KEY` and `KMIP_TARGET_WRAPPING_KEY`. From 1.3.0 on. |
| [`ListenerExample.cs`](ListenerExample.cs) | Listen for inbound server-to-client connections (*Put*, *Notify*, *Query*). |

## Running them

Build the native library and run any example by name:

```bash
cargo build -p kmipkit-ffi
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIP_HOST=localhost KMIP_PORT=5696 KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
dotnet run --project bindings/csharp/examples -- Quickstart
```

Run without arguments to list all available examples.

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Server host name | `localhost` |
| `KMIP_PORT` | Server port | `5696` |
| `KMIP_CA` | PEM file of trusted CA certificates | system store |
| `KMIP_CERT`, `KMIP_KEY` | Client certificate and private key PEM files | none |
| `KMIP_TRACE` | Set to any non-empty value to print trace events to stderr | off |
| `KMIP_CONNECTION` | `per-request`: a connection for each request, for a server that closes it after each answer; or `persistent`. | `persistent` |
| `KMIP_PROFILE` | Server profile (`"Cosmian KMS 5.30.0"`) | none |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | Second server port and HTTPS toggle for `Profiles` | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | External profile YAML file to load for `Profiles` | none |
| `KMIP_LISTEN` | Bind address for `ListenerExample` | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | For `ListenerExample`: the name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |
| `KMIP_HTTPS_PORT` | HTTPS port of the server, for `ProbeExample` | `5696` (Eviden KMS, formerly Cosmian KMS: `9998`) |
| `KMIP_PROBE_READ_ONLY` | Set to any non-empty value for `ProbeExample` to send only requests that change nothing | off |
| `KMIP_PROBE_VENDOR` | Vendor table for `ProbeExample` to try (`cosmian`) | none |
| `KMIP_PROBE_PRODUCT`, `KMIP_PROBE_PRODUCT_VERSION`, `KMIP_PROBE_PRODUCT_VENDOR` | What the server is, for the profile `ProbeExample` writes | what the server says |
| `KMIP_LOG_TO_CSHARP` | Set to any non-empty value for `Diagnostics` to receive the library's logs in a `LogSink` | off |
| `WRAPPING_KEY` | File with the public key the cloud gave, for `ByokExample` | none: required |
| `KMIP_WRAPPING_KEY`, `KMIP_TARGET_WRAPPING_KEY` | The AES key both servers have, by its identifier in the source and in the target, for `TransferExample` | none: required |
| `KMIP_TARGET_HOST`, `KMIP_TARGET_PORT`, `KMIP_TARGET_CA` | The server `TransferExample` moves the key to | as the source |
| `KMIP_TARGET_CERT`, `KMIP_TARGET_KEY` | Client certificate and private key for that server, together | as the source |
