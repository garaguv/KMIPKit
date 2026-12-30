# Examples in C++

Complete programs in C++20, one per task, that run against any KMIP server.
They are the examples of the other languages, step by step, and print the
same. The full guide is [`docs/cpp.md`](../../../docs/cpp.md).

| Example | What it shows |
|---|---|
| `quickstart.cpp` | The first request: connect, create a key, read it back, destroy it. One file that uses nothing of the others, to copy as the start of a project |
| `connect.cpp` | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first against a new server** |
| `key_lifecycle.cpp` | Create a key, find it by name, activate it, rotate it, and retire it with `client.retire` (revoked only if Active, then destroyed) |
| `encrypt.cpp` | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server |
| `sign.cpp` | Create a key pair; sign (RSASSA-PSS) on the server and verify |
| `wrap_export.cpp` | Take a key out of the server wrapped with another key (AES Key Wrap) |
| `certificate.cpp` | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used |
| `pool.cpp` | Share a pool of connections between threads; retries |
| `async_pool.cpp` | The asynchronous pool, with `std::future`: requests in flight without a thread for each |
| `batch.cpp` | Several requests in one message: create a key and get it through a placeholder; what a failed request does to the others |
| `envelope.cpp` | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/cpp/envelope.md)) |
| `reencrypt.cpp` | Change the key under encrypted data without the plaintext reaching the program (`Batch::ephemeral`) |
| `request_hook.cpp` | A rule every request passes before it leaves: refuse it, or add fields to it |
| `telemetry.cpp` | Metrics of every call from the events of the trace, and the connections a pool has lent ([the guide](../../../docs/cpp/telemetry.md)); from 1.2.0 on |
| `otel.cpp` | Metrics and spans of every call through OpenTelemetry (`kmipkit::Telemetry`), with the span of each call under that of the program ([the guide](../../../docs/cpp/telemetry.md#opentelemetry)); from 1.4.0 on. Built with `-DKMIPKIT_CPP_OPENTELEMETRY=ON`: it needs opentelemetry-cpp |
| `post_quantum.cpp` | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/cpp/post-quantum.md)). It needs a KMIP 3.0 server; from 1.2.0 on |
| `jwt.cpp` | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: tokens of its own; any JOSE library verifies them ([the guide](../../../docs/cpp/jwt.md)). From 1.3.0 on |
| `signing_key.cpp` | The callback that a TLS library calls to sign, with a private key that never leaves the KMS and a pool ([the guide](../../../docs/cpp/platform-keys.md)). From 1.3.0 on |
| `tls_key.cpp` | A TLS server whose private key never leaves the KMS, on Windows, macOS and Linux, with BoringSSL or AWS-LC ([the guide](../../../docs/cpp/platform-keys.md)). From 1.4.0 on. Built only with `KMIPKIT_CPP_BORINGSSL`, as below |
| `byok.cpp` | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/cpp/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on |
| `tape.cpp` | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/cpp/tape.md)). From 1.6.0 on |
| `config_secret.cpp` | A setting of a program that comes from the KMS, read once when it starts: [`config_secret.hpp`](config_secret.hpp) has the function to copy ([the guide](../../../docs/cpp/keys.md#a-secret-for-the-programs-settings)). From 1.5.0 on |
| `transfer.cpp` | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/cpp/transfer.md)). It needs a second server, `KMIP_TARGET_HOST`, and the wrapping key of both. From 1.3.0 on |
| `profiles.cpp` | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. Each server is asked which product it is and which profile there is for it, which the program only prints |
| `diagnostics.cpp` | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, take the library's logs (`ScopedLogger`) |
| `probe.cpp` | Measure what a server needs beyond the standard from the program's own code ([the guide](../../../docs/cpp/probe.md)); Ctrl-C stops it and nothing is left on the server |
| `listener.cpp` | Accept the connections a server opens and answer its *Put* and *Notify*. Runs until stopped (Ctrl-C) |

`common.hpp` has what they share (the options read from the environment, how a
failure is reported, the removal of what an example made) and is not an
example.

## Running them

From the root of the repository:

```sh
cargo build -p kmipkit-ffi --locked
cmake -S bindings/cpp -B bindings/cpp/build
cmake --build bindings/cpp/build
export KMIP_HOST=localhost KMIP_PORT=5696 KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
bindings/cpp/build/examples/example_connect
```

`tls_key.cpp` needs BoringSSL, whose CMake package is called `OpenSSL`: add
`-DKMIPKIT_CPP_BORINGSSL=ON -DCMAKE_PREFIX_PATH=<where BoringSSL is installed>`, and the
build has it and a test that runs it. On Linux, if `libkmipkit_c.so` uses the OpenSSL of the
system (as one built here does, and those of the releases for Linux too), add also
`-DCMAKE_EXE_LINKER_FLAGS=-Wl,--exclude-libs,ALL`: without it the BoringSSL in the program
answers the calls that the library makes to OpenSSL.

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server | `localhost` |
| `KMIP_PORT` | Port | `5696` |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets | off |
| `KMIP_CONNECTION` | `per-request`: a connection for each request, for a server that closes it after each answer | one that stays open |
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server: every example connects with it. For `profiles.cpp`, the profile of the second server | none (`profiles.cpp`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `profiles.cpp`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON) | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `profiles.cpp`: a profile to load first, from its file | none |
| `KMIP_HTTPS_PORT` | For `probe.cpp`: the HTTPS port of the server | `5696` (Eviden KMS: `9998`) |
| `KMIP_PROBE_VENDOR` | For `probe.cpp`: the table of vendor extensions to try (`cosmian`) | none |
| `KMIP_PROBE_PRODUCT`, `KMIP_PROBE_PRODUCT_VERSION`, `KMIP_PROBE_PRODUCT_VENDOR` | For `probe.cpp`: what the server is, for the profile it writes | what the server says |
| `KMIP_PROBE_READ_ONLY` | For `probe.cpp`: set to anything to send only requests that change nothing | off |
| `KMIP_LOG_TO_PROGRAM` | For `diagnostics.cpp`: set to anything to receive the library's logs in the program | off |
| `KMIP_LISTEN` | For `listener.cpp`: the address to listen at. `KMIP_CERT` and `KMIP_KEY` are then the listener's, and `KMIP_CA` the authority of the servers it accepts | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | For `listener.cpp`: the name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |
| `KMIP_SERVER_NAME`, `KMIP_HTTPS`, `KMIP_ENCODING` | The name in the server's certificate; `1` for KMIP over HTTPS; `json` or `xml` | `KMIP_HOST`; TLS; TTLV |
| `KMIP_INSECURE` | `1` does not check the server's certificate: for a test only | checked |

Every example removes what it creates. When one fails it prints what happened
and, when the library can tell, a hint of what to check.
