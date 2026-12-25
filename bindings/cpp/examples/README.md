# KMIPKit C++ examples

Runnable C++20 programs demonstrating every major capability of the C++ binding.

## Building

From the repository root:

```sh
cargo build -p kmipkit-ffi --locked
cmake -S bindings/cpp -B bindings/cpp/build
cmake --build bindings/cpp/build
```

`tls_key.cpp` needs BoringSSL, whose CMake package is called `OpenSSL`: add
`-DKMIPKIT_CPP_BORINGSSL=ON -DCMAKE_PREFIX_PATH=<where BoringSSL is installed>`, and the
build has it and a test that runs it. On Linux, if `libkmipkit_c.so` uses the OpenSSL of the
system (as one built here does, and those of the releases do not), add also
`-DCMAKE_EXE_LINKER_FLAGS=-Wl,--exclude-libs,ALL`: without it the BoringSSL in the program
answers the calls that the library makes to OpenSSL.

## Configuration

Every example reads connection settings from environment variables (`KMIP_HOST`, `KMIP_PORT`,
`KMIP_CA`, `KMIP_CERT`, `KMIP_KEY`, `KMIP_SERVER_NAME`, `KMIP_HTTPS`, `KMIP_ENCODING`,
`KMIP_INSECURE`, `KMIP_CONNECTION`: `per-request` for a server that closes the connection after
each answer). `listener.cpp` reads only `KMIP_CA`, `KMIP_CERT`, `KMIP_KEY` and
`KMIP_LISTEN`, the address it listens on (`127.0.0.1:5697` if not set).

## Programs

| Example | What it shows |
|---|---|
| `quickstart.cpp` | Connect, create an AES-256 key, activate, encrypt, decrypt, retire |
| `connect.cpp` | TLS, mTLS, HTTPS, encodings (TTLV/JSON/XML), version negotiation, what TLS agreed on |
| `key_lifecycle.cpp` | Create, inspect attributes, activate, re-key, retire |
| `encrypt.cpp` | AES-GCM encryption and decryption, with additional data |
| `sign.cpp` | Create an EC key pair, sign bytes, verify the signature |
| `wrap_export.cpp` | Get a symmetric key wrapped with another one |
| `certificate.cpp` | Register and retrieve X.509 certificates |
| `pool.cpp` | Synchronous connection pool across worker threads |
| `async_pool.cpp` | Asynchronous pool with `std::future` and concurrent operations |
| `batch.cpp` | Multi-operation batch using `Batch::id_placeholder()` |
| `envelope.cpp` | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/cpp/envelope.md)) |
| `reencrypt.cpp` | Change the key under encrypted data without the plaintext reaching the program (`Batch::ephemeral`) |
| `request_hook.cpp` | A rule every request passes before it leaves: refuse it, or add fields to it |
| `telemetry.cpp` | Metrics of every call from the events of the trace, and the connections a pool has lent ([the guide](../../../docs/cpp/telemetry.md)); from 1.2.0 on |
| `post_quantum.cpp` | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/cpp/post-quantum.md)). It needs a KMIP 3.0 server; from 1.2.0 on |
| `jwt.cpp` | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: tokens of its own; any JOSE library verifies them ([the guide](../../../docs/cpp/jwt.md)). From 1.3.0 on |
| `signing_key.cpp` | The callback that a TLS library calls to sign, with a private key that never leaves the KMS and a pool ([the guide](../../../docs/cpp/platform-keys.md)). From 1.3.0 on |
| `tls_key.cpp` | A TLS server whose private key never leaves the KMS, on Windows, macOS and Linux, with BoringSSL or AWS-LC ([the guide](../../../docs/cpp/platform-keys.md)). From 1.4.0 on. Built only with `KMIPKIT_CPP_BORINGSSL`, as above |
| `byok.cpp` | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/cpp/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on |
| `transfer.cpp` | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/cpp/transfer.md)). It needs a second server, `KMIP_TARGET_HOST`, and the wrapping key of both. From 1.3.0 on |
| `profiles.cpp` | Built-in server compatibility profiles, detection, and per-call overrides |
| `diagnostics.cpp` | Native logging (`ScopedLogger`), trace callbacks, previews, `UnreadAnswer` |
| `probe.cpp` | Running `Probe::run` against a server |
| `listener.cpp` | Binding a `Listener` and serving server-to-client `Put`/`Notify`/`Query` |
