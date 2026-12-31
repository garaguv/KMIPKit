# Examples in Python

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the C library
([`crates/kmipkit-ffi/examples`](../../../crates/kmipkit-ffi/examples)) and of
the Rust library ([`crates/kmipkit/examples`](../../../crates/kmipkit/examples))
written in Python: the same steps, the same output. The guide of the Python
package ([`docs/python.md`](../../../docs/python.md)) shows seven of them
whole. Of four it also shows what they print, and its tests run them and compare:
`quickstart.py` in [`docs/python.md`](../../../docs/python.md),
`batch.py` in [batches](../../../docs/python/batches.md), `listener.py` in
[answering the server](../../../docs/python/server-requests.md) and
`profiles.py` in [connecting](../../../docs/python/connecting.md). The others are
`request_hook.py` in [the request hook](../../../docs/python/request-hook.md),
`telemetry.py` in [metrics and traces](../../../docs/python/telemetry.md) and
`field_encryption.py` in [encrypted columns](../../../docs/python/field-encryption.md).
`profiles.py` is
`profiles.rs`, `profiles.c`, `Profiles.java`, `Profiles.cs`, `profiles.cpp`, `profiles.ts` and
`examples/profiles` in the other languages ([profiles.md](../../../docs/profiles.md#in-each-language)).

| Example | What it shows |
|---|---|
| [`quickstart.py`](quickstart.py) | The first request: connect, create a key, read it back, destroy it. One file that uses nothing of the others, to copy as the start of a project. |
| [`connect.py`](connect.py) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first against a new server.** |
| [`key_lifecycle.py`](key_lifecycle.py) | Create a key, find it by name, activate it, rotate it, and retire it with `client.retire` (revoked only if Active, then destroyed). |
| [`encrypt.py`](encrypt.py) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign.py`](sign.py) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap_export.py`](wrap_export.py) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate.py`](certificate.py) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool.py`](pool.py) | Share a pool of connections between threads; retries. |
| [`async_pool.py`](async_pool.py) | The asynchronous pool from `asyncio`: requests in flight without blocking the event loop. |
| [`batch.py`](batch.py) | Several requests in one message: create a key and get it through a placeholder; what a failed request does to the others. |
| [`envelope.py`](envelope.py) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/python/envelope.md)). It needs a server that authenticates *Encrypt* with AES-GCM: the test server's `--identity` ports do. |
| [`config_secret.py`](config_secret.py) | A setting of the program that comes from the KMS: a password read by its name when the program starts, and no start without it ([the guide](../../../docs/python/keys.md#a-secret-for-the-programs-settings)). From 1.3.0 on. |
| [`reencrypt.py`](reencrypt.py) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one. |
| [`listener.py`](listener.py) | Accept the connections a server opens and answer its *Put* and *Notify* with a `Handler`. Runs until stopped (Ctrl+C): five minutes with no server is a `TimeoutFailure`, and it accepts again; in a program where another thread calls `listener.close()`, `ListenerClosed` ends the loop. |
| [`profiles.py`](profiles.py) | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. Each server is asked which product it is and which profile there is for it, which the program only prints. |
| [`probe.py`](probe.py) | Measure what a server needs beyond the standard from the program's own code ([the probe](../../../docs/python/probe.md)); Ctrl-C stops it and nothing is left on the server. `KMIP_HTTPS_PORT`, `KMIP_PROBE_VENDOR`, `KMIP_PROBE_PRODUCT`, `KMIP_PROBE_PRODUCT_VERSION`, `KMIP_PROBE_PRODUCT_VENDOR` and `KMIP_PROBE_READ_ONLY` are its own variables. |
| [`diagnostics.py`](diagnostics.py) | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, turn the library's logs on (`KMIPKIT_LOG=debug`, or `KMIP_LOG_TO_PYTHON` set for `kmipkit.enable_logging`). Written with the request form (`operations.CreateRequest`), the one example that is. |
| [`request_hook.py`](request_hook.py) | A rule for the keys the program asks the server to create, in one place: a function that sees each request before it leaves refuses a *Create* that is not of AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass (`Options.request_hook`, [the guide](../../../docs/python/request-hook.md)). |
| [`field_encryption.py`](field_encryption.py) | A column of a database sealed on write and opened on read, through SQLAlchemy (`kmipkit.sqlalchemy.EncryptedString`, [the guide](../../../docs/python/field-encryption.md)). It needs `kmipkit[sqlalchemy]`, and a server as `envelope.py` does. From 1.2.0 on. |
| [`telemetry.py`](telemetry.py) | Metrics and spans of every call through OpenTelemetry: calls per operation, duration, failures by kind and reason, the connections of a pool (`kmipkit.telemetry.Telemetry`, [the guide](../../../docs/python/telemetry.md)). It needs `kmipkit[otel]` and `opentelemetry-sdk`. From 1.2.0 on. |
| [`post_quantum.py`](post_quantum.py) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/python/post-quantum.md)). It needs a KMIP 3.0 server; from 1.2.0 on |
| [`jwt_tokens.py`](jwt_tokens.py) | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: with PyJWT, which it needs (`pip install 'pyjwt[crypto]'`) ([the guide](../../../docs/python/jwt.md)). From 1.3.0 on |
| [`signing_key.py`](signing_key.py) | A certificate request and a certificate, each signed with a key that never leaves the KMS, with the package `cryptography`, which it needs (`pip install 'kmipkit[cryptography]'`) ([the guide](../../../docs/python/platform-keys.md)). From 1.3.0 on |
| [`byok_wrap.py`](byok_wrap.py) | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/python/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on |
| [`tape_key.py`](tape_key.py) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/python/tape.md)). From 1.6.0 on |
| [`transfer_keys.py`](transfer_keys.py) | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/python/transfer.md)). It needs a second server, `KMIP_TARGET_HOST`, and the wrapping key of both. From 1.3.0 on |

## Running them

The package and the C library it calls, from the root of the repository:

```bash
cargo build -p kmipkit-ffi                      # leaves target/debug/libkmipkit_c.so
cd bindings/python
uv venv && uv pip install -e .                  # or: python -m venv .venv; .venv/bin/pip install -e .
export KMIPKIT_LIBRARY=$PWD/../../target/debug/libkmipkit_c.so
```

`KMIPKIT_LIBRARY` names the library file (`kmipkit_c.dll` on Windows,
`libkmipkit_c.dylib` on macOS); without it the package looks for a copy of
its own and then for one installed on the system
([how the library is found](../../../docs/python/install.md#how-the-library-is-found)).
With the package from PyPI instead (`pip install kmipkit`, a wheel with the
library inside), no cargo and no `KMIPKIT_LIBRARY` are needed, but take the
examples from the tag of that release (`python-v1.6.1`): those of this
directory on `main` may use what is not released yet.

The server is named with environment variables, the same ones as for the
Rust and C examples:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_CONNECTION` | `per-request`: a connection for each request, for a server that closes it after each answer; or `persistent`. | `persistent` |
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server ([profiles](../../../docs/python/connecting.md#a-server-that-is-not-strict-its-profile)): every example connects with it, and `certificate.py` then sends the subject in Eviden KMS's own structure. For `profiles.py`: the profile of the second server; the first has none. | none, standard KMIP (`profiles.py`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `profiles.py`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON). | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `profiles.py`: a profile to load first, from its file ([loading a profile](../../../docs/python/connecting.md#loading-a-profile-from-a-file)), which `KMIP_PROFILE` can then name. | none |
| `KMIP_LISTEN` | For `listener.py`: the address to listen at. `KMIP_CERT` and `KMIP_KEY` are then the listener's certificate and key, and `KMIP_CA` the authority of the servers it accepts (all three required). | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | For `listener.py`: the name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
export KMIP_PROFILE="Cosmian KMS 5.30.0"     # only if the server is Cosmian KMS 5.30.0
.venv/bin/python examples/connect.py
.venv/bin/python examples/key_lifecycle.py
```

No KMIP server at hand? The test server of the repository answers *Create*,
*Register*, *Get*, *Get Attributes*, *Locate*, *Activate*, *Revoke*,
*Deactivate*, *Destroy*, *Add*, *Set*, *Modify* and *Delete Attribute*,
*Re-key*, *Re-key Key Pair*, *Encrypt* and *Decrypt* (a XOR with the key,
not a cipher), *Discover Versions* and *Query* (without saying which
product it is) ([how](../../../docs/testing.md#the-fake-server)): enough for
`quickstart.py`, `batch.py`, `pool.py`, `async_pool.py`, `diagnostics.py`,
`request_hook.py`, `telemetry.py`, `reencrypt.py`, `tape_key.py`, `connect.py`,
`key_lifecycle.py` and `config_secret.py` (these last two with
`KMIP_PROFILE="Cosmian KMS 5.30.0"`) and `profiles.py` (its HTTPS port as the
second server). `encrypt.py`, `envelope.py` and `field_encryption.py` need AES-GCM,
which a port of its `--identity` does. `sign.py`, `certificate.py` and
`wrap_export.py` need what it does not have (key pairs, *Sign*, key
wrapping, certificates). `jwt_tokens.py`, `signing_key.py`, `byok_wrap.py`,
`transfer_keys.py` and `post_quantum.py` need the servers it starts for the tests,
which run them. It makes its own certificates in the
directory given, prints `ready <TLS port> <HTTPS port>`, and stops when its
standard input closes:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs     # leave it running; in another terminal:
KMIP_PORT=<TLS port> KMIP_CA=/tmp/kmipkit-certs/ca.pem \
    KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key \
    .venv/bin/python examples/quickstart.py
```

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`_common.py`](_common.py) holds what they share (reading those variables,
reporting an error, creating a key, removing an object); it is not an
example.

## How the examples are written

- A connection is a `Client`, used in a `with` block: it is closed when the
  block ends (and, failing that, when it is garbage collected).
- Every operation is a method with keyword arguments named as the fields of
  the specification; the calls of the Rust client are there with their
  names and their arguments in the same order (`client.create_aes_key(256, KeyPurpose.ENCRYPT,
  name=..., usage=...)`, `client.encrypt(key, data,
  cryptographic_parameters=...)`: [shortcuts](../../../docs/python/shortcuts.md)).
  Its answer is a frozen dataclass (`EncryptResponse`). The request classes
  (`operations.EncryptRequest`), the request form, are there to build a
  request first and send, preview or validate it later: `diagnostics.py`
  is written that way, and says when to.
- A failure raises a `KmipError`: a `KmipServerError` if the server
  refused, a `KmipLibraryError` if there was no answer to act on. Its
  subclass and `kind` say what kind, `result_reason` what the server said,
  `hint` what may fix it.
- The attributes of an object are an `Attributes` list. A structure of KMIP
  that is not a field of a request goes in as an `Item`: the ones built most
  from named fields (`CryptographicParameters`, `RevocationReason`, `Name`,
  the objects of *Register*: [structures](../../../docs/python/requests.md#structures-from-named-fields)),
  whose `to_item()` gives it, the others (a *Key Wrapping Specification*)
  built by tag. What a response holds as an item (a key, a certificate) is
  read with it.
- Tags, enumeration values and mask bits are always the enumerations of
  `kmipkit.constants`, and a vendor's of `kmipkit.vendors`.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Eviden KMS 5.30.0, TTLV over TLS, KMIP 2.1 | All the examples there were then pass (those from 1.1.0 on came later, and `post_quantum.py` needs KMIP 3.0, which this server does not speak); `certificate.py` needs `KMIP_VENDOR=cosmian`, which `KMIP_PROFILE="Cosmian KMS 5.30.0"` replaced on 2026-12-10 (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). |
