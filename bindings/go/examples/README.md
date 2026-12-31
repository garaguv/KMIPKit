# Examples in Go

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the Rust library
([`crates/kmipkit/examples`](../../../crates/kmipkit/examples)) written with
the Go package: the same steps, the same output. They write their requests
with the [shortcuts](../../../docs/go/shortcuts.md), the Rust client's calls
in Go (`client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName(...))`,
`kmipkit.NewEncryptRequest(key, data, ...)`); `diagnostics` writes one
request whole, the request form, which reaches every field. The guide of
the package is [`docs/go.md`](../../../docs/go.md).

| Example | What it shows |
|---|---|
| [`quickstart`](quickstart/main.go) | The first request: connect, create a key, read it back, destroy it. A whole program that uses nothing of the others, to copy as the `main.go` of a new module. |
| [`connect`](connect/main.go) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first** against a new server. |
| [`key_lifecycle`](key_lifecycle/main.go) | Create a key, find it by name, activate it, rotate it, and retire it with `client.Retire` (revoked only if Active, then destroyed). |
| [`encrypt`](encrypt/main.go) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign`](sign/main.go) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap_export`](wrap_export/main.go) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate`](certificate/main.go) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`batch`](batch/main.go) | Several requests in one message: create a key and read it back in one round trip (the ID Placeholder); each request's own outcome. |
| [`envelope`](envelope/main.go) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/go/envelope.md)). It needs a server that authenticates *Encrypt* with AES-GCM: the test server's `--identity` ports do. |
| [`field_encryption`](field_encryption/main.go) | A column of a database sealed on write and opened on read, through `database/sql` and the package `sqlfield` ([the guide](../../../docs/go/field-encryption.md)). It needs a server as `envelope` does. From 1.2.0 on. |
| [`config_secret`](config_secret/main.go) | A setting of the program that comes from the KMS: a password read by its name when the program starts, and no start without it ([the guide](../../../docs/go/keys.md#a-secret-for-the-programs-settings)). From 1.3.0 on. |
| [`reencrypt`](reencrypt/main.go) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one (`batch.Ephemeral`). |
| [`pool`](pool/main.go) | Share a pool of connections between goroutines; retries. |
| [`async_pool`](async_pool/main.go) | The asynchronous pool: many requests in flight, collected from a channel. |
| [`profiles`](profiles/main.go) | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. Each server is asked which product it is and which profile there is for it (`client.DetectProfile()`), which it prints. |
| [`diagnostics`](diagnostics/main.go) | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, turn the library's logs on (`KMIPKIT_LOG=debug`, or `KMIP_LOG_TO_SLOG` set for `kmipkit.EnableLogging`). The request is written in the request form, every field by hand, beside the shortcut that builds it. |
| [`probe`](probe/main.go) | Measure what a server needs beyond the standard from the program's own code ([the probe](../../../docs/go/probe.md)); Ctrl-C stops it and nothing is left on the server. Its own variables are `KMIP_HTTPS_PORT`, `KMIP_PROBE_READ_ONLY`, and what the server is, if it does not say it: `KMIP_PROBE_PRODUCT`, `KMIP_PROBE_PRODUCT_VERSION`, `KMIP_PROBE_PRODUCT_VENDOR` and `KMIP_PROBE_VENDOR` (whose extensions to try). The command [`cmd/kmipkit-probe`](../cmd/kmipkit-probe/main.go) is the same as a program. |
| [`request_hook`](request_hook/main.go) | A rule for the keys the program asks the server to create, in one place: a function that sees each request before it leaves refuses a *Create* that is not of AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass (`Options.RequestHook`, [the guide](../../../docs/go/request-hook.md)). |
| [`telemetry`](telemetry/main.go) | Metrics of every call from the events of the trace, and the connections a pool has lent; the module `bindings/go/otel` makes OpenTelemetry metrics and spans of them ([the guide](../../../docs/go/telemetry.md)). From 1.2.0 on. |
| [`post_quantum`](post_quantum/main.go) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/go/post-quantum.md)). It needs a KMIP 3.0 server; from 1.2.0 on |
| [`jwt`](jwt/main.go) | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: with go-jose, so it is a module of its own (`cd examples/jwt && go run .`) ([the guide](../../../docs/go/jwt.md)). From 1.3.0 on |
| [`tls_key`](tls_key/main.go) | A TLS server whose private key never leaves the KMS, with `crypto/tls`, and its certificate, with `crypto/x509` ([the guide](../../../docs/go/platform-keys.md)). From 1.3.0 on |
| [`byok`](byok/main.go) | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/go/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on |
| [`tape`](tape/main.go) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/go/tape.md)). From 1.6.0 on |
| [`transfer`](transfer/main.go) | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/go/transfer.md)). It needs a second server, `KMIP_TARGET_HOST` (and `KMIP_TARGET_PORT`, `KMIP_TARGET_CA`, `KMIP_TARGET_CERT` and `KMIP_TARGET_KEY`, if they are not those of the first), and the identifier of the wrapping key in each: `KMIP_WRAPPING_KEY` and `KMIP_TARGET_WRAPPING_KEY`. From 1.3.0 on |
| [`listener`](listener/main.go) | Be the end a server connects to: accept its connections and answer its *Put* and *Notify*. Runs until stopped (five minutes with no server is `StatusTimeout`, and it accepts again; `StatusListenerClosed` ends it); uses nothing of the others. |

## Building them

The library first, then the examples, from `bindings/go`
([installing and building](../../../docs/go/install.md#how-the-native-library-is-found)):

```bash
cd bindings/go
make examples                     # the library (cargo), the .pc, and ./bin/<example>
```

or one at a time, once `PKG_CONFIG_PATH` names the `.pc`:

```bash
export PKG_CONFIG_PATH=$PWD/.pkgconfig
go run ./examples/connect
```

`async_pool` needs a library built with the asynchronous pool (the
default), and `probe` one built with the probe (also the default); with the
tags `kmipkit_no_async` and `kmipkit_no_probe` they are left out.

## Running them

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
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server ([profiles](../../../docs/go/connecting.md#a-servers-profile)): every example connects with it, and `certificate` then sends the subject in Eviden KMS's own structure. For `profiles`: the profile of the second server; the first has none. | none, standard KMIP (`profiles`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `profiles`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON). | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `profiles`: a profile to load first, from a file in [the format of a profile](../../../docs/profiles/format.md) (`kmipkit.LoadProfileFile`), which `KMIP_PROFILE` can then name. | none |

`quickstart` and `listener` read only the variables they need; the second
reads its own:

| Variable (`listener`) | Meaning | Default |
|---|---|---|
| `KMIP_LISTEN` | Address and port to listen on. | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | The name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the certificate this end presents and its key. | required |
| `KMIP_CA` | PEM file with the authority that signed the certificates of the servers to accept. | required |

Without a server of your own, the test server of the repository answers
`quickstart`, `batch`, `reencrypt`, `tape`, `pool`, `async_pool`, `diagnostics`,
`request_hook`, `telemetry`, `config_secret` (with
`KMIP_PROFILE="Cosmian KMS 5.30.0"`) and `profiles` (its HTTPS port as the second server of `profiles`),
and its `--identity` ports `envelope` and `field_encryption`. The first server carries out
*Create*, *Register*, *Get*, *Get Attributes*, *Locate*, *Activate*,
*Revoke*, *Deactivate*, *Destroy*, *Add*, *Set*, *Modify* and *Delete
Attribute*, *Re-key*, *Re-key Key Pair*, *Encrypt* and *Decrypt* (a XOR
with the key, not a cipher), *Discover Versions* and *Query* (without
saying which product it is)
([how](../../../docs/testing.md#the-fake-server)). `sign`, `certificate`,
`encrypt` and `wrap_export` need what it does not have (key pairs, *Sign*,
AES-GCM, key wrapping, certificates); for `post_quantum`, `jwt`, `tls_key`, `byok`
and `transfer`, the tests of the binding start others of its servers; `connect` and
`key_lifecycle` have
not been run against it.
[The first request](../../../docs/go.md#the-first-request) says how to
start it, and shows what the quickstart prints.

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
./bin/connect
./bin/key_lifecycle
```

Every example removes what it creates (`listener` creates nothing). When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`internal/common`](internal/common/common.go) holds what they share
(reading those variables, reporting an error, creating a key, removing an
object); it is not an example.

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Eviden KMS 5.30.0, TTLV over TLS, KMIP 2.1 | All pass; `certificate` needs `KMIP_VENDOR=cosmian`, which `KMIP_PROFILE="Cosmian KMS 5.30.0"` replaced on 2026-12-10 (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). `quickstart`, `batch` and `listener` did not exist yet. |
| every change | The test server of the repository, in the tests of the binding | `quickstart`, `batch`, `reencrypt`, `request_hook` and `profiles` run and print what [the guide](../../../docs/go.md#the-first-request) shows; `config_secret`, `envelope`, `field_encryption`, `post_quantum`, `jwt`, `tls_key`, `byok`, `tape`, `transfer` and `probe` run too; a test plays a server against `listener`. |
