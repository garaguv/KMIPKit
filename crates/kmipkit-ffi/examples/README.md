# Examples in C

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the Rust library
([`crates/kmipkit/examples`](../../kmipkit/examples)) written against the C
header, [`kmipkit.h`](../include/kmipkit.h): the same names, the same steps, the
same output. Three are C's own: `signing_key.c` and the two of the probe. The guide of the C API is [`docs/c-abi.md`](../../../docs/c-abi.md),
which shows `quickstart.c`, `batch.c`, `listener.c` and `profiles.c` with what
they print.

| Example | What it shows |
|---|---|
| [`quickstart.c`](quickstart.c) | The first request: connect, create a key (with `kmip_create_request_set_aes_key`, Rust's `create_aes_key`: [shortcuts](../../../docs/c/shortcuts.md)), read it back, destroy it. A whole program that uses nothing of the others: copy it to start a project. |
| [`connect.c`](connect.c) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first** against a server you do not know. |
| [`key_lifecycle.c`](key_lifecycle.c) | Create a key, find it by name, activate it, rotate it, and retire it with `kmip_retire` (revoked only if Active, then destroyed). |
| [`encrypt.c`](encrypt.c) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign.c`](sign.c) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap_export.c`](wrap_export.c) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate.c`](certificate.c) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool.c`](pool.c) | Share a pool of connections between threads; retries. |
| [`async_pool.c`](async_pool.c) | The asynchronous pool: requests that do not block, answered through a function. |
| [`batch.c`](batch.c) | Several requests in one message: create a key and read it back in one round trip; each request has its own outcome. |
| [`envelope.c`](envelope.c) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/c/envelope.md)). |
| [`reencrypt.c`](reencrypt.c) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one (`kmip_batch_set_ephemeral`, [the guide](../../../docs/c/batches.md#keeping-an-output-on-the-server-ephemeral)). |
| [`profiles.c`](profiles.c) | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. |
| [`diagnostics.c`](diagnostics.c) | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, turn the library's logs on (`KMIPKIT_LOG=debug`, or `kmip_log_set` with `KMIP_LOG_TO_FUNCTION` set). |
| [`request_hook.c`](request_hook.c) | A rule for the keys the program asks the server to create, in one place: a function that sees each request before it leaves refuses a *Create* of keys that are not AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass (`kmip_options.request_hook`, [the guide](../../../docs/c/request-hook.md)). |
| [`telemetry.c`](telemetry.c) | Metrics of every call from the events of the trace: the operation, how long it took, why it failed (`KMIP_EVENT_CALL`), waits for a pool (`KMIP_EVENT_POOL_WAITED`), and the connections a pool has lent (`kmip_pool_in_use`) ([the guide](../../../docs/c/telemetry.md)). From 1.2.0 on. |
| [`otel`](otel/otel.c) | The same through OpenTelemetry (`kmipkit_otel.h`), with the span of each call under that of the program, in an asynchronous pool too. It has its own CMake project: it needs opentelemetry-cpp and a compiler of C++ ([the guide](../../../docs/c/telemetry.md#opentelemetry)). |
| [`post_quantum.c`](post_quantum.c) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/c/post-quantum.md)). It needs a KMIP 3.0 server; from 1.2.0 on |
| [`jwt.c`](jwt.c) | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: tokens of its own; any JOSE library verifies them ([the guide](../../../docs/c/jwt.md)). From 1.3.0 on |
| [`signing_key.c`](signing_key.c) | The callback that a TLS library calls to sign, with a private key that never leaves the KMS and a pool: it prints the public key and a signature, for any tool to verify ([the guide](../../../docs/c/platform-keys.md)). From 1.3.0 on |
| [`tls_key.c`](tls_key.c) | A TLS server whose private key never leaves the KMS, on Windows, macOS and Linux, with BoringSSL or AWS-LC, [which it needs](#the-tls-server) ([the guide](../../../docs/c/platform-keys.md)). From 1.4.0 on |
| [`byok.c`](byok.c) | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/c/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on |
| [`tape.c`](tape.c) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/c/tape.md)). From 1.6.0 on |
| [`config_secret.c`](config_secret.c) | A setting of a program that comes from the KMS, read once when it starts: [`config_secret.h`](config_secret.h) has the function to copy ([the guide](../../../docs/c/keys.md#a-secret-for-the-programs-settings)). From 1.5.0 on |
| [`transfer.c`](transfer.c) | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/c/transfer.md)). It needs a second server, `KMIP_TARGET_HOST`, and the wrapping key of both. From 1.3.0 on |
| [`listener.c`](listener.c) | The other direction: listen for a server, and answer the *Put* and *Notify* it sends. Uses nothing of the others. |
| [`probe.c`](probe.c) | Measure what a server needs beyond the standard from the program's own code ([the probe](../../../docs/c/probe.md)); stop it with Ctrl-C and leave nothing on the server. |
| [`kmipkit_probe.c`](kmipkit_probe.c) | The command [`kmipkit-probe`](../../../docs/probe.md) in C: the library has all of it, the program adds the signals. Takes the options of the command, not the variables below. |

## Building them

The library first, from the root of the repository; then the examples, here.
A C11 compiler and `make` are all they need.

```bash
cargo build -p kmipkit-ffi          # leaves target/debug/libkmipkit_c.so
cd crates/kmipkit-ffi/examples
make                                # or: make quickstart
```

| Variable of `make` | Meaning | Default |
|---|---|---|
| `KMIPKIT_LIB` | Directory with `libkmipkit_c.so`. | `target/debug` of the repository |
| `KMIPKIT_INCLUDE` | Directory with `kmipkit.h`. | `../include` |
| `CC`, `CFLAGS`, `LDFLAGS` | The compiler and what else to give it. | `cc`, `-O1 -g`, nothing |

The programs are compiled with `-std=c11 -Wall -Wextra -Wpedantic -Wsign-conversion -Werror`
and remember where the library is, so they run without `LD_LIBRARY_PATH`.
For a release build of the library: `make KMIPKIT_LIB=$PWD/../../../target/release`.
To run them under the sanitizers:

```bash
make clean
make CFLAGS="-g -fsanitize=address,undefined -fno-sanitize-recover=undefined"
```

`make clean` removes the programs.

On Windows, and anywhere else CMake is preferred, the same programs are
built with the `CMakeLists.txt` of this directory, from the root of the
repository:

```sh
cargo build -p kmipkit-ffi
cmake -S crates/kmipkit-ffi/examples -B build/examples
cmake --build build/examples
```

### The TLS server

`tls_key.c` needs BoringSSL or AWS-LC, so neither of the two above builds it. The build of the
C++ package does, with its option `KMIPKIT_CPP_BORINGSSL`
([how](../../../bindings/cpp/examples/README.md#running-them)): the program is `c_example_tls_key`.

### What they share

`portable.h` is what lets the examples be written once: the number of the
process, a clock and threads, which are POSIX on Linux and macOS and the
Windows API on Windows. A program that uses KMIPKit needs none of it.

## Running them

The server is named with environment variables, the same ones as for the
Rust examples:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_HOST` | Host name of the server. | `localhost` |
| `KMIP_PORT` | Port. | 5696 |
| `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `KMIP_TRACE` | Set to anything to print every message exchanged, without its secrets. | off |
| `KMIP_CONNECTION` | `per-request`: a connection for each request, for a server that closes it after each answer; or `persistent`. | `persistent` |
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server ([profiles](../../../docs/c/connecting.md#a-servers-profile)): every example connects with it, and `certificate.c` then sends the subject in Eviden KMS's own structure. For `profiles.c`: the profile of the second server; the first has none. | none, standard KMIP (`profiles.c`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `profiles.c`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON). | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `profiles.c`: a profile to load first, from a file in [the format of a profile](../../../docs/profiles/format.md) (`kmip_profile_load_file`), which `KMIP_PROFILE` can then name. | none |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
./connect
```

```bash
./key_lifecycle
```

`quickstart`, `batch` and `profiles` need only *Create*, *Get*, *Destroy*,
*Discover Versions* and *Query* (`profiles`, *Get Attributes* too), so they also run against the test server of the
repository (which has a few operations more:
[which](../../../docs/testing.md#the-fake-server)) ([no KMIP server at hand](../../../docs/c-abi.md#without-a-kmip-server)),
`profiles` with its HTTPS port as the second server
(`KMIP_PROFILE_PORT=<HTTPS port> KMIP_PROFILE_HTTPS=1`). So does
`reencrypt`, which needs *Activate*, *Encrypt* and *Decrypt* as well.
`envelope` needs a server whose *Encrypt* and *Decrypt* take additional
data and give an authentication tag (AES-GCM); the test server's main port
does not ([testing.md](../../../docs/testing.md#the-fake-server)).

`listener` is the end a server connects to, so it is told where to listen
and with which certificate, not where the server is:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_LISTEN` | Address and port to listen on. | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | The name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the certificate it presents and its key. | required |
| `KMIP_CA` | PEM file with the authority that signed the certificates of the servers to accept. | required |

It runs until the process is stopped (Ctrl-C). Five minutes with no
server is `KMIP_STATUS_TIMEOUT`, after which it accepts again. Its loop
also ends on `KMIP_STATUS_LISTENER_CLOSED`, which is what a program that
closes the listener from another thread (`kmip_listener_close`) gets
([stopping a listener](../../../docs/c/server-requests.md#what-the-listener-accepts)).

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`common.h`](common.h) holds what they share (reading those variables,
reporting an error, creating a key, removing an object); it is not an
example.

## How the examples are written

What the header says at its top is all there is to know; the examples show
it at work:

- A request is a structure that starts from its `_INIT` macro; so is a
  response, which is freed with `kmip_response_free` whether the call filled
  it or not.
- A function that can fail returns a `kmip_status` and leaves the details in
  a `kmip_error`, freed with `kmip_error_free`.
- The attributes of an object are a list (`kmip_attributes`). A structure of
  KMIP that is not a field of a request (*Cryptographic Parameters*, a *Key
  Wrapping Specification*, a *Revocation Reason*) is built with
  `kmip_item_*`, and what a response holds as an item (a key, a certificate)
  is read with them.
- Tags, enumeration values and mask bits are always the `KMIP_*` constants.

## Tested against

`cargo test -p kmipkit-ffi` runs these against the test server of the
repository, under the sanitizers: `quickstart`, `batch`, `reencrypt`,
`profiles`, `listener` and `post_quantum`, comparing what they print with the
guide, and `envelope`, `jwt`, `signing_key`, `byok`, `tape`, `config_secret`, `transfer`, `probe` and
`kmipkit_probe`, checking what they do. `tls_key` is run by the tests of C++, on Windows and
macOS ([`test_tls_key.cpp`](../../../bindings/cpp/tests/test_tls_key.cpp)). The other examples are built by CI with
`make` and CMake, and run only against a real server, by hand.

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Eviden KMS 5.30.0, TTLV over TLS, KMIP 2.1 | The nine examples then written (all but `quickstart`, `batch`, `profiles` and `listener`) pass, also under `-fsanitize=address,undefined` with leak detection; `certificate` needs `KMIP_VENDOR=cosmian`, which `KMIP_PROFILE="Cosmian KMS 5.30.0"` replaced on 2026-12-10 (the server reads the subject only from a structure of its own: discrepancy D13 of `docs/interop/`). |
| 2026-12-09 | The test server of the repository (`kmipkit-test-server`) | `quickstart` and `batch` pass, also under `-fsanitize=address,undefined` with leak detection. `quickstart`, `batch` and `listener` were written after the run against Eviden KMS and have not been run against a real server. |
| 2026-12-09 | The test server of the repository, its TLS port and its HTTPS port (JSON) as the second server | `profiles` passes, also under the sanitizers. Written after the run against Eviden KMS: not run against a real server yet. |

The nine examples of the first row have changed since that run, on
2026-12-09: they build *Cryptographic Parameters*, the *Revocation
Reason* and the objects of *Register* with the functions of
[structures from named fields](../../../docs/c/messages.md#structures-from-named-fields),
fill *Create* and *Create Key Pair* with the
[shortcuts](../../../docs/c/shortcuts.md), and `certificate` sends Eviden KMS's
structure with `kmip_item_cosmian_certificate_attributes`. The
helpers are tested by `cargo test -p kmipkit-ffi` (each structure against
what the Rust type reads, each shortcut against the request written field
by field: `test_structures_from_named_fields` and `test_shortcuts` of
`tests/c/abi.c`), and CI builds the examples. On 2026-12-10
`key_lifecycle` changed again: it retires both keys with `kmip_retire`
instead of revoking and destroying them. The changed files have not been
run against a real server again.
