# Examples for Node.js

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the C library
([`crates/kmipkit-ffi/examples`](../../../crates/kmipkit-ffi/examples)) and of
the Rust library ([`crates/kmipkit/examples`](../../../crates/kmipkit/examples))
written in TypeScript: the same steps, the same output. Node.js runs them as
they are, with no compiler. The guide of the Node.js package
([`docs/node.md`](../../../docs/node.md)) shows `quickstart.ts` whole, with
what it prints, and what `batch.ts` and `reencrypt.ts` print is in
[batches](../../../docs/node/batches.md): its tests run the three and compare.
`profiles.ts` is `profiles.rs`, `profiles.c`, `Profiles.java`, `Profiles.cs`, `profiles.cpp`,
`profiles.py` and
`examples/profiles` in the other languages ([profiles.md](../../../docs/profiles.md#in-each-language)).

| Example | What it shows |
|---|---|
| [`quickstart.ts`](quickstart.ts) | The first request: connect, create a key, read it back, destroy it. One file that uses nothing of the others, to copy as the start of a project. |
| [`connect.ts`](connect.ts) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first against a new server.** |
| [`key-lifecycle.ts`](key-lifecycle.ts) | Create a key, find it by name, activate it, rotate it, and retire it with `client.retire` (revoked only if Active, then destroyed). |
| [`encrypt.ts`](encrypt.ts) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`sign.ts`](sign.ts) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`wrap-export.ts`](wrap-export.ts) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`certificate.ts`](certificate.ts) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`pool.ts`](pool.ts) | Share a pool of connections between the calls a program makes at once; retries. |
| [`async-pool.ts`](async-pool.ts) | The asynchronous pool: many requests in flight, over a few connections. |
| [`batch.ts`](batch.ts) | Several requests in one message: create a key and get it through a placeholder; what a failed request does to the others. |
| [`envelope.ts`](envelope.ts) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused; share a data key among many values; move files to a new KMS key ([the guide](../../../docs/node/envelope.md)). It needs a server that authenticates *Encrypt* with AES-GCM: the test server's `--identity` ports do. |
| [`reencrypt.ts`](reencrypt.ts) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one. |
| [`listener.ts`](listener.ts) | Accept the connections a server opens and answer its *Put* and *Notify* with a `Handler`. Runs until stopped (Ctrl+C): five minutes with no server is a `TimeoutFailure`, and it accepts again; Ctrl+C calls `listener.close()`, and `ListenerClosed` ends the loop. |
| [`profiles.ts`](profiles.ts) | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. Each server is asked which product it is and which profile there is for it, which the program only prints. |
| [`probe.ts`](probe.ts) | Measure what a server needs beyond the standard from the program's own code ([the probe](../../../docs/node/probe.md)); Ctrl-C stops it and nothing is left on the server. `KMIP_HTTPS_PORT`, `KMIP_PROBE_VENDOR` and `KMIP_PROBE_READ_ONLY` are its own variables. |
| [`diagnostics.ts`](diagnostics.ts) | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, turn the library's logs on (`KMIPKIT_LOG=debug`, or `KMIP_LOG_TO_CONSOLE` set for `enableLogging`). Written with the request form (`CreateRequest`), the one example that is. |
| [`request-hook.ts`](request-hook.ts) | A rule for the keys the program asks the server to create, in one place: a function that sees each request before it leaves refuses a *Create* that is not of AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass (`Options.requestHook`, [the guide](../../../docs/node/request-hook.md)). |
| [`field-encryption.ts`](field-encryption.ts) | A column of a database sealed on write and opened on read, in SQLite (`node:sqlite`) with `EncryptedString`, and found by the fingerprint of a second column ([the guide](../../../docs/node/field-encryption.md)). It needs a server as `envelope.ts` does. |
| [`config-secret.ts`](config-secret.ts) | A setting of a program that comes from the KMS, by the name of the secret: a function to copy, and what makes the program not start ([the guide](../../../docs/node/keys.md#a-secret-for-the-programs-settings)). |
| [`jwt.ts`](jwt.ts) | JSON Web Tokens signed with a key that never leaves the KMS, verified from the JWK Set alone, through the change of the key ([the guide](../../../docs/node/jwt.md)). |
| [`signing-key.ts`](signing-key.ts) | A private key that stays in the KMS, for a library that takes a function that signs ([the guide](../../../docs/node/platform-keys.md)). |
| [`byok.ts`](byok.ts) | A key of the KMS wrapped by the KMS for AWS KMS, in the file that AWS imports ([the guide](../../../docs/node/byok.md)). `WRAPPING_KEY` is the file with the public key AWS gave. |
| [`tape.ts`](tape.ts) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/node/tape.md)). From 1.6.0 on. |
| [`transfer.ts`](transfer.ts) | A key moved to another KMIP server, wrapped on the way: the rehearsal, the transfer, its report and the table of identifiers ([the guide](../../../docs/node/transfer.md)). `KMIP_TARGET_*` name the other server. |
| [`telemetry.ts`](telemetry.ts) | Metrics and spans of every call through OpenTelemetry: calls per operation, duration, failures by kind and reason, the connections of a pool (`Telemetry` of `kmipkit/telemetry`, [the guide](../../../docs/node/telemetry.md)). It needs `@opentelemetry/api`, `@opentelemetry/sdk-metrics`, `@opentelemetry/sdk-trace` and `@opentelemetry/context-async-hooks`. |
| [`post-quantum.ts`](post-quantum.ts) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/node/post-quantum.md)). It needs a KMIP 3.0 server. |

## Running them

The package, its addon and the C library it calls, from the root of the
repository:

```bash
cargo build -p kmipkit-ffi                      # leaves target/debug/libkmipkit_c.so
cd bindings/node
npm ci --ignore-scripts
npm run build:addon && npm run build            # needs a C compiler
export KMIPKIT_LIBRARY=$PWD/../../target/debug/libkmipkit_c.so
```

`KMIPKIT_LIBRARY` names the library file (`kmipkit_c.dll` on Windows,
`libkmipkit_c.dylib` on macOS); without it the package looks for a copy of
its own and then asks the system loader
([how the library is found](../../../docs/node/install.md#how-the-library-is-found)).
With the package from npm instead (`npm install kmipkit`, with the library
and the addon inside), no cargo, no compiler and no `KMIPKIT_LIBRARY` are
needed, but take the examples from the tag of that release: those of this
directory on `main` may use what is not released yet. Node.js reads
TypeScript without a flag from 22.18 on.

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
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server ([profiles](../../../docs/node/connecting.md#a-server-that-is-not-strict-its-profile)): every example connects with it, and `certificate.ts` then sends the subject in Eviden KMS's own structure. For `profiles.ts`: the profile of the second server; the first has none. | none, standard KMIP (`profiles.ts`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `profiles.ts`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON). | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `profiles.ts`: a profile to load first, from its file ([loading a profile](../../../docs/node/connecting.md#loading-a-profile-from-a-file)), which `KMIP_PROFILE` can then name. | none |
| `KMIP_TARGET_HOST`, `KMIP_TARGET_PORT`, `KMIP_TARGET_CA`, `KMIP_TARGET_CERT`, `KMIP_TARGET_KEY` | For `transfer.ts`: the server the key is moved to. | As the first server |
| `KMIP_WRAPPING_KEY`, `KMIP_TARGET_WRAPPING_KEY` | For `transfer.ts`: the identifier, in each server, of the AES key both have. | Required |
| `WRAPPING_KEY` | For `byok.ts`: the file with the public key of the cloud. | Required |
| `KMIP_LISTEN` | For `listener.ts`: the address to listen at. `KMIP_CERT` and `KMIP_KEY` are then the listener's certificate and key, and `KMIP_CA` the authority of the servers it accepts (all three required). | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | For `listener.ts`: the name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
export KMIP_PROFILE="Cosmian KMS 5.30.0"     # only if the server is Cosmian KMS 5.30.0
node examples/connect.ts
node examples/key-lifecycle.ts
```

No KMIP server at hand? The test server of the repository answers *Create*,
*Register*, *Get*, *Get Attributes*, *Locate*, *Activate*, *Revoke*,
*Deactivate*, *Destroy*, *Add*, *Set*, *Modify* and *Delete Attribute*,
*Re-key*, *Re-key Key Pair*, *Encrypt* and *Decrypt* (a XOR with the key,
not a cipher), *Discover Versions* and *Query* (without saying which
product it is) ([how](../../../docs/testing.md#the-fake-server)): enough for
`quickstart.ts`, `batch.ts`, `pool.ts`, `async-pool.ts`, `diagnostics.ts`,
`request-hook.ts`, `telemetry.ts`, `reencrypt.ts`, `tape.ts`, `connect.ts`, `key-lifecycle.ts` and
`config-secret.ts` (these last two with `KMIP_PROFILE="Cosmian KMS 5.30.0"`) and `profiles.ts` (its HTTPS port
as the second server). `sign.ts`, `certificate.ts` and `wrap-export.ts` need what it
does not have (key pairs, *Sign*, key wrapping, certificates); `encrypt.ts`,
`envelope.ts` and `field-encryption.ts` need a port of its `--identity`, which
does AES-GCM; `jwt.ts`, `signing-key.ts`, `byok.ts` and `transfer.ts` need the servers it
starts when it reads a line ([which](../../../docs/testing.md#the-fake-server)). It makes its own certificates in the
directory given, prints `ready <TLS port> <HTTPS port>`, and stops when its
standard input closes:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs     # leave it running; in another terminal:
KMIP_PORT=<TLS port> KMIP_CA=/tmp/kmipkit-certs/ca.pem \
    KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key \
    node examples/quickstart.ts
```

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`_common.ts`](_common.ts) holds what they share (reading those variables,
reporting an error, creating a key, removing an object); it is not an
example.

## How the examples are written

- A connection is a `Client`, closed in a `finally`. With a version of
  Node.js that reads it (24 and later) or a compiler, `await using client =
  await Client.connect(options)` does the same in one line.
- Every operation is a method that returns a promise; the fields go by name,
  as the specification calls them, in the last argument; the calls of the Rust
  client are there with their names and their arguments in the same order
  (`client.createAesKey(256, KeyPurpose.ENCRYPT, { name, usage })`, `client.encrypt(key, data, {
  cryptographicParameters })`: [shortcuts](../../../docs/node/shortcuts.md)).
  Its answer is an object with the fields (`EncryptResponse`). The request
  classes (`EncryptRequest`), the request form, are there to build a request
  first and send, preview or validate it later: `diagnostics.ts` is written
  that way, and says when to.
- A failure rejects with a `KmipError`: a `KmipServerError` if the server
  refused, a `KmipLibraryError` if there was no answer to act on. Its subclass,
  `code` and `kind` say what kind, `resultReason` what the server said, `hint`
  what may fix it.
- The attributes of an object are an `Attributes` list. A structure of KMIP
  that is not a field of a request goes in as an `Item`: functions build the
  common ones from named fields (`cryptographicParameters`, `revocationReason`,
  the objects of *Register*:
  [structures](../../../docs/node/requests.md#structures-from-named-fields)), the
  others (a *Key Wrapping Specification*) are built by tag. What a response
  holds as an item (a key, a certificate) is read with it.
- Tags, enumeration values and mask bits are always the constants of the
  package, and a vendor's those of its object (`Cosmian`).

## Tested against

The tests of the package run every example against the test servers of the
repository but `sign.ts`, `certificate.ts` and `wrap-export.ts`, which need a
real server.
