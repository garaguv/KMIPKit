# Examples in Java

Complete programs, one per task, that run against any KMIP server. Each is a
single file meant to be read from top to bottom and copied from; none needs
any knowledge of the protocol. They are the examples of the Rust library
([`crates/kmipkit/examples`](../../../crates/kmipkit/examples/README.md)) and
of the C library ([`crates/kmipkit-ffi/examples`](../../../crates/kmipkit-ffi/examples))
written in Java: the same steps, the same output. The guide of the Java
binding is [`docs/java.md`](../../../docs/java.md).

They start their requests with the
[shortcuts](../../../docs/java/shortcuts.md), the Rust client's calls with
the same names in Java's case: `client.createAesKey(256, KeyPurpose.ENCRYPT).name(name).send()`.
`Diagnostics.java` writes its requests in the request form instead
(`client.create(new CreateRequest()...)`), the one every operation and every
field has, and says when to use it.

| Example | What it shows |
|---|---|
| [`Quickstart.java`](Quickstart.java) | The first request: connect, have the server make a key, read it back, destroy it. It uses nothing of the other examples, so it can be copied as the main class of a new project. |
| [`Connect.java`](Connect.java) | Connect with mutual TLS; ask the server which KMIP versions, operations and objects it offers; print the TLS version, cipher suite and key exchange group agreed on. **Run this first against a real server.** |
| [`KeyLifecycle.java`](KeyLifecycle.java) | Create a key, find it by name, activate it, rotate it, and retire it with `client.retire` (revoked only if Active, then destroyed). |
| [`Encrypt.java`](Encrypt.java) | Encrypt and decrypt (AES-GCM, with additional authenticated data) with a key that never leaves the server. |
| [`Sign.java`](Sign.java) | Create a key pair; sign (RSASSA-PSS) on the server and verify. |
| [`WrapExport.java`](WrapExport.java) | Take a key out of the server wrapped with another key (AES Key Wrap). |
| [`ConfigSecret.java`](ConfigSecret.java) | A setting of the program that comes from the KMS: a password read by its name when the program starts, and no start without it ([the guide](../../../docs/config-secrets.md)). |
| [`Certificate.java`](Certificate.java) | Have the server issue an X.509 certificate for a key pair; write it as PEM. Also how a vendor's extension is used. |
| [`PoolExample.java`](PoolExample.java) | Share a pool of connections between threads; retries. |
| [`AsyncPoolExample.java`](AsyncPoolExample.java) | The asynchronous pool: requests in flight as `CompletableFuture`s, without a thread waiting for each. |
| [`BatchExample.java`](BatchExample.java) | Several requests in one message: a request that uses the object of the one before it, and a batch that goes on after a failure. |
| [`EnvelopeExample.java`](EnvelopeExample.java) | Envelope encryption: seal data here with a key of its own that a KMS key protects, open it, and see another context refused ([the guide](../../../docs/java/envelope.md)). |
| [`ReencryptExample.java`](ReencryptExample.java) | Change the key under encrypted data in one batch, without the plaintext reaching the program: an ephemeral *Decrypt* with the old key and an *Encrypt* of its output with the new one. |
| [`Profiles.java`](Profiles.java) | Two servers that need different things, with the same code: one as KMIP says, one with its server profile (Eviden KMS 5.30.0, formerly Cosmian KMS); one request with a setting of its own. Each server is asked which product it is, and which profile there is for it. |
| [`Diagnostics.java`](Diagnostics.java) | Trace the messages, preview and validate a request before sending it, tell the server's errors from the library's, read the hint and the detail of an error, turn the library's logs on (`KMIPKIT_LOG=debug`, or `KMIP_LOG_TO_JAVA` set for `Kmip.enableLogging`). Written in the request form. |
| [`ProbeExample.java`](ProbeExample.java) | Measure what a server needs beyond the standard from the program's own code ([the probe](../../../docs/java/probe.md)); nothing is left on the server, also after Ctrl-C. `KMIP_HTTPS_PORT`, `KMIP_PROBE_VENDOR` and `KMIP_PROBE_READ_ONLY` are its own variables, and `KMIP_PROBE_PRODUCT`, `KMIP_PROBE_PRODUCT_VERSION` and `KMIP_PROBE_PRODUCT_VENDOR`, for a server that does not say what it is. The jar with `java -jar` is the same as a command. |
| [`RequestHookExample.java`](RequestHookExample.java) | A rule for the keys the program asks the server to create, in one place: a function that sees each request before it leaves refuses a *Create* that is not of AES and every *Create Key Pair*, and puts the key of a *Create* in a group. *Register*, *Import*, *Derive Key* and the others that make keys pass (`ClientOptions.requestHook`, [the guide](../../../docs/java/request-hook.md)). |
| [`TelemetryExample.java`](TelemetryExample.java) | Metrics and spans of every call through OpenTelemetry: calls per operation, duration, failures by kind and reason, the connections of a pool (`io.github.kmipkit.telemetry.Telemetry`, [the guide](../../../docs/java/telemetry.md)). It needs `opentelemetry-sdk` and `opentelemetry-sdk-testing` on the class path. From 1.2.0 on. |
| [`PostQuantumExample.java`](PostQuantumExample.java) | Post-quantum keys: signs and verifies with ML-DSA, and shares a secret with ML-KEM, up to a message encrypted by one side and decrypted by the other ([the guide](../../../docs/java/post-quantum.md)). It needs a KMIP 3.0 server. From 1.2.0 on. |
| [`JwtExample.java`](JwtExample.java) | JSON Web Tokens signed with a key that never leaves the KMS, and the JWK Set that verifies them, through the change of the key: with Nimbus JOSE + JWT, which it needs on the class path (`com.nimbusds:nimbus-jose-jwt`) ([the guide](../../../docs/java/jwt.md)). From 1.3.0 on. |
| [`TlsKeyExample.java`](TlsKeyExample.java) | A TLS server whose private key never leaves the KMS, with `SSLContext`; its certificate is made with Bouncy Castle, which it needs on the class path (`org.bouncycastle:bcpkix-jdk18on`) ([the guide](../../../docs/java/platform-keys.md)). From 1.3.0 on. |
| [`ByokExample.java`](ByokExample.java) | A key of the KMS wrapped by the KMS for AWS, Azure or Google, in the file that they import ([the guide](../../../docs/java/byok.md)). It needs `WRAPPING_KEY`, the file with the public key the cloud gave. From 1.3.0 on. |
| [`TapeExample.java`](TapeExample.java) | The key of a tape, as the *Tape Library Client* profile asks: made with the barcode and the KAD of the tape, and found by the KAD ([the guide](../../../docs/java/tape.md)). From 1.6.0 on. |
| [`TransferExample.java`](TransferExample.java) | A key moved to another KMIP server, wrapped on the way: a rehearsal, the transfer, its report and its table ([the guide](../../../docs/java/transfer.md)). It needs the identifier of the wrapping key on each server, `KMIP_WRAPPING_KEY` and `KMIP_TARGET_WRAPPING_KEY`; the second server is in `KMIP_TARGET_HOST`. From 1.3.0 on. |
| [`ListenerExample.java`](ListenerExample.java) | The other direction: listen for a server that connects to push objects (*Put*) and notices (*Notify*). It has its own variables, [below](#the-listener). |

(Many names end with `Example` so that they do not hide a class of the
binding, such as `Pool` or `Envelope`.)

## Running them

The C library and the binding, from the root of the repository (Rust, Java
22 or later, Maven 3.9 or later):

```bash
cargo build -p kmipkit-ffi                                   # leaves target/debug/libkmipkit_c.so
mvn -q -f bindings/java/pom.xml install -DskipTests          # leaves bindings/java/target/kmipkit-1.6.1.jar
cd bindings/java
```

Each example is run as a source file: the `java` launcher compiles it in
memory, and `Common.java` next to it when it uses it.

```bash
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -cp target/kmipkit-1.6.1.jar examples/Connect.java
```

`-Dkmipkit.library.path` names the library file (`libkmipkit_c.dylib` on
macOS, `kmipkit_c.dll` on Windows); the environment variable
`KMIPKIT_LIBRARY` does the same, and without either the binding uses the one
in the jar, if it is a released one, or one installed on the system
([finding the native library](../../../docs/java/install.md#finding-the-native-library)).
`--enable-native-access` lets the binding call the library without a
warning ([native access](../../../docs/java/install.md#native-access)).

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
| `KMIP_PROFILE` | The product and version of the server's profile, `Cosmian KMS 5.30.0` for that server ([profiles](../../../docs/java/connecting.md#a-servers-profile)): every example connects with it, and `Certificate.java` then sends the subject in Eviden KMS's own structure. For `Profiles.java`: the profile of the second server; the first has none. | none, standard KMIP (`Profiles.java`: `Cosmian KMS 5.30.0`) |
| `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` | For `Profiles.java`: the port of the second server, on `KMIP_HOST`, and whether it speaks HTTPS (then in JSON). | `KMIP_PORT`, TLS |
| `KMIP_PROFILE_FILE` | For `Profiles.java`: a profile to load first, from its file ([loading a profile](../../../docs/java/connecting.md#loading-a-profile-from-a-file)), which `KMIP_PROFILE` can then name. | none |
| `KMIP_WRAPPING_KEY`, `KMIP_TARGET_WRAPPING_KEY` | For `TransferExample.java`, which needs both: the identifier of the wrapping key on the first server and on the second. | none |
| `KMIP_TARGET_HOST`, `KMIP_TARGET_PORT`, `KMIP_TARGET_CA`, `KMIP_TARGET_CERT`, `KMIP_TARGET_KEY` | For `TransferExample.java`: the second server. | those of the first |

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -cp target/kmipkit-1.6.1.jar examples/KeyLifecycle.java
```

Every example removes what it creates. When one fails it prints the kind of
error and what happened, the reason the server gave if it was the server
that refused, and, when the library can tell, a hint of what to check.

[`Common.java`](Common.java) holds what they share (reading those
variables, reporting an error, creating a key, removing an object); it is
not an example. `Quickstart.java` and `ListenerExample.java` do not use it.

### Without a KMIP server

The server the tests of this repository use carries out *Create*,
*Register*, *Get*, *Get Attributes*, *Locate*, *Activate*, *Revoke*,
*Deactivate*, *Destroy*, *Add*, *Set*, *Modify* and *Delete Attribute*,
*Re-key* and *Re-key Key Pair*, *Encrypt* and *Decrypt* (a XOR, not a
cipher), *Discover Versions* and *Query* (without saying which product it
is) ([the fake server](../../../docs/testing.md#the-fake-server)); not
*Create Key Pair*, *Sign* or *Certify*. That is enough for
`Quickstart`, `BatchExample`, `ReencryptExample`, `RequestHookExample` and `Profiles` (its
HTTPS port as the second server); the others are written for a real server. From the root of the repository:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

It writes `ca.pem`, `client.pem` and `client.key` into that directory,
prints `ready` and two ports (KMIP over TLS, then HTTPS), and runs until its
standard input is closed. In another terminal, in `bindings/java`, with the
first port:

```bash
export KMIP_PORT=38797
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -cp target/kmipkit-1.6.1.jar examples/Quickstart.java
```

What `Quickstart`, `BatchExample`, `ReencryptExample`, `RequestHookExample`
and `Profiles` print there is in the guide
([the first request](../../../docs/java.md#the-first-request),
[batches](../../../docs/java/batches.md#several-requests-in-one-message),
[keeping an output on the server](../../../docs/java/batches.md#keeping-an-output-on-the-server-ephemeral),
[checking requests](../../../docs/java/request-hook.md#a-whole-program),
[a server's profile](../../../docs/java/connecting.md#a-servers-profile)).
For `Profiles`, the second server is the HTTPS port of the same test server:

```bash
KMIP_PROFILE_PORT=<HTTPS port> KMIP_PROFILE_HTTPS=1 \
java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -cp target/kmipkit-1.6.1.jar examples/Profiles.java
```

### The listener

`ListenerExample.java` is a server for the five operations a KMIP server may
send to a client, so it reads other variables:

| Variable | Meaning | Default |
|---|---|---|
| `KMIP_LISTEN` | The address and port to listen on. | `127.0.0.1:5696` |
| `KMIP_SERVER_NAME` | The name that the certificate of the servers it accepts must be for. | any certificate of `KMIP_CA` |
| `KMIP_CERT`, `KMIP_KEY` | PEM files with the certificate this program presents and its private key. | required |
| `KMIP_CA` | PEM file with the authority that signed the certificates of the servers allowed to connect. | required |

```bash
export KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=listener.pem KMIP_KEY=listener.key KMIP_CA=ca.pem
java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -cp target/kmipkit-1.6.1.jar examples/ListenerExample.java
```

It runs until it is stopped: five minutes with no server is an accept
timeout (`TIMEOUT`), after which it accepts again, and a closed listener
(`LISTENER_CLOSED`) ends it.
[Answering the server](../../../docs/java/server-requests.md) explains it.

## How the examples are written

- A connection is a `Client`, opened in a try-with-resources block: it is
  closed when the block ends (and, failing that, when it is garbage
  collected, which may be never).
- A request starts with a [shortcut](../../../docs/java/shortcuts.md) of
  the client, refined and sent: `client.encrypt(key, data).parameters(p).send()`.
  Its answer is a record (`EncryptResponse`). The request form, the method
  of the operation taking a request built with setters named as its fields
  (`client.encrypt(new EncryptRequest().uniqueIdentifier(key).data(bytes))`),
  has every field of every operation; `Connect.java` and `Diagnostics.java`
  use it. A request can also be built first and sent, previewed or
  validated later (`client.send(request)`, `client.previewRequest(request)`).
- A failure throws a `KmipException`: `kind()` says what kind,
  `resultReason()` what the server said, `hint()` what may fix it.
- The attributes of an object are an `Attributes` list. A structure of KMIP
  that is not a field of a request (*Cryptographic Parameters*, a *Key
  Wrapping Specification*, a *Revocation Reason*) is built as an `Item`, and
  what a response holds as an item (a key, a certificate) is read with it.
- Tags, enumeration values and mask bits are always the constants of
  `io.github.kmipkit.spec`, and a vendor's of `io.github.kmipkit.vendors`.
- The asynchronous pool's methods return a `CompletableFuture` at once;
  `thenCompose` chains a request to the answer of another, `join()` waits.

## How they are checked

The tests of the binding (`ExamplesTest`) compile every example with every
warning an error, check that the table above lists each, and run
`Quickstart`, `BatchExample`, `ReencryptExample`, `RequestHookExample`,
`Profiles` (with the HTTPS port of the same server as its second server),
`ListenerExample`, `JwtExample`, `TlsKeyExample` and `PostQuantumExample` (if
OpenSSL has ML-DSA) against the test server, each in a JVM of its own,
comparing what they print with what the guide shows. They run
`EnvelopeExample`, `ByokExample`, `TapeExample`, `TransferExample`, `ProbeExample` and
`ConfigSecret` too, and look for what each must say. The others need a real server: the table below is
when they last ran against one.

## Why `Certificate.java` needs `KMIP_PROFILE` on Eviden KMS

Without a vendor the example sends the standard request: Certify with the
subject in the Certificate Subject attribute of KMIP. Eviden KMS 5.30.0
ignores that attribute and reads the subject only from a structure of its own
(`CertificateAttributes`, tag 0x540001), so it refuses the request. Run on
2026-12-08 without a vendor, it answered:

```text
Operation Failed (Invalid Field): Invalid Request: Certify from Subject: the subject name is not found in the attributes
```

With `KMIP_PROFILE="Cosmian KMS 5.30.0"` the example sends that structure instead, which
`io.github.kmipkit.vendors.Cosmian.CertificateAttributes` builds with every
field ([vendors](../../../docs/java/vendors.md#cosmian-kms-certificate-attributes)). A server that follows the standard needs no profile. The error's hint says the same, and names the profile when the connection has none. The fake
server of the tests (`crates/kmipkit-test-server`) cannot stand in: it does
not carry out Create Key Pair or Certify
([what it does](../../../docs/testing.md#the-fake-server)).

## Tested against

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Eviden KMS 5.30.0, TTLV over TLS, KMIP 2.1 | `Connect`, `KeyLifecycle`, `Encrypt`, `Sign`, `WrapExport`, `Certificate`, `PoolExample`, `AsyncPoolExample` and `Diagnostics` pass; `Certificate.java` run with `KMIP_VENDOR=cosmian`, which `KMIP_PROFILE="Cosmian KMS 5.30.0"` replaced on 2026-12-10 (the server reads the subject only from a structure of its own: discrepancy D13 of [`docs/interop/`](../../../docs/interop/README.md)). |
| 2026-12-09 | The test server of this repository (`kmipkit-test-server`), TTLV over TLS, KMIP 2.1 | `Quickstart` and `BatchExample` pass, on every run of the tests. They were written after the run above and have not been run against a real server. |
| 2026-12-09 | The test server of this repository: TTLV over TLS, and JSON over HTTPS with the profile of Eviden KMS 5.30.0 | `Profiles` passes, on every run of the tests. It has not been run against a real Eviden KMS. |
| 2026-12-09 | The binding's own client, sending *Put* and *Notify* | `ListenerExample` receives and answers both, on every run of the tests. No real server that pushes to clients has been tried. |
