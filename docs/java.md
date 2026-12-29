# KMIPKit for Java

`io.github.kmipkit:kmipkit` is a client library for [KMIP](kmip.md), the
OASIS protocol that key management servers (KMS, HSM front ends) speak. A
program uses it to have a server create, store, hand out and use keys,
certificates and secrets, without knowing how the protocol is written. It
works from any language of the JVM that calls Java (Kotlin, Scala).

```java
static EncryptResponse encryptWithNewKey(ClientOptions options, byte[] data) {
    try (Client client = Client.connect(options)) {
        Id key = client.createAesKey(256)
            .name("backups")
            .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
            .send()
            .uniqueIdentifier();
        client.activate(key).send(); // a new key is Pre-Active: it encrypts nothing yet
        Item gcm = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96)  // in bits
            .tagLength(16)  // in bytes: GCM needs both
            .randomIv(true) // the server makes the IV
            .item();
        // The ciphertext, and the IV and the tag that decrypting it needs.
        return client.encrypt(key, data).parameters(gcm).send();
    }
}
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a method of `Client` that takes its request ([the list](java/operations.md)); the 22 asked most also start with a shortcut named as in Rust (24 in all), `client.createAesKey(256).name("k").send()` ([shortcuts](java/shortcuts.md)). The server-to-client ones are answered ([guide](java/server-requests.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL inside the native library, not by the JDK. |
| **Shape** | A blocking `Client`, closed with try-with-resources. A `Pool` for threads. An `AsyncPool` whose methods return `CompletableFuture`s. |
| **How it is made** | The Rust library of this project behind its [C ABI](c-abi.md), called through the Foreign Function & Memory API (`java.lang.foreign`). No JNI, and no C code of the binding's own. |
| **Needs** | Java 22 or later. The native library `kmipkit_c`: inside the jar from 1.1.0 on, for the five platforms of a release; otherwise the archive of a C release, or built from this repository (Rust 1.94, OpenSSL 3 with its headers, a C compiler: [platforms.md](platforms.md)). The JVM started with `--enable-native-access` ([why](java/install.md#native-access)). |
| **Systems** | 64-bit only. The tests run on Linux x86-64, macOS arm64 and Windows x86-64, with Java 22 and Java 25, on every change ([where it is tested](java/install.md#where-it-is-tested)). |
| **Brings in** | No Java dependency: the jar uses the module `java.base`. Only [`Telemetry`](java/telemetry.md#opentelemetry) needs the OpenTelemetry API, which the program that uses it adds. One native library: the jar's (from 1.1.0 on) uses the system's OpenSSL 3 on Linux if there is one, and its own otherwise and on macOS and Windows; built from source, it links to the system's ([which OpenSSL](releases.md#openssl-in-the-prebuilt-libraries)). |
| **Is not** | Pure Java. A `KeyStore`, or a provider of every `Cipher`: the operations are the server's. The one provider of the JCA, [`KmipProvider`](java/platform-keys.md), signs, and decrypts RSA with OAEP, with keys that stay in the KMS. What is computed in the program is [envelope encryption and the blind index](java/envelope.md), and the hash of a long message to sign. A KMIP server. |
| **State** | Version 1.6.0 (the first stable release was 1.0.0): on Maven Central as `io.github.kmipkit:kmipkit:1.6.0`, tagged `java-v1.6.0`, with a [changelog](../bindings/java/CHANGELOG.md). The jar needs a `kmipkit_c` of the same ABI, released apart as `c-v1.6.0` ([releases](releases.md)). Only a MAJOR version breaks a program, though [a MINOR may be stricter](releases.md#where-a-minor-may-be-stricter). Tested against three real servers so far ([what was tested](interop.md)). See [stability](java/stability.md). |
| **License** | Apache-2.0. |

Using it from another language: [Rust](rust.md), [C](c-abi.md), [C#](csharp.md),
[C++](cpp.md), [Python](python.md), [Go](go.md), [Node.js](node.md).

## Installation

The jar from Maven Central, which from 1.1.0 on carries the native
library for Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows
(x86-64). Maven:

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit</artifactId>
  <version>1.6.0</version>
</dependency>
```

Gradle: `implementation("io.github.kmipkit:kmipkit:1.6.0")`, with
`repositories { mavenCentral() }`
([both, with the JVM flags](java/install.md#in-a-maven-or-gradle-project)).

The JVM is allowed native access, and nothing else is needed:

```bash
java --enable-native-access=ALL-UNNAMED -cp kmipkit-1.6.0.jar:app.jar app.Main
```

On Linux the jar's library uses the system's OpenSSL 3 if it is installed,
and one with OpenSSL inside if not; on macOS and Windows, its own.
`Kmip.openSslVersion()` says which. A library of your own, named with
`-Dkmipkit.library.path`, comes first (up to
1.0.0 it was needed: the jar had none); all of it is in
[installing](java/install.md#finding-the-native-library).

**From source**, for another platform or a commit that is not released:
with Rust, a JDK (22 or later) and Maven (3.9 or later) installed,

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release                     # target/release/libkmipkit_c.so (.dylib, kmipkit_c.dll)
mvn -q -f bindings/java/pom.xml install -DskipTests      # bindings/java/target/kmipkit-1.6.0.jar, and into ~/.m2
```

If the build does not find OpenSSL, see
[troubleshooting](rust/troubleshooting.md#the-build-does-not-find-openssl).

[Installing and running](java/install.md) has the rest: Maven and
Gradle, [the files of a release](java/install.md#from-a-releases-files)
and how to check them, the release build and the debug one, where the
native library is looked for, the native-access flag, the module path,
the systems tested.

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is
[`examples/Quickstart.java`](../bindings/java/examples/Quickstart.java); it
uses nothing of the other examples, so it can be copied as the main class of
a new project.

<!-- java-example: bindings/java/examples/Quickstart.java -->
```java
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * The first request: connect, have the server make a key, read it back and
 * destroy it.
 *
 * <p>This file is a whole program and uses nothing of the other examples, so
 * that it can be copied as the main class of a new project.
 *
 * <pre>
 * KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
 *     java --enable-native-access=ALL-UNNAMED -cp kmipkit-1.6.0.jar Quickstart.java
 * </pre>
 *
 * <p>With a server this library has a profile for, name it in KMIP_PROFILE,
 * the product and then its version: {@code KMIP_PROFILE="Cosmian KMS 5.30.0"}.
 * Without one the client speaks standard KMIP.
 */
public final class Quickstart {
    private Quickstart() {}

    public static void main(String[] arguments) {
        try {
            run();
        } catch (KmipException error) {
            // An error says what happened; its hint, what may fix it.
            System.err.println("error: " + error.getMessage());
            if (error.hint() != null) {
                System.err.println("hint: " + error.hint());
            }
            System.exit(1);
        }
    }

    static void run() {
        // Where the server is, from the environment.
        String host = System.getenv().getOrDefault("KMIP_HOST", "localhost");
        int port = Integer.parseInt(System.getenv().getOrDefault("KMIP_PORT", "5696"));
        ClientOptions options = new ClientOptions().host(host).port(port);

        // Whom to trust (the authority that signed the server's certificate)
        // and who we are (a client certificate and its private key).
        String ca = System.getenv("KMIP_CA");
        if (ca != null) {
            options.caFile(Path.of(ca));
        }
        String certificate = System.getenv("KMIP_CERT");
        String key = System.getenv("KMIP_KEY");
        if (certificate != null && key != null) {
            options.certificateFile(Path.of(certificate)).keyFile(Path.of(key));
        }

        // The server's product and version, if it does not follow KMIP in
        // everything: its profile sets what the client must do for it. A
        // profile the library does not have is an error here, before
        // anything is sent. Without one the client speaks standard KMIP.
        //   options.profile(Profile.find("Cosmian KMS", "5.30.0"));
        String profile = System.getenv("KMIP_PROFILE");
        if (profile != null) {
            int space = profile.lastIndexOf(' ');
            options.profile(Profile.find(space < 0 ? profile : profile.substring(0, space),
                space < 0 ? "" : profile.substring(space + 1)));
        }

        // Connecting agrees on a KMIP version both ends speak. The
        // connection is closed when the try block ends.
        try (Client client = Client.connect(options)) {
            System.out.println("connected, speaking KMIP " + client.version());

            // The server makes a 256-bit AES key and answers with its
            // identifier. A shortcut starts the request, its methods add to
            // it, send() sends it: the same names as Rust's.
            Id id = client.createAesKey(256)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
                .send()
                .uniqueIdentifier();
            System.out.println("created " + id);

            try {
                // Get returns the object. The array is this program's copy of
                // the key: it erases it when it is done with it.
                GetResponse got = client.get(id).send();
                byte[] bytes = client.keyBytes(got.object());
                System.out.println("read it back: " + bytes.length + " bytes of key");
                Arrays.fill(bytes, (byte) 0);
            } finally {
                // Also if what is above fails.
                client.destroy(id).send();
                System.out.println("destroyed " + id);
            }
        }
    }
}
```

**No KMIP server at hand?** The repository has the one its tests use. It
answers *Discover Versions*, *Create*, *Get* and *Destroy*, which is what
this program needs, and the life of a key, its attributes, *Locate*, and an
*Encrypt* and *Decrypt* that are a XOR, keeping its objects in memory
([which](testing.md#the-fake-server)); it is not a KMS. In the clone:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

```text
ready 38797 42069
```

It wrote a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, and listens on the first port (KMIP
over TLS; the second is HTTPS) until its standard input is closed. In
another terminal, with that first port:

```bash
export KMIP_PORT=38797
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=target/release/libkmipkit_c.so \
     -cp bindings/java/target/kmipkit-1.6.0.jar \
     bindings/java/examples/Quickstart.java
```

<!-- output: Quickstart -->
```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

`java` compiles the source file in memory and runs it. `-cp` is the jar,
`-Dkmipkit.library.path` the native library, and `--enable-native-access`
lets the jar call it. The identifier is whatever the server chose; `fake-1`
is what the test server answers.

**Against your server**, the same command with its address and your
certificates:

```bash
export KMIP_HOST=kms.example.com KMIP_PORT=5696
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
```

**A server that does not follow KMIP in everything** needs its profile: the
settings the library has for that product and version, so that the program
itself stays standard. For Cosmian KMS 5.30.0, which writes some attributes
and names its own way, the quickstart takes it from the environment:

```bash
export KMIP_PROFILE="Cosmian KMS 5.30.0"
```

In a program of your own it is one line,
`options.profile(Profile.find("Cosmian KMS", "5.30.0"))`; without it the
client speaks standard KMIP. The products and versions the library has
profiles for, and what each sets, are in
[a server's profile](java/connecting.md#a-servers-profile). When a server
refuses something a profile fixes, the error's hint names the profile.
`client.detectProfile()` asks a server which product it is and names its
profile, only as a suggestion, and a profile the library does not have is
loaded from its file ([detecting and loading](java/connecting.md#detecting-a-servers-profile)).

**When it fails** it says why, and usually what to check:

<!-- error-hint: untrusted -->
```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `ClientOptions`: `ClientOptions.caFile` must be the authority that signed the server's certificate, `ClientOptions.serverName` the name in it if that is not the host, and `ClientOptions.certificateFile` and `ClientOptions.keyFile` the certificate the server expects from this client.
```

That one is a missing `KMIP_CA`. An `UnsatisfiedLinkError` is the native
library not found, and lines that start with `WARNING: A restricted method`
are a missing `--enable-native-access`. These and the others that come up
first are in [troubleshooting](java/troubleshooting.md).

**In a project of your own**, add the dependency of
[Installation](#installation) and start the JVM with
`--enable-native-access`. The jar of Maven Central needs nothing else. A jar
built from the clone has no native library inside: it is the one `mvn install`
put in the local Maven repository, and the JVM is also given
`-Dkmipkit.library.path`, as above. Gradle, the module path and where to put
the native library in a deployment are in
[Installing and running](java/install.md).

## How calls work

A request is started with a shortcut, refined, and sent:

```java
static Id newKey(ClientOptions options) {
    try (Client client = Client.connect(options)) {       // a `Client`: one connection
        CreateResponse response = client
            .createAesKey(256)                            // a shortcut starts the request...
            .name("backups")                              // ...its methods add to it...
            .send();                                      // ...send() exchanges it...
        return response.uniqueIdentifier();               // ...and returns a response record.
    }
}
```

The shortcuts are the Rust client's calls, with the same names in Java's
case (`create_aes_key` is `createAesKey`), for the 24 requests programs
write most ([shortcuts](java/shortcuts.md)). Under each is the request
form, which every one of the sixty-odd operations has: a request class per
operation, with a setter per field of KMIP, given to the method of its
operation. The shortcut above builds exactly this request:

```java
static Id newKeyFromTheRequestForm(ClientOptions options) {
    try (Client client = Client.connect(options)) {
        CreateRequest request = new CreateRequest()       // a request class per operation...
            .objectType(ObjectType.SYMMETRIC_KEY)         // ...with a setter per field of KMIP...
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addName("backups"));
        CreateResponse response = client.create(request); // ...a method per operation exchanges it.
        return response.uniqueIdentifier();
    }
}
```

The request form is for an operation with no shortcut (*Query*, *Export*,
*Derive Key*...), a field no shortcut covers, and code that handles
requests of any operation ([requests](java/requests.md)).

- **`Client`** is one connection to one server. It is made by
  `Client.connect(options)`; `ClientOptions` is where everything about the
  connection is said, once ([every setting](java/settings.md)). It is
  `AutoCloseable`.
- **A request** is a plain object: `CreateRequest`, `GetRequest`... A
  shortcut fills one (`.request()` gives it). Nothing happens until it is
  sent. Before that it can be checked (`.validate()`,
  `client.validateRequest(request)`) and printed (`.preview()`,
  `client.previewRequest(request)`) without a server
  ([diagnostics](java/diagnostics.md)).
- **A response** is a record with the fields the specification gives that
  operation: `response.uniqueIdentifier()`, `response.object()`,
  `response.data()`. It is a copy in Java: it stays valid after the client
  is closed.
- **An error** is a `KmipException`, unchecked: a `KmipServerException` if
  the server answered and refused, a `KmipLibraryException` if there was no
  answer to act on. `error.kind()` says which kind it is, and `error.hint()` what may fix it ([errors](java/errors.md)).
- **The numbers of the protocol** (tags, enumeration values, mask bits) are
  `int` constants in `io.github.kmipkit.spec`: `ObjectType.SYMMETRIC_KEY`,
  `Tag.CRYPTOGRAPHIC_LENGTH`. A structure of KMIP that is not a field of a
  request is an `Item`; the attributes of an object are an `Attributes`
  list ([requests, responses, attributes and items](java/requests.md)).

The names are the specification's in Java's case: *Re-key* is
`client.reKey(key)` and `client.reKey(new ReKeyRequest())`, *Unique
Identifier* is `uniqueIdentifier`. Two names end with `_` because they are keywords of
Java: `client.import_(...)` and `Pkcs11Request.interface_(...)`.

In the pages of this guide, a fragment that is not a whole method takes
these as given: `client` (a connected `Client`), `options` (a
`ClientOptions`), `key`, `privateKey`, `publicKey`, `certificate` and
`wrappingKey` (identifiers, as `String`), `data` and `signature` (`byte[]`)
and `handler` (a `Handler`). The imports are those of `io.github.kmipkit`,
`io.github.kmipkit.spec` and the JDK. Every fragment is compiled by the tests
of the binding ([how](java/internals.md#how-the-documentation-is-checked)).

## Guides

Each starts from a program of
[`bindings/java/examples/`](../bindings/java/examples/README.md) that runs
against any KMIP server.

### Introduction

| To | Read | Program |
|---|---|---|
| Build it, add it to a Maven or Gradle project, start the JVM | [Installing and running](java/install.md) | [`Quickstart.java`](../bindings/java/examples/Quickstart.java) |

### Basic

What almost every program needs.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](java/connecting.md) | [`Connect.java`](../bindings/java/examples/Connect.java) |
| Write the requests programs write most in one line, as in Rust | [Shortcuts: the Rust calls in Java](java/shortcuts.md) | [`KeyLifecycle.java`](../bindings/java/examples/KeyLifecycle.java) |
| Build any request, read a response; attributes; any structure of KMIP | [Requests, responses, attributes and items](java/requests.md) | [`Diagnostics.java`](../bindings/java/examples/Diagnostics.java) |
| Create a key, find it, activate it, rotate it, retire it | [Keys: the life of a key](java/keys.md#the-life-of-a-key) | [`KeyLifecycle.java`](../bindings/java/examples/KeyLifecycle.java) |
| Read and change attributes; find objects with *Locate* | [Keys: attributes](java/keys.md#attributes) | [`KeyLifecycle.java`](../bindings/java/examples/KeyLifecycle.java) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](java/keys.md#importing-and-exporting-keys) | [`WrapExport.java`](../bindings/java/examples/WrapExport.java) |
| Take a password of the program's settings from the KMS | [A secret for the program's settings](java/keys.md#a-secret-for-the-programs-settings) | [`ConfigSecret.java`](../bindings/java/examples/ConfigSecret.java) |
| Have the server issue a certificate | [Keys: certificates](java/keys.md#certificates) | [`Certificate.java`](../bindings/java/examples/Certificate.java) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](java/cryptography.md#encrypt-and-decrypt) | [`Encrypt.java`](../bindings/java/examples/Encrypt.java) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](java/cryptography.md#sign-and-verify) | [`Sign.java`](../bindings/java/examples/Sign.java) |
| Find out why something fails | [Diagnostics](java/diagnostics.md), [the library's logs](java/diagnostics.md#the-librarys-logs), [Troubleshooting](java/troubleshooting.md) | [`Diagnostics.java`](../bindings/java/examples/Diagnostics.java) |

### Operations

A page for each operation of KMIP, with a basic and an advanced example,
its fields and what can go wrong: the ones [the client
sends](java/operations.md), and the ones
[the server sends](java/operations.md#sent-by-the-server).

### Advanced

What a program needs when it grows, or when its server is particular. None
of it is needed to start.

| To | Read | Program |
|---|---|---|
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](java/batches.md) | [`BatchExample.java`](../bindings/java/examples/BatchExample.java) |
| Use the server from several threads, or from virtual threads | [Threads, pools and futures](java/concurrency.md) | [`PoolExample.java`](../bindings/java/examples/PoolExample.java) |
| Send requests without a thread waiting for each: `CompletableFuture` | [Threads, pools and futures](java/concurrency.md#without-blocking-the-asynchronous-pool) | [`AsyncPoolExample.java`](../bindings/java/examples/AsyncPoolExample.java) |
| Measure what a server needs beyond the standard, and write its profile: `Probe.run`, and the command with `java -jar` | [The probe](java/probe.md) | [`ProbeExample.java`](../bindings/java/examples/ProbeExample.java) |
| Receive what a server sends: *Put*, *Notify*, *Query*; stop listening | [Answering the server](java/server-requests.md), [stopping](java/server-requests.md#stopping) | [`ListenerExample.java`](../bindings/java/examples/ListenerExample.java) |
| Talk to a server that reads only some forms: its profile, the settings of a connection, a call or a batch | [Connecting: a server's profile](java/connecting.md#a-servers-profile), [every setting](java/settings.md#server-compatibility), [profiles.md](profiles.md) | [`Profiles.java`](../bindings/java/examples/Profiles.java) |
| Ask a server which profile it needs; load a profile from a file | [Detecting a server's profile](java/connecting.md#detecting-a-servers-profile), [loading one](java/connecting.md#loading-a-profile-from-a-file) | [`Profiles.java`](../bindings/java/examples/Profiles.java) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](java/batches.md#keeping-an-output-on-the-server-ephemeral) | [`ReencryptExample.java`](../bindings/java/examples/ReencryptExample.java) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](java/envelope.md) | [`EnvelopeExample.java`](../bindings/java/examples/EnvelopeExample.java) |
| Mark a column of a database with JPA, so that it is sealed on write and opened on read; find a row by its exact value (from 1.3.0 on) | [Encrypted columns](java/field-encryption.md) | [`FieldEncryptionExample.java`](../bindings/java-spring-boot/examples/src/main/java/example/fields/FieldEncryptionExample.java) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](java/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`Connect.java`](../bindings/java/examples/Connect.java) |
| See calls, latency, failures and the pool's connections in Prometheus, Grafana or any OpenTelemetry backend | [Metrics and traces](java/telemetry.md) | [`TelemetryExample.java`](../bindings/java/examples/TelemetryExample.java) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](java/post-quantum.md) | [`PostQuantumExample.java`](../bindings/java/examples/PostQuantumExample.java) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](java/jwt.md) | [`JwtExample.java`](../bindings/java/examples/JwtExample.java) |
| Give `SSLContext` or `Signature` a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](java/platform-keys.md) | [`TlsKeyExample.java`](../bindings/java/examples/TlsKeyExample.java) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](java/byok.md) | [`ByokExample.java`](../bindings/java/examples/ByokExample.java) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](java/tape.md) | [`TapeExample.java`](../bindings/java/examples/TapeExample.java) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](java/transfer.md) | [`TransferExample.java`](../bindings/java/examples/TransferExample.java) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.3.0 on) | [Certificates that expire, and their renewal](java/agility.md#certificates-that-expire-and-their-renewal) | [`CertificateExpiryExample.java`](../bindings/java-agility/examples/CertificateExpiryExample.java) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.4.0 on) | [What is in the KMS, without policies](java/agility.md#what-is-in-the-kms-without-policies) | [`KmsCbomExample.java`](../bindings/java-agility/examples/KmsCbomExample.java) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](java/request-hook.md) | [`RequestHookExample.java`](../bindings/java/examples/RequestHookExample.java) |
| Change algorithms without changing the program: a policy file says how each key is made and what is refused; rotate and migrate keys; follow the policies of a folder, a KMS or a central server (a package of its own) | [Crypto-agility in Java](java/agility.md), [the format of a policy](agility/policy-format.md) | [`PolicyExample.java`](../bindings/java-agility/examples/PolicyExample.java) |
| Use it in Spring Boot: `kmipkit.*` in `application.yml`, a pool to inject, the envelope, policies and a health indicator (a package of its own) | [Spring Boot](java/spring-boot.md) | [`KmipKitExample.java`](../bindings/java-spring-boot/examples/src/main/java/example/application/KmipKitExample.java) |
| Use what a product adds to KMIP | [Vendor extensions](java/vendors.md) | [`Certificate.java`](../bindings/java/examples/Certificate.java) |

## Reference

| What | Where |
|---|---|
| Every setting, how Java spells it, its default | [java/settings.md](java/settings.md); when to change each: [configuration.md](configuration.md) |
| What happens when a connection is lost; what is sent again; pools | [connections.md](connections.md) |
| Every operation and its method | [java/operations.md](java/operations.md) |
| Every shortcut, with its Rust name | [java/shortcuts.md](java/shortcuts.md); what each fills: [shortcuts.md](shortcuts.md) |
| Every exception, its cause and what to do | [java/errors.md](java/errors.md), [diagnostics.md](diagnostics.md#error-kinds) |
| Closing, threads, callbacks, native memory, what a crash looks like | [java/safety.md](java/safety.md) |
| Secrets in memory and in logs | [java/safety.md](java/safety.md#secrets), [secrets.md](secrets.md) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| What is stable, what may change, supported Java | [java/stability.md](java/stability.md) |
| How the binding is made, generated and tested | [java/internals.md](java/internals.md) |
| Every class, method and constant | The Javadoc, below |

The Javadoc is the reference to search: every operation is a method of
`Client` (the interface `Operations`), every shortcut too (the interface
`Shortcuts`, the classes it returns), every request and response a class of
`io.github.kmipkit`, every tag, enumeration and mask of the specification a
constant of `io.github.kmipkit.spec`. It is published with the jar, as
`kmipkit-1.6.0-javadoc.jar` on Maven Central (and in the GitHub release
`java-v1.6.0`), which an IDE attaches by itself, as it does the sources
jar. The project hosts no Javadoc web site. To read it in a browser, build
it from a clone and open `bindings/java/target/reports/apidocs/index.html`:

```bash
mvn -q -f bindings/java/pom.xml javadoc:javadoc
```

## Switching to another library

A program that wants to be able to move to another library keeps this one behind an
interface of its own with the few things it does (`encrypt`, `decrypt`,
`newKey`...); [adoption](evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)
shows how. Nothing in the library works against that: identifiers are text,
and keys and data come out as `byte[]`. What stays on the other side of the
server (the keys, their names and attributes) is KMIP's, not this library's:
any other KMIP client reads it.
