# Connecting

Part of the [Java guide](../java.md). The program to start from is
[`Connect.java`](../../bindings/java/examples/Connect.java): it connects with
mutual TLS and prints which KMIP versions, operations and object types the
server offers. Run it first against a new server; if it works, the
certificates are right.

Everything about a connection is said once, in a `ClientOptions`, and
`Client.connect` reads it:

```java
static void connect() {
    ClientOptions options = new ClientOptions()
        .host("kms.example.com")
        .caFile(Path.of("ca.pem"))                   // whom to trust
        .certificateFile(Path.of("client.pem"))      // who we are
        .keyFile(Path.of("client.key"));
    try (Client client = Client.connect(options)) {
        System.out.println("speaking KMIP " + client.version());
    }
}
```

That is TTLV over TLS on port 5696, which every KMIP server offers. A
server that does not follow KMIP in everything also needs its profile, one
line more ([a server's profile](#a-servers-profile)):

```java
static Client toCosmian(ClientOptions options) {
    return Client.connect(options.profile(Profile.find("Cosmian KMS", "5.30.0")));
}
```

The rest of this page is what to add when the server wants something else. Every
setter, with its default, is in [settings](settings.md); when to change each
is in [configuration.md](../configuration.md).

The options are read when the client is made. Changing the `ClientOptions`
afterwards changes nothing in a client that exists; the same options can
make several clients.

## OpenSSL, not the JDK's TLS

TLS is done by OpenSSL inside the native library. So:

- `javax.net.ssl` takes no part: no `SSLContext`, `KeyStore`, `TrustManager`,
  and none of the `javax.net.ssl.*` or `jdk.tls.*` system properties.
- The JDK's trust store (`cacerts`) is not read. "The system's authorities"
  below are the ones OpenSSL finds on the machine (`SSL_CERT_FILE`,
  `SSL_CERT_DIR`, its default directory).
- Certificates and keys are given as PEM, or as a PKCS#12 archive. A JKS
  key store is not read: export it to PKCS#12 with `keytool`.
- A security provider registered in the JVM (a FIPS provider, an HSM
  provider) is not used. What OpenSSL does is configured as OpenSSL is.

## The server's certificate

The client verifies the server's certificate and that it is for the host it
connected to. That is always on; what can be said is against what:

| The server's certificate is signed by | Say |
|---|---|
| An authority the system trusts | Nothing. |
| Your own authority, in a PEM file | `.caFile(Path.of("ca.pem"))`. Then only that authority is trusted, not the system's. |
| The same, held in memory | `.caPem(bytes)` |

When the certificate is for another name than the one used to connect (an IP
address, a tunnel), say the name it is for:

```java
ClientOptions byAddress = new ClientOptions()
    .host("10.0.0.7")
    .caFile(Path.of("ca.pem"))
    .serverName("kms.internal");
```

`.insecureSkipVerification(true)` accepts any certificate. The connection is
then encrypted but not authenticated: whoever can intercept it reads and
changes every message. It is for tests against servers with throwaway
certificates, and for nothing else.

## Client certificates: mutual TLS

Most KMIP servers identify the user by the certificate the client presents.
The certificate and its private key are given in one of three forms:

```java
// Two PEM files: the certificate (followed by its chain, if any) and its
// private key.
ClientOptions files = new ClientOptions().host("kms.example.com")
    .certificateFile(Path.of("client.pem"))
    .keyFile(Path.of("client.key"));

// The same, held in memory.
byte[] certificatePem = Files.readAllBytes(Path.of("client.pem"));
byte[] keyPem = Files.readAllBytes(Path.of("client.key"));
ClientOptions memory = new ClientOptions().host("kms.example.com")
    .certificatePem(certificatePem)
    .keyPem(keyPem);

// A PKCS#12 archive (.p12, .pfx) and its password.
byte[] archive = Files.readAllBytes(Path.of("client.p12"));
ClientOptions pkcs12 = new ClientOptions().host("kms.example.com")
    .pkcs12(archive, "the password");
```

A PEM private key that is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`) needs
its passphrase:

```java
ClientOptions encrypted = new ClientOptions().host("kms.example.com")
    .certificateFile(Path.of("client.pem"))
    .keyFile(Path.of("client-encrypted.key"))
    .keyPassphrase(System.getenv("KMIP_KEY_PASSPHRASE"));
```

Without `keyPassphrase`, an encrypted key is a `KmipException` of kind
`CONFIGURATION` at once, with a hint that names the setting: nothing asks
for the passphrase on the terminal. A key that is not encrypted ignores
it.

Files are read when connecting, not when the options are built, so a file
that is missing or not PEM is a `KmipException` of `Client.connect`, of the
kind `CONFIGURATION`.

`ClientOptions` keeps what it was given (the arrays are copied, the
password and the passphrase are `String`s) for as long as it is reachable,
and `toString()` shows none of it ([secrets](safety.md#secrets)).

### When the files are read

A client reads the files of the authorities and of its certificate and key
once, when it opens its first connection, and makes OpenSSL's context from
them; the connections it opens after (again after one is lost, one for
each request, the others of a pool) use that context, without reading the
files or the system's authorities again
([performance](../performance.md#connections)). A certificate renewed on
disk is used by the clients and pools connected after.
With [`crlFile`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

TLS 1.2 and 1.3 are accepted, with the cipher suites OpenSSL offers by
default. KMIP allows nothing older than 1.2, so nothing older can be asked
for.

```java
ClientOptions only13 = new ClientOptions().host("kms.example.com")
    .minimumTlsVersion(TlsVersion.TLS_1_3)
    .cipherSuites("TLS_AES_256_GCM_SHA384");                    // TLS 1.3
ClientOptions old = new ClientOptions().host("kms.example.com")
    .cipherList("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256");   // TLS 1.2
```

Both lists are in OpenSSL's format, not the JDK's names. The library leaves
the default choice to OpenSSL
([decision 0008](../decisions/0008-tls-with-openssl.md)).

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe
even if a quantum computer can later break the curve. The library offers
the groups OpenSSL offers by default (with OpenSSL 3.5 or later, that
includes `X25519MLKEM768`). Telling it which groups to offer, and checking
which one was agreed on, is a setting:

```java
ClientOptions hybrid = new ClientOptions().host("kms.example.com")
    .groups("X25519MLKEM768:x25519");           // hybrid first, x25519 if not
```

```java
static Optional<String> agreedGroup(Client client) {
    // Empty: no connection open. TlsDetails also has version() and cipherSuite().
    return client.tlsDetails().flatMap(TlsDetails::group);  // "X25519MLKEM768"
}
```

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or
  OpenSSL's aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have is an
  error of the kind `ErrorKind.CONFIGURATION` when connecting. With only
  hybrid groups, a server that has none of them refuses TLS 1.3; but TLS
  1.2, allowed by default, can still agree on a key exchange without any
  group (RSA, finite-field Diffie-Hellman), which is not post-quantum. To
  require a hybrid group, set the minimum to TLS 1.3 as well
  (`.minimumTlsVersion(TlsVersion.TLS_1_3)`), and check the group agreed on
  (`client.tlsDetails()`).
- **The group agreed on** is read from the connection, with the version and
  the cipher suite. It has the same names, and a group with none is its
  number (`0x11ee`). There is no group when TLS 1.2 used RSA key transport
  or finite-field Diffie-Hellman. Over HTTPS, the details are those of the
  last connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

An `AsyncPool` has it too (`pool.tlsDetails()`, from 1.4.0 on): what was agreed on for its
connection used last, which is known from the moment the pool is made.

### Signature algorithms

`signatureAlgorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```java
options.signatureAlgorithms("ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256");
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `ErrorKind.CONFIGURATION` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `crlFile` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```java
options.crlFile(Path.of("ca.crl"));
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`ErrorKind.TLS`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `insecureSkipVerification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`crlPem` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `crlFile`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `disableTlsSessionReuse` makes a whole handshake for every connection:

```java
options.disableTlsSessionReuse(true);
```

From 1.6.0 on.

### Check the settings before connecting

`ClientOptions.checkTls` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration:

```java
try {
    options.checkTls();
} catch (KmipException error) {
    // key_file: KMIPKit: a setting cannot be used: cannot read the file ...
    System.err.println(error.values().map(ErrorValues::setting).orElse("") + ": " + error.getMessage());
}
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## HTTPS, JSON and XML

A server may take messages as HTTPS requests, and in JSON or XML instead of
TTLV. Each is one line, and nothing else in the program changes. The port is 5696 if it is not said, as over TLS;
Eviden KMS (formerly Cosmian KMS) has HTTPS on 9998, as here:

```java
ClientOptions overHttps = new ClientOptions().host("kms.example.com")
    .port(9998)
    .https(true)                   // POST to /kmip; .httpsPath("/other") for another
    .encoding(Encoding.JSON);      // or Encoding.XML; TTLV if not said
```

The library sends any of the three encodings either way. Which combinations
a server takes is the server's to say: Eviden KMS 5.30.0, for one, takes
TTLV over both and JSON over HTTPS only ([interop.md](../interop.md)). A
combination the server does not offer shows as a closed connection, an HTTP
status or a timeout
([troubleshooting](troubleshooting.md#the-first-request-fails-or-hangs)).

The HTTPS requests are made by the native library too, not by
`java.net.http`: no proxy setting of the JVM applies.

A server that reads JSON or XML but not every form KMIP allows is talked to
with its profile, or with the setting it needs
([below](#a-servers-profile)).

## A server's profile

The library writes what KMIP says unless told otherwise. What a known
server needs beyond that is its **profile**: the settings that one product
at one version needs, each with its reason
([profiles.md](../profiles.md#profiles)). It is chosen per connection, by
the product and its version:

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

```java
static Client cosmian() {
    ClientOptions options = new ClientOptions()
        .host("kms.example.com")
        .port(9998).https(true).encoding(Encoding.JSON)
        .caFile(Path.of("ca.pem"))
        .certificateFile(Path.of("client.pem"))
        .keyFile(Path.of("client.key"))
        .profile(Profile.find("Cosmian KMS", "5.30.0"));
    return Client.connect(options);
}
```

`Profile.find` knows only the versions the profile was prepared for: any
other throws `KmipException` of kind `INVALID_ARGUMENT`, whose message
names the versions it knows, for the program to choose one explicitly. For
a program that reads the server from its configuration, it says so before
anything connects.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

A program that talks to several servers makes one client for each, each
with its server's profile, and the same calls go to all of them: it never
asks which server it is talking to. A setting of the options comes before
the profile, and a [`Call`](requests.md#how-this-request-is-written) or a
[batch](batches.md#the-settings-of-a-batch) before the options:

```java
static void twoServers(ClientOptions cosmianOptions, ClientOptions otherOptions, CreateRequest request) {
    try (Client cosmian = Client.connect(cosmianOptions.profile(Profile.find("Cosmian KMS", "5.30.0")));
         Client other = Client.connect(otherOptions)) {          // no profile: the standard
        for (Client client : List.of(cosmian, other)) {
            client.create(request);                              // each as its server needs
        }
        // One request with its mask written as its number, whatever the connection says.
        other.send(request, new Call().maskNames(MaskNames.NUMBER));
    }
}
```

A whole program that does this is
[`examples/Profiles.java`](../../bindings/java/examples/Profiles.java): two
servers, one as KMIP says and one with the profile of Eviden KMS 5.30.0,
the same code for both, and one request with a setting of its own. The
second server is named by `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` and
`KMIP_PROFILE` ([the examples](../../bindings/java/examples/README.md#running-them)):

<!-- java-example: bindings/java/examples/Profiles.java -->
```java
import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Talk to two servers that need different things, with the same code.
 *
 * <p>Each server gets its own {@code ClientOptions}; one of them a server
 * profile, the settings the library keeps for a product at a version (masks
 * written as numbers, enumeration values in hexadecimal... for Cosmian KMS
 * 5.30.0). The code that uses them never asks which server it talks to. One
 * request then says something of its own, before what its connection says.
 * Each server is also asked which product it is, and which profile there is
 * for it: only a suggestion, which the program prints.
 *
 * <pre>
 * KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
 *     java ... examples/Profiles.java
 * </pre>
 *
 * <p>The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
 * that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
 * (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
 * JSON), with the profile KMIP_PROFILE names: the product and its version
 * (Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
 * first (docs/profiles/format.md), which KMIP_PROFILE can then name.
 */
public final class Profiles {
    private Profiles() {}

    public static void main(String[] arguments) {
        try {
            for (Map.Entry<String, ClientOptions> server : servers().entrySet()) {
                System.out.println(server.getKey() + ":");
                try (Client client = Client.connect(server.getValue())) {
                    // What the server says it is, and its profile: the
                    // program decides whether to use it.
                    System.out.println("  " + client.detectProfile());
                    use(client);
                }
            }
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }

    /** Each server, by what the program calls it, with its options. */
    static Map<String, ClientOptions> servers() {
        Map<String, ClientOptions> servers = new LinkedHashMap<>();
        servers.put("the standard", Common.standardOptions());

        // A profile the library does not have, from a file.
        String file = Common.variable("KMIP_PROFILE_FILE");
        if (file != null) {
            Profile.load(Path.of(file));
        }

        String named = Common.variable("KMIP_PROFILE");
        named = named != null ? named : "Cosmian KMS 5.30.0";
        int space = named.lastIndexOf(' ');
        // A profile the library does not have, or a version it was not
        // prepared for, is an error here, before anything is sent: its message
        // names the versions the library knows.
        Profile profile = Profile.find(space < 0 ? named : named.substring(0, space),
            space < 0 ? "" : named.substring(space + 1));
        ClientOptions profiled = Common.standardOptions().profile(profile);
        String port = Common.variable("KMIP_PROFILE_PORT");
        if (port != null) {
            profiled.port(Common.port(port));
        }
        if (Common.variable("KMIP_PROFILE_HTTPS") != null) {
            profiled.https(true).encoding(Encoding.JSON);
        }
        servers.put(profile.toString(), profiled);
        return servers;
    }

    /** The same work, whatever the server: create a key, read it back, destroy it. */
    static void use(Client client) {
        int usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
        Id key = Common.createAesKey(client, Common.uniqueName("profiles"), usage);
        try {
            // One request may say more than its connection: this one keeps
            // apart the attributes of the answer it cannot read, instead of
            // failing (UnreadableAttributes.KEEP), whatever the server's profile
            // says.
            GetResponse got = client.get(key)
                .keyFormat(KeyFormatType.RAW)
                .call(new Call().unreadableAttributes(UnreadableAttributes.KEEP))
                .send();
            byte[] bytes = got.object() != null ? client.keyBytes(got.object()) : new byte[0];
            System.out.println("  created a key of " + 8 * bytes.length + " bits and read it back");
            Arrays.fill(bytes, (byte) 0);
        } finally {
            Common.retire(client, key);
        }
    }
}
```

Against the test server of the repository, its HTTPS port as the second
server:

<!-- output: Profiles -->
```text
the standard:
  the server does not say which product it is
  created a key of 256 bits and read it back
Cosmian KMS 5.30.0:
  the server does not say which product it is
  created a key of 256 bits and read it back
```

That is what the test server says (`kmipkit-test-server`), which does not
say which product it is. Eviden KMS 5.30.0 says it, and the line is
`the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0`
([detecting a server's profile](#detecting-a-servers-profile)).

What a profile sets, and why, a program reads too: `Profile.all()` lists
every profile the library has, and `entries()` gives each setting with the
note that explains it, `settings()` the same as one
[`Settings`](settings.md#settings-as-one-value):

```java
static void explain() {
    for (Profile profile : Profile.all()) {
        System.out.println(profile + " (" + profile.name() + ")");
        for (Profile.Entry entry : profile.entries()) {
            System.out.println("  " + entry.setting() + " = " + entry.value() + ", since " + entry.since()
                + ": " + entry.note().reason());
        }
    }
    Settings cosmian = Profile.find("Cosmian KMS", "5.30.0").settings();   // maskNames NUMBER...
}
```

Every setting, the default and who may change it are in
[settings](settings.md#server-compatibility).

### Detecting a server's profile

A program that does not know which server it talks to can ask it.
`client.detectProfile()` sends one *Query* (*Query Server Information*)
and gives a `Profile.Detected`: what the server says it is, and the
profile there is for it, built in or
[loaded](#loading-a-profile-from-a-file)
([profiles.md](../profiles.md#detecting-the-profile-of-a-server)).
**It only suggests**: the connection goes on exactly as it was, no setting
changes, and no connection ever asks this by itself. The program decides
whether to connect again with the profile:

```java
static Client withItsProfile(ClientOptions options) {
    Client client = Client.connect(options);
    Profile.Detected detected = client.detectProfile();
    System.out.println(detected);   // the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
    Profile profile = detected.profile();
    if (profile == null) {
        return client;              // as KMIP says
    }
    client.close();
    return Client.connect(options.profile(profile));
}
```

| `Profile.Detected` | |
|---|---|
| `vendorIdentification()`, `serverName()`, `productName()`, `serverVersion()` | What the server wrote, without the spaces around it; null for what it did not say. |
| `version()` | The *Server Version*, when it is `major.minor.patch`; null otherwise. |
| `product()` | The product a profile recognises in the answer (`"Cosmian KMS"`), or null. |
| `profiles()`, `profile()` | The profiles prepared for that product at that version, loaded ones first; `profile()` is the first, or null. Mostly one. |
| `nearest()` | When there is none for that version, the profile of the nearest **older** one, or null. Never a profile for this server: a newer server may have fixed what it works around, or broken something else. Only the program can decide to try it. |
| `toString()` | All of it in one sentence, for people. |

It is a copy, with nothing to close. A refusal of *Query*, or an answer
that cannot be read, is a `KmipException`, as for any call.
`pool.detectProfile()` does the same on an [`AsyncPool`](concurrency.md),
without waiting: a `CompletableFuture`, which fails as a request of the
pool does.

```java
static void detectThroughAnAsyncPool(AsyncPool pool) {
    pool.detectProfile().thenAccept(System.out::println);
}
```

With an answer to *Query* the program already has (from a
[`Pool`](concurrency.md), an `AsyncPool`, or a *Query* of its own),
`Profile.identify(answer)` gives the same: only *Vendor Identification*
and *Server Information* are read.

```java
static void identifyFromAPool(AsyncPool pool) {
    pool.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)))
        .thenApply(Profile::identify)
        .thenAccept(System.out::println);
}
```

How each profile recognises its product is `profile.identifies()`: a
`Profile.Identifies` with the `vendorIdentification()` (`"cosmian"`), the
`serverName()` and `productName()` it compares (null when it does not),
and where the version is read, `versionFrom()`
(`Profile.VersionFrom.SERVER_VERSION`); null for a profile that cannot be
detected. Texts are compared whole, without regard to ASCII case.

### Loading a profile from a file

A server the library has no profile for, or a version it has not
measured, gets a profile as a file, in the format of the built-in ones
([profiles/format.md](../profiles/format.md)), loaded at run time:

```java
static Client acme(ClientOptions options) {
    Profile acme = Profile.fromFile(Path.of("acme-kms.yaml"), "2.4.1");
    return Client.connect(options.profile(acme));
}
```

| `Profile` | |
|---|---|
| `fromFile(path, version)`, `fromString(text, version)` | Load the profile in the file, or in the text, and give it at that version. |
| `load(path)`, `loadText(text)` | Load it, every version, without giving one: `Profile.find` names it after. |
| `validate(text)` | Checks the text as loading would, without loading it, and without comparing it with the profiles the library has. |
| `builtIn()`, `source()` | Whether a profile is built into the library (false: loaded), and where what it sets was measured (the `source` of its file). |

- **The file is checked as strictly as a built-in profile**: a file may
  come from anyone. A refusal is a `KmipException` of the kind
  `INVALID_ARGUMENT` whose message names the file and, for what is wrong
  in its text, the line, the column and the key (`the profile
  acme-kms.yaml was refused: line 14, column 12: settings[0].value: ...`);
  a file that cannot be read, or a version it does not have, is the same
  kind. A version the file does not have leaves the profile loaded, at
  the versions it has.
- **A loaded profile belongs to the library** for as long as the program
  runs: `Profile.find`, `Profile.all()` (after the built-in ones),
  `detectProfile()` and the hints of the errors see it as they see the
  built-in ones. It is never freed nor changed, and can be used from any
  thread.
- **Loading the same profile twice gives the first**, an equal `Profile`.
  A profile of a product and version the library already has is refused
  unless it says exactly the same: a loaded profile never replaces one, but
  for a built-in one that sets nothing (from 1.6.1 on).
  At most 256 profile files are loaded in one program.
- **A profile sets only the settings of
  [server compatibility](settings.md#server-compatibility)**: never TLS,
  credentials, the host, the port, `identifierCheck` or
  `keepUnreadAnswer`.

## User names, passwords and other credentials

Besides the certificate, a server may ask for a credential in every request.
Given to the options, it is sent with each one:

```java
ClientOptions withPassword = new ClientOptions().host("kms.example.com")
    .credential("ana", "the password");
```

The other kinds KMIP defines (device, attestation, one-time password, hashed
password, ticket and, in KMIP 3.0, password and certificate) are built as the *Credential* structure they are, and given
to the options too, one call for each (from 1.4.0 on):

```java
ClientOptions asDevice = new ClientOptions().host("kms.example.com")
    .credential(Item.structure(Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
        Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042"))));
```

Every connection made with the options sends them: those of a `Pool` or an
`AsyncPool`, and those opened again after a failure.

A credential the program gets later is added to a client that is connected. A
ticket comes from the server:

```java
Item ticket = client.login(new LoginRequest()).ticket();
client.addCredential(Item.structure(Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
    Item.structure(Tag.CREDENTIAL_VALUE, ticket)));
```

`client.removeCredential(credential)` stops sending it, and says whether
there was one: a program does this with the ticket of a *Login* after its
*Logout*. An `AsyncPool` has both methods too, for every thread that shares
it ([changing the pool](concurrency.md#changing-the-asynchronous-pool)). With
a `Pool`, add it to each client it lends, where it lasts until the client is
given back.

`toString()` of the options says `password=<set>`, and no preview or trace
shows a *Password*.

## The KMIP version

By default `Client.connect` asks the server which versions it speaks
(*Discover Versions*) and uses the first of its list that the client has too. The program can
narrow that:

```java
// One of these two only, the one the server lists first.
ClientOptions narrowed = new ClientOptions().host("kms.example.com")
    .versions(KmipVersion.V2_0, KmipVersion.V2_1);
// This one, without asking.
ClientOptions fixed = new ClientOptions().host("kms.example.com")
    .version(KmipVersion.V2_1);
```

`client.version()` says which one the connection speaks. All those the
server lists, those this library does not speak too, are in its answer to
*Discover Versions*, which `ProtocolVersion` reads:

```java
List<ProtocolVersion> listed = ProtocolVersion.all(
    client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions());
System.out.println("the server speaks KMIP " + listed);    // [2.1, 2.0, 1.4]
```

The methods are the same in every version. What a version does not have is refused before it is
sent, with a `KmipException` whose `isNotInVersion()` is true
([versioning.md](../versioning.md)).

## What the server supports

```java
QueryResponse answer = client.query(new QueryRequest().queryFunctions(List.of(
    QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS)));
for (int operation : answer.operations()) {
    System.out.println(Kmip.valueName(Tag.OPERATION, operation));
}
```

`Connect.java` prints this and the versions. A server answers an operation
it does not have with a `KmipException` of the kind `SERVER`, whose
`resultReason()` is `ResultReason.OPERATION_NOT_SUPPORTED`.

## Timeouts, retries and reconnection

A client waits 30 seconds for each read and write unless told otherwise
(`.timeout(Duration)`, `.connectTimeout(Duration)`; `.exchangeTimeout(Duration)`
bounds a whole exchange), opens its connection
again when it is lost, and by default sends again only the requests that only
read.
The rules are in [connections.md](../connections.md); the setters, which
of them applies to what and which wins, in [settings](settings.md#timeouts).

```java
ClientOptions patient = new ClientOptions().host("kms.example.com")
    .connectTimeout(Duration.ofSeconds(2))
    .timeout(Duration.ofSeconds(10))
    .exchangeTimeout(Duration.ofSeconds(60))
    .retry(Retry.of(4, Duration.ofMillis(100)));
```

Connecting is tried once: a server that is not listening yet, or whose TLS
is not ready, is an error of `Client.connect` at once. A program that may
start before its server says how long to keep trying, with the same
`Retry`; each attempt is a `RETRYING` event of the trace
([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)):

```java
ClientOptions starting = new ClientOptions().host("kms.example.com")
    .connectRetry(Retry.of(5, Duration.ofMillis(500)));   // 0.5, 1, 2, 4, 8 s
```

A thread waiting in a request is waiting in native code:
`Thread.interrupt()` does not wake it. The timeouts are what bound the
wait: `exchangeTimeout` a whole exchange, `timeout` each read and write; a
request of an `AsyncPool` is cancelled with its future
([threads](concurrency.md#a-request-cannot-be-interrupted)).

## Closing

`Client` is `AutoCloseable`: open it in a try-with-resources. Closing tells
the server first, as TLS asks
([connections.md](../connections.md#closing)), and frees the native memory
of the client. What closing waits for, and what happens to a client that is
never closed, is in [safety](safety.md#closing).

## Custom transports

`Client.connect` covers TLS and HTTPS. For anything else (a tunnel, a test
double, a transport the library does not have) implement `Transport`, one
method that takes a request message and returns the response message, both in
TTLV unless it says another encoding, and give it to `Client.over`:

```java
static Client loopBack(Handler handler) {
    return Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V3_0);
}
```

The version is the one to speak; null asks the other end with *Discover
Versions*. What the transport throws fails the request, as a `KmipException`
with its message; so does an answer of null, with the message
`Transport.exchange returned null`. The `byte[]` the transport is handed is
filled with zeros as soon as `exchange` returns or throws, since it holds
the whole message, key material included: copy what must outlive the
call ([secrets](safety.md#secrets)). A client made this way was given its connection and
cannot open another: it does not reconnect and repeats nothing. Once an
exchange fails (the transport throws, or answers null), the transport is
closed at once (`Transport.close()`), and every
later call of the client fails with the kind `CONNECTION` without sending
anything: make a new client over a new transport then. An answer that
comes back keeps the transport, even one that cannot be read (the call
fails with `INVALID_RESPONSE`). Otherwise the client closes the transport
when it is closed; either way `close()` is called once.

A transport that finds, before it writes anything, that it cannot send (a
message too large for the tunnel, a tunnel that is not up yet) says so with
`new KmipException(ErrorKind.CONFIGURATION, why)`. The call fails with that
kind and `nothingWasSent()` is true. The transport is not closed: the next
call uses it. From 1.5.0 on.

Whatever else `exchange` throws is the kind `CONNECTION` in the call, and the
transport is closed. `new KmipException(kind, why)` of another kind that a
connection fails with is that of the call too, from 1.6.0 on: `TIMEOUT`, `TLS`
(the handshake failed, so that nothing was sent), `HTTP` and `INVALID_RESPONSE`. A
`SocketTimeoutException`, a `TimeoutException` or an `HttpTimeoutException` is `TIMEOUT`.

The method runs on the thread that called the client, inside the call:
[what such a function may do](safety.md#functions-the-library-calls).

The rest is optional: methods of `Transport` with a default. From 1.4.0 on.

| Method | What it says | Without it |
|---|---|---|
| `encoding()` | `JSON` or `XML`: `exchange` is given that text, and what it returns is read as it. The library translates, with the names and settings of the client. | TTLV |
| `tlsDetails()` | What TLS agreed on for the connection the transport opened, for `client.tlsDetails()`. Asked each time that is. | Empty |
| `limitNextExchange(timeout)` | Called before `exchange` for a call with `Call.exchangeTimeout`, with what that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `exchange`, and returns true. | Such a call fails with `CONFIGURATION`, nothing sent |
| `receive()` and `reply(response)`, of the interface `Responder` | The next request of the server (null: it closed the connection) and the response to it, for [`client.serve`](server-requests.md): the class implements `Transport` and `Responder`. | `serve` fails with `CONFIGURATION`, nothing sent |
| `maxMessageSize()` and `maxDepth()`, of `Responder` | The largest request `receive` may give, and its deepest nesting. A larger one ends `serve`. Asked once, by `over`. From 1.5.0 on. | 16 MiB and 64 levels |
| `maxMessageItems()`, of `Responder` | The most items of such a request, counting each structure and each field. Asked once, by `over`. From 1.6.0 on. | 262,144, or one for each 64 bytes of `maxMessageSize` if that is more |

A transport over a stream reads the first 8 bytes of the answer, asks `Kmip.messageLength(header)`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

For an `AsyncPool` there is `AsyncTransport`, whose `exchange` returns the
answer as a `CompletionStage`, with the same `encoding()` and `tlsDetails()`.
The pool keeps the time of each call itself, and tells it to
`limitNextExchange(timeout)`, which returns nothing here:
[over a transport of your own](concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own).
