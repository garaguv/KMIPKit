# Connecting

Part of the [C# guide](../csharp.md). The program to start from is
[`Connect.cs`](../../bindings/csharp/examples/Connect.cs): it connects with
mutual TLS and prints which KMIP versions, operations and object types the
server offers. Run it first against a new server; if it works, the certificates
are right.

Everything about a connection is said once, in a `ClientOptions`, and
`Client.Connect` reads it:

```csharp
static void Connect()
{
    var options = new ClientOptions("kms.example.com")
        .WithCaFile("ca.pem")                   // whom to trust
        .WithCertificateFile("client.pem")      // who we are
        .WithKeyFile("client.key");
    using var client = Client.Connect(options);
    Console.WriteLine($"speaking KMIP {client.Version.Label()}");
}
```

That is TTLV over TLS on port 5696, which every KMIP server offers. A server
that does not follow KMIP in everything also needs its profile, one line more
([a server's profile](#a-servers-profile)):

```csharp
static Client ToCosmian(ClientOptions options) =>
    Client.Connect(options.WithProfile(Profile.Find("Cosmian KMS", "5.30.0")));
```

The rest of this page is what to add when the server wants something else. Every
property and fluent `With...` setter, with its default, is in
[settings](settings.md); when to change each is in
[configuration.md](../configuration.md).

The options are read when the client is made. Changing the `ClientOptions`
afterwards changes nothing in a client that already exists; the same options can
make several clients.

## OpenSSL, not .NET's TLS

TLS is done by OpenSSL inside the native library. So:

- `System.Net.Security.SslStream`, `HttpClientHandler`, and `X509Store` take no
  part.
- The Windows or macOS OS certificate store is not consulted automatically via
  .NET APIs. "The system's authorities" below are the ones OpenSSL finds on the
  machine (`SSL_CERT_FILE`, `SSL_CERT_DIR`, and OpenSSL's default directory).
- Certificates and keys are given as PEM files/bytes, or as a PKCS#12 archive
  (`.p12`, `.pfx`). If you have an `X509Certificate2`, export it to PEM
  (`ExportCertificatePem()`) or PKCS#12 (`Export(X509ContentType.Pkcs12, password)`).
- .NET proxy settings (`HttpClient.DefaultProxy`, `HTTP_PROXY`) do not apply.

## The server's certificate

The client verifies the server's certificate and that it is for the host it
connected to. That is always on; what can be said is against what:

| The server's certificate is signed by | Say |
|---|---|
| An authority OpenSSL trusts on the system | Nothing. |
| Your own authority, in a PEM file | `.WithCaFile("ca.pem")`. Then only that authority is trusted, not the system's. |
| The same, held in memory | `.WithCaPem(bytes)` |

When the certificate is for another name than the one used to connect (an IP
address, a tunnel), say the name it is for:

```csharp
var byAddress = new ClientOptions("10.0.0.7")
    .WithCaFile("ca.pem")
    .WithServerName("kms.internal");
```

`.WithInsecureSkipVerification(true)` accepts any certificate. The connection is
then encrypted but not authenticated: whoever can intercept it reads and changes
every message. It is for tests against servers with throwaway certificates, and
for nothing else.

## Client certificates: mutual TLS

Most KMIP servers identify the user by the certificate the client presents. The
certificate and its private key are given in one of three forms:

```csharp
// Two PEM files: the certificate (followed by its chain, if any) and its
// private key.
var files = new ClientOptions("kms.example.com")
    .WithCertificateFile("client.pem")
    .WithKeyFile("client.key");

// The same, held in memory.
byte[] certificatePem = File.ReadAllBytes("client.pem");
byte[] keyPem = File.ReadAllBytes("client.key");
var memory = new ClientOptions("kms.example.com")
    .WithCertificatePem(certificatePem)
    .WithKeyPem(keyPem);

// A PKCS#12 archive (.p12, .pfx) and its password.
byte[] archive = File.ReadAllBytes("client.p12");
var pkcs12 = new ClientOptions("kms.example.com")
    .WithPkcs12(archive, "the password");
```

A PEM private key that is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`) needs its
passphrase:

```csharp
var encrypted = new ClientOptions("kms.example.com")
    .WithCertificateFile("client.pem")
    .WithKeyFile("client-encrypted.key")
    .WithKeyPassphrase(Environment.GetEnvironmentVariable("KMIP_KEY_PASSPHRASE"));
```

Without `KeyPassphrase`, an encrypted key fails with `KmipLibraryException` of
kind `ErrorKind.Configuration` at once, with a hint naming the setting: nothing
prompts on the terminal. An unencrypted key ignores it.

Files are read when connecting, not when the options are built, so a missing or
invalid file throws `KmipLibraryException` (`ErrorKind.Configuration`) from
`Client.Connect`.

`ClientOptions` clones any byte arrays it is given and keeps them (along with
passwords and passphrases) for as long as it is reachable; `ToString()` shows
none of them ([secrets](safety.md#secrets)).

### When the files are read

A client reads the CA, certificate and key files once, when it opens its first
connection, and builds OpenSSL's context from them; subsequent connections
(reconnection after a drop, per-request connections, other connections in a
pool) reuse that context without re-reading disk
([performance](../performance.md#connections)). A certificate renewed on disk is
picked up by clients and pools connected afterwards.
With [`CrlFile`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

TLS 1.2 and 1.3 are accepted, with the cipher suites OpenSSL offers by default.
KMIP allows nothing older than 1.2, so nothing older can be requested.

```csharp
var only13 = new ClientOptions("kms.example.com")
    .WithMinimumTlsVersion(TlsVersion.Tls1_3)
    .WithCipherSuites("TLS_AES_256_GCM_SHA384");                    // TLS 1.3

var old = new ClientOptions("kms.example.com")
    .WithCipherList("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256");   // TLS 1.2
```

Both lists use OpenSSL syntax, not .NET `TlsCipherSuite` names. The library
leaves the default choice to OpenSSL
([decision 0008](../decisions/0008-tls-with-openssl.md)).

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe even if
a quantum computer can later break the curve. The library offers the groups
OpenSSL offers by default (with OpenSSL 3.5 or later, that includes
`X25519MLKEM768`). Telling it which groups to offer, and checking which one was
agreed on, is a setting:

```csharp
var hybrid = new ClientOptions("kms.example.com")
    .WithGroups("X25519MLKEM768:x25519");       // hybrid first, x25519 if not
```

```csharp
static string? AgreedGroup(Client client) =>
    // Null: no connection open. TlsDetails also has Version and CipherSuite.
    client.TlsDetails()?.Group;                 // "X25519MLKEM768"
```

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or OpenSSL's
  aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have throws
  `ErrorKind.Configuration` when connecting. With only hybrid groups, a server
  that has none of them refuses TLS 1.3; but TLS 1.2, allowed by default, can
  still agree on a key exchange without any group (RSA, finite-field
  Diffie-Hellman), which is not post-quantum. To require a hybrid group, set the
  minimum to TLS 1.3 as well (`.WithMinimumTlsVersion(TlsVersion.Tls1_3)`), and
  check the group agreed on (`client.TlsDetails()`).
- **The group agreed on** is read from the connection, with the version and the
  cipher suite. It has the same names, and a group with none is its number
  (`0x11ee`). `Group` is null when TLS 1.2 used RSA key transport or
  finite-field Diffie-Hellman. Over HTTPS, the details are those of the last
  connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

An `AsyncPool` has it too (`pool.TlsDetails()`, from 1.4.0 on): what was agreed on for its
connection used last, which is known from the moment the pool is made.

### Signature algorithms

`SignatureAlgorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```csharp
options.SignatureAlgorithms = "ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256";
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `ErrorKind.Configuration` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `CrlFile` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```csharp
options.CrlFile = "ca.crl";
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`ErrorKind.Tls`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `InsecureSkipVerification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`CrlPem` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `CrlFile`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `DisableTlsSessionReuse` makes a whole handshake for every connection:

```csharp
options.DisableTlsSessionReuse = true;
```

From 1.6.0 on.

### Check the settings before connecting

`ClientOptions.CheckTls` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration:

```csharp
try
{
    options.CheckTls();
}
catch (KmipException error)
{
    // key_file: KMIPKit: a setting cannot be used: cannot read the file ...
    Console.Error.WriteLine($"{error.Values?.Setting}: {error.Message}");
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

```csharp
var overHttps = new ClientOptions("kms.example.com")
    .WithPort(9998)
    .WithHttps(true)                // POST to /kmip; .WithHttpsPath("/other") for another
    .WithEncoding(Encoding.Json);   // or Encoding.Xml; Encoding.Ttlv if omitted
```

The library sends any of the three encodings over either transport. Which
combinations a server accepts depends on the server: Eviden KMS 5.30.0, for
example, accepts TTLV over both and JSON over HTTPS only
([interop.md](../interop.md)). An unsupported combination shows as a closed
connection, an HTTP status or a timeout
([troubleshooting](troubleshooting.md#the-first-request-fails-or-hangs)).

The HTTPS requests are performed by the native library, not `HttpClient`.

## A server's profile

The library writes what KMIP specifies unless told otherwise. What a known
server needs beyond that is its **profile**: the settings that one product at
one version needs, each with its rationale
([profiles.md](../profiles.md#profiles)). Choose it per connection by product
and version:

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

```csharp
static Client Cosmian()
{
    var options = new ClientOptions("kms.example.com")
        .WithPort(9998)
        .WithHttps(true)
        .WithEncoding(Encoding.Json)
        .WithCaFile("ca.pem")
        .WithCertificateFile("client.pem")
        .WithKeyFile("client.key")
        .WithProfile(Profile.Find("Cosmian KMS", "5.30.0"));
    return Client.Connect(options);
}
```

`Profile.Find` knows only the versions the profile was prepared for: any other
throws `KmipLibraryException` with `ErrorKind.InvalidArgument`, whose message
lists the known versions so the program can choose one explicitly before
connecting.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

A program talking to several servers creates one `Client` for each with its
server's profile, and sends the same calls to all of them without branching on
the server. Settings on `ClientOptions` override the profile, and a
[`Call`](requests.md#more-than-the-fields-a-call) or
[batch](batches.md#the-settings-of-a-batch) overrides `ClientOptions`:

```csharp
static void TwoServers(ClientOptions cosmianOptions, ClientOptions otherOptions, CreateRequest request)
{
    using var cosmian = Client.Connect(cosmianOptions.WithProfile(Profile.Find("Cosmian KMS", "5.30.0")));
    using var other = Client.Connect(otherOptions);          // no profile: standard KMIP
    foreach (var client in new[] { cosmian, other })
    {
        client.Create(request);                              // each as its server needs
    }
    // One request with its mask written as its number, whatever the connection says.
    other.Send(request, new Call().WithMaskNames(MaskNames.Number));
}
```

[`examples/Profiles.cs`](../../bindings/csharp/examples/Profiles.cs) is a
complete runnable program demonstrating two servers, profile detection, loading
an external profile file, and per-call overrides.

A program can inspect what every built-in or loaded profile sets and why via
`Profile.All()`, `profile.Entries()`, and `profile.Settings()`:

```csharp
static void Explain()
{
    foreach (Profile profile in Profile.All())
    {
        Console.WriteLine($"{profile} ({profile.Name})");
        foreach (ProfileEntry entry in profile.Entries())
        {
            Console.WriteLine($"  {entry.Setting} = {entry.Value}, since {entry.Since}: {entry.Note.Reason}");
        }
    }
    Settings cosmian = Profile.Find("Cosmian KMS", "5.30.0").Settings();
}
```

Every setting, its default and precedence are in
[settings](settings.md#server-compatibility).

### Detecting a server's profile

A program that does not know which server it is talking to can ask it.
`client.DetectProfile()` sends one *Query* (*Query Server Information*) and
returns a `DetectedProfile`: what the server reports about itself, and any
matching profile, built-in or [loaded](#loading-a-profile-from-a-file)
([profiles.md](../profiles.md#detecting-the-profile-of-a-server)). **It only
suggests**: the connection continues unchanged, and no connection ever calls it
automatically. The program decides whether to reconnect with the suggested
profile:

```csharp
static Client WithItsProfile(ClientOptions options)
{
    var client = Client.Connect(options);
    DetectedProfile detected = client.DetectProfile();
    Console.WriteLine(detected);   // the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
    Profile? profile = detected.Profile;
    if (profile is null)
    {
        return client;             // standard KMIP
    }
    client.Dispose();
    return Client.Connect(options.WithProfile(profile));
}
```

| `DetectedProfile` | |
|---|---|
| `VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion` | Trimmed strings reported by the server; `null` if omitted. |
| `Version` | Parsed `major.minor.patch` version, or `null`. |
| `Product` | Recognized product name (e.g. `"Cosmian KMS"`), or `null`. |
| `Profiles`, `Profile` | Exact matching profiles (loaded profiles before built-in ones); `Profile` is the first or `null`. |
| `Nearest` | When there is no exact match, the profile of the nearest **older** known version, or `null`. Never applied automatically: only the program can choose to try it. |
| `Text`, `ToString()` | Human-readable one-sentence summary. |

`DetectedProfile` is a managed copy with nothing to dispose. `AsyncPool` offers
`await pool.DetectProfileAsync(cancellationToken)` without blocking
([concurrency](concurrency.md)).

With a `QueryResponse` already in hand, `Profile.Identify(answer)` runs the same
matching locally, reading only `VendorIdentification` and `ServerInformation`:

```csharp
QueryResponse answer = await pool.QueryAsync(
    new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
DetectedProfile detected = Profile.Identify(answer);
Console.WriteLine(detected);
```

`profile.Identifies()` returns a `ProfileIdentifies` record
(`VendorIdentification`, `ServerName`, `ProductName`, `VersionFrom`), or `null`
if the profile cannot be auto-detected.

### Loading a profile from a file

A server the library has no profile for, or a version it has not measured, can
load a YAML profile file at run time ([profiles/format.md](../profiles/format.md)):

```csharp
static Client Acme(ClientOptions options)
{
    Profile acme = Profile.FromFile("acme-kms.yaml", "2.4.1");
    return Client.Connect(options.WithProfile(acme));
}
```

| `Profile` | |
|---|---|
| `FromFile(path, version)`, `FromString(text, version)` | Load the profile from a file or string into the process registry and return it at `version`. |
| `Load(path)`, `LoadText(text)` | Load all versions from a file or string so `Profile.Find` and `DetectProfile` can use them. |
| `Validate(text)` | Validate profile YAML text without loading it or comparing against existing profiles. |
| `BuiltIn`, `Source` | Whether the profile is built into `kmipkit_c` (`false` if loaded), and its measurement provenance. |

- **Strictly validated**: invalid YAML or missing files throw
  `KmipLibraryException` with `ErrorKind.InvalidArgument`, naming the file,
  line, column and key.
- **Process-wide**: once loaded, a profile lives for the rest of the process and
  is visible to `Profile.Find`, `Profile.All()`, `DetectProfile()`, and error
  hints from any thread.
- **No silent overwrites**: loading an identical profile returns the first one;
  conflicting definitions for an existing product and version are refused,
  but for a built-in one that sets nothing (from 1.6.1 on). At
  most 256 profile files can be loaded per process.
- **Wire settings only**: a profile sets only the settings under
  [server compatibility](settings.md#server-compatibility) — never TLS,
  credentials, host, port, `IdentifierCheck` or `KeepUnreadAnswer`.

## User names, passwords and other credentials

Besides a client certificate, a server may require a KMIP credential in every
request. Given to `ClientOptions`, it is sent with every call:

```csharp
var withPassword = new ClientOptions("kms.example.com")
    .WithCredential("ana", "the password");
```

Other KMIP credential types (device, attestation, one-time password, hashed
password, ticket and, in KMIP 3.0, password and certificate) are built as `Item` structures and given to the options too,
one call for each (from 1.4.0 on):

```csharp
var asDevice = new ClientOptions("kms.example.com")
    .WithCredential(Item.Structure(Tag.Credential,
        Item.Enumeration(Tag.CredentialType, CredentialType.Device),
        Item.Structure(Tag.CredentialValue, Item.Text(Tag.DeviceSerialNumber, "SN-0042"))));
```

Every connection made with the options sends them: those of a `Pool` or an
`AsyncPool`, and those opened again after a failure.

A credential the program gets later, such as the ticket of a *Login*, is added
to a connected client:

```csharp
Item ticket = client.Login(new LoginRequest()).Ticket!;
var cred = Item.Structure(Tag.Credential,
    Item.Enumeration(Tag.CredentialType, CredentialType.Ticket),
    Item.Structure(Tag.CredentialValue, ticket));
client.AddCredential(cred);
```

`client.RemoveCredential(cred)` stops sending it and returns `true` if at least
one matching credential was removed (for example after `Logout`). An `AsyncPool`
has both methods too, for every thread that shares it
([changing the pool](concurrency.md#changing-the-asynchronous-pool)). With a
`Pool`, add it to each client it lends, where it lasts until the client is
returned.

`ClientOptions.ToString()` prints `Password=<set>`, and no preview or trace ever
prints a *Password*.

## The KMIP version

By default `Client.Connect` asks the server which versions it speaks (*Discover
Versions*) and takes the first of its list, its order of preference, that the client allows. You can narrow or pin it:

```csharp
// Accept only 2.0 or 2.1, the one the server lists first.
var narrowed = new ClientOptions("kms.example.com")
    .WithVersions(KmipVersion.V2_0, KmipVersion.V2_1);

// Pin 2.1 without sending Discover Versions.
var fixedVersion = new ClientOptions("kms.example.com")
    .WithVersion(KmipVersion.V2_1);
```

`client.Version` reports the negotiated `KmipVersion` (`client.Version.Label()`
gives `"2.0"`, `"2.1"`, or `"3.0"`). Every version the server advertises —
including older ones like 1.4 — can be read from `DiscoverVersions`:

```csharp
var versions = client.DiscoverVersions(new DiscoverVersionsRequest()).ProtocolVersions;
foreach (Item v in versions ?? [])
{
    Console.WriteLine(v.ProtocolVersionValue());
}
```

The API is identical across versions. Anything absent from the negotiated
version is refused locally before sending, with a `KmipLibraryException` where
`IsNotInVersion` is `true` ([versioning.md](../versioning.md)).

## What the server supports

```csharp
QueryResponse answer = client.Query(new QueryRequest()
    .WithQueryFunctions([QueryFunction.QueryOperations, QueryFunction.QueryObjects]));
foreach (uint op in answer.Operations ?? [])
{
    Console.WriteLine(Kmip.ValueName(Tag.Operation, op));
}
```

`Connect.cs` prints this along with the versions. An unsupported operation
throws `KmipServerException` (`ErrorKind.Server`) with
`ResultReason == ResultReason.OperationNotSupported`.

## Timeouts, retries and reconnection

By default a client waits 30 seconds for each read and write
(`WithTimeout`, `WithConnectTimeout`), bounds a whole exchange to 120 seconds
(`WithExchangeTimeout`), reconnects automatically when a connection drops, and
retries read-only requests once. The rules are in
[connections.md](../connections.md); every timeout and retry knob is in
[settings](settings.md#timeouts).

```csharp
var patient = new ClientOptions("kms.example.com")
    .WithConnectTimeout(TimeSpan.FromSeconds(2))
    .WithTimeout(TimeSpan.FromSeconds(10))
    .WithExchangeTimeout(TimeSpan.FromSeconds(60))
    .WithRetry(Retry.Of(4, TimeSpan.FromMilliseconds(100)));
```

Initial connection is attempted once by default. If your service may start
before the KMS is ready, configure `WithConnectRetry`:

```csharp
var starting = new ClientOptions("kms.example.com")
    .WithConnectRetry(Retry.Of(5, TimeSpan.FromMilliseconds(500))); // 0.5, 1, 2, 4, 8 s
```

A synchronous request blocks inside native code and cannot be cancelled
mid-flight; `Timeout` and `ExchangeTimeout` bound the wait. One of an
`AsyncPool` takes a `CancellationToken`
([threads](concurrency.md#a-request-cannot-be-interrupted)).

## Closing

`Client` implements `IDisposable`: open it with `using`. Disposing sends a clean
TLS close_notify alert ([connections.md](../connections.md#closing)) and frees
the native handle. See [safety](safety.md#closing) for what `Dispose()` waits
for and how finalizers act as a safety net.

## Custom transports

`Client.Connect` covers TLS and HTTPS. For anything else (a tunnel, a test
double, or a custom transport), implement `ITransport` — one `Exchange(byte[])`
method taking a request and returning the response, both in TTLV unless it says
another encoding, plus an optional `Dispose()` — and pass it to `Client.Over`:

```csharp
using var client = Client.Over(new LoopbackTransport(handler), KmipVersion.V3_0);

sealed class LoopbackTransport(Handler handler) : ITransport
{
    public byte[] Exchange(byte[] request) => Kmip.Respond(handler, request).Bytes;
}
```

Passing `null` for `version` negotiates with *Discover Versions*. An exception
thrown by `Exchange` (or returning `null`) fails the call with
`KmipLibraryException`, closes the transport immediately via `Dispose()`, and
marks the client closed for further calls (`ErrorKind.Connection`). The request
`byte[]` passed to `Exchange` is wiped with `CryptographicOperations.ZeroMemory`
as soon as `Exchange` returns or throws, because it may contain key material:
copy anything that must outlive the call ([secrets](safety.md#secrets)).

A transport that finds, before it writes anything, that it cannot send (a
message too large for the tunnel, a tunnel that is not up yet) says so with
`new KmipException(ErrorKind.Configuration, why)`. The call fails with that
kind and `NothingWasSent` is true. The transport is not closed: the next call
uses it. From 1.5.0 on.

Whatever else `exchange` throws is `ErrorKind.Connection` in the call, and the
transport is closed. `new KmipException(kind, why)` of another kind that a
connection fails with is that of the call too, from 1.6.0 on: `Timeout`, `Tls`
(the handshake failed, so that nothing was sent), `Http` and `InvalidResponse`. A
`TimeoutException`, or a `SocketException` of `SocketError.TimedOut`, alone or inside what a
stream or an `HttpClient` throws for it, is `Timeout`.

A client created with `Client.Over` cannot reconnect or retry on its own.
`Exchange` runs synchronously on the calling thread inside the native call
([what such a callback may do](safety.md#functions-the-library-calls)).

The rest is optional: members of `ITransport` with a default. From 1.4.0 on.

| Member | What it says | Without it |
|---|---|---|
| `Encoding` | `Json` or `Xml`: `Exchange` is given that text, and what it returns is read as it. The library translates, with the names and settings of the client. | TTLV |
| `TlsDetails` | What TLS agreed on for the connection the transport opened, for `client.TlsDetails()`. Asked each time that is. | Null |
| `LimitNextExchange(timeout)` | Called before `Exchange` for a call with `WithExchangeTimeout`, with what that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `Exchange`, and returns true. | Such a call fails with `Configuration`, nothing sent |
| `Receive()` and `Reply(response)`, of the interface `IResponder` | The next request of the server (null: it closed the connection) and the response to it, for [`client.Serve`](server-requests.md): the class implements `ITransport` and `IResponder`. | `Serve` fails with `Configuration`, nothing sent |
| `MaxMessageSize` and `MaxDepth`, of `IResponder` | The largest request `Receive` may give, and its deepest nesting. A larger one ends `Serve`. Asked once, by `Over`. From 1.5.0 on. | 16 MiB and 64 levels |
| `MaxMessageItems`, of `IResponder` | The most items of such a request, counting each structure and each field. Asked once, by `Over`. From 1.6.0 on. | 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more |

A transport over a stream reads the first 8 bytes of the answer, asks `Kmip.MessageLength(header)`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

For an `AsyncPool` there is `IAsyncTransport`, whose `ExchangeAsync` returns the
answer as a `Task<byte[]>`, with the same `Encoding` and `TlsDetails`. The pool
keeps the time of each call itself, and tells it to `LimitNextExchange(timeout)`,
which returns nothing here:
[over a transport of your own](concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own).
