# Every setting

Part of the [C# guide](../csharp.md). Every property and fluent setter of
`ClientOptions`, `ListenerOptions`, `Call`, `Batch`, `Settings` and `Naming`,
with its default. The semantics and defaults match every other language:
[configuration.md](../configuration.md) explains when to change each; this page
shows how C# spells them.

```csharp
static Pool OpenPool()
{
    var options = new ClientOptions("kms.example.com")
        .WithCaFile("ca.pem")
        .WithCertificateFile("client.pem")
        .WithKeyFile("client.key")
        .WithTimeout(TimeSpan.FromSeconds(10))
        .WithConnectTimeout(TimeSpan.FromSeconds(2))
        .WithRetry(Retry.Of(4, TimeSpan.FromMilliseconds(100))
            .WithBackoff(2)
            .MaxDelay(TimeSpan.FromSeconds(2))
            .WithAlso(Operation.Encrypt))
        .WithConnection(ConnectionMode.Persistent)
        .WithPoolWait(TimeSpan.FromSeconds(5));
    return Pool.Open(options, 8);
}
```

A program setting only `Host` and certificates gets: port 5696, TTLV straight
over TLS 1.2+, the KMIP version the server prefers of those both speak, a persistent reconnecting
connection, 30 s read/write timeout, 120 s exchange timeout, and one automatic
retry of read-only requests.

Every `With...` method returns the instance for chaining; one that takes a `bool`
can be called without it, which is `true` (not `WithKeepPayloads` of a `Batch`). Most settings are also a property of
the same name (`Host`, `Port`, `Timeout`, etc.). Those of a `Batch` are not, nor
the `ExchangeTimeout` and the `KeepUnreadAnswer` of a `Call`. Anywhere else
`KeepUnreadAnswer` is read-only, as are the lists (`Versions`, `Vendors`,
`Extensions`): their methods set them.
Options are read when `Client.Connect`, `Pool.Open`, or `AsyncPool.Open` is
called.

## Server address and client identity

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Host` / `WithHost(string)` | required | Hostname, IPv4 address, or bare IPv6 address (`::1`, `fe80::1%eth0`). Never include a port or brackets; invalid hosts fail with `ErrorKind.Configuration`. |
| `Port` / `WithPort(int)` | `5696` | Server TCP port (`1..65535`; out-of-range throws `ArgumentOutOfRangeException`). |
| `CaFile` / `WithCaFile(string?)` | OpenSSL system CAs | Path to a PEM file of trusted CA certificates. Replaces system CAs when set. Several go in one PEM, one after another. A revocation list in it is refused: that goes in `CrlFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `CaFiles` / `WithCaFiles(params string[])` | None | More such files: the authorities of all of them are trusted. From 1.5.0 on. |
| `CaPem` / `WithCaPem(byte[]?)` | `null` | Trusted CA certificates in PEM format in memory. |
| `CertificateFile` / `WithCertificateFile(string?)`, `KeyFile` / `WithKeyFile(string?)` | `null` | Paths to client certificate chain and private key PEM files. |
| `CertificatePem` / `WithCertificatePem(byte[]?)`, `KeyPem` / `WithKeyPem(byte[]?)` | `null` | Client certificate chain and private key PEM bytes in memory. |
| `Pkcs12`, `Pkcs12Password` / `WithPkcs12(byte[]?, string?)` | `null` | Client certificate and key as a PKCS#12 archive and password (`null` if unprotected). |
| `KeyPassphrase` / `WithKeyPassphrase(string?)` | `null` | Passphrase for an encrypted PEM private key; without it, an encrypted key fails with `ErrorKind.Configuration`. |
| `ServerName` / `WithServerName(string?)` | `Host` (IPv6 without zone) | TLS SNI and certificate hostname when different from `Host`. |
| `InsecureSkipVerification` / `WithInsecureSkipVerification(bool)` | `false` | Disables server certificate verification. For tests only. |
| `AllowCommonName` / `WithAllowCommonName(bool)` | `false` | Take by its *Common Name* a certificate that has no host name in its *Subject Alternative Name*, for a server with an old one. Without it, the name of the server is looked for only in the second ([decision 0095](../decisions/0095-the-name-of-the-server-as-rfc-9525-says.md)). From 2.0.0 on. |
| `Username`, `Password` / `WithCredential(string?, string?)` | `null` | KMIP *Username and Password* credential sent with every request. |
| `Credentials` / `WithCredential(Item)` | none | More credentials, of any type, sent with every request: *Credential* structures ([how](connecting.md#user-names-passwords-and-other-credentials)). From 1.4.0 on. |

See [Connecting](connecting.md) for usage examples.

## Timeouts

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Timeout` / `WithTimeout(TimeSpan?)` | 30 seconds | How long each read and each write on the socket may take, and the whole TLS handshake; TCP connect too, unless `ConnectTimeout` is set. |
| `ConnectTimeout` / `WithConnectTimeout(TimeSpan?)` | `Timeout` | TCP connect timeout per resolved address. |
| `ExchangeTimeout` / `WithExchangeTimeout(TimeSpan?)` | 120 seconds | Total deadline for one full request+response exchange (writing request and reading entire response). Can also be overridden per call via `Call.WithExchangeTimeout` or `Batch.WithExchangeTimeout`. |
| `PoolWait` / `WithPoolWait(TimeSpan?)` | 30 seconds without any coming back | Maximum wait in `Pool.Acquire()` before throwing `ErrorKind.PoolTimeout`. |

How `TimeSpan?` values are interpreted:

| Value | `Timeout`, `ConnectTimeout`, `ExchangeTimeout` | `PoolWait` |
|---|---|---|
| `null` | Library default. | Library default (30 seconds without any coming back). |
| Negative (`TimeSpan.FromSeconds(-1)`) | Wait forever (no timeout bound). | Wait forever. |
| `TimeSpan.Zero` | Refused with `ArgumentOutOfRangeException`. | Does not wait. |
| Positive < 1 ms | Rounded up to 1 ms. | Rounded up to 1 ms. |

## Retries

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Retry` / `WithRetry(Retry?)` | once, immediately, read-only operations | Retry policy when a connected client loses its connection. |
| `ConnectRetry` / `WithConnectRetry(Retry?)` | `null` (single attempt) | Retry policy while establishing the initial connection ([connections.md](../connections.md#connecting-to-a-server-that-is-not-ready)). `Also` is ignored here. |
| `HeaderFields` / `WithHeaderFields(HeaderFields?)` | `null`: none | Fields of the header of every request, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |

`Retry` builders and methods:

| Member | Default | Meaning |
|---|---|---|
| `Retry.Never()` | `0` attempts | No retries. Anything else said of it is refused when connecting. |
| `Retry.Times(uint attempts)` | `0` ms delay | Retry up to `attempts` times immediately. |
| `Retry.Of(uint attempts, TimeSpan delay)` | | Retry up to `attempts` times starting with `delay`. |
| `.Delay(TimeSpan)` | `0` ms | Initial wait before the first retry, in whole milliseconds: less than one, but not zero, is one. A negative one throws `ArgumentOutOfRangeException`. |
| `.WithBackoff(uint multiplier)` | `2` | Exponential backoff factor (`1` = fixed delay). Zero throws `ArgumentOutOfRangeException`. |
| `.MaxDelay(TimeSpan)` | 30 s | Cap on backoff delay. Zero is no wait; a negative one throws `ArgumentOutOfRangeException`. |
| `.WithAlso(params uint[] operations)` | none | Additional `KmipKit.Spec.Operation` codes allowed to be retried beyond read-only operations. |

## Connections

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Connection` / `WithConnection(ConnectionMode?)` | `ConnectionMode.Persistent` | Reuse the connection across requests (`Persistent`) or open/close per request (`PerRequest`). |
| `Https` / `WithHttps(bool)` | `false` (raw TLS) | Send KMIP messages in HTTPS `POST` requests. |
| `HttpsPath` / `WithHttpsPath(string?)` | `"/kmip"` | Request path. It turns `Https` on by itself. |
| `Encoding` / `WithEncoding(Encoding?)` | `Encoding.Ttlv` | Wire encoding: `Encoding.Ttlv`, `Encoding.Json`, or `Encoding.Xml`. |

Pool capacity is passed as the `size` argument to `Pool.Open(options, size)` and
`AsyncPool.Open(options, size)`.

## What is accepted

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Versions` / `WithVersions(params KmipVersion[])` | `V2_0`, `V2_1`, `V3_0` | Allowed KMIP versions (empty negotiates the one the server prefers). |
| `Version` / `WithVersion(KmipVersion?)` | `null`: one of `Versions` is agreed on | The KMIP version to speak, without *Discover Versions*; `Versions` does nothing then. From 1.5.0 on. |
| `MaxMessageSize` / `WithMaxMessageSize(nuint)` | 16 MiB (`0` = default) | Maximum accepted response size in bytes. |
| `MaxDepth` / `WithMaxDepth(nuint)` | 64 (`0` = default) | Maximum nesting depth (capped at 128 to prevent stack overflow). |
| `MaxMessageItems` / `WithMaxMessageItems(nuint)` | 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more (`0` = default) | The most items a response may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `MinimumTlsVersion` / `WithMinimumTlsVersion(TlsVersion?)` | `TlsVersion.Tls1_2` | Oldest TLS version accepted (`Tls1_2` or `Tls1_3`). |
| `MaximumTlsVersion` / `WithMaximumTlsVersion(TlsVersion?)` | newest OpenSSL supports | Newest TLS version offered. |
| `CipherList` / `WithCipherList(string?)` | OpenSSL default | OpenSSL TLS 1.2 cipher list. |
| `CipherSuites` / `WithCipherSuites(string?)` | OpenSSL default | OpenSSL TLS 1.3 cipher suites. |
| `Groups` / `WithGroups(string?)` | OpenSSL default | Key exchange groups to offer, in OpenSSL's format (`"X25519MLKEM768:x25519"`); `client.TlsDetails()` says which one was agreed on ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)). |
| `SignatureAlgorithms` / `WithSignatureAlgorithms(string?)` | OpenSSL default | The signature algorithms of the handshake, by OpenSSL's names (`"ecdsa_secp384r1_sha384"`), of the server and of this client ([signature algorithms](connecting.md#signature-algorithms)). From 1.5.0 on. |
| `CrlFile` / `WithCrlFile(string?)` | Nothing is checked | A PEM file with the revocation lists of every authority of the server's chain; a certificate that was revoked, or that cannot be checked, does not connect ([revoked certificates](connecting.md#revoked-certificates)). From 1.5.0 on. |
| `CrlFiles` / `WithCrlFiles(params string[])` | None | More such files, each read again for each connection: the lists of all of them count. From 1.6.0 on. |
| `CrlPem` / `WithCrlPem(byte[]?)` | Nothing is checked | The same lists, in memory. With `CrlFile` too, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. |
| `DisableTlsSessionReuse` / `WithDisableTlsSessionReuse(bool)` | `false` | Make a whole TLS handshake for every connection, instead of offering the server the TLS session of an earlier one ([what is kept](connecting.md#reusing-tls-sessions)). From 1.6.0 on. |

## Server compatibility

Where servers diverge from strict KMIP, the default is strict standard behavior
([interop.md](../interop.md#standard-first-flexible-on-request)). Precedence
order: **`Call` / `Batch` > `ClientOptions` > `Profile` > standard defaults**
([profiles.md](../profiles.md#in-each-language)):

```csharp
static Client Cosmian(ClientOptions options)
{
    Profile profile = Profile.Find("Cosmian KMS", "5.30.0");
    return Client.Connect(options
        .WithProfile(profile)
        .WithEnumerationNames(EnumerationNames.ByName)); // overrides profile
}
```

| `Profile` member | Meaning |
|---|---|
| `Profile.All()` | All built-in and runtime-loaded profiles. |
| `Profile.Find(product, version)` | Look up by display name (`"Cosmian KMS"`) or snake_case name (`"cosmian_kms"`) and exact `major.minor.patch` version. |
| `Product`, `Version`, `Name`, `BuiltIn`, `Source` | Profile metadata. |
| `Identifies()` | `ProfileIdentifies?` describing how the server identifies itself in *Query*. |
| `Vendor()` | Associated `Vendor` (versioned when applicable), or `null`. |
| `Entries()` | `IReadOnlyList<ProfileEntry>` (`Setting`, `Value`, `ValueName`, `Since`, `Until`, `Note`). |
| `Settings()` | Combined `Settings` declared by this profile. |
| `Negotiation()` | `Negotiation?` specified by this profile, or `null`. |

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Profile` / `WithProfile(Profile?)` | `null` (standard) | Applies all compatibility settings and vendor table for a known product and version. |
| `TagNames` / `WithTagNames(TagNames?)` | `TagNames.ByName` | JSON/XML tag format: `ByName` or `Hexadecimal`. |
| `EnumerationNames` / `WithEnumerationNames(EnumerationNames?)` | `EnumerationNames.ByName` | JSON/XML enumeration format: `ByName` or `Hexadecimal`. |
| `MaskNames` / `WithMaskNames(MaskNames?)` | `MaskNames.ByName` | JSON/XML bitmask format: `ByName` (`"Encrypt\|Decrypt"`) or `Number` (`12`). |
| `ExtensionNames` / `WithExtensionNames(ExtensionNames?)` | `ExtensionNames.Hexadecimal` | JSON/XML vendor item format: `Hexadecimal` or `ByName`. |
| `JsonNumbers` / `WithJsonNumbers(JsonNumbers?)` | `JsonNumbers.Number` | JSON integer/boolean format: `Number` or `Hexadecimal`. |
| `JsonDateTimes` / `WithJsonDateTimes(JsonDateTimes?)` | `JsonDateTimes.Text` | JSON Date-Time format: ISO-8601 `Text` or `Hexadecimal`. |
| `StructureTypes` / `WithStructureTypes(StructureTypes?)` | `StructureTypes.Omitted` | Whether JSON/XML structures carry an explicit type (`Written` or `Omitted`). |
| `XmlNamespace` / `WithXmlNamespace(XmlNamespace?)` | `XmlNamespace.Omitted` | Whether XML messages carry `urn:oasis:tc:kmip:xmlns` (`Written` or `Omitted`). |
| `TextReading` / `WithTextReading(TextReading?)` | `TextReading.Lenient` | Whether a response in JSON or XML may also use a name that differs from KMIP's only in underscores or in upper and lower case, or a short hexadecimal number; `Strict` reads only the Profiles' forms. |
| `UnreadableAttributes` / `WithUnreadableAttributes(UnreadableAttributes?)` | `UnreadableAttributes.Fail` | On malformed response attributes: `Fail` or `Keep` (placed in `Response.UnreadAttributes`). |
| `IdentifierCheck` / `WithIdentifierCheck(IdentifierCheck?)` | `IdentifierCheck.Match` | Verify single-object responses echo the requested Unique Identifier (`Match` or `Off`; [decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). |
| `Negotiation` / `WithNegotiation(Negotiation?)` | `Negotiation.UnreadableIsRefusal` | During *Discover Versions*, treat unreadable answers as version refusal (`UnreadableIsRefusal`) or fail immediately (`OnlyRefusals`). Connection-only. |
| `Vendors` / `WithVendor(Vendor)` | none (or profile's) | Register a vendor extension product ([vendor extensions](vendors.md)). |
| `WithSettings(Settings)` | | Applies all non-null fields from a `Settings` instance. |

The settings of how JSON and XML are written and read have no effect over TTLV.
`UnreadableAttributes`, `IdentifierCheck`, `KeepUnreadAnswer`, `Negotiation` and
`Vendors` have it in every encoding.

### Settings as one value

`Settings` bundles the twelve settings shared by `ClientOptions`, `Call`,
`Batch`, and `Client.SetSettings` (`TagNames`, `EnumerationNames`, `MaskNames`,
`ExtensionNames`, `JsonNumbers`, `JsonDateTimes`, `StructureTypes`,
`XmlNamespace`, `TextReading`, `UnreadableAttributes`, `IdentifierCheck`, and
`KeepUnreadAnswer`). Use `settings.Or(fallback)` to merge defaults:

```csharp
var numbers = new Settings()
    .WithMaskNames(MaskNames.Number)
    .WithEnumerationNames(EnumerationNames.Hexadecimal);
Settings merged = new Settings().WithMaskNames(MaskNames.ByName).Or(numbers);
options.WithSettings(merged);
```

## Tracing and diagnostics

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `Trace` / `WithTrace(Action<Event>?)` | `null` | Callback invoked for every request, response, reconnection, retry, and failure ([diagnostics](diagnostics.md#tracing-every-exchange)). |
| `RequestHook` / `WithRequestHook(Func<Item, Verdict>?)` | `null` | Function asked about every request before it leaves: send it, refuse it, or send it with fields added ([checking requests](request-hook.md)). |
| `KeepUnreadAnswer` / `WithKeepUnreadAnswer(int?)` | `null` (off) | Maximum bytes kept of an unreadable response in `KmipException.UnreadAnswer` ([below](#an-answer-that-cannot-be-read)). `0` disables over a connection default; negative throws `ArgumentOutOfRangeException`. |

### An answer that cannot be read

When a server answer arrives whole but cannot be decoded as KMIP,
`WithKeepUnreadAnswer(bytes)` retains up to `bytes` (capped at
`UnreadAnswer.Max`, 1 MiB) inside `KmipLibraryException.UnreadAnswer`:

```csharp
using var client = Client.Connect(options.WithKeepUnreadAnswer(4096));
```

| Value | Effect |
|---|---|
| `null` | Inherit next level (off at connection level). |
| `0` | Explicitly disable (useful on `Call` or `Batch` to override a connection setting). |
| Positive `int` | Keep up to that many bytes (capped at 1 MiB). |
| Negative `int` | Throws `ArgumentOutOfRangeException`. |

Off by default and never enabled by any profile because an unreadable answer may
contain keys or passwords. Call `error.UnreadAnswer?.Erase()` after inspection
([secrets](safety.md#secrets)).

## Changing a connected client

After `Client.Connect`, these methods update the connection for subsequent
calls (on a `Pool`-lent `Client`, changes revert when the client is disposed):

| `Client` method | Effect |
|---|---|
| `SetSettings(Settings)` | Overrides compatibility settings from now on; unset fields stay unchanged. |
| `Settings()` | Returns the effective `Settings` currently in force. |
| `AddCredential(Item)` | Appends a KMIP Credential sent on subsequent requests. |
| `RemoveCredential(Item)` | Removes all matching credentials; returns `true` if any were removed. |
| `AddVendor(Vendor)` | Enables a vendor extension product on this connection. |
| `SetTrace(Action<Event>?)` | Installs, replaces, or clears (`null`) the trace callback. |
| `SetRequestHook(Func<Item, Verdict>?)` | Installs, replaces, or clears (`null`) the request hook ([checking requests](request-hook.md)). |

`Pool` settings are fixed at creation; override per request using a `Call`. An
`AsyncPool` has the methods of this table; they do not wait, and change it for
every thread ([changing the pool](concurrency.md#changing-the-asynchronous-pool)).

## A call

`Call` holds per-request overrides for `client.Send(request, call)`,
`client.SendRaw(request, call)`, `client.ValidateRequest(request, call)`,
`client.PreviewRequest(request, call)`, and the corresponding `AsyncPool`
methods:

| `Call` | Default | What it decides |
|---|---|---|
| `Asynchronous` / `WithAsynchronous(uint)` | `null` | *Asynchronous Indicator* (`KmipKit.Spec.AsynchronousIndicator`). |
| `Extensions` / `WithExtension(Item)` | none | Appends a vendor extension field to the request payload. |
| `ValuesAsGiven` / `WithValuesAsGiven(bool)` | `false` | Sends enumeration values without version-table validation. |
| `WithTagNames`, `WithEnumerationNames`, `WithMaskNames`, `WithExtensionNames`, `WithJsonNumbers`, `WithJsonDateTimes`, `WithStructureTypes`, `WithXmlNamespace`, `WithTextReading`, `WithUnreadableAttributes`, `WithIdentifierCheck`, `WithKeepUnreadAnswer` | `null` (inherit) | Same meaning as on `ClientOptions`, scoped to this call. |
| `WithExchangeTimeout(TimeSpan?)` | `null` (inherit) | Per-call exchange deadline (`TimeSpan.Zero` refused; negative disables bound). Over a transport of the program's own, `Client.Over` refuses it before anything is sent, unless the transport has `LimitNextExchange`; `AsyncPool.Over` applies it. |
| `ClientCorrelationValue` / `WithClientCorrelationValue(string?)` | `null`: none is sent | The *Client Correlation Value* of the request header: a text of the program's own, which a server may write in its logs, to find there what this request did. Not the correlation value of an asynchronous operation. From 1.2.0 on. |
| `HeaderFields` / `WithHeaderFields(HeaderFields?)` | `null`: the connection's | Other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `MessageExtensions` / `WithMessageExtension(MessageExtension)` | none | What a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `Batch.MessageExtensions` gives them to one request. From 1.5.0 on. |
| `WithSettings(Settings)` | | Applies all non-null fields from `Settings`. |

## A batch

`Batch` exposes the same override methods (`WithOnError`, `WithAsynchronous`,
`WithTagNames`, `WithEnumerationNames`, `WithMaskNames`, `WithExtensionNames`,
`WithJsonNumbers`, `WithJsonDateTimes`, `WithStructureTypes`,
`WithXmlNamespace`, `WithTextReading`, `WithUnreadableAttributes`,
`WithKeepUnreadAnswer`, `WithIdentifierCheck`, `WithExchangeTimeout`,
`WithClientCorrelationValue`, `WithHeaderFields`, `WithSettings`), applied to the entire batch message
([batches](batches.md#the-settings-of-a-batch)). Here
`WithKeepUnreadAnswer` takes an `int`, not null, and
`WithClientCorrelationValue(null)` throws `ArgumentNullException`.
`WithValuesAsGiven()`, from 1.5.0 on, is for the requests added after. `Extensions(receipt, items)`
gives fields of a vendor to one of its requests. `WithKeepPayloads(bool)`, off by
default, says whether `BatchResults.Payload` gives the payload of every answer, from
1.5.0 on ([each item has its own
outcome](batches.md#each-request-has-its-own-outcome)).

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`ClientOptions.HeaderFields`), for a call (`Call.HeaderFields`)
or for a batch (`Batch.WithHeaderFields`); the nearest that says one is heard, field by
field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `MaximumResponseSize` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReason.ResponseTooLarge`). It is never taken from `ClientOptions.MaxMessageSize`, which is what the library reads. 0 is refused. |
| `AttestationCapable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `AttestationTypes` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `ServerCorrelationValue` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `TimeStamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStamp.Omitted`, `TimeStamp.Now`, or `TimeStamp.At` with `TimeStampAt`. |

```csharp
// A server that would answer with more than 64 KiB refuses instead.
var small = new Call().WithHeaderFields(new HeaderFields { MaximumResponseSize = 65_536 });
var got = client.Send(new GetRequest().WithUniqueIdentifier("payroll"), small);
```

`fields.Or(others)` gives these fields, and those of `others` for what these do not say. From 1.6.0 on.

## A listener

`ListenerOptions` constructor takes the bind address (`"0.0.0.0:5696"` or
`"127.0.0.1:0"`):

| `ListenerOptions` | Default | What it decides |
|---|---|---|
| `CertificateFile` / `WithCertificateFile`, `KeyFile` / `WithKeyFile` | required (one form) | Listener certificate and private key PEM files. |
| `CertificatePem` / `WithCertificatePem`, `KeyPem` / `WithKeyPem` | | Same, in memory. |
| `Pkcs12`, `Pkcs12Password` / `WithPkcs12` | | Same, as PKCS#12. |
| `KeyPassphrase` / `WithKeyPassphrase` | `null` | Passphrase for an encrypted PEM private key. |
| `CaFile` / `WithCaFile`, `CaFiles` / `WithCaFiles`, `CaPem` / `WithCaPem` | required (one form) | Trusted CA certificates for verifying connecting servers. A revocation list in it is refused: that goes in `CrlFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `InsecureAcceptAnyone` / `WithInsecureAcceptAnyone(bool)` | `false` | Accept any peer without client cert verification. Tests only. `options.VerifiesClients` says whether a listener with the options asks for that certificate: true unless this is set (from 1.4.0 on). |
| `Encoding` / `WithEncoding(Encoding?)` | `Encoding.Ttlv` | Wire encoding over raw TLS. |
| `Https`, `HttpsPath` / `WithHttps(string? path = null)` | raw TLS | Accept HTTPS `POST` requests (default path `"/kmip"`). A path turns `Https` on by itself. |
| `Timeout` / `WithTimeout(TimeSpan?)` | 30 seconds | Read/write timeout on accepted connections (`TimeSpan.Zero` refused). |
| `HandshakeTimeout` / `WithHandshakeTimeout(TimeSpan?)` | `Timeout`, and 30 seconds at most | How long the whole TLS handshake with a server that connected may take, however its reads and writes are spread: past it, the handshake fails and the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond the `Timeout` of each read and write; `TimeSpan.Zero` refused. |
| `MessageTimeout` / `WithMessageTimeout(TimeSpan?)` | 120 seconds, or `Timeout` if that is longer; none if that is off | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `Serve` fails with `ErrorKind.Timeout` and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is `Timeout`. Negative: no bound beyond the `Timeout` of each read and write; `TimeSpan.Zero` refused. From 1.2.0 on. |
| `MinimumTlsVersion` / `WithMinimumTlsVersion(TlsVersion?)` | null: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion.Tls1_3`, one that offers only TLS 1.2 fails the handshake (`ErrorKind.Tls` from `Accept`). From 1.2.0 on. |
| `CipherList`, `CipherSuites` / `WithCipherList(string?)`, `WithCipherSuites(string?)` | null: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as in `ClientOptions`. Whoever shares none fails the handshake; a list OpenSSL does not accept is `ErrorKind.Configuration` from `Listener.Bind`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `AcceptTimeout` / `WithAcceptTimeout(TimeSpan?)` | 5 minutes | Timeout for `Listener.Accept()`. `TimeSpan.Zero` does not wait: it takes a server that has already connected. Negative waits forever. |
| `HandOverUnreadable` / `WithHandOverUnreadable(bool)` | false | Over HTTPS, whether the program is told of a request whose JSON or XML cannot be read, to answer it itself, instead of its being answered `400 Bad Request` ([one message at a time](server-requests.md#carrying-the-messages-yourself)). From 1.5.0 on. |
| `ServerNames` / `WithServerNames(params string[])` | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses ([who gets in](server-requests.md#what-the-listener-accepts)). From 1.6.0 on. |
| `AllowCommonName` / `WithAllowCommonName(bool)` | false | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `CrlFile` / `WithCrlFile(string?)`, `CrlFiles` / `WithCrlFiles(params string[])`, `CrlPem` / `WithCrlPem(byte[]?)` | null: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in: a PEM file and more of them, read again for each connection, and the same in memory. From 1.6.0 on. |
| `MaxHandshakes` / `WithMaxHandshakes(nuint)`, `MaxHandshakesPerAddress` / `WithMaxHandshakesPerAddress(nuint)` | 64, 16 | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). 0 is the default. From 1.6.0 on. |
| `MaxMessageSize` / `WithMaxMessageSize(nuint)` | 16 MiB | Largest accepted request. |
| `MaxDepth` / `WithMaxDepth(nuint)` | 64 (max 128) | Maximum structure nesting depth. |
| `MaxMessageItems` / `WithMaxMessageItems(nuint)` | 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more (`0` = default) | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `Naming` / `WithNaming(Naming?)` | standard | JSON/XML formatting and vendor names. |

## Naming

`Naming` configures JSON/XML serialization for `ListenerOptions.WithNaming`,
`item.Encode(encoding, naming)`, and `Item.Decode(encoding, bytes, naming)`:

| `Naming` | Default | Meaning |
|---|---|---|
| `Vendors` / `WithVendor(string)` | empty | Add a vendor product name (`Cosmian.Product`) understood during decoding. |
| `VendorNames` / `WithVendorNames(bool)` | `false` | Write vendor items by name instead of hex. |
| `HexadecimalEnumerations` / `WithHexadecimalEnumerations(bool)` | `false` | Write KMIP enumerations in hex. |
| `HexadecimalTags` / `WithHexadecimalTags(bool)` | `false` | Write KMIP tags in hex. |
| `MaskNumbers` / `WithMaskNumbers(bool)` | `false` | Write bitmasks as integers. |
| `HexadecimalNumbers` / `WithHexadecimalNumbers(bool)` | `false` | JSON: write integers/booleans as hex strings. |
| `HexadecimalDateTimes` / `WithHexadecimalDateTimes(bool)` | `false` | JSON: write Date-Times as hex strings. |
| `StructureTypes` / `WithStructureTypes(bool)` | `false` | Include explicit `Structure` type. |
| `XmlNamespace` / `WithXmlNamespace(bool)` | `false` | XML: emit KMIP namespace. |
| `StrictReading` / `WithStrictReading(bool)` | `false` | Enforce strict JSON/XML reading. |

`client.Settings().ToNaming("Cosmian KMS")` gives the one that writes and reads as a client does, from its settings, with the
products whose names are understood. From 1.6.0 on.

## What `ToString()` shows

`ClientOptions.ToString()` and `ListenerOptions.ToString()` print non-secret
settings and redact sensitive fields as `<set>`:

```text
ClientOptions[Host=kms.example.com, KeyPem=<set>, Pkcs12=<set>, KeyPassphrase=<set>, Username=ana, Password=<set>]
```
