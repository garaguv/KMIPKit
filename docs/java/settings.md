# Every setting

Part of the [Java guide](../java.md). Every setter of `ClientOptions`,
`ListenerOptions`, `Call`, `Batch` and `Naming`, with its default. The settings and their
defaults are the same in every language:
[configuration.md](../configuration.md) says what each decides and when to
change it, with the Rust names; this page is how Java spells them. A test
of the binding fails if a setter of `ClientOptions`, `ListenerOptions` or `Call`
is missing from this page.

```java
static Pool pool() {
    ClientOptions options = new ClientOptions()
        .host("kms.example.com")
        .caFile(Path.of("ca.pem"))
        .certificateFile(Path.of("client.pem"))
        .keyFile(Path.of("client.key"))
        .timeout(Duration.ofSeconds(10))
        .connectTimeout(Duration.ofSeconds(2))
        .retry(new Retry(4, Duration.ofMillis(100), 2, Duration.ofSeconds(2), List.of(Operation.ENCRYPT)))
        .connection(ConnectionMode.PERSISTENT)
        .poolWait(Duration.ofSeconds(5));
    return Pool.open(options, 8);
}
```

A program that sets nothing but the host and the certificates gets: port
5696, TTLV straight over TLS 1.2 or later, the KMIP version the
server prefers of those both speak, a connection that stays open and is opened again when
lost, a 30-second timeout, and one retry of read-only requests.

Each setter returns the options, so they chain. A setting that is not set
is the library's default. The options are read when a `Client`, `Pool` or
`AsyncPool` is made from them.

## Server address and client identity

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `host(String)` | none: it is required | The server: a name, an IPv4 address, or an IPv6 address without brackets (`::1`, `fe80::1%eth0`). Never with a port, which is a setting of its own: `kms.example.com:5696`, `[::1]`, or a host with `/`, `?`, `#`, `@`, `\`, `%` (but for the zone of an IPv6 address), a space or a control character, is refused before connecting (kind `CONFIGURATION`). |
| `port(int)` | 5696 | The server's port. |
| `caFile(Path)` | the authorities OpenSSL finds on the system | A PEM file with who may have signed the server's certificate. Then only those are trusted. Several go in one PEM, one after another. A revocation list in it is refused: that goes in `crlFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `caFiles(Path...)` | none | More such files: the authorities of all of them are trusted. From 1.5.0 on. |
| `caPem(byte[])` | | The same, in memory. |
| `certificateFile(Path)`, `keyFile(Path)` | none | The certificate the client presents (with its chain) and its private key, PEM files. |
| `certificatePem(byte[])`, `keyPem(byte[])` | none | The same, in memory. |
| `pkcs12(byte[], String)` | none | The same as a PKCS#12 archive and its password (null if it has none). |
| `keyPassphrase(String)` | none: an encrypted key is `CONFIGURATION` when connecting | The passphrase of the PEM private key, if it is encrypted. Nothing asks for it on the terminal. |
| `serverName(String)` | the host, an IPv6 address without its zone | The name the server's certificate must have. |
| `insecureSkipVerification(boolean)` | false: verify | Whether the server's certificate is checked at all. Only for tests. |
| `allowCommonName(boolean)` | false | Take by its *Common Name* a certificate that has no host name in its *Subject Alternative Name*, for a server with an old one. Without it, the name of the server is looked for only in the second ([decision 0095](../decisions/0095-the-name-of-the-server-as-rfc-9525-says.md)). From 2.0.0 on. |
| `credential(String, String)` | none | A *Username and Password* credential sent with every request; the password may be null. |
| `credential(Item)` | none | One more credential of any type, a *Credential* structure, sent with every request ([how](connecting.md#user-names-passwords-and-other-credentials)). From 1.4.0 on. |

How to use each: [Connecting](connecting.md).

## Timeouts

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `timeout(Duration)` | 30 seconds | How long to wait for each read and each write on the connection, and for the whole TLS handshake; also for the connection to open, unless `connectTimeout` is set. |
| `connectTimeout(Duration)` | the timeout | How long to wait for the connection to open (TCP), each address of the host in turn. |
| `exchangeTimeout(Duration)` | 120 seconds | The longest a whole exchange may take: writing a request and reading its whole response. Opening the connection is not part of it. When it passes, the call fails with `TIMEOUT` and the connection is closed. One request can have its own: `Call.exchangeTimeout` ([a call](#a-call)). |
| `poolWait(Duration)` | 30 seconds without any coming back | How long `pool.acquire()` waits when every connection is in use, before throwing `POOL_TIMEOUT`. |

Which applies to what, and which wins:

- **Opening** the TCP connection waits `connectTimeout` when it is set, and
  `timeout` when it is not: the two never add up for this step. A host
  with several addresses gives each that long.
- **The TLS handshake**, as a whole, has `timeout`, however its reads and
  writes are spread.
- **Every exchange** waits `timeout` for each read and each write, over TLS
  and over HTTPS alike. It bounds each step, not the whole
  request: a server that answers slowly, but keeps answering, can take
  longer in total. A timeout is the kind `TIMEOUT`, and the request may
  have reached the server ([timeouts](../connections.md#timeouts)).
- **`exchangeTimeout`** bounds the whole exchange: writing the request and
  reading its whole response, each read and write still within `timeout`.
  When it passes, the request fails with the kind `TIMEOUT`, and is sent
  again only as `retry` says. It is 120 seconds unless set: without a
  bound, a server that answers a few bytes at a time could stretch a
  request for as long as each read stays within `timeout`. A negative
  duration sets no bound.
- **A retry** (`retry(Retry)`) is a new attempt with the same timeouts; the
  delays of the retry are added between attempts.
- **`poolWait`** is only the wait for a free connection of a `Pool` or
  `AsyncPool`, before any of the above; a request then has its own
  timeouts.
- These are settings of the connection: a `Call` or a profile does not
  change them. There is one of each, here; the Rust library's two places
  for the same timeout (`ClientBuilder` and `TlsConfig`) are one in Java.

A `Duration` here means:

| Value | `timeout`, `connectTimeout`, `exchangeTimeout` | `poolWait` |
|---|---|---|
| null | The default. | The default. |
| Negative (`Duration.ofSeconds(-1)`) | Waits forever (`exchangeTimeout`: no bound beyond `timeout`). | Waits forever. |
| Zero | Refused with `IllegalArgumentException`: every read would fail at once. | Does not wait. |
| Less than a millisecond | One millisecond. | One millisecond. |

## Retries

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `retry(Retry)` | once, at once, the requests that only read | When a request is sent again after the connection failed. |
| `connectRetry(Retry)` | null: one attempt | How many more times `Client.connect` (and a pool, when it opens a connection) tries to open the first connection, and the waits: for a server that is starting or restarting ([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)). `also` means nothing here. |
| `headerFields(HeaderFields)` | null: none | Fields of the header of every request, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |

`Retry` is a record: `new Retry(attempts, delay, backoff, maxDelay, also)`,
or `Retry.of(attempts, delay)` for the usual case.

| Component | Default | What it decides |
|---|---|---|
| `attempts` | | How many more times, at most. 0 is never, and then saying anything else is refused. |
| `delay` | | The wait before the first repetition. `Duration.ZERO` for none, and less than a millisecond is one; null is refused. |
| `backoff` | 2 with `Retry.of` | By how much the wait is multiplied each time. 1 waits the same every time; 0 is refused. |
| `maxDelay` | null, which means 30 seconds | The longest wait, however much it has grown. `Duration.ZERO`, from 1.5.0 on, is no wait, whatever `delay` says (it was 1 ms), and less than a millisecond is one. |
| `also` | an empty list | Operations (`io.github.kmipkit.spec.Operation`) sent again besides those that only read. |

A negative number or duration is refused with `IllegalArgumentException`.
What is sent again by default, and why nothing else is, is in
[connections.md](../connections.md#what-is-sent-again-and-what-is-not).

## Connections

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `connection(ConnectionMode)` | `PERSISTENT` | Whether the connection stays open between requests, or one is opened and closed for each (`PER_REQUEST`). |
| `https(boolean)` | false: straight over TLS | Whether messages travel as HTTPS `POST` requests. |
| `httpsPath(String)` | `/kmip` | The path of those requests. It turns HTTPS on by itself. |
| `encoding(Encoding)` | `TTLV` | `TTLV`, `JSON` or `XML`. |

The size of a pool is the second argument of `Pool.open(options, size)` and
`AsyncPool.open(options, size)`; the executor on which an asynchronous
pool's futures complete, the third of `AsyncPool.open(options, size,
executor)` (`ForkJoinPool.commonPool()` if not given).

## What is accepted

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `versions(KmipVersion...)` | 2.0, 2.1 and 3.0 | The KMIP versions the client may agree on with the server: the first of the server's list, its order of preference, that is one of them. |
| `version(KmipVersion)` | one of `versions` is agreed on | The KMIP version to speak, without asking the server; `versions` does nothing then. From 1.5.0 on. |
| `maxMessageSize(long)` | 16 MiB | The largest response read, in bytes. 0 is the default. |
| `maxDepth(long)` | 64 levels | The most deeply nested response read. 0 is the default. At most 128: more is taken as 128, so that no message can overflow the stack of the thread that reads it. |
| `maxMessageItems(long)` | 262,144, or one for each 64 bytes of `maxMessageSize` if that is more | The most items a response may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. 0 is the default. |
| `minimumTlsVersion(TlsVersion)` | `TLS_1_2` | The oldest TLS accepted: `TLS_1_2` or `TLS_1_3`. |
| `maximumTlsVersion(TlsVersion)` | the newest | The newest TLS offered: `TLS_1_2` to see whether a server accepts TLS 1.2. |
| `cipherList(String)` | OpenSSL's | The TLS 1.2 cipher suites, in OpenSSL's format. |
| `cipherSuites(String)` | OpenSSL's | The TLS 1.3 cipher suites, in OpenSSL's format. |
| `groups(String)` | OpenSSL's | The key exchange groups to offer, in OpenSSL's format (`"X25519MLKEM768:x25519"`); `client.tlsDetails()` says which one was agreed on ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)). |
| `signatureAlgorithms(String)` | OpenSSL's | The signature algorithms of the handshake, by OpenSSL's names (`"ecdsa_secp384r1_sha384"`), of the server and of this client ([signature algorithms](connecting.md#signature-algorithms)). From 1.5.0 on. |
| `crlFile(Path)` | nothing is checked | A PEM file with the revocation lists of every authority of the server's chain; a certificate that was revoked, or that cannot be checked, does not connect ([revoked certificates](connecting.md#revoked-certificates)). From 1.5.0 on. |
| `crlFiles(Path...)` | none | More such files, each read again for each connection: the lists of all of them count. From 1.6.0 on. |
| `crlPem(byte[])` | nothing is checked | The same lists, in memory. With `crlFile` too, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. |
| `disableTlsSessionReuse(boolean)` | `false` | Make a whole TLS handshake for every connection, instead of offering the server the TLS session of an earlier one ([what is kept](connecting.md#reusing-tls-sessions)). From 1.6.0 on. |

## Server compatibility

Where KMIP servers differ, the default is what KMIP says
([interop.md](../interop.md#standard-first-flexible-on-request)). What a
known server needs is its **profile**; what the options say comes before
the profile, and what a call or a batch says comes before the options
([profiles.md](../profiles.md#in-each-language), the same in every
language):

```java
static Client cosmian(ClientOptions options) {
    // Every setting that Cosmian KMS 5.30.0 needs, each with its reason.
    Profile profile = Profile.find("Cosmian KMS", "5.30.0");
    return Client.connect(options.profile(profile)
        // The options come before the profile, whatever the order.
        .enumerationNames(EnumerationNames.BY_NAME));
}
```

`Profile.find(product, version)` finds the profile of a product, named as
people name it (`"Cosmian KMS"`, in any case) or by its name, in lower
case with `_` between its words (`"cosmian_kms"`), at one version. A version the profile was not prepared
for throws `KmipException` of kind `INVALID_ARGUMENT`, whose message names
the versions it knows: a newer server may have fixed what the profile works
around, or broken something else, so only the program can decide to use
the profile of another version. `profile.product()` and `profile.version()`
are what was found, with the product's own name whatever name was given
(`"Cosmian KMS"` for `"cosmian_kms"`); `toString()` is `"Cosmian KMS 5.30.0"`.

What a profile is, a program can read: every one of them, what each sets
and why (the fields of the note the library keeps with each setting,
[profiles.md](../profiles.md#profiles)). Which one a server needs, the
server can be asked (`client.detectProfile()`, only a suggestion), and a
profile the library does not have is loaded from its file
(`Profile.fromFile(path, version)`): both are in
[connecting](connecting.md#detecting-a-servers-profile).

| `Profile` | |
|---|---|
| `Profile.all()` | Every profile the library has, one per product and version: the built-in ones, then those [loaded](connecting.md#loading-a-profile-from-a-file), as they are when it is called. |
| `name()` | The product in lower case with `_` between its words, which `find` also accepts, and the name of its function in Rust for a built-in one: `"cosmian_kms"`. |
| `builtIn()`, `source()` | Whether it is built into the library (false: loaded), and where what it sets was measured (the `source` of its file). |
| `identifies()` | How the server says it is the product, in its answer to *Query*: a `Profile.Identifies` (`vendorIdentification()`, `serverName()`, `productName()`, `versionFrom()`), or null if the profile cannot be detected. |
| `vendor()` | The product the connection is told, at the profile's version (`Vendor.of("Cosmian KMS", 5, 30, 0)`), or null if the library has no extensions of it. |
| `entries()` | What it sets: a list of `Profile.Entry`, each `setting()` (`"mask_names"`), `value()` (the constant: `MaskNames.NUMBER`), `since()` and `until()` (the versions that need it; `until()` null for every later one the profile knows), and `note()`: a `Profile.Note` with `date()`, `change()`, `reason()`, `standard()` and `tested()`. |
| `settings()` | The same as one [`Settings`](#settings-as-one-value), null where it says nothing. |
| `negotiation()` | What it says of the agreement on the version, or null. |

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `profile(Profile)` | none: the standard | The settings below that one product at one version needs; the product is also told, as `vendor` would ([profiles.md](../profiles.md#profiles)). |
| `enumerationNames(EnumerationNames)` | `BY_NAME` | In JSON and XML, whether enumeration values are written by name or in hexadecimal (`HEXADECIMAL`). Both are always read. |
| `maskNames(MaskNames)` | `BY_NAME` | In JSON and XML, whether a mask is written by the names of its bits (`"Encrypt\|Decrypt"`) or as its number (`NUMBER`: `12`). Both are always read. |
| `tagNames(TagNames)` | `BY_NAME` | In JSON and XML, whether KMIP's tags are written by name or in hexadecimal (`HEXADECIMAL`: `"0x420001"`). |
| `jsonNumbers(JsonNumbers)` | `NUMBER` | In JSON, whether Integer, Long Integer, Interval, Date-Time Extended and Boolean values are JSON numbers or hexadecimal strings (`HEXADECIMAL`). |
| `jsonDateTimes(JsonDateTimes)` | `TEXT` | In JSON, whether Date-Time values are ISO 8601 text or hexadecimal (`HEXADECIMAL`). |
| `structureTypes(StructureTypes)` | `OMITTED` | In JSON and XML, whether a structure says its type (`WRITTEN`). |
| `xmlNamespace(XmlNamespace)` | `OMITTED` | In XML, whether the message is in `urn:oasis:tc:kmip:xmlns` (`WRITTEN`). |
| `textReading(TextReading)` | `LENIENT` | Whether a response in JSON or XML may also use a name that differs from KMIP's only in underscores or in upper and lower case, or a short hexadecimal number (`STRICT`: only the forms of the Profiles). |
| `unreadableAttributes(UnreadableAttributes)` | `FAIL` | What happens to a response with an attribute that is not as KMIP defines it: the response fails, or (`KEEP`) is read without it, and the attribute is in `response.unreadAttributes()`. |
| `negotiation(Negotiation)` | `UNREADABLE_IS_REFUSAL` | Whether an answer to *Discover Versions* that cannot be read is a refusal of that version (the next is tried) or ends the agreement (`ONLY_REFUSALS`). The connection's only: the version is agreed once. |
| `vendor(Vendor)` | none, or the profile's | Which product the server is. It adds one: call it once per product ([vendor extensions](vendors.md)). |
| `extensionNames(ExtensionNames)` | `HEXADECIMAL` | In JSON and XML, whether a vendor's items are written in hexadecimal or by the product's names (`BY_NAME`). |
| `identifierCheck(IdentifierCheck)` | `MATCH` | Whether a response to an operation on one object (Get, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Get Attributes...) must carry the *Unique Identifier* its request named, as KMIP says: one about another object fails with `INVALID_RESPONSE`. A request with no identifier that goes on with a multi-part operation (it has a *Correlation Value*) is not compared: its key is the one of the operation it continues. `OFF` does not compare it, for a server known to write identifiers in a form of its own. Nothing changes on the wire, and no profile sets it ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). |
| `settings(Settings)` | | Sets the eleven settings above that are not `profile`, `negotiation` or `vendor` at once, from one [`Settings`](#settings-as-one-value), and [`keepUnreadAnswer`](#an-answer-that-cannot-be-read): what it says over what was set. |

The default of each is what applies when neither a call, nor the options,
nor the profile says anything; null leaves it to the next level. Each value
is an enum with the number the C ABI gives it (`MaskNames.NUMBER.number()`,
`MaskNames.of(2)`). Over TTLV only `unreadableAttributes`,
`identifierCheck` and [`keepUnreadAnswer`](#an-answer-that-cannot-be-read)
change anything: TTLV has one form.

### Settings as one value

`Settings` holds the twelve settings that a connection, a call and a batch
share (all of the table above but `profile`, `negotiation` and `vendor`,
and [`keepUnreadAnswer`](#an-answer-that-cannot-be-read); no profile sets
it or `identifierCheck`), for a program that reads them from its
configuration or passes them around. It is immutable: `new Settings()` says nothing, and each wither
returns a new value; the getters of the same names (`maskNames()`) give
the value or null.

```java
static Client numbers(ClientOptions options, Call call) {
    Settings numbers = new Settings().maskNames(MaskNames.NUMBER).enumerationNames(EnumerationNames.HEXADECIMAL);
    call.settings(numbers);                              // what it says, over what the call said
    Settings used = new Settings().maskNames(MaskNames.BY_NAME).or(numbers);   // maskNames BY_NAME
    return Client.connect(options.settings(used));       // the same for the options
}
```

| | |
|---|---|
| `ClientOptions.settings(Settings)`, `Call.settings(Settings)`, `Batch.settings(Settings)` | Set what the settings say over what was set; what they do not say stays. |
| `or(Settings fallback)` | These settings, and those of `fallback` for what these do not say. |
| `Client.setSettings(Settings)`, `Client.settings()` | The connection's, later ([below](#changing-a-connected-client)). |
| `Profile.settings()` | What a profile sets. |

## Tracing and diagnostics

| `ClientOptions` | Default | What it decides |
|---|---|---|
| `trace(Consumer<Event>)` | nothing | A function told about every exchange, reconnection and retry ([diagnostics](diagnostics.md#tracing-every-exchange)). |
| `requestHook(RequestHook)` | nothing | A function asked about every request before it leaves: send it, refuse it, or send it with fields added ([checking requests](request-hook.md)). |
| `keepUnreadAnswer(Integer)` | null: off | Keeps up to this many bytes of an answer that arrived whole and cannot be read in the exception, for `unreadAnswer()` ([below](#an-answer-that-cannot-be-read)). 0 keeps nothing. It can hold secrets. |

### An answer that cannot be read

When an answer arrives whole and cannot be read (TTLV that is not valid,
JSON or XML that is not KMIP), the exception says where and what was
found, and nobody sees the answer: the trace is made of messages that were
read, and `sendRaw` fails the same way. `keepUnreadAnswer(bytes)` keeps its
start in the exception, where `error.unreadAnswer()` gives it
([exceptions](errors.md#the-answer-that-could-not-be-read)):

```java
static Client keeping(ClientOptions options) {
    // While diagnosing this server: the first 4 KiB of an answer that cannot be read.
    return Client.connect(options.keepUnreadAnswer(4096));
}
```

| Value | Keeps |
|---|---|
| null (the default) | What the next level says; at the connection, nothing. |
| 0 | Nothing, whatever the connection says: how a call turns it off. |
| A number of bytes | Up to that many, the start of the answer. More than `UnreadAnswer.MAX` (1 MiB) keeps 1 MiB. |
| Negative | Refused: `IllegalArgumentException`. |

It is off by default, and no profile turns it on, because the answer can
hold secrets: a key the server sent, a password. Keeping it is a decision
for someone diagnosing a server, not a property of the server. It
applies to every answer read: those of the operations and of `send`, of
`sendRaw`, of a batch, of an `AsyncPool`, and of the agreement on the
version when connecting (with `negotiation(Negotiation.ONLY_REFUSALS)` an answer to
*Discover Versions* that cannot be read fails the connection, and keeps
it). A call, a batch and `Client.setSettings` say it over the connection;
`client.settings().keepUnreadAnswer()` reads it back (null, 0 or the
number). What is kept, and what never shows it, is in
[secrets](safety.md#secrets).

Unless its logs are turned on
([from the program, or with `KMIPKIT_LOG` or `-Dkmipkit.log`](diagnostics.md#the-librarys-logs)),
the library writes nothing anywhere by itself: no standard output, no
file. The one exception is the message of a panic of the library (a
defect), on standard error ([safety](safety.md)). It reads no system property and no environment variable to decide
how to connect; OpenSSL reads its own (`SSL_CERT_FILE`, `SSL_CERT_DIR`) to
find the system's authorities. (Finding the native library is the binding's
own business, and does read one of each:
[install](install.md#finding-the-native-library).)

## Changing a connected client

After `Client.connect`, these change the client from now on; a call or a
batch still says otherwise for its own message. What belongs to the
connection itself (TLS, the transport, the encoding, the version and
`negotiation`) does not change.

| `Client` | |
|---|---|
| `setSettings(Settings)` | The settings of how the library behaves with a server: what it says over what the client had (its options, their profile, what it was told since); what it does not say stays. |
| `settings()` | The settings of the connection: what it was told, and its profile's where it was told nothing. Null in it is the standard. |
| `addCredential(Item)` | One more credential sent with every request from now on. |
| `removeCredential(Item)` | Stops sending a credential: every one equal to the item given is removed, added this way or given in the options. Returns whether there was one. |
| `addVendor(Vendor)` | One more product the server is, as the option `vendor` says from the start: a request that uses what its version does not have fails without being sent, and from now on its names in JSON and XML (tags, enumerations...) are written and read as that product does. |
| `setTrace(Consumer<Event>)` | Another trace function, or null for none. |
| `setRequestHook(RequestHook)` | Another request hook, or null for none ([checking requests](request-hook.md)). |

```java
static void numbersFromNowOn(Client client, CreateRequest request) {
    client.setSettings(new Settings().maskNames(MaskNames.NUMBER));
    client.create(request);                                   // masks as numbers
    client.send(request, new Call().maskNames(MaskNames.BY_NAME));   // a call still comes first
}
```

A client is used by one call at a time: a change waits for a call another
thread is making on it to end, and applies to the calls that start after.
On a client lent by a `Pool` the changes last until it is closed, which
gives it back: the pool lends the connection again with its own options. A
`Pool` has nothing to change once made, since all its threads share it: a
request that needs other settings says so with a `Call`
([concurrency](concurrency.md)). An `AsyncPool` has the methods of this
table; they do not wait, and change it for every thread
([changing the pool](concurrency.md#changing-the-asynchronous-pool)).

## A call

`Call` is what one request is sent with besides its fields
(`client.send(request, call)`; also `validateRequest`, `previewRequest`,
`sendRaw`, and the same methods of `AsyncPool`).

| `Call` | Default | What it decides |
|---|---|---|
| `asynchronous(int)` | 0: not said, which a server takes as prohibited | Whether the server may perform the request later: a value of `AsynchronousIndicator` ([asynchronous operations](batches.md#asynchronous-operations)). |
| `extension(Item)` | none | A vendor's field, sent after the request's own. Call it once per field ([vendor extensions](vendors.md)). |
| `valuesAsGiven(boolean)` | false: checked | Sends enumeration values as the numbers given, without checking that the connection's KMIP version defines them. Everything else is checked as always. For what a server accepts and KMIP does not say, and for testing servers. |
| `tagNames(TagNames)` | null: the connection's | As the option of the same name, for this request only. |
| `enumerationNames(EnumerationNames)` | null: the connection's | The same. |
| `maskNames(MaskNames)` | null: the connection's | The same. |
| `extensionNames(ExtensionNames)` | null: the connection's | The same. |
| `jsonNumbers(JsonNumbers)` | null: the connection's | The same. |
| `jsonDateTimes(JsonDateTimes)` | null: the connection's | The same. |
| `structureTypes(StructureTypes)` | null: the connection's | The same. |
| `xmlNamespace(XmlNamespace)` | null: the connection's | The same. |
| `textReading(TextReading)` | null: the connection's | The same, for the response to this request. |
| `unreadableAttributes(UnreadableAttributes)` | null: the connection's | The same, for the response to this request. |
| `keepUnreadAnswer(Integer)` | null: the connection's | How many bytes of an answer to this request that cannot be read the exception keeps; 0 keeps nothing, over the connection ([above](#an-answer-that-cannot-be-read)). It can hold secrets. |
| `identifierCheck(IdentifierCheck)` | null: the connection's | The same, for the response to this request. |
| `exchangeTimeout(Duration)` | null: the connection's | The longest the exchange of this request may take, instead of the option `exchangeTimeout`; negative: no limit. When it passes the call fails with `TIMEOUT` and the connection is closed; the server may still do what was asked. Over a transport of the program's own (`Client.over`) the call fails before anything is sent, unless the transport has `limitNextExchange`. An `AsyncPool` over one (`AsyncPool.over`) does limit it. |
| `clientCorrelationValue(String)` | null: none is sent | The *Client Correlation Value* of the request header: a text of the program's own, which a server may write in its logs, to find there what this request did. Not the correlation value of an asynchronous operation. From 1.2.0 on. |
| `headerFields(HeaderFields)` | null: the connection's | Other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `messageExtension(MessageExtension)` | none | One more *Message Extension*. What a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `Batch.messageExtensions` gives them to one request. From 1.5.0 on. |
| `settings(Settings)` | | Sets the twelve of `Settings` at once (the rows above from `tagNames` to `identifierCheck`), from one [`Settings`](#settings-as-one-value): what it says over what the call said. |

A call cannot change what belongs to the connection, which every call
shares: TLS, the transport, the encoding, and the agreement on the version
(`negotiation`).

```java
static CreateResponse createWithNumbers(Client client, CreateRequest request) {
    // This request only: its mask as a number, whatever the connection says.
    return client.send(request, new Call().maskNames(MaskNames.NUMBER));
}
```

## A batch

A `Batch` is one message, and takes the settings of a call for it: the
same setters, `asynchronous`, `tagNames`, `enumerationNames`, `maskNames`,
`extensionNames`, `jsonNumbers`, `jsonDateTimes`, `structureTypes`,
`xmlNamespace`, `textReading`, `unreadableAttributes`,
`keepUnreadAnswer` (an `int`, 0 for none), `identifierCheck`,
`exchangeTimeout`, `clientCorrelationValue` and `headerFields`, and `settings(Settings)`
for the twelve of `Settings` at once, which return the
batch ([batches](batches.md#the-settings-of-a-batch)). `valuesAsGiven()`, from
1.5.0 on, is for the requests added after it.
`extensions(Receipt, List)` gives fields of a vendor to one of its requests. Three setters are
the batch's alone: `onError(int)`, what the server does with the rest when a
request fails; `anyOrder()`, which lets the server perform the requests in any order; and
`keepPayloads(boolean)`, off by default, whether
`BatchResults.payload` gives the payload of every answer, from 1.5.0 on
([each request has its own outcome](batches.md#each-request-has-its-own-outcome)).
Each of the settings comes before
the connection's for the batch's message, and adds to those given before. None of them takes null, which in
a `Call` leaves the setting to the connection: it is a
`NullPointerException`.

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`ClientOptions.headerFields`), for a call (`Call.headerFields`)
or for a batch (`Batch.headerFields`); the nearest that says one is heard, field by
field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `maximumResponseSize` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReason.RESPONSE_TOO_LARGE`). It is never taken from `ClientOptions.maxMessageSize`, which is what the library reads. 0 is refused. |
| `attestationCapable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `attestationType` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `serverCorrelationValue` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `timeStamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStamp.OMITTED`, `TimeStamp.NOW`, or `timeStampAt(Instant)`. |

```java
static GetResponse small(Client client, GetRequest request) {
    // A server that would answer with more than 64 KiB refuses instead.
    return client.send(request, new Call().headerFields(new HeaderFields().maximumResponseSize(65_536)));
}
```

`fields.or(others)` gives these fields, and those of `others` for what these do not say. What was said is read with
the same names without a value (`maximumResponseSize()`). From 1.6.0 on.

## A listener

`ListenerOptions` is for a program that receives what a server sends
([answering the server](server-requests.md)). Its constructor takes the
address to listen on: `new ListenerOptions("0.0.0.0:5696")`; port 0 lets
the system choose one, which `listener.port()` then says.

| `ListenerOptions` | Default | What it decides |
|---|---|---|
| `certificateFile(Path)`, `keyFile(Path)` | none: required, in one of the three forms | The certificate and private key this end presents, PEM files. |
| `certificatePem(byte[])`, `keyPem(byte[])` | | The same, in memory. |
| `pkcs12(byte[], String)` | | The same as a PKCS#12 archive and its password. |
| `keyPassphrase(String)` | none: an encrypted key is `CONFIGURATION` from `bind` | The passphrase of the PEM private key, if it is encrypted. |
| `caFile(Path)` | none: required, in one of the two forms | The authorities whose servers are accepted, a PEM file. A revocation list in it is refused: that goes in `crlFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `caFiles(Path...)` | none | More such files. From 1.5.0 on. |
| `caPem(byte[])` | | The same, in memory. |
| `encoding(Encoding)` | `TTLV` | The encoding of the messages, straight over TLS. |
| `https(String)` | straight over TLS | Messages arrive as HTTPS `POST` requests to this path (null: `/kmip`), each in the encoding its `Content-Type` says. |
| `timeout(Duration)` | 30 seconds | How long to wait for each read and write, and so for a server's next request. Negative waits forever; zero is refused. |
| `acceptTimeout(Duration)` | 5 minutes | How long `listener.accept()` waits for a server to connect before it throws `TIMEOUT` (hint: "accept again"); the listener is still usable, and a loop that serves accepts again. Zero does not wait: it takes a server that has already connected. Negative waits forever. `listener.close()` interrupts the wait either way. |
| `handshakeTimeout(Duration)` | the `timeout`, and 30 seconds at most | How long the whole TLS handshake with a server that connected may take, however its reads and writes are spread: past it, the handshake fails and the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond the `timeout` of each read and write; zero is refused. |
| `messageTimeout(Duration)` | 120 seconds, or `timeout` if that is longer; none if that is off | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `serve` throws a `KmipException` of the kind `TIMEOUT` and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is the `timeout`. Negative: no bound beyond the `timeout` of each read and write; zero is refused. From 1.2.0 on. |
| `minimumTlsVersion(TlsVersion)` | null: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion.TLS_1_3`, one that offers only TLS 1.2 fails the handshake (`TLS` from `accept`). From 1.2.0 on. |
| `cipherList(String)`, `cipherSuites(String)` | null: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as in `ClientOptions`. Whoever shares none fails the handshake; a list OpenSSL does not accept is `CONFIGURATION` from `bind`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `handOverUnreadable(boolean)` | false | Over HTTPS, whether the program is told of a request whose JSON or XML cannot be read, to answer it itself, instead of its being answered `400 Bad Request` ([one message at a time](server-requests.md#carrying-the-messages-yourself)). From 1.5.0 on. |
| `serverNames(String...)` | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses ([who gets in](server-requests.md#what-the-listener-accepts)). From 1.6.0 on. |
| `allowCommonName(boolean)` | false | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `crlFile(Path)`, `crlFiles(Path...)`, `crlPem(byte[])` | null: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in: a PEM file and more of them, read again for each connection, and the same in memory. From 1.6.0 on. |
| `maxHandshakes(long)`, `maxHandshakesPerAddress(long)` | 64, 16 | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). 0 is the default. From 1.6.0 on. |
| `maxMessageSize(long)` | 16 MiB | The largest request read. |
| `maxDepth(long)` | 64 levels | The most deeply nested request read. At most 128. |
| `maxMessageItems(long)` | 262,144, or one for each 64 bytes of `maxMessageSize` if that is more | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. 0 is the default. |
| `insecureAcceptAnyone(boolean)` | false | Accepts any peer, with or without a certificate. Whoever reaches the port can then push keys to the program. Only for tests. `options.verifiesClients()` says whether a listener with the options asks for that certificate: true unless this is set (from 1.4.0 on). |
| `naming(Naming)` | null: the forms of the standard, KMIP's names only | How the answers are written in JSON and XML, how strictly the requests are read, and which products' names are understood: for a server that reads only some forms, as for a client. |

## Naming

`Naming` says how JSON and XML are written and read, with flags, as
`kmip_naming` does in C: for a listener (`ListenerOptions.naming`) and for
`item.encode(encoding, naming)` and `Item.decode(encoding, bytes, naming)`
([vendors](vendors.md)). A new `Naming()` is the standard's forms with
KMIP's names only; each setter returns it.

| `Naming` | Default | What it decides |
|---|---|---|
| `vendor(String)` | none | A product (`Kmip.vendorProduct`) whose names are understood when reading. Call it once per product. |
| `vendorNames(boolean)` | false | Writes their items by name instead of in hexadecimal. |
| `hexadecimalEnumerations(boolean)` | false | Writes the enumeration values of KMIP in hexadecimal instead of by name. |
| `hexadecimalTags(boolean)` | false | Writes the tags of KMIP in hexadecimal instead of by name. |
| `maskNumbers(boolean)` | false | Writes masks as their numbers instead of the names of their bits. |
| `hexadecimalNumbers(boolean)` | false | JSON only: writes Integer, Long Integer, Interval, Date-Time Extended and Boolean values as hexadecimal strings. |
| `hexadecimalDateTimes(boolean)` | false | JSON only: writes Date-Time values in hexadecimal instead of ISO 8601 text. |
| `structureTypes(boolean)` | false | Writes structures with their type. |
| `xmlNamespace(boolean)` | false | XML only: puts the root element in KMIP's namespace. |
| `strictReading(boolean)` | false: lenient | Reads only the forms the KMIP Profiles define. |

`client.settings().naming("Cosmian KMS")` gives the one that writes and reads as a client does, from its settings, with the
products whose names are understood. From 1.6.0 on.

## What `toString()` shows

`ClientOptions.toString()` and `ListenerOptions.toString()` show every
setting but the functions (`trace`, `requestHook`), and of the secrets only that they
are there:

```text
ClientOptions[..., keyPem=<set>, pkcs12=<set>, keyPassphrase=<set>, ..., username=ana, password=<set>, ...]
```

An item in a `Call` or anywhere else prints as items do: sizes of bytes
and of secret texts, never their content ([secrets](safety.md#secrets)).
