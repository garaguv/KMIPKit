# Every setting

Part of the [Node.js guide](../node.md). Every setting of the package, with
its default. What is not given, or is `null`, takes the
default (an empty text is a value: leave the field out instead), which is the same in every
language: why it is that, and when to
change it, is in [configuration.md](../configuration.md). What a `0` does is in
[its table](../configuration.md#timeouts): many fields refuse it.

| Type | What it says | Given to |
|---|---|---|
| [`Options`](#options) | Everything about a connection | `Client.connect`, `Pool.connect`, `AsyncPool.connect` |
| [`Retry`](#retry) | When to try again after the connection failed | `retry`, `connectRetry` |
| [`Vendor`](#vendor) | A product the server is | `vendors`, `client.addVendor` |
| [`Profile`](#profile) | What a server product needs, at a version | `profile` |
| [`Call`](#call) | What one request is sent with, and its own settings | `call`, in any operation |
| [`BatchOptions`](#batch) | The same for a batch | `client.batch(options)` |
| [`Settings`](#settings-as-one-value) | The settings of server compatibility, as one value | `client.setSettings`, `withSettings` |
| [`ListenerOptions`](server-requests.md#what-the-listener-accepts) | Where servers connect to | `Listener.bind` |
| [`Naming`](#naming) | How names and numbers are written in JSON and XML | `item.encode`, `Item.decode` |

They are plain objects. An unknown name is a `TypeError`, and so is a value
of the wrong type; one out of range is a `RangeError`. All that is checked
before anything is sent. A client reads its options once: changing them
later changes nothing. **An object of options with a password in it prints
the password**: do not log it ([secrets](safety.md#secrets)).

## Options

### Server address and TLS

| Field | Default | Meaning |
|---|---|---|
| `host` | required | The server: a name, an IPv4 address, or an IPv6 address without brackets. Never with a port. |
| `port` | 5696 | Its port. 0 is refused. |
| `caFile`, `caPem` | the system's authorities | The authorities to trust, as a PEM file or in memory. Several go in one PEM, one after another. A revocation list in it is refused: that goes in `crlFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `caFiles` | none | A list of more files of authorities: those of all of them are trusted. From 1.5.0 on |
| `certificateFile`, `keyFile` | none | The client's certificate (with its chain) and private key, as PEM files |
| `certificatePem`, `keyPem` | none | The same, in memory |
| `pkcs12`, `pkcs12Password` | none | The same, as the bytes of a PKCS #12 archive, and its password |
| `keyPassphrase` | none: an encrypted key is a `ConfigurationError` | The passphrase of the PEM private key |
| `serverName` | `host` | The name the server's certificate must have |
| `insecureSkipVerification` | `false` | Do not verify the server's certificate. For tests only. |
| `allowCommonName` | `false` | Take by its *Common Name* a certificate that has no host name in its *Subject Alternative Name*, for a server with an old one. Without it, the name of the server is looked for only in the second ([decision 0095](../decisions/0095-the-name-of-the-server-as-rfc-9525-says.md)). From 2.0.0 on. |
| `minimumTlsVersion` | TLS 1.2 | `TlsVersion.TLS_1_2` or `TlsVersion.TLS_1_3` |
| `maximumTlsVersion` | the newest | The newest TLS offered |
| `cipherList`, `cipherSuites` | OpenSSL's | The TLS 1.2 ciphers and the TLS 1.3 suites, in OpenSSL's syntax |
| `groups` | OpenSSL's | The key exchange groups to offer ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)) |
| `signatureAlgorithms` | OpenSSL's | The signature algorithms of the handshake, by OpenSSL's names (`"ecdsa_secp384r1_sha384"`), of the server and of this client ([signature algorithms](connecting.md#signature-algorithms)). From 1.5.0 on. |
| `crlFile` | nothing is checked | A PEM file with the revocation lists of every authority of the server's chain; a certificate that was revoked, or that cannot be checked, does not connect ([revoked certificates](connecting.md#revoked-certificates)). From 1.5.0 on. |
| `crlFiles` | none | A list of more such files, each read again for each connection: the lists of all of them count. From 1.6.0 on |
| `crlPem` | nothing is checked | The same lists, in memory. With `crlFile` too, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. |
| `disableTlsSessionReuse` | `false` | Make a whole TLS handshake for every connection, instead of offering the server the TLS session of an earlier one ([what is kept](connecting.md#reusing-tls-sessions)). From 1.6.0 on. |

### The protocol

| Field | Default | Meaning |
|---|---|---|
| `https` | `false` | Send the messages in HTTPS POST requests, not straight over TLS |
| `httpsPath` | `/kmip` | The path of those requests. It turns `https` on by itself |
| `encoding` | `Encoding.TTLV` | `Encoding.TTLV`, `Encoding.JSON` or `Encoding.XML` |
| `versions` | the one the server prefers | The KMIP versions to accept. The server is asked also if there is one. |
| `version` | one of `versions` is agreed on | The KMIP version to speak, without asking the server; `versions` does nothing then. From 1.5.0 on. |
| `username`, `password` | none | A credential sent with every request |
| `credentials` | none | More credentials, of any type: each is a `CredentialSource`, the fields of the credential or a *Credential* item ([how](connecting.md#user-names-passwords-and-other-credentials)). From 1.4.0 on. |
| `connection` | `Connection.PERSISTENT` | One connection kept open, or one per request (`Connection.PER_REQUEST`) |

### Timeouts

In milliseconds; a fraction of one is rounded up. A negative number is no limit.

| Field | Default | Meaning |
|---|---|---|
| `timeoutMs` | 30 seconds | How long to wait for each read and each write. Also for the connection to open, unless `connectTimeoutMs` says otherwise. 0 is refused, as in the two below. |
| `connectTimeoutMs` | `timeoutMs` | How long to wait for the connection to open, for each address the host has |
| `exchangeTimeoutMs` | 120 seconds | The longest a whole exchange may take: writing a request and reading its whole answer |
| `poolWaitMs` | 30 seconds without any coming back | How long a pool makes a caller wait for a free connection before `PoolTimeout`. 0: it does not wait. Negative: no limit. |
| `retry` | once more, at once, what only reads | When to send again after the connection failed ([`Retry`](#retry)) |
| `connectRetry` | one attempt | How to try again to open the first connection; its `also` means nothing |
| `headerFields` | none | Fields of the header of every request, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |

`timeoutMs` bounds each wait, and `exchangeTimeoutMs` the exchange as a
whole. When one runs out the call is a `TimeoutFailure` and the connection
is closed; the next request opens another. Opening the connection, waiting
for a pool and each new try of `retry` have their own time.

### Server compatibility

Where KMIP allows two forms, or a server does not follow KMIP, the default is
what KMIP says. What a known server needs is its `profile`
([connecting](connecting.md#a-server-that-is-not-strict-its-profile)). A
[`call`](#call) or a [`Batch`](#batch) comes before the options, and the
options before the profile. Every point, and its name in the other languages:
[profiles.md](../profiles.md#in-each-language).

| Field | Default | Meaning |
|---|---|---|
| `profile` | the standard | The server's [`Profile`](#profile) |
| `enumerationNames` | `EnumerationNames.BY_NAME` | In JSON and XML, enumeration values by name or as hexadecimal numbers |
| `maskNames` | `MaskNames.BY_NAME` | In JSON and XML, a mask by the names of its bits or as its number |
| `tagNames` | `TagNames.BY_NAME` | In JSON and XML, KMIP's tags by name or as numbers |
| `extensionNames` | `ExtensionNames.HEXADECIMAL` | In JSON and XML, the items of the `vendors` as numbers or by name |
| `jsonNumbers` | `JsonNumbers.NUMBER` | In JSON, numbers as JSON numbers or as hexadecimal strings |
| `jsonDateTimes` | `JsonDateTimes.TEXT` | In JSON, dates as ISO 8601 text or in hexadecimal |
| `structureTypes` | `StructureTypes.OMITTED` | Whether a structure says its type |
| `xmlNamespace` | `XmlNamespace.OMITTED` | Whether an XML message is in KMIP's namespace |
| `textReading` | `TextReading.LENIENT` | Whether a response in JSON or XML may also use close forms of KMIP's names, or only the exact ones (`STRICT`) |
| `unreadableAttributes` | `UnreadableAttributes.FAIL` | An attribute of a response that is not as KMIP says: fail the response, or read it without that attribute, kept in `unreadAttributes` (`KEEP`) |
| `keepUnreadAnswer` | nothing is kept | [Below](#keeping-an-answer-that-cannot-be-read) |
| `identifierCheck` | `IdentifierCheck.MATCH` | [Below](#a-response-about-another-object) |
| `negotiation` | `Negotiation.UNREADABLE_IS_REFUSAL` | Whether an answer to *Discover Versions* that cannot be read is a refusal of that version, or the error of the connection (`ONLY_REFUSALS`) |
| `vendors` | none | The products the server is ([`Vendor`](#vendor), or the name): [vendors](vendors.md) |
| `maxMessageSize` | 16 MiB | The largest response read, in bytes |
| `maxDepth` | 64 | The deepest nesting of structures read; at most 128 |
| `maxMessageItems` | 262,144, or one for each 64 bytes of `maxMessageSize` if that is more | The most items a response may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `trace` | none | A function told of every exchange ([diagnostics](diagnostics.md#tracing-every-exchange)) |
| `requestHook` | none | A function asked about every request before it leaves ([request hook](request-hook.md)) |

### Keeping an answer that cannot be read

An answer that arrives whole but is not KMIP is an `InvalidResponse`, whose
message says why and where. `keepUnreadAnswer` keeps the start of the answer
in the error, as `error.unreadAnswer`: a positive number is how many bytes at
most (never more than `UnreadAnswer.MAX`, 1 MiB); a 0, in a call,
turns off what the connection keeps. It is off by default because the answer
may hold a key or a password. The bytes are in no message, hint, trace or
log. Use it to diagnose a server, not in production
([errors](errors.md#an-answer-that-cannot-be-read)).

### A response about another object

The response to an operation on one object must name the object its request
named. One that names another is an `InvalidResponse`: the server may have
mixed up two requests, and may have done what was asked to either object.
`IdentifierCheck.OFF`, for the connection or one call, does not compare: only
for a server known to write identifiers in a form of its own
([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)).

### Changing a connected client

```ts
import { MaskNames } from 'kmipkit';

await client.setSettings({ maskNames: MaskNames.NUMBER }); // the others stay as they were
console.log((await client.settings()).maskNames === MaskNames.NUMBER);
```

| Method | What it changes, for the calls after it |
|---|---|
| `setSettings(settings)`, `settings()` | The settings above that a [`call`](#call) has too; and what they are now |
| `addCredential(item)`, `removeCredential(item)` | The credentials sent with each request |
| `addVendor(vendor)` | The products the server is |
| `setTrace(trace)`, `setRequestHook(hook)` | The trace and the hook; `null` for none |

`Client` and `AsyncPool` have them: those of a client give a promise, and
those of an `AsyncPool` act at once, without one. On a client lent by a
`Pool`, they last until it is given back. The rest of the options (TLS, the
version) belong to a connection that is open already.

## Retry

| Field | Default | Meaning |
|---|---|---|
| `attempts` | 0: never | How many times more, at most. At 0 the other fields mean nothing: one that is given is refused |
| `delayMs` | at once | How long to wait before the first |
| `backoff` | 2 | By how much the wait is multiplied each time; 1 waits the same every time. 0 is refused. |
| `maxDelayMs` | 30 seconds | The longest wait. 0: no wait. |
| `also` | none | Operations sent again besides those that only read |

What is sent again, and why the rest is not:
[connections.md](../connections.md#what-is-sent-again-and-what-is-not).

## Vendor

`{ product: 'Cosmian KMS', version: [5, 30, 0] }`, or only the name. With a
version, what that version does not have is refused before it is sent
([vendors](vendors.md)).

## Profile

`Profile.find(product, version)` gives it, and
[connecting](connecting.md#a-server-that-is-not-strict-its-profile) says how
to load one and how to ask the server. What a `Profile` has:

| | |
|---|---|
| `product`, `version`, `name` | `'Cosmian KMS'`, `'5.30.0'`, `'cosmian_kms'` |
| `vendor` | The product whose extensions the connection is told, or `null` |
| `entries()` | What it sets, each a `ProfileEntry`: `setting`, `value`, `since` and `until` (the versions of the product that need it) and `note`, a `ProfileNote` with why |
| `settings()`, `negotiation` | The same, as [`Settings`](#settings-as-one-value), and what it says of the agreement on the version |
| `builtIn`, `source`, `identifies` | Whether the library has it, where it was measured, and how the server is recognised (`ProfileIdentity`) |

## Settings as one value

`Settings` is what a connection, a call and a profile have in common: the
fields from `enumerationNames` to `identifierCheck` of
[the table above](#server-compatibility). `withSettings(given, settings)`
gives a copy of some `Options`, a `Call` or other settings with what
`settings` says over it:

```ts
import { Client, MaskNames, withSettings } from 'kmipkit';

const numbers = withSettings(options, { maskNames: MaskNames.NUMBER });
const client = await Client.connect(numbers);
await client.close();
```

## Call

What one request is sent with, in the field `call` of any operation:

| Field | Default | Meaning |
|---|---|---|
| `asynchronous` | nothing is said | Whether the server may answer later ([batches](batches.md#asynchronous-operations)) |
| `extensions` | none | Items with a vendor's tag, sent after the request's fields |
| `valuesAsGiven` | `false` | Send enumeration values without checking that the version has them |
| `exchangeTimeoutMs` | the connection's | The longest its exchange may take. When it passes, the connection is closed, and the server may still do what was asked. Over `Client.over` the call is refused before anything is sent, unless the transport has `limitNextExchange`. `AsyncPool.over` does. |
| `signal` | none | An `AbortSignal` that [cancels it](concurrency.md#cancelling-a-request). Of an `AsyncPool` only |
| `clientCorrelationValue` | none is sent | A text of the program that a server may write in its logs |
| `headerFields` | the connection's | Other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `messageExtensions` | none | What a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `batch.messageExtensions` gives them to one request. From 1.5.0 on. |
| the fields of [`Settings`](#settings-as-one-value) | the connection's | Before those of the connection |

```ts
import { CryptographicUsageMask, MaskNames } from 'kmipkit';

await client.createAesKey(256, {
  usage: CryptographicUsageMask.ENCRYPT,
  call: { maskNames: MaskNames.NUMBER, clientCorrelationValue: 'order 4711' },
});
```

## Batch

`client.batch({ ... })` takes the fields of a `Call` but `extensions`, `messageExtensions` and
`signal` (which `batch.send` takes, of an asynchronous pool), for its whole message (`valuesAsGiven`, from 1.5.0 on, for the requests added after it is set), and three of its own: `errorContinuation`, what the
server does after a request fails (`BatchErrorContinuationOption.STOP`,
`CONTINUE` or `UNDO`; KMIP's default is to stop); `anyOrder`, which lets it
perform the requests in any order; and `keepPayloads` (`false`), which makes
`BatchResults.payload` give the payload of every answer (from 1.5.0 on).
`batch.extensions(receipt, items)` gives fields of a vendor to one request.
[Batches](batches.md).

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. The fields of `HeaderFields`
only the program can say, for a connection (`Options.headerFields`), for a call
(`Call.headerFields`) or for a batch (`BatchOptions.headerFields`); the nearest
that says one is heard, field by field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `maximumResponseSize` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReason.RESPONSE_TOO_LARGE`). It is never taken from `Options.maxMessageSize`, which is what the library reads. 0 is refused. |
| `attestationCapable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `attestationTypes` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `serverCorrelationValue` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `timeStamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStamp.OMITTED`, `TimeStamp.NOW`, or `TimeStamp.AT` with `timeStampAt`. |

```ts
// A server that would answer with more than 64 KiB refuses instead.
const got = await client.get('payroll', {
  call: { headerFields: { maximumResponseSize: 65_536 } },
});
```

## Naming

What `item.encode` and `Item.decode` take for JSON and XML; `true` means:

| Field | Meaning |
|---|---|
| `vendors` | (A list of products.) Their names are understood when reading. |
| `vendorNames` | Their items are written by name |
| `hexadecimalEnumerations`, `hexadecimalTags` | Enumeration values, and tags, are written in hexadecimal |
| `maskNumbers` | Masks are written as numbers |
| `hexadecimalNumbers`, `hexadecimalDateTimes` | In JSON, numbers and dates are hexadecimal strings |
| `structureTypes`, `xmlNamespace` | As the settings of these names |
| `strictReading` | Only the forms the KMIP Profiles define are read |

`settingsNaming(settings, ['Cosmian KMS'])`, with the `Settings` of a client, gives the one that writes and reads as a client does, from its settings, with the
products whose names are understood. From 1.6.0 on.

## Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `KMIPKIT_LIBRARY`, `KMIPKIT_OPENSSL` | the package, when it loads the library | Which library ([installation](install.md#how-the-library-is-found)) |
| `KMIPKIT_LOG`, `KMIPKIT_LOG_FILE` | the library, once | The level of its logs, and the file they go to ([diagnostics](diagnostics.md#the-librarys-logs)) |
| `KMIPKIT_PROBE_...` | `kmipkit-probe` | Its options ([the probe](probe.md#the-command)) |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | OpenSSL | The authorities of the system |

The examples read their own (`KMIP_HOST`, `KMIP_CA`...:
[examples](../../bindings/node/examples/README.md)).
