# Every setting

Part of the [Go guide](../go.md). Every field of `Options`, `Retry`,
`Vendor`, `Profile`, `Settings`, `CallOptions`, `Batch`, `ListenerOptions`
and `Naming`, with its default.
The settings and their defaults are the same in every language:
[configuration.md](../configuration.md) says what each decides and when to
change it, with the Rust names; this page is how Go spells them. A test of
the binding fails if a field is missing from this page.

```go
func configuredPool() (*kmipkit.Pool, error) {
	options := &kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
		Timeout:         10 * time.Second,
		ConnectTimeout:  2 * time.Second,
		Retry: &kmipkit.Retry{Attempts: 4, Delay: 100 * time.Millisecond, Backoff: 2,
			MaxDelay: 2 * time.Second, Also: []kmipkit.Operation{kmipkit.OperationEncrypt}},
		Connection: kmipkit.ConnectionPersistent,
		PoolWait:   5 * time.Second,
	}
	return kmipkit.NewPool(options, 8)
}
```

A program that sets nothing but the host and the certificates gets: port
5696, TTLV straight over TLS 1.2 or later, the KMIP version the
server prefers of those both speak, a connection that stays open and is opened again when
lost, a 30-second timeout, and one retry of read-only requests.

**The zero value of every field is the library's default**: `Options` is a
plain struct, and what is left out is not said. An empty text is one left out: to
give one, as an empty password, write `kmipkit.EmptyText`. The options are read when a
`Client`, `Pool` or `AsyncPool` is made from them, and copied into C for
that call only: changing the struct afterwards changes nothing in what was
made, and one `Options` can make several.

## Server address and client identity

| `Options` | Default | What it decides |
|---|---|---|
| `Host` | none: it is required | The server: a name, an IPv4 address, or an IPv6 address without brackets (`::1`, `fe80::1%eth0`). Never with a port, which is a setting of its own: `kms.example.com:5696`, `[::1]`, or a host with `/`, `?`, `#`, `@`, `\`, `%` (but for the zone of an IPv6 address), a space or a control character, is refused before connecting (`StatusConfiguration`). Without it: `KMIPKit: host is required`. |
| `Port` | 5696 | The server's port. |
| `CAFile` | the authorities OpenSSL finds on the system | A PEM file with who may have signed the server's certificate. Then only those are trusted. Several go in one PEM, one after another. A revocation list in it is refused: that goes in `CRLFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `CAFiles` | `nil`: none | More such files: the authorities of all of them are trusted. From 1.5.0 on. |
| `CAPEM` | | The same, in memory. |
| `CertificateFile` | none | The certificate the client presents (with its chain), a PEM file. |
| `KeyFile` | none | Its private key, a PEM file. |
| `CertificatePEM` | none | The certificate, in memory. |
| `KeyPEM` | none | The key, in memory: a `Secret`. |
| `PKCS12` | none | Certificate and key as a PKCS #12 archive: a `Secret`. |
| `PKCS12Password` | none | The archive's password: a `SecretText`. |
| `KeyPassphrase` | none: an encrypted key is `StatusConfiguration` when connecting | The passphrase of the PEM private key, if it is encrypted: a `SecretText`. Nothing asks for it on the terminal. |
| `ServerName` | the host, an IPv6 address without its zone | The name the server's certificate must have. |
| `InsecureSkipVerification` | false: verify | Whether the server's certificate is checked at all. Only for tests. |
| `AllowCommonName` | false | Take by its *Common Name* a certificate that has no host name in its *Subject Alternative Name*, for a server with an old one. Without it, the name of the server is looked for only in the second ([decision 0095](../decisions/0095-the-name-of-the-server-as-rfc-9525-says.md)). From 2.0.0 on. |
| `Username` | none | A *Username and Password* credential sent with every request. |
| `Password` | none | Its password: a `SecretText`. |
| `Credentials` | none | More credentials, of any type, sent with every request: *Credential* structures ([how](connecting.md#user-names-passwords-and-other-credentials)). From 1.4.0 on. |

How to use each: [Connecting](connecting.md).

## Timeouts and retries

| `Options` | Default | What it decides |
|---|---|---|
| `Timeout` | 30 seconds | How long to wait for each read and write on the connection, and for the TLS handshake as a whole ([which timeout applies where](#which-timeout-applies-where)). |
| `ConnectTimeout` | the timeout | How long to wait for the TCP connection to open, to each address of the host. |
| `ExchangeTimeout` | 120 seconds | The longest a whole exchange may take: writing a request and reading its whole response. Negative: no bound beyond `Timeout`. When it passes, the call fails with `StatusTimeout`, and is sent again as `Retry` says. |
| `PoolWait` | 30 seconds without any coming back | How long `Pool.Acquire` (and the methods of a `Pool`) waits when every connection is in use, before failing with `StatusPoolTimeout`. Negative: for as long as it takes. `kmipkit.NoWait`: it does not wait. |
| `Retry` | once, at once, the requests that only read | When a request is sent again after the connection failed: a `*Retry`, below. |
| `ConnectRetry` | `nil`: one attempt | How many more times `Connect` (and a pool, when it opens a connection) tries to open the first connection, and the waits: a `*Retry`, whose `Also` means nothing here. For a server that is starting or restarting ([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)). |
| `HeaderFields` | `nil`: none | Fields of the header of every request, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |

A `time.Duration` of these four means:

| Value | |
|---|---|
| `0` | The default. |
| Negative (`-1`) | Waits forever (for `ExchangeTimeout`, no bound beyond `Timeout`). |
| Under a millisecond | One millisecond. |

### Which timeout applies where

Each wait bounds one step, and none of them replaces another: whichever
step is under way is bounded by its own. Only `ExchangeTimeout` bounds an
exchange as a whole (120 seconds by default; negative, no bound beyond
`Timeout` for each read and write).

| Step | Bounded by | |
|---|---|---|
| Waiting for a free connection of a `Pool` | `PoolWait` | Before anything is opened or sent. `StatusPoolTimeout`. |
| Opening the TCP connection | `ConnectTimeout`, or `Timeout` when it is 0 | For each address the host has, one after the other: a host with two addresses that do not answer can take twice as long. Resolving the name is the system's and has no limit here. |
| The TLS handshake | `Timeout` | For the handshake as a whole, not for each read and write of it. |
| Sending the request, reading the answer | `Timeout`, and `ExchangeTimeout` | `Timeout` for each read and each write, not for the request as a whole: a server that sends a long answer slowly, a little within each `Timeout`, can take longer. `ExchangeTimeout` bounds the whole: the request written and the whole answer read. `StatusTimeout`; the connection is closed and opened again for the next request. |
| Waiting before sending again | `Retry.Delay`, `Backoff`, `MaxDelay` | Between attempts; each attempt has the waits above again. |

So `ConnectTimeout` wins over `Timeout` only for opening the connection,
and only when it is set; everything after that is `Timeout`, and the
exchange as a whole `ExchangeTimeout` (and one call, `CallOptions.ExchangeTimeout`). A context
bounds a call only before it is sent, and on an `AsyncPool` while it waits
([what a context does](concurrency.md#what-a-context-does)). The same
waits, in Rust and C: [connections.md](../connections.md#timeouts).

`Retry`, when given, is the whole rule:

| `Retry` | Default | What it decides |
|---|---|---|
| `Attempts` | 0: never | How many more times, at most. Left at 0 with another field given, it is refused with `StatusInvalidArgument`. |
| `Delay` | 0: none | The wait before the first repetition. |
| `Backoff` | 0, which means 2 | By how much the wait is multiplied each time. 1 waits the same every time. |
| `MaxDelay` | 0, which means 30 seconds | The longest wait, however much it has grown. |
| `Also` | none | Operations (`kmipkit.OperationEncrypt`...) sent again besides those that only read. |

A negative `Delay` or `MaxDelay` is refused with `StatusInvalidArgument`;
under a millisecond counts as one. What is sent again by default, and why
nothing else is, is in
[connections.md](../connections.md#what-is-sent-again-and-what-is-not).

## Connections

| `Options` | Default | What it decides |
|---|---|---|
| `Connection` | `ConnectionPersistent` | A `ConnectionMode`: whether the connection stays open between requests, or one is opened and closed for each (`ConnectionPerRequest`). |
| `HTTPS` | false: straight over TLS | Whether messages travel as HTTPS `POST` requests. |
| `HTTPSPath` | `/kmip` | The path of those requests. It turns `HTTPS` on by itself. |
| `Encoding` | `EncodingTTLV` | `EncodingTTLV`, `EncodingJSON` or `EncodingXML`. |

The size of a pool is the second argument of `NewPool(options, size)` and
`NewAsyncPool(options, size)`.

## What is accepted

| `Options` | Default | What it decides |
|---|---|---|
| `Versions` | 2.0, 2.1 and 3.0 | The KMIP versions the client may agree on with the server, which is asked, also if there is one: the first of the server's list, its order of preference, that is one of them. |
| `Version` | 0: one is agreed on | The KMIP version to speak, without asking the server; `Versions` does nothing then. From 1.5.0 on. |
| `MaxMessageSize` | 16 MiB | The largest response read, in bytes. Negative is refused. |
| `MaxDepth` | 64 levels | The most deeply nested response read. Negative is refused. At most 128: more is taken as 128, so that no message can overflow the stack of the thread that reads it. |
| `MaxMessageItems` | 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more | The most items a response may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. Negative is refused. |
| `MinimumTLSVersion` | `TLS12` | The oldest TLS accepted, a `TLSVersion`: `TLS12` or `TLS13`. |
| `MaximumTLSVersion` | the newest | The newest TLS offered: `TLS12` to see whether a server accepts TLS 1.2. |
| `CipherList` | OpenSSL's | The TLS 1.2 cipher suites, in OpenSSL's format. |
| `CipherSuites` | OpenSSL's | The TLS 1.3 cipher suites, in OpenSSL's format. |
| `Groups` | OpenSSL's | The key exchange groups to offer, in OpenSSL's format (`"X25519MLKEM768:x25519"`); `Client.TLSDetails` says which one was agreed on ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)). |
| `SignatureAlgorithms` | OpenSSL's | The signature algorithms of the handshake, by OpenSSL's names (`"ecdsa_secp384r1_sha384"`), of the server and of this client ([signature algorithms](connecting.md#signature-algorithms)). From 1.5.0 on. |
| `CRLFile` | nothing is checked | A PEM file with the revocation lists of every authority of the server's chain; a certificate that was revoked, or that cannot be checked, does not connect ([revoked certificates](connecting.md#revoked-certificates)). From 1.5.0 on. |
| `CRLFiles` | `nil`: none | More such files, each read again for each connection: the lists of all of them count. From 1.6.0 on. |
| `CRLPEM` | nothing is checked | The same lists, in memory. With `CRLFile` too, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. |
| `DisableTLSSessionReuse` | `false` | Make a whole TLS handshake for every connection, instead of offering the server the TLS session of an earlier one ([what is kept](connecting.md#reusing-tls-sessions)). From 1.6.0 on. |

## Server compatibility

Where KMIP servers differ, the default is what KMIP says
([interop.md](../interop.md#standard-first-flexible-on-request)). What a
known server needs is its **profile**; what the options say comes before
the profile, and what a call or a batch says comes before the options
([profiles.md](../profiles.md), which has the same names in every
language: [in each language](../profiles.md#in-each-language)). For every
field of this table, 0 leaves it unset: the next level decides.

| `Options` | Default | What it decides |
|---|---|---|
| `Profile` | `nil`: none, the standard | The server's profile, a `*Profile` that `kmipkit.FindProfile(product, version)` makes (or `kmipkit.LoadProfile(path, version)`, for one loaded from a file): the settings below that the product at that version needs, where the options say nothing. Its product is also told, as `Vendors` would ([connecting](connecting.md#a-servers-profile)). |
| `EnumerationNames` | `EnumerationNamesByName` | In JSON and XML, whether enumeration values are written by name or in hexadecimal (`EnumerationNamesHexadecimal`). Both are always read. |
| `MaskNames` | `MaskNamesByName` | In JSON and XML, whether a mask is written by the names of its bits (`"Encrypt\|Decrypt"`) or as its number (`MaskNamesNumber`: `12`). Both are always read. |
| `TagNames` | `TagNamesByName` | In JSON and XML, whether KMIP's tags are written by name or in hexadecimal (`TagNamesHexadecimal`: `"0x420001"`). |
| `JSONNumbers` | `JSONNumbersNumber` | In JSON, whether Integer, Long Integer, Interval, Date-Time Extended and Boolean values are JSON numbers or hexadecimal strings (`JSONNumbersHexadecimal`). |
| `JSONDateTimes` | `JSONDateTimesText` | In JSON, whether Date-Time values are ISO 8601 text or hexadecimal (`JSONDateTimesHexadecimal`). |
| `StructureTypes` | `StructureTypesOmitted` | In JSON and XML, whether a structure says its type (`StructureTypesWritten`). |
| `XMLNamespace` | `XMLNamespaceOmitted` | In XML, whether the message is in `urn:oasis:tc:kmip:xmlns` (`XMLNamespaceWritten`). |
| `TextReading` | `TextReadingLenient` | Whether a response in JSON or XML may also use a name that differs from KMIP's only in underscores or in upper and lower case, or a short hexadecimal number; `TextReadingStrict` reads only the forms of the KMIP Profiles. |
| `UnreadableAttributes` | `UnreadableAttributesFail` | What happens to a response with an attribute that is not as KMIP defines it: the response fails, or (`UnreadableAttributesKeep`) is read without it, and the attribute is in the response's `UnreadAttributes`. |
| `Negotiation` | `NegotiationUnreadableIsRefusal` | Whether an answer to *Discover Versions* that cannot be read is a refusal of that version (the next is tried) or ends the agreement (`NegotiationOnlyRefusals`). The connection's only: a call cannot change it. |
| `Vendors` | none | Which products the server is: a `Vendor` each ([vendor extensions](vendors.md)). |
| `ExtensionNames` | `ExtensionNamesHexadecimal` | In JSON and XML, whether a vendor's items are written in hexadecimal or by the product's names (`ExtensionNamesByName`). |
| `IdentifierCheck` | `IdentifierCheckMatch` | Whether a response must be about the object its request named; `IdentifierCheckOff` does not compare ([below](#a-response-about-another-object)). |

Each of `TagNames`, `EnumerationNames`, `MaskNames`, `ExtensionNames`,
`JSONNumbers`, `JSONDateTimes`, `StructureTypes`, `XMLNamespace`,
`TextReading`, `UnreadableAttributes`, `IdentifierCheck` and `Negotiation` is a type of its
own with the two constants named above; a number that is not one of them is
refused with `StatusInvalidArgument` when the client is made (or the call
sent).

A `Profile`:

| `Profile` | Default | What it decides |
|---|---|---|
| `Product` | none: required | The product: `"Cosmian KMS"`, in any case. |
| `Version` | none: required | Its version: `"5.30.0"`. A version the profile was not prepared for is an error. |

`kmipkit.FindProfile(product, version)` makes one, with the product as
the library names it (`"Cosmian KMS"`, found by that name in any case or
by `"cosmian_kms"`), or fails with
`StatusInvalidArgument` and a message that names the versions the profile
knows; a `Profile` written by hand fails the same way when the client is
made. `profile.String()` is its `Product` and `Version`: `"Cosmian KMS
5.30.0"` for a profile from `FindProfile`.

`kmipkit.Profiles()` lists every profile the library has, those built in
and then those [loaded](connecting.md#loading-a-profile-at-run-time) (it
reads the list again on each call), and each says what it sets and why:

| `Profile` method | What it gives |
|---|---|
| `Name()` | The product in lower case with `_` between its words, which `FindProfile` also accepts, and the name of its function in Rust if it is built in: `"cosmian_kms"`. |
| `BuiltIn()` | `true` if it is built into the library, `false` if it was loaded at run time. |
| `Source()` | Where what it sets was measured: the `source` of its file, as its author wrote it. |
| `Identifies()` | How its server says, in its answer to *Query*, that it is the product: a `*ProfileIdentity` with `VendorIdentification` (`"cosmian"`), `ServerName` (`"Cosmian KMS"`), `ProductName` (`""` when the profile does not compare them) and `VersionFrom` (`VersionFromServerVersion`: the *Server Version*). `nil` if the profile does not say: it cannot be detected ([connecting](connecting.md#detecting-the-profile-of-a-server)). |
| `Vendor()` | The `*Vendor` the connection is told, at the profile's version; `nil` if the library has no extensions of the product. |
| `Entries()` | A `ProfileEntry` per setting: `Setting` (`"mask_names"`), `Value` (the constant of the setting's own type, `MaskNamesNumber`), `Since` and `Until` (the versions that need it; `Until` is `""` for every later one the profile knows), and `Note`, a `ProfileNote` with why: `Date`, `Change`, `Reason`, `Standard`, `Tested`. |
| `Settings()` | What it sets, as `Settings`, 0 where it says nothing. |
| `Negotiation()` | What it says of the agreement on the version, 0 if nothing. |

For a `Profile` the library does not have (one written by hand), each is
the zero value (`nil` for `Identifies()`): `FindProfile` says why.

```go
func showProfiles() {
	for _, profile := range kmipkit.Profiles() {
		fmt.Println(profile)
		for _, entry := range profile.Entries() {
			fmt.Printf("  %s = %v (%s): %s\n", entry.Setting, entry.Value, entry.Note.Date, entry.Note.Reason)
		}
	}
}
```

## Settings as one value

`Settings` holds the twelve settings that a connection, a call and a batch
share, with the same names and types as the fields of `Options` (all but
`Negotiation`, which belongs to the connection): for a program that reads
them from its configuration. 0 leaves a field unset.

| `Settings` | Default | What it decides |
|---|---|---|
| `TagNames` | 0: nothing said | As the field of `Options`. |
| `EnumerationNames` | 0 | The same. |
| `MaskNames` | 0 | The same. |
| `ExtensionNames` | 0 | The same. |
| `JSONNumbers` | 0 | The same. |
| `JSONDateTimes` | 0 | The same. |
| `StructureTypes` | 0 | The same. |
| `XMLNamespace` | 0 | The same. |
| `TextReading` | 0 | The same. |
| `UnreadableAttributes` | 0 | The same. |
| `KeepUnreadAnswer` | 0 | As the field of `Options` ([below](#an-answer-that-cannot-be-read)); negative keeps nothing. No profile sets it: `profile.Settings()` has 0. |
| `IdentifierCheck` | 0 | As the field of `Options` ([below](#a-response-about-another-object)). No profile sets it: `profile.Settings()` has 0. |

`options.SetSettings(s)`, `callOptions.SetSettings(s)` and
`batch.SetSettings(s)` set the fields `s` says over what they said; what
`s` does not say stays. `s.Or(fallback)` is `s`, and `fallback` for what
`s` does not say: `call.Or(connection)` is what a call uses.

```go
func fromConfiguration(options *kmipkit.Options, configured kmipkit.Settings) {
	// What the configuration says, over what the program set.
	options.SetSettings(configured)
	// A call that writes masks as numbers, and the rest as configured.
	call := &kmipkit.CallOptions{}
	call.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}.Or(configured))
	_ = call
}
```

A `Vendor`:

| `Vendor` | Default | What it decides |
|---|---|---|
| `Product` | none: required | The product: `"Cosmian KMS"`, or its first word. `kmipkit.VendorProducts()` lists those the library knows. |
| `Versioned` | false | Whether the version below is given. |
| `Major` | 0 | The product's major version, when `Versioned`. |
| `Minor` | 0 | Its minor version. |
| `Patch` | 0 | Its patch version. |

## Tracing and diagnostics

| `Options` | Default | What it decides |
|---|---|---|
| `Trace` | `nil`: nothing | A `func(kmipkit.Event)` told about every exchange, reconnection and retry ([diagnostics](diagnostics.md#tracing-every-exchange)). |
| `RequestHook` | `nil`: nothing | A `kmipkit.RequestHook` asked about every request before it leaves: send it, refuse it, or send it with fields added ([checking requests](request-hook.md)). |
| `KeepUnreadAnswer` | 0: nothing kept | How many bytes of an answer that cannot be read the error keeps, for `failure.UnreadAnswer()` ([below](#an-answer-that-cannot-be-read)). |

Unless its logs are turned on
([from the program or with `KMIPKIT_LOG`](diagnostics.md#the-librarys-logs)),
the library writes nothing anywhere by itself: no standard output, no
file. The one exception is the message of a panic of the library (a
defect), on standard error ([safety](safety.md)). It reads no environment
variable to decide how to connect;
OpenSSL reads its own (`SSL_CERT_FILE`, `SSL_CERT_DIR`) to find the
system's authorities. Finding the native library is the build's business
([install](install.md#how-the-native-library-is-found)).

### An answer that cannot be read

When the server's answer arrives whole and cannot be read (TTLV that is not
valid, JSON or XML that is not KMIP; the kind is `StatusInvalidResponse`),
nothing shows it by default: the trace is made of messages the library
read, and `SendRaw` cannot read it either. `KeepUnreadAnswer` keeps its
start in the error, where `failure.UnreadAnswer()` gives it
([errors](errors.md#an-answer-that-cannot-be-read)).

| `KeepUnreadAnswer` | |
|---|---|
| `0` | Leaves it unset: the next level decides. For the connection, nothing is kept. |
| Negative (`-1`) | Keeps nothing, whatever the connection says: what a call or a batch gives to turn it off for one request. |
| Positive | Keeps up to that many bytes; more than `kmipkit.UnreadAnswerMax` (1 MiB) keeps that many. |

It is a field of `Options`, `CallOptions`, `Batch` and `Settings`; a call
or a batch comes before the connection, as for the settings
[above](#server-compatibility), and `client.SetSettings`
changes it on a connected client (`client.Settings()` reads it back, `-1`
for a connection told to keep nothing). It is for diagnosing, not a property of
a server: no profile sets it. It also keeps the answer to *Discover
Versions* when connecting, when that answer ends the agreement
(`NegotiationOnlyRefusals`), and the answer to a `SendRaw`.

It is off by default because the answer can hold secrets: the key of a
*Get*, a password, a decrypted plaintext. What is kept is shown by
`UnreadAnswer()` alone, never by the error's message, its hint, a trace
or `fmt` ([secrets](safety.md#secrets)). Turn it on while diagnosing a
server, and do not log what it gives.

### A response about another object

KMIP says the response to an operation on one object (*Get*, *Activate*,
*Revoke*, *Destroy*, *Encrypt*, *Decrypt*, *Sign*, *Get Attributes*...)
names the object its request named. By default a response that names
another fails with `StatusInvalidResponse`, and the message names both
identifiers: the server may have mixed up two requests, and may have done
what was asked to either object. In a batch, a request that names its
object by an ID placeholder must be answered with an identifier that an
earlier item of the same batch returned. A request with no identifier that
goes on with a multi-part operation (it has a *Correlation Value*) is not
compared: its key is the one of the operation it continues. Nothing
changes on the wire.

| `IdentifierCheck` | |
|---|---|
| `0` | Leaves it unset: the next level decides. For the connection, `IdentifierCheckMatch`. |
| `IdentifierCheckMatch` | The response must name the object of the request. |
| `IdentifierCheckOff` | The identifiers are not compared: for a server known to write identifiers in a form of its own. |

It is a field of `Options`, `CallOptions`, `Batch` and `Settings`; a call
or a batch comes before the connection, and `client.SetSettings` changes
it on a connected client (`client.Settings()` reads it back). No profile
sets it.

## Changing a connected client

What can change after `Connect`:

| `Client` | |
|---|---|
| `SetSettings(settings)` | The twelve fields of [`Settings`](#settings-as-one-value) (the [table above](#server-compatibility) except `Profile`, `Vendors` and `Negotiation`, and with [`KeepUnreadAnswer`](#an-answer-that-cannot-be-read)), as one `Settings`: what it says over what the client had; a field that is 0 stays as it was. A call or a batch still comes first ([below](#a-call)). |
| `Settings()` | The connection's settings now: what it was told, and its profile's where it was told nothing; 0 where neither says anything, the standard. |
| `AddCredential(item)` | One more credential sent with every request from now on. |
| `RemoveCredential(item)` | Stops sending a credential; whether it was there. |
| `AddVendor(vendor)` | One more product the server is: from now on, requests are checked against its version and its names in JSON and XML are written and read as it does, as `Options.Vendors` does from the start. |
| `SetTrace(func)` | Another trace function, or `nil` for none. |
| `SetRequestHook(hook)` | Another request hook, or `nil` for none ([checking requests](request-hook.md)). |

```go
func numbersFromNowOn(client *kmipkit.Client) error {
	// Every request after this writes its masks as numbers.
	return client.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber})
}
```

A `Client` makes one call at a time: a change waits for a call another
goroutine is making on it, and applies to the calls that start after it
returns. On a client lent by a `Pool` the changes last until `Close` gives
it back: the pool lends the connection again as its `Options` say. A
`Pool` has nothing to change once made, because all its goroutines share
its settings: a request that needs others says so in its `CallOptions` (or
its `Batch`), which no other request sees. An `AsyncPool` has the methods of
this table; they do not wait, and change it for every goroutine
([changing the pool](concurrency.md#changing-the-asynchronous-pool)).

## A call

`CallOptions` is what one request is sent with besides its fields
(`client.SendWith(ctx, request, response, options)`).

| `CallOptions` | Default | What it decides |
|---|---|---|
| `Asynchronous` | 0: not said, which a server takes as prohibited | Whether the server may perform the request later: an `AsynchronousIndicator` ([asynchronous operations](batches.md#asynchronous-operations)). |
| `Extensions` | none | A vendor's fields, sent after the request's own ([vendor extensions](vendors.md)). |
| `ValuesAsGiven` | false: checked | Sends enumeration values as the numbers given, without checking that the connection's KMIP version defines them. Everything else is checked as always. For what a server accepts and KMIP does not say, and for testing servers. |
| `TagNames` | 0: the connection's | As the field of `Options`, for this request only. |
| `EnumerationNames` | 0: the connection's | As the field of `Options`, for this request only. |
| `MaskNames` | 0: the connection's | As the field of `Options`, for this request only. |
| `ExtensionNames` | 0: the connection's | As the field of `Options`, for this request only. |
| `JSONNumbers` | 0: the connection's | As the field of `Options`, for this request only. |
| `JSONDateTimes` | 0: the connection's | As the field of `Options`, for this request only. |
| `StructureTypes` | 0: the connection's | As the field of `Options`, for this request only. |
| `XMLNamespace` | 0: the connection's | As the field of `Options`, for this request only. |
| `TextReading` | 0: the connection's | As the field of `Options`, for the response to this request. |
| `UnreadableAttributes` | 0: the connection's | As the field of `Options`, for the response to this request. |
| `KeepUnreadAnswer` | 0: the connection's | As the field of `Options`, for the answer to this request; negative keeps nothing whatever the connection says ([above](#an-answer-that-cannot-be-read)). |
| `IdentifierCheck` | 0: the connection's | As the field of `Options`, for the response to this request ([above](#a-response-about-another-object)). |
| `ExchangeTimeout` | 0: the connection's | As the field of `Options`, for this request only; negative: no limit. When it passes the call fails with `StatusTimeout` and the connection is closed; the server may still do what was asked. Over a transport of the program's own (`ClientOver`) the call fails before anything is sent, unless the transport has `LimitNextExchange`. An `AsyncPool` over one (`AsyncPoolOver`) does limit it. |
| `ClientCorrelationValue` | "": none is sent; `EmptyText`: an empty one | The *Client Correlation Value* of the request header: a text of the program's own, which a server may write in its logs, to find there what this request did. Not the correlation value of an asynchronous operation. From 1.2.0 on. |
| `HeaderFields` | `nil`: the connection's | Other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `MessageExtensions` | none | What a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `Batch.MessageExtensions` gives them to one request. From 1.5.0 on. |

A setting of a call comes before the connection's, which comes before its
profile's ([profiles.md](../profiles.md#three-levels)). What belongs to the
connection, which all its calls share, a call cannot change: TLS, the
transport, the version and `Negotiation`.

## A batch

A `Batch` is sent as one message, and says how that message is written
with the same fields as `CallOptions` (`ValuesAsGiven` from 1.5.0 on, for every
request in it) but `Extensions` (a method, which gives them to one request),
besides its own two
([batches](batches.md)):

| `Batch` | Default | What it decides |
|---|---|---|
| `ErrorContinuation` | 0: the server's default | What the server does with the rest of the batch when one request fails: a `BatchErrorContinuationOption`. |
| `Asynchronous` | 0: not said | Whether the server may answer later: an `AsynchronousIndicator`. |
| `TagNames` | 0: the connection's | As the field of `CallOptions`, for the batch's message. |
| `EnumerationNames` | 0: the connection's | The same. |
| `MaskNames` | 0: the connection's | The same. |
| `ExtensionNames` | 0: the connection's | The same. |
| `JSONNumbers` | 0: the connection's | The same. |
| `JSONDateTimes` | 0: the connection's | The same. |
| `StructureTypes` | 0: the connection's | The same. |
| `XMLNamespace` | 0: the connection's | The same. |
| `TextReading` | 0: the connection's | The same, for the batch's response. |
| `UnreadableAttributes` | 0: the connection's | The same, for the batch's response. |
| `KeepUnreadAnswer` | 0: the connection's | The same, for the batch's answer: kept in the error of the batch (`Batch.Send`, `GoBatch`). |
| `IdentifierCheck` | 0: the connection's | The same, for each response of the batch. |
| `ExchangeTimeout` | 0: the connection's | The same, for the exchange of the batch. |
| `ClientCorrelationValue` | "": none is sent | The same, for the header of the batch. |
| `HeaderFields` | `nil`: the connection's | The same, for the header of the batch. From 1.4.0 on. |
| `AnyOrder` | `false` | Lets the server perform the requests in any order ([batches](batches.md)). From 1.4.0 on. |
| `KeepPayloads` | `false` | `BatchResults.Payload` gives the payload of every answer ([batches](batches.md#each-request-has-its-own-outcome)). From 1.5.0 on. |

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`Options.HeaderFields`), for a call (`CallOptions.HeaderFields`)
or for a batch (`Batch.HeaderFields`); the nearest that says one is heard, field by
field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `MaximumResponseSize` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReasonResponseTooLarge`). It is never taken from `Options.MaxMessageSize`, which is what the library reads. 0 is not given. |
| `AttestationCapable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `AttestationTypes` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `ServerCorrelationValue` | "": none is sent; `EmptyText`: an empty one | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `TimeStamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStampOmitted`, `TimeStampNow`, or `TimeStampAt` with the field `TimeStampAt`. |

```go
// A server that would answer with more than 64 KiB refuses instead.
func getSmall(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) (*kmipkit.GetResponse, error) {
	got := &kmipkit.GetResponse{}
	err := client.SendWith(ctx, &kmipkit.GetRequest{UniqueIdentifier: id}, got,
		&kmipkit.CallOptions{HeaderFields: &kmipkit.HeaderFields{MaximumResponseSize: 65_536}})
	return got, err
}
```

`fields.Or(others)` gives these fields, and those of `others` for what these do not say. From 1.6.0 on.

Where "" means "not given", in any text of these pages, `kmipkit.EmptyText`
(from 1.5.0 on) is an empty text that is given.

## A listener

`ListenerOptions` is for a program that receives what a server sends
([answering the server](server-requests.md)), given to `kmipkit.Listen`.

| `ListenerOptions` | Default | What it decides |
|---|---|---|
| `Address` | none: required | Where to listen: `"0.0.0.0:5696"`; port 0 lets the system choose one, which `listener.Port()` then says. |
| `CertificateFile` | none: required, in one of the three forms | The certificate this end presents (with its chain), a PEM file. |
| `KeyFile` | | Its private key, a PEM file. |
| `CertificatePEM` | | The certificate, in memory. |
| `KeyPEM` | | The key, in memory. |
| `PKCS12` | | Both as a PKCS #12 archive. |
| `PKCS12Password` | | The archive's password. |
| `KeyPassphrase` | none: an encrypted key is `StatusConfiguration` from `Listen` | The passphrase of the PEM private key, if it is encrypted. |
| `CAFile` | none: required, in one of the two forms | The authorities whose servers are accepted, a PEM file. A revocation list in it is refused: that goes in `CRLFile` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `CAFiles` | `nil`: none | More such files. From 1.5.0 on. |
| `CAPEM` | | The same, in memory. |
| `Encoding` | `EncodingTTLV` | The encoding of the messages, straight over TLS. |
| `HTTPS` | false: straight over TLS | Whether messages arrive as HTTPS `POST` requests, each in the encoding its `Content-Type` says. |
| `HTTPSPath` | `/kmip` | The path of those requests. It turns `HTTPS` on by itself. |
| `Timeout` | 30 seconds | How long to wait for each read and write, and so for a server's next request. Negative waits forever. |
| `AcceptTimeout` | 0: 5 minutes | How long `listener.Accept()` waits for a server to connect before it fails with `StatusTimeout` (hint: "accept again"); the listener is still usable, and a loop that serves accepts again. `NoWait`: it does not wait, and takes a server that has already connected. Another negative: for as long as it takes. `listener.Close()` interrupts the wait either way. |
| `HandshakeTimeout` | 0: `Timeout`, and 30 seconds at most | How long the whole TLS handshake with a server that connected may take, however its reads and writes are spread: past it, the handshake fails and the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `Timeout` for each read and write. |
| `MessageTimeout` | 0: 120 seconds, or `Timeout` if that is longer; none if that is off | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `Serve` fails with `StatusTimeout` and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is `Timeout`. Negative: no bound beyond `Timeout` for each read and write. From 1.2.0 on. |
| `MinimumTLSVersion` | 0: TLS 1.2 | The oldest TLS accepted from whoever connects. With `kmipkit.TLS13`, one that offers only TLS 1.2 fails the handshake (`StatusTLS` from `Accept`). From 1.2.0 on. |
| `CipherList`, `CipherSuites` | "": Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as in `Options`. Whoever shares none fails the handshake; a list OpenSSL does not accept is `StatusConfiguration` from `Listen`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `HandOverUnreadable` | `false` | Over HTTPS, whether the program is told of a request whose JSON or XML cannot be read, to answer it itself, instead of its being answered `400 Bad Request` ([one message at a time](server-requests.md#carrying-the-messages-yourself)). From 1.5.0 on. |
| `ServerNames` | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses ([who gets in](server-requests.md#what-the-listener-accepts)). From 1.6.0 on. |
| `AllowCommonName` | false | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `CRLFile`, `CRLFiles`, `CRLPEM` | `""`, `nil`: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in: a PEM file and more of them, read again for each connection, and the same in memory. From 1.6.0 on. |
| `MaxHandshakes` | 64 | How many servers may be between connecting and the end of their handshake at once. 0 is the default; `math.MaxInt`, no limit. From 1.6.0 on. |
| `MaxHandshakesPerAddress` | 16 | How many of them may come from one address (one network of 64 bits, in IPv6). 0 is the default; `math.MaxInt`, no limit. From 1.6.0 on. |
| `MaxMessageSize` | 16 MiB | The largest request read. |
| `MaxDepth` | 64 levels | The most deeply nested request read. At most 128. |
| `MaxMessageItems` | 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. Negative is refused. |
| `InsecureAcceptAnyone` | false | Accepts any peer, with or without a certificate. Whoever reaches the port can then push keys to the program. Only for tests. |
| `Naming` | `nil`: the forms of the standard, KMIP's names only | How the answers are written in JSON and XML, how strictly the requests are read, and which products' names are understood: a `*Naming`, below ([answering the server](server-requests.md#what-the-listener-accepts)). |

In the four times a 0 is one not given: its default.

## Naming

`Naming` says how `EncodeNaming` and `DecodeNaming` write and read names in
JSON and XML ([vendors](vendors.md#json-and-xml)), and how a listener
writes its answers (`ListenerOptions.Naming`); `nil` is the forms of the
standard, with the specification's names only. Its flags are the settings
of a client, said as the C ABI's `kmip_naming` says them: true is the other
form.

| `Naming` | Default | What it decides |
|---|---|---|
| `Vendors` | none | The products (`VendorProduct`) whose names are understood when reading. |
| `VendorNames` | false | Writes their items by name instead of in hexadecimal (`ExtensionNamesByName`). |
| `HexadecimalEnumerations` | false | Writes the enumeration values of KMIP in hexadecimal instead of by name (`EnumerationNamesHexadecimal`). |
| `HexadecimalTags` | false | Writes KMIP's tags in hexadecimal (`TagNamesHexadecimal`). |
| `MaskNumbers` | false | Writes masks as numbers (`MaskNamesNumber`). |
| `HexadecimalNumbers` | false | JSON: writes numbers and booleans as hexadecimal strings (`JSONNumbersHexadecimal`). |
| `HexadecimalDateTimes` | false | JSON: writes Date-Time values in hexadecimal (`JSONDateTimesHexadecimal`). |
| `StructureTypes` | false | Writes structures with their type (`StructureTypesWritten`). |
| `XMLNamespace` | false | XML: puts the message in KMIP's namespace (`XMLNamespaceWritten`). |
| `StrictReading` | false: lenient | Reads only the forms the KMIP Profiles define (`TextReadingStrict`). |

`settings.Naming("Cosmian KMS")`, of the `Settings` that `client.Settings()` gives, gives the one that writes and reads as a client does, from its settings, with the
products whose names are understood. From 1.6.0 on.

## What printing shows

`fmt` prints an `Options` as any struct, except the secrets: `KeyPEM`,
`PKCS12`, `PKCS12Password`, `KeyPassphrase` and `Password` print as `<redacted>`
([secrets](safety.md#secrets)). `encoding/json` cannot encode an `Options`
at all, because `Trace` and `RequestHook` are functions (even when `nil`): a configuration
file is read into a struct of your own and copied into `Options`.

An item in `CallOptions` or anywhere else prints as items do: sizes of
bytes, never their content.
