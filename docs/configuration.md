# Configuration

Every setting of a client: what it decides, its default, and when to change
it. The settings and their defaults are the same in every language; the
names here are the Rust ones, and each language's settings page says how it
spells them and where each is given ([Rust](rust/settings.md),
[C](c/options.md), [Java](java/settings.md), [C#](csharp/settings.md), [C++](cpp/settings.md), [Python](python/settings.md),
[Go](go/settings.md), [Node.js](node/settings.md)).

The library decides nothing for a program that the program cannot change.
Everything that is the client's to decide (how long to wait, whether to try
again, how many connections to keep) has a default meant to be reasonable
for most programs, and a setting.

They are set where the client is made, once. The settings of
[server compatibility](#server-compatibility)
can also be made by the server's profile, below the connection, and by one
call or batch, above it ([profiles.md](profiles.md)); the others belong to
the connection, which every call shares. An asynchronous client or pool
takes the same settings, and every setting means the same for it.

A program that sets nothing but the host and the certificates gets: port
5696, TTLV straight over TLS 1.2 or later, the KMIP version the
server prefers of those both speak, a connection that stays open and is opened again when
lost, a 30-second timeout, and one retry of read-only requests.

## Server address and client identity

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `Client::builder(host)` | none: it is required | The server: a name, an IPv4 address, or an IPv6 address without brackets (`::1`, `fe80::1%eth0`). Never with a port, which is a setting of its own: `kms.example.com:5696`, `[::1]`, an empty host, or one with `/`, `?`, `#`, `@`, `\`, `%` (but for the zone of an IPv6 address), a space or a control character, is refused before connecting (kind `Configuration`). | |
| `.port(n)` | 5696 | The server's port. | The server listens elsewhere, or HTTPS has another port. |
| `.tls(TlsConfig)` | the system's authorities, no client certificate | Everything about TLS: the rows of `TlsConfig` below. | Almost always: the profiles of KMIP 2.0 and 2.1 have the server require a client certificate, and its own may come from a private authority. |
| `TlsConfig::ca_file(path)` / `ca_pem(bytes)` | the system's authorities | Who may have signed the server's certificate. Several files are trusted together: `ca_file` is called once for each; the other languages have a list, `ca_files` (`caFiles`, `CaFiles`, `CAFiles`). A [revocation list](tls-recipes.md#revoked-certificates) in one is refused, from 1.6.0 on: that goes in `crl_file`. | The server's certificate comes from a private authority. |
| `TlsConfig::identity_files(cert, key)` / `identity_pem` / `identity_pkcs12` | none | The certificate the client presents. | The server identifies clients by certificate, as the profiles of KMIP 2.0 and 2.1 require and those of 3.0 recommend. |
| `TlsConfig::key_passphrase(text)` | none: an encrypted PEM key is an error at once | The passphrase of an encrypted PEM private key. The library never lets OpenSSL ask for it on the terminal. | The key file is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`). A PKCS#12 archive has its own password instead. |
| `TlsConfig::server_name(name)` | the host, an IPv6 address without its zone | The name the server's certificate must have. | Connecting by IP address or through a tunnel. |
| `TlsConfig::insecure_skip_verification()` | verify | Whether the server's certificate is checked at all. | Only in a test with throwaway certificates. |
| `TlsConfig::require_subject_alt_name()` | the *Common Name* too, if the certificate has no host name in its *Subject Alternative Name* | Where the name of the server is looked for in its certificate, the same with every version of OpenSSL ([decision 0090](decisions/0090-the-name-of-the-server.md)). From 1.6.0 on. | Always, once the certificate of the KMS has its name in the *Subject Alternative Name*, as RFC 9525 asks. |
| `.credential(Credential)` | none | A KMIP credential sent with every request, of any type; each call adds one. In the other languages, a user name and a password have settings of their own, and the rest are a list of *Credential* structures. | The server wants a user name and password, or another credential, besides or instead of the certificate. |

The [probe](probe.md) connects with these same settings and the timeouts
below. It decides everything else itself, since that is what it measures,
and refuses a connection that sets it. Its own options are in
[its guide](probe.md#options).

How to use each is in each language's connecting page:
[Rust](rust/connecting.md), [C](c/connecting.md), [Java](java/connecting.md), [C#](csharp/connecting.md), [C++](cpp/connecting.md),
[Python](python/connecting.md), [Go](go/connecting.md), [Node.js](node/connecting.md).

## Timeouts

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.timeout(Some(d))` / `None` | 30 seconds | How long to wait for each read and write on the connection: writing a request, each part of reading its response; for the whole TLS handshake; and for the connection to open, unless `connect_timeout` is set. Each wait, not a whole call. `None` waits forever. | An operation takes the server longer (creating a large RSA key), or the program must give up sooner. |
| `.connect_timeout(Some(d))` / `None` | the timeout | How long to wait for the TCP connection to open, each address of the host (and, in the asynchronous client, for finding the addresses); then `timeout` applies. | To find out soon that a server is not there: usually a few seconds. |
| `.exchange_timeout(Some(d))` / `None` | 120 seconds (`DEFAULT_EXCHANGE_TIMEOUT`, four times `timeout`'s default) | How long one exchange may take in all: writing the request and reading the whole response. When it passes, the call fails with kind `Timeout`, the connection is closed, and `retry` decides as after any timeout. Opening the connection is not part of it. By default a server that answers a few bytes at a time, each within `timeout`, cannot hold a call for longer. | An operation known to take longer on that server (a larger bound, or `None`: no bound beyond `timeout`), or a call that must end sooner. |
| `.pool_wait(Some(d))` / `None` | Until 30 seconds pass without any coming back (`DEFAULT_POOL_WAIT`); before 2.0.0, for as long as it took | How long `pool.get()`, or a request of the pool, waits when every connection is in use, before failing with `Error::PoolTimeout`: nothing was sent, and it can be repeated. The default only ends the wait for connections that nobody gives back: the calls of a long queue that moves do not fail. What is given is the whole wait. `None` waits forever. | A request should fail sooner instead of queueing behind the others; or the pool is small, and one call may hold its connection for more than 30 seconds. |
| `.every(d)` of `wait_for` | 200 ms, doubling up to 5 seconds | The pause between two *Poll*s while a deferred answer is waited for. The last is shorter, so that one more *Poll* fits before the end of the time. | The answer is known to come in milliseconds, or in hours. |
| `.silence(Some(d))` / `None` of `wait_for` | 60 seconds | How long without any answer of the server before the wait gives up, counted from the last one; also while a pool has no connection free. A pause that is longer (`every`) does not end the wait: the next *Poll* is sent. | The server is away for longer than that, and it is worth waiting. |

One call can have its own `exchange_timeout`, instead of the connection's:
`Call::timeout` and `Batch::timeout` in Rust, `exchange_timeout_ms` of
`kmip_call` in C, `Call.exchangeTimeout` in Java, `Call.WithExchangeTimeout`
in C#, `CallOptions::exchange_timeout` in C++, `Call.exchange_timeout_ms` in Python, `CallOptions.ExchangeTimeout` in Go and `exchangeTimeoutMs` of the `call` in Node.js. For a health check that
must end in two seconds on a client whose other calls may take minutes, or
for one slow operation. A transport of the program's own limits one exchange
only if it can (`limit_next_exchange`, with the case of each language): over
another, a call that asks for it fails before it is sent. An asynchronous
transport needs nothing: the client ends an exchange over it after the time of
the call, or after the time that the transport says, 120 seconds unless told otherwise:
`AsyncTransport::exchange_timeout` in Rust and, from 1.6.0 on, `exchange_timeout_ms` of
`kmip_async_transport` in C, `AsyncTransport.exchangeTimeout` in Java,
`IAsyncTransport.ExchangeTimeout` in C#, `AsyncTransport::exchange_timeout` in C++,
`exchange_timeout_ms` of the transport in Python, its `ExchangeTimeout` in Go and its
`exchangeTimeoutMs` in Node.js.

In Rust the three timeouts are also settings of `TlsConfig`, for a
transport used on its own; which one counts on a builder is in
[Rust settings](rust/settings.md#tls-settings-and-the-builder)
([timeouts](connections.md#timeouts)).

**Zero, and not given.** Rust, Java, C#, C++, Python and Node.js can say that a
setting is not given, so there a zero is a zero. In C and Go a field left at 0
is one not given, and another value says "no wait":

| | Not given | Zero | No limit |
|---|---|---|---|
| `timeout`, `connect_timeout`, `exchange_timeout` | The default | Refused before anything is sent. In C and Go, not given | `None` in Rust; negative in the rest |
| `pool_wait` | Until 30 seconds pass without any coming back | Does not wait. C and Go say it with `KMIP_NO_WAIT` and `kmipkit.NoWait` | `None` in Rust; negative in the rest |
| `up_to` of `wait_for` | It has to be said | One *Poll*. C and Go say it with `KMIP_NO_WAIT` and `kmipkit.NoWait` | A time that has ended: `Pending`, and nothing is sent. No limit is `None`, `null` or `std::nullopt`, `Timeout.InfiniteTimeSpan` in C#, `KMIP_NO_LIMIT` and `kmipkit.NoLimit` |
| `max_delay` of a retry | 30 seconds | No wait. In C and Go, not given: to repeat without waiting, give no `delay` | |
| `backoff` of a retry | 2 | Refused when connecting. In C and Go, not given | |
| `attempts` of a retry | | Never. With a `delay`, a `backoff` or anything else given, the retry means nothing and is refused when connecting | |
| `port` | 5696 | Refused when connecting. In C and Go, not given | |
| The size of a pool | | Refused, in every language | |
| `keep_unread_answer` | That of the connection; of the connection, nothing is kept | Keeps nothing. In C and Go, not given: there a negative number keeps nothing | |

An asynchronous pool over a transport of the program (`AsyncPool.over`) has no options: how long a request waits
while another has the transport is said, from 2.0.0 on, by the transport itself. It is `pool_wait_ms` of
`kmip_async_transport` in C and of the transport in Python, `poolWait()` in Java, `PoolWait` in C#, `pool_wait()` in C++,
`PoolWait()` in Go and `poolWaitMs` in Node.js. In Rust, `aio::Pool::set_pool_wait`, of any asynchronous pool.

A negative number is refused where the table gives it no meaning. To not wait
for a connection of the blocking pool, every language has `try_get` (`tryGet`,
`TryGet`; `TryAcquire` in Go); with the asynchronous one, give a `pool_wait` that does not wait.

A `delay` of a retry above zero and below a millisecond is one millisecond in
every language that has a type for a time, but Rust, which waits what it is given.

The times of a [listener](#listeners):

| | Zero in `timeout`, `handshake_timeout`, `message_timeout` | Zero in `accept_timeout` |
|---|---|---|
| Rust | Refused by `Listener::bind` (`Error::Configuration`, from 1.4.0 on) | Does not wait: takes who has already connected |
| Java, C#, C++ | Refused | Does not wait |
| Python, Node.js | Refused | Does not wait |
| C, Go | The default | The default. `KMIP_NO_WAIT` and `NoWait` do not wait. |

## Retries

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.retry(Retry::times(n))` | 1 | How many more times a request is sent when the connection fails. `Retry::never()` is 0. | The network is unreliable (more), or the program has its own retries (never). |
| `Retry::delay(d)` | none | The wait before the first repetition. | Repeating at once would only find the server still restarting. |
| `Retry::backoff(factor)` | 2 | How the wait grows: each is `factor` times the one before. 1 waits the same every time. | Rarely. |
| `Retry::max_delay(d)` | 30 seconds | The longest wait, however much it has grown. | With many repetitions, to bound the whole. |
| `Retry::also([operations])` | none | Operations sent again besides those that only read. | The program knows that repeating that operation is harmless *for it*. |
| `.connect_retry(retry)` | `Retry::never()`: one attempt | How many more times connecting is tried when the first connection cannot be opened (nothing listens, the TLS handshake fails, the connection is lost while the version is agreed), with the waits of `delay`, `backoff` and `max_delay`. `also` means nothing here. | The program may start before its server, or connect while it restarts. |

What is sent again by default, and why nothing else is, is in
[connections.md](connections.md#what-is-sent-again-and-what-is-not);
connecting again, in [connections.md](connections.md#connecting-to-a-server-that-is-not-ready). `Retry::also`
is for a program that knows that repeating an operation is harmless *for
it*: the library cannot know, so it does not assume it.

## Connections

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.connection(Connection::...)` | `Persistent` | Whether the connection stays open between requests or one is opened and closed for each (`PerRequest`). | The server or the network does not keep idle connections, or the program talks to the server rarely. |
| `.pool(size)` / `.pool_async(size)` | no pool: one client, one connection | The most connections open, and so the most requests in flight, at once. | Several threads or tasks use the server at once ([connections.md](connections.md#a-pool-for-several-threads)). |
| `.https()` / `.https_path(path)` | straight over TLS; `/kmip` | Whether messages travel as HTTPS requests, and to which path. A path turns HTTPS on by itself. | The server offers KMIP over HTTPS and that is what gets through the network. |
| `.encoding(Encoding::...)` | `Ttlv` | TTLV, JSON or XML. | The server takes only one of the others on that port. TTLV is the one every KMIP server must have. |

## What is accepted

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.versions([...])` | 2.0, 2.1 and 3.0 | The KMIP versions the client may agree on with the server: the first of the server's list, its order of preference, that is one of them. The server is asked also if there is one. | The program must not speak one of them, for example 3.0 while it is a draft. |
| `.version(v)` | agreed with the server | One KMIP version, without asking; `versions` does nothing then. Over a transport of the program's own too. | The server does not answer *Discover Versions*, or a test needs a fixed one. |
| `.limits(limits)` (`Limits::default()` with `max_message_size`, `max_depth` or `max_message_items` changed) | 16 MiB, 64 levels, 262,144 items (or one for each 64 bytes of `max_message_size` if that is more); so is 0, in every language | The largest and most deeply nested response read, and the most items it may have, counting each structure and each field (from 1.6.0 on), which bounds the memory it takes once it is read: up to some 180 bytes for each. The depth is at most `Limits::DEEPEST` (128): more is taken as 128, so that no message can overflow the stack of the thread that reads it. | Responses are legitimately larger (a *Locate* of very many objects), or a tighter bound is wanted. |
| `TlsConfig::minimum_version(TlsVersion::...)` | TLS 1.2 | The oldest TLS accepted. KMIP allows none older, so none is offered. | Only TLS 1.3 is allowed. |
| `TlsConfig::maximum_version(TlsVersion::...)` | The newest OpenSSL has | The newest TLS offered. | To see whether a server accepts TLS 1.2. |
| `TlsConfig::cipher_list` / `cipher_suites` | OpenSSL's | The TLS 1.2 cipher suites and the TLS 1.3 ones. A suite of TLS 1.3 that this OpenSSL does not have is refused by its name, from 1.5.0 on; before, it was passed over if another was known. | A policy names the suites allowed. |
| `TlsConfig::groups` | OpenSSL's | The key exchange groups to offer, such as the hybrid post-quantum `X25519MLKEM768`; `client.tls_details()` says which one was agreed on. | A policy requires a post-quantum key exchange ([settings for CNSA 2.0, ACM, BSI and ANSSI](tls-recipes.md)). |
| `TlsConfig::signature_algorithms` | OpenSSL's | The signature algorithms of the handshake, of the server and of the client, by OpenSSL's names. From 1.5.0 on. | A policy names them ([settings for CNSA 2.0, ACM, BSI and ANSSI](tls-recipes.md)). |
| `TlsConfig::crl_file` | nothing is checked | A PEM file with the revocation lists that the certificate of the server and its chain are looked for in. It is read for each connection. For several files it is called once for each; the other languages have a list, `crl_files` (`crlFiles`, `CrlFiles`, `CRLFiles`), from 1.6.0 on. From 1.5.0 on. | You have to refuse a KMS whose certificate was revoked ([how to keep the file](tls-recipes.md#revoked-certificates)). |
| `TlsConfig::crl_pem` | nothing is checked | The same lists, as text. With both, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. | The program has no disk to keep the file in, as in a container with its *Secrets* in memory. |
| `TlsConfig::disable_session_reuse()` | sessions are reused | Makes a whole TLS handshake for every connection. By default the connections after the first offer the server the TLS session of an earlier one, for five minutes at most and never with revocation lists ([what is kept](tls-recipes.md#reusing-sessions)). From 1.6.0 on. | The certificate has to be checked in every connection, or the server refuses the second connection of a client and not the first. |
| `TlsConfig::ca_file`, `server_name`, `insecure_skip_verification` | the system's authorities; the host; verify | How the server's certificate is verified. | See [the first table](#server-address-and-client-identity). |

How a version is agreed and what differs between them is in
[versioning.md](versioning.md).

## The fields of the request header

`.header_fields(HeaderFields)` says, for every request of the connection,
the fields of KMIP's *Request Header* that only the program knows. Every
one is left out unless it is said, and a call or a batch says its own over
them, field by field (from 1.4.0 on).

| Field | Default | What it says | Say it when |
|---|---|---|---|
| `maximum_response_size` | not sent | The most bytes of TTLV the program can receive. | A response larger than that must not be sent at all, rather than refused once here. |
| `attestation_capable`, `attestation_type` | not sent | Whether the client can produce an attestation, and of which kinds. | The server asks for one. |
| `server_correlation_value` | not sent | The text a server gave for its logs. | A request goes with an earlier answer. |
| `time_stamp` | only in a *Put* and a *Notify* | The time of the request. | The server wants it, or its clock and the program's are to be compared. |

A *Maximum Response Size* of 0 is refused before anything is sent. In C and Go,
where a field left at 0 is one not given, it is not sent.

*Maximum Response Size* is not taken from `.limits(...)`: `max_message_size`
is what the library reads, a guard against a broken server, in the encoding
of the connection; the field is a promise about the server's answer, counted
in TTLV, that some servers do not honour. A program that wants both says
both. The order of a batch is the batch's: `Batch::any_order`. In the bindings,
but C, a batch has `keep_payloads` too, off by default: its results then give the
payload of every answer as an item, those that were read too, which reads each
twice ([languages](languages.md#notes)). From 1.5.0 on.

## Server compatibility

Where KMIP servers differ, the default is what KMIP says
([interop.md](interop.md#standard-first-flexible-on-request)). What a known
server needs is its **profile**, `.profile(profiles::cosmian_kms("5.30.0")?)`;
what the builder says comes before the profile, and what a call or a batch
says comes before the builder (`client.get(id).mask_names(MaskNames::Number)`,
`client.batch().mask_names(..)`, `CallOptions` for `send_with`). The full
inventory, with what each profile sets, is in [profiles.md](profiles.md).

| Setting | Default | What it decides | Per call | Change it when |
|---|---|---|---|---|
| `.profile(Profile)` | none: the standard | The settings below that a product at a version needs, with why (`profiles::cosmian_kms(version)`, `profiles::find(product, version)`). A version the profile was not prepared for is an error. | no | The server is a product the library has a profile for. |
| `.enumeration_names(EnumerationNames::...)` | `ByName` | In JSON and XML, whether enumeration values are written by name (`"SymmetricKey"`) or in hexadecimal (`"0x00000002"`). Both are KMIP's; both are always read. From 1.6.1 on, a value that only a later version of KMIP than that of the message defines is always in hexadecimal: it has no name in that version. The same holds for the bits of a mask, but that in JSON a mask with no other bit is by default a number, as any Integer. | yes | A server does not read every name. |
| `.mask_names(MaskNames::...)` | `ByName` | In JSON and XML, whether a mask is written by the names of its bits (`"Encrypt\|Decrypt"`) or as its number (`12`). Both are KMIP's; both are always read. | yes | A server reads masks only as numbers. |
| `.tag_names(TagNames::...)` | `ByName` | In JSON and XML, whether KMIP's tags are written by name or in hexadecimal (`"0x420001"`). | yes | A server does not know every name. |
| `.json_numbers(JsonNumbers::...)` | `Number` | In JSON, whether Integer, Long Integer, Interval, Date-Time Extended and Boolean values are JSON numbers or hexadecimal strings. | yes | A server reads only the strings. |
| `.json_date_times(JsonDateTimes::...)` | `Text` | In JSON, whether Date-Time values are ISO 8601 text or hexadecimal. | yes | A server reads only the number. |
| `.structure_types(StructureTypes::...)` | `Omitted` | In JSON and XML, whether a structure says its type. | yes | A server wants every item to say it. |
| `.xml_namespace(XmlNamespace::...)` | `Omitted` | In XML, whether the message is in `urn:oasis:tc:kmip:xmlns`. | yes | A server requires the namespace. |
| `.text_reading(TextReading::...)` | `Lenient` | Whether a response in JSON or XML may also use a name that differs from KMIP's only in underscores or in upper and lower case, or a short hexadecimal number. | yes | Testing that a server writes only the Profiles' forms (`Strict`). |
| `.unreadable_attributes(UnreadableAttributes::...)` | `Fail` | What happens to a response with an attribute that is not as KMIP defines it: the response fails, or (`Keep`) is read without it and the attribute is kept as it arrived in `unread_attributes`. A raw send gives the payload whole either way ([profiles](profiles.md#what-a-raw-send-gives)). | yes | A server sends such attributes and the rest of the response is needed. |
| `.identifier_check(IdentifierCheck::...)` | `Match` | Whether the response to an operation on one object (Get, Activate, Destroy, Encrypt...) must name the object its request named, as KMIP says: one about another object fails with `Error::IdentifierMismatch` (kind `InvalidResponse`). In a batch, a request by the *ID Placeholder* or an earlier request's index must be answered about an object an earlier request was answered with; one with no identifier that goes on with a multi-part operation (a *Correlation Value*) is not compared. In a batch of KMIP 2.x, an answer without the *Unique Batch Item ID* of its request, other than a failure, fails the batch. Nothing changes on the wire. `Off` stops the comparison and takes the answers of a batch in the order of the requests, unless it let the server choose the order. No profile sets it. | yes | A server known to write identifiers in a form of its own, or not to return the *Unique Batch Item ID* (`Off`). |
| `.negotiation(Negotiation::...)` | `UnreadableIsRefusal` | Whether an answer to *Discover Versions* that cannot be read is a refusal of that version (the next is tried) or ends the agreement. | no: the version is the connection's | To see the error of such an answer (`OnlyRefusals`). |
| `.settings(Settings)` | nothing said | Any of the above, as values: for a program that reads them from its configuration. | yes | |
| `.vendor(product)` | none, or the profile's | Which product the server is ([vendors.md](vendors.md#the-version-of-the-product)). A request that uses something the product's version lacks fails before it is sent; in JSON and XML the product's own names are read. `Client::add_vendor` says it after connecting, with the same effect from then on, JSON and XML names included. | no | The server is a product the library has tables for and its extensions are used. |
| `.extension_names(ExtensionNames::...)` | `Hexadecimal` | In JSON and XML, whether a vendor's items are written in hexadecimal or by the product's names. | yes | The product only reads its own names. |

`Lenient` and `UnreadableIsRefusal` are on by default although KMIP does not
ask for them, because they only accept more than KMIP and no server that
follows it is harmed ([decision 0022](decisions/0022-server-profiles-and-settings-precedence.md)).
Masks were written as numbers in JSON before profiles existed: a program
that relied on it sets `MaskNames::Number` or its server's profile.

`identifier_check` is on by default because a response about another
object is what a server that mixed up two requests sends, and the program
would go on with the wrong key; a server that follows KMIP never trips it
([decision 0029](decisions/0029-a-response-names-the-object-of-its-request.md)).

## Tracing and diagnostics

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.trace(function)` | nothing | Who is told about every exchange, reconnection and retry ([diagnostics.md](diagnostics.md#tracing-every-exchange)). | Finding out why something fails, or logging every exchange. |
| `.request_hook(function)` | nothing: every request is sent as the program wrote it | A function asked about every request before it leaves: send it, refuse it (kind `Refused`, nothing sent), or send it with fields added ([request-hook.md](request-hook.md)). Every client of a pool made with it asks it; `set_request_hook` and `clear_request_hook` change it on a client or an asynchronous pool. | One rule for every request of the program in one place: an algorithm not allowed, a field every new key must have. |
| `.keep_unread_answer(bytes)` | 0: nothing is kept | How many bytes of an answer that arrived whole and cannot be read (TTLV that is not valid, JSON or XML that is not KMIP) are kept in the error, for `Error::unread_answer` ([diagnostics.md](diagnostics.md#an-answer-that-cannot-be-read)). At most `UnreadAnswer::MAX`, 1 MiB; a longer answer is kept truncated, and says so. Also per call and per batch, before the connection; in `Settings`. No profile sets it. | Diagnosing a server whose answers are not read, and only then: the answer can hold secrets. |

`keep_unread_answer` is off by default because what it keeps is the
server's message as it arrived, keys and passwords included, and nothing
hides them: a program that turns it on everywhere would hold secrets in
its errors that its logs could reach. It is never shown by the error's
`Display` or `Debug`, its hint or the trace; only `Error::unread_answer`
gives it, and it is erased from memory with the error
([secrets.md](secrets.md#what-is-erased-and-when)). A call turns it on for
itself (`client.get(id).keep_unread_answer(4096)`), or off over the
connection (`.keep_unread_answer(0)`). In C and Go 0 leaves
it unset and a negative number keeps nothing ([decision 0024](decisions/0024-keeping-an-answer-that-cannot-be-read.md)).

### The library's logs

They are of the whole process, not of a connection: every client, pool and
listener writes to the same place
([the library's logs](diagnostics.md#the-librarys-logs)).

| Setting | Default | What it decides |
|---|---|---|
| C `kmip_log_set`, Python `enable_logging`, Go `EnableLogging`, Node.js `enableLogging`, Java `Kmip.enableLogging`, C# `Kmip.EnableLogging`, C++ `set_logger`; in Rust, the logger the program installs for the `log` facade | off | The level of the lines (`error`, `warn`, `info`, `debug`, `trace`) and where they go: a function of the program, or its language's own logging. It wins over the two variables below; called before anything else, they are not read. |
| `KMIPKIT_LOG`, in the environment | off | The same level, for a program in any language but Rust that says nothing of it, and for `kmipkit-probe`, `kmipkit-verify`, the PKCS#11 module and the image for Kubernetes: the lines go to the standard error. `kmipkit-agility-server` reads it too, and without it logs at `info`. Read once, when the C library is first used. A value that is not a level leaves the logs off and says so on the standard error. |
| `KMIPKIT_LOG_FILE`, in the environment | the standard error | The file the lines of `KMIPKIT_LOG` are appended to; it is created readable by its owner only. From 1.6.0 on, neither variable is read in a program with more rights than who started it (setuid). |
| `-Dkmipkit.log`, in Java | off | As `KMIPKIT_LOG`, for one JVM, always to the standard error: it wins over both variables, `KMIPKIT_LOG_FILE` included. |

What the program sets wins over the environment. They are off by default
because they are for developing and diagnosing: they carry no secret, but
they do carry host names and the identifiers and names of objects
([decision 0032](decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)).

Unless its logs are turned on, the library writes nothing anywhere by
itself: no standard output, no standard error, no file. The one exception
is the message of a panic (a defect), which Rust's panic hook prints on
standard error. (The [probe](probe.md) writes its ledger where the program
says, and its command its files and what it prints.) The library reads the
certificate and profile files it is given and, in the C library, the two
environment variables above; no other but, in the command of the probe,
`KMIPKIT_PROBE_*`: the examples read `KMIP_HOST` and its like, the library
does not.
OpenSSL reads its own (`SSL_CERT_FILE`, `SSL_CERT_DIR`) to find the system's
authorities.

## Listeners

The settings of a listener (`ListenerConfig`), for a program that receives
what a server sends, are in
[Answering the server](rust/server-requests.md#what-the-listener-accepts).
These are decisions with a default like those above:

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `ListenerConfig::accept_timeout(Some(d))` / `None` | 5 minutes (`listener::DEFAULT_ACCEPT_TIMEOUT`); C `accept_timeout_ms` 0, Java `acceptTimeout` null, C# `AcceptTimeout` null, C++ `accept_timeout` empty, Python `accept_timeout_ms` `None`, Go `AcceptTimeout` 0, Node.js `acceptTimeoutMs` left out | How long `Listener::accept` waits for a server to connect before it fails with a timeout (`listener::is_accept_timeout`). The listener stays usable: a loop that serves accepts again. `None` (a negative value in C, Python, Go and Node.js, a negative duration in Java, C# and C++) waits for as long as it takes. Zero (`KMIP_NO_WAIT` in C, `NoWait` in Go) does not wait: it takes a server that has already connected. | The thread that accepts must do something else between connections more often, or a server connects rarely and the timeouts are noise. To stop a listener, close it instead: that does not wait for the timeout. |
| `ListenerConfig::handshake_timeout(Some(d))` / `None` | the listener's `timeout`, and 30 seconds at most (`listener::DEFAULT_HANDSHAKE_TIMEOUT`): a program that lets a server be silent for an hour does not wait so long for who has not said who it is; C `handshake_timeout_ms`, Java `handshakeTimeout`, C# `HandshakeTimeout`, C++ `handshake_timeout`, Python `handshake_timeout_ms`, Go `HandshakeTimeout`, Node.js `handshakeTimeoutMs` (unset: that) | How long the whole TLS handshake with a server may take, however its bytes are spread, with what the program reads before it. `None` (a negative value or duration in the others) bounds only each read and write, and then `accept` makes one handshake after another. | Others can reach the port: shorter, so that nobody holds a connection by sending a byte now and then. |
| `ListenerConfig::message_timeout(Some(d))` / `None` | 120 seconds (`listener::DEFAULT_MESSAGE_TIMEOUT`), as the client's `exchange_timeout`, or `timeout` if that is longer, and none if `timeout` is off: a program that lets the other end be silent for longer is not cut before; C `message_timeout_ms` 0, Java `messageTimeout` null, C# `MessageTimeout` null, C++ `message_timeout` empty, Python `message_timeout_ms` `None`, Go `MessageTimeout` 0, Node.js `messageTimeoutMs` left out | How long a whole message may take on a connection, from its first byte to its last: what is received, and the answer sent. `timeout` is for each read and write, so without this a peer that sends a byte now and then holds a connection for ever. The wait for the next message is not in it. `None` (a negative value in C, Python, Go and Node.js, a negative duration in Java, C# and C++): no bound beyond `timeout`. The central server of crypto-agility has the same setting and default, and it can be off too in every language (C from 1.3.0 on, the others from 1.4.0 on); its command has no way to say it. | Others can reach the port: shorter, a few seconds more than an honest message takes. Very large messages over a slow line: longer. |
| `ListenerConfig::limits(limits)` | as [those of a client](#what-is-accepted); C, C++ and Python `max_message_size`, `max_depth` and `max_message_items`, Java and Node.js `maxMessageSize`, `maxDepth` and `maxMessageItems`, C# and Go `MaxMessageSize`, `MaxDepth` and `MaxMessageItems` (the items, from 1.6.0 on) | The largest and most deeply nested request read, and the most items it may have. An answer has at most as many bytes too, or 64 KiB if that is more. | As for a client. |
| `ListenerConfig::max_handshakes(n)` | 64 (`listener::DEFAULT_MAX_HANDSHAKES`), and with 0; C, C++ and Python `max_handshakes`, Java and Node.js `maxHandshakes`, C# and Go `MaxHandshakes` | How many servers may be between connecting and the end of their TLS handshake at once: those `accept` is dealing with, and each one that `incoming` gave until its handshake ends. Who connects past it is closed at once, and the listener goes on. The connections accepted are not counted. `usize::MAX`: no limit. From 1.6.0 on. | More servers than that connect at the same moment. |
| `ListenerConfig::max_handshakes_per_address(n)` | 16 (`listener::DEFAULT_MAX_HANDSHAKES_PER_ADDRESS`), and with 0; C, C++ and Python `max_handshakes_per_address`, Java and Node.js `maxHandshakesPerAddress`, C# and Go `MaxHandshakesPerAddress` | How many of them may come from one address, or from one network of 64 bits of IPv6. From 1.6.0 on. | The servers come through a balancer or a NAT, all from one address: as many as `max_handshakes`. |
| `ListenerConfig::server_name(name)` | none: every certificate of the authorities given is accepted; C, C++ and Python `server_names`, Java and Node.js `serverNames`, C# and Go `ServerNames` | The names of the servers accepted, host names or IP addresses: whose certificate is for none of them does not get in. From 1.6.0 on. | Always, unless the authority signs nothing but the certificates of those servers: another client of the KMS with a certificate of the same authority could push keys to the program. |
| `ListenerConfig::crl_file` / `crl_pem` | nothing is checked; C, C++ and Python `crl_file` / `crl_files` / `crl_pem`, Java and Node.js `crlFile` / `crlFiles` / `crlPem`, C# `CrlFile` / `CrlFiles` / `CrlPem`, Go `CRLFile` / `CRLFiles` / `CRLPEM` | The revocation lists that the certificate of whoever connects, and its chain, is looked for in, as [for a client](tls-recipes.md#revoked-certificates). The file is read again for each connection. While it cannot be used, or once it has ended, nobody is accepted. From 1.6.0 on. | You have to refuse a server whose certificate was revoked. |
| `ListenerConfig::minimum_version(TlsVersion::...)` | TLS 1.2; C `minimum_tls_version` 0, Java `minimumTlsVersion` null, C# `MinimumTlsVersion` null, C++ `minimum_tls_version` empty, Python `minimum_tls_version` 0, Go `MinimumTLSVersion` 0, Node.js `minimumTlsVersion` left out | The oldest TLS the listener accepts from whoever connects. KMIP allows none older than 1.2, so none is offered. | Only TLS 1.3 is allowed. |
| `ListenerConfig::cipher_list` / `cipher_suites` | the list of Mozilla's "intermediate" configuration for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305) and the three suites of TLS 1.3 of OpenSSL; C, C++ and Python `cipher_list` / `cipher_suites`, Java and Node.js `cipherList` / `cipherSuites`, C# and Go `CipherList` / `CipherSuites` (unset: the default) | The TLS 1.2 cipher suites the listener accepts and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as for the client. Whoever connects and shares none fails the handshake. | A policy or a profile names the suites: KMIP Profiles 2.1 (3.1.2) requires `AES256-SHA256` and `AES128-SHA256` for TLS 1.2, which the default leaves out. |
| `ListenerConfig::key_passphrase(text)` | none: an encrypted PEM key is an error of `bind` | The passphrase of the listener's encrypted PEM key. | As for the client. |
| `ListenerConfig::naming(Naming)` | the forms of the standard, KMIP's names only | How the answers are written in JSON and XML, how strictly the requests are read, and which vendors' names are understood ([profiles.md](profiles.md)). `Settings::naming` makes one from a client's settings. | The server reads only some forms, as for the client. |
| `ListenerConfig::hand_over_unreadable(true)` | `false`; C, C++ and Python `hand_over_unreadable`, Java and Node.js `handOverUnreadable`, C# and Go `HandOverUnreadable` | Over HTTPS, whether the program is told of a request whose JSON or XML cannot be read (`Error::DecodeText`, and an error of the kind of an invalid response in the others), to answer it itself, or it is answered `400 Bad Request` and nothing else. | The program is a server of KMIP: it answers a failure of KMIP, and counts it. |

Closing a listener (`Listener::close`, `kmip_listener_close`, `close()` /
`Close()` in the bindings) is not a setting: it interrupts an `accept` that
waits, in any thread, within about 10 ms (the listener looks that often),
and that `accept` and every later one fail with the kind `ListenerClosed`
(13). A loop that serves ends there ([decision
0023](decisions/0023-listener-close-sized-outputs-non-exhaustive.md)).
Neither is ending a connection that another thread serves, from 1.2.0 on:
`Connection::closer` in Rust, `kmip_connection_close` in C, and the
`close()` / `Close()` / `Dispose()` of the connection in the bindings. What
the connection was doing fails with the kind `Connection`, at once or, on
Windows, within a second.

## Loading the library (bindings)

A binding that loads the C library at run time checks that it has the
binary interface the binding was generated for (`kmip_abi_version()`
against `KMIP_ABI_VERSION` of the header, [releases](releases.md#the-abi-of-the-c-library)),
and refuses it otherwise, saying which file it loaded, its ABI and the one
needed. The version of the library is not compared: the binding and the
library are released apart, and any release of the library of the same
ABI, as new as the binding's or newer, will do.

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| Java: system property `kmipkit.library.checkAbi=false` | `true` | Whether a library of another ABI is refused when it is loaded ([Java troubleshooting](java/troubleshooting.md#the-library-has-another-abi)). | Testing a library built apart on purpose, knowing that its structures may not be the jar's. |
| Python: `load_library(path, check_abi=False)` | `True` | The same, for Python ([Python install](python/install.md)). | The same. |
| Node.js: `loadLibrary(path, { checkAbi: false })` | `true` | The same, for Node.js ([Node.js install](node/install.md#the-package-and-the-library)). | The same. |

C# and C++ have no such setting: a library of another ABI is always refused
([what each does](releases.md#the-abi-of-the-c-library)). Neither has Go: it is compiled against the header, and a program
started with a library of another ABI stops at once
([Go troubleshooting](go/troubleshooting.md#the-library-has-another-abi));
the remedy is to build it against the library's headers.

### The library inside the packages

From 1.1.0 on the jars and the NuGet packages carry the C library (core
and crypto-agility). A file named
(`KMIPKIT_LIBRARY`, `-Dkmipkit.library.path`, `Kmip.LoadLibrary`) comes before
it, and from 1.6.0 on one installed on the system comes after it
([Java](java/install.md#the-library-inside-the-jar),
[C#](csharp/install.md#the-library-inside-the-package)). The working directory
is not searched. Go and C++ fetch
the release's archive instead, by a command or an option.

A program with more rights than who started it (setuid, setgid, or a file with
capabilities) does not read `KMIPKIT_LIBRARY`, `KMIPKIT_AGILITY_LIBRARY` nor
`KMIPKIT_OPENSSL`, in Java, C#, Python and Node.js: who started it wrote its
environment. The program names the file itself.

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `KMIPKIT_OPENSSL=system` or `bundled`; Java also `-Dkmipkit.openssl=`, which comes first | Linux: `system` if it loads, else `bundled`; macOS, Windows: `bundled` | Which of the package's libraries is used: the one linked to the system's OpenSSL 3 (`libssl.so.3`, Linux only) or the one with OpenSSL built in. Core and crypto-agility take the same. Another value is an error, and `system` on macOS or Windows too, which says to name a library of your own instead. | `bundled`: the system's OpenSSL is older than the package's and you want the newer one, or the same behaviour on every machine. `system`: to fail rather than run without the system's OpenSSL (its FIPS provider, its updates). |
| Java: `-Dkmipkit.library.extractDir=<directory>` | `java.io.tmpdir` | Where the jar's library is copied before it is loaded (a new directory of a random name, open to its user only, removed at the end; on Windows at a later start). | `/tmp` is mounted `noexec`, or is not writable; on Windows, a disk without access lists (FAT), which is refused. |
| Go: `kmipkit-library -dir <directory>` | `kmipkit` under the user's cache directory | Where [the command](go/install.md#with-the-command-kmipkit-library) unpacks the release archive; `-version`, `-agility-version` another release of the same ABI. | A build machine with its own cache or a shared directory. |
| C++: `-DKMIPKIT_CPP_FETCH_C=ON`, `-DKMIPKIT_AGILITY_CPP_FETCH_C=ON` | `OFF` | Whether CMake downloads the release archive of the C library when it does not find it ([C++ install](cpp/install.md#fetching-the-c-library-with-cmake)). | A build with no C library installed and network access to GitHub. |

`KMIPKIT_LIBRARY` still decides over all of these, and is how a library
built with a newer OpenSSL than the package's is used. Python leaves its
loading as it was: its wheels carry the library with OpenSSL inside
(the `manylinux` rules do not let them link the system's); to use the
system's OpenSSL, point `KMIPKIT_LIBRARY` at a library that links it (a
Linux archive of a C release, or one built from source; [Python
install](python/install.md)). The packages of Node.js carry the same libraries as the jars and obey
`KMIPKIT_OPENSSL`, before the system's loader is asked
([Node.js install](node/install.md#how-the-library-is-found)).
Every language says which OpenSSL is in use:
`openssl_version()` and its like ([releases](releases.md#openssl-in-the-prebuilt-libraries)),
and, from 1.5.0 on, whether its FIPS module is in use ([FIPS 140](fips.md#asking-the-library)).

## Envelope encryption

The settings of an [envelope](envelope.md) (from 1.1.0 on), with the Rust
names; each language's page has its own spelling.

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `Envelope::new(key)` | required | The KMS key it seals with, and opens with. | |
| `accept(key)` | only the envelope's key | Other KMS keys whose data it opens and rewraps. | The KMS key was rotated and data sealed with the old one remains. |
| `accept_any_key()` | off | Whether it opens with whatever key the data names. | Every key the client may use is for this, and the program does not know them in advance. |
| `segment_size(bytes)` | 64 KiB (16 bytes to 16 MiB) | The size of the segments it seals: memory per stream, and how much is written before a failure is found. | Very large files on a machine with memory to spare, or tiny values where 16 bytes per segment matter. |
| `suite(number)` (from 1.5.0 on) | 1 (1 or 2) | How it encrypts what it seals: with nonces made by KMIPKit (1) or inside the cryptographic module (2). It reads both. | A validated module (FIPS 140) is asked for, and every program that reads has 1.5.0. [The two suites](envelope.md#the-two-suites). |
| `reuse_data_key(messages, time)` | off | Whether one data key seals several messages, up to so many (2^32 at most) and so long. A revoked KMS key still seals for that time. | The KMS cannot take one *Encrypt* per message. [What it costs](envelope.md#reusing-a-data-key-and-caching-opened-ones). |
| `reuse_data_key_bytes(bytes)` (from 1.3.0 on) | 1 GiB (`REUSE_BYTES`; 1 TiB at most) | How many bytes a reused data key seals. | One leaked data key must open less, or large files share one. |
| `cache_data_keys(entries, time)` | off | Whether opened data keys are kept, up to so many and so long. A revoked KMS key still opens for that time. | The same data, or data sealed with a reused key, is opened again and again. [What it costs](envelope.md#reusing-a-data-key-and-caching-opened-ones). |

## Crypto-agility (a package of its own)

The settings of [`kmipkit-agility`](agility.md), for a program that
installs it; without it, nothing here exists. The Rust names, as in
[the Rust page](rust/agility.md).

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `Guard::new(policy, mode)`, `store.guard(mode)` | none: the mode is asked for (`Mode::default()` is `Off`) | Whether the policies refuse and fill in (`Enforce`), only report (`Warn`), or do nothing (`Off`). | Trying a policy before enforcing it: `Warn`. |
| `guard.set_tag(tag)` | `PolicyTag::ApplicationSpecificInformation` | Where the guard writes, in each object made under its policies, which policies and versions they were ([the mark](agility.md#which-policies-each-object-was-made-under)): *Application Specific Information*, a *Vendor Attribute*, the *Description*, or nowhere (`Off`). | The server refuses the attribute. |
| `RotateOptions::offset(seconds)`, given to `rotate` and `rotate_if_due`; `offset` in the other languages | none: the new key is *Active* at once | How long after a rotation the new key becomes *Active* ([an overlap](agility.md#rotating-a-key)). | Programs need time to learn of the new key, on a server that leaves the old one *Active*. |
| `InventoryOptions::page_size(keys)`, given to `inventory`; the page size in the other languages | 500 | How many keys each *Locate* of the inventory asks for. | The server is slow with long answers, or has a limit on their size. |
| `InventoryOptions::time_limit(limit)`, given to `inventory` and to `certificates`; the time limit in the other languages | an hour | How long an inventory, or the list of the certificates, may take in all ([what happens then](agility.md#the-inventory)). `Duration::MAX`, and a negative time in the other languages, is for as long as it takes. From 1.6.0 on. | A program must have its answer sooner, or the server has so many keys, or is so far, that an hour is not enough. |
| `ReencryptOptions::through_the_client(allowed)`, given to `reencrypt`; an option of the same name in the other languages, as those that follow | `false`: the plaintext does not leave the server | Whether the plaintext may come to the program and go back ([why](agility.md#re-encrypting-what-the-old-key-encrypted)). | The server cannot re-encrypt without it, as Eviden KMS (formerly Cosmian KMS) 5.30.0, and the program may see the data. |
| `ReencryptOptions::parameters(parameters)`, given to `reencrypt` | none: the key's own | The *Cryptographic Parameters* of the new data. | The key has none, or the mode needs *Random IV*. |
| `ReencryptOptions::old_key(key)`, given to `reencrypt`, once for each; a list, `old_keys`, in the other languages (from 1.6.0 on) | none: the key in use and those it replaced, as the server's links say, with a tag that is checked | The old keys whose data is encrypted again, each with the *Cryptographic Parameters* of its data ([what is refused](agility.md#re-encrypting-what-the-old-key-encrypted)). | The server does not keep the links, or the data is in a mode without a tag. |
| `VerifyOptions::one_is_enough(enough)`, given to `verify_dual` | `false`: both signatures | Whether one valid signature is enough ([two signatures](agility.md#two-signatures)). | The verifier does not know one of the algorithms yet. |
| `VerifyOptions::accept_denied(accept)` | `false` | Whether a signature counts although the policies refuse its key or its parameters, or none is in force. | Verifying what was signed before the policy changed. |
| `VerifyOptions::without_private_key(without)` | `false` | Whether a signature counts although the server does not say the private key. | The public keys were imported alone, and the program knows by other means that the private ones are safe. |
| `StoreBuilder::every(interval)` | none: no thread; the program calls `refresh` | How often the store reads its source again. | Policies should come into force by themselves. |
| `StoreBuilder::floor(policy)` | none | Rules no policy from outside can lower. | Something must never be allowed, whatever a server says. |
| `StoreBuilder::signed_by(key)` | none: no signature asked for | Which keys a policy must be signed with. | The source of the policies is not fully trusted. |
| `StoreBuilder::remember_serials(path)` | none: no file is written | Where the highest serial of each signed policy is kept, of each key that signed it, so that a restart takes no older version. The processes of one program may share it. | With signatures, on a program that restarts. |
| `StoreBuilder::when_unavailable(when)` | `KeepLast` | What the guards do when the source cannot be read: keep the last valid policies, or refuse every request of the guards that enforce. | A program must not run on policies it cannot check. |
| `StoreBuilder::reconnect_between(shortest, longest)` | 1 second to 5 minutes | The waits before a lost connection to a central server is opened again. | Many programs share one central server. |

The settings of the central server, the program `kmipkit-agility-server`,
are on [its page](agility/central-server.md#running-it). A central server
inside a program also chooses its minimum TLS version, its cipher list, its
cipher suites, how long it waits for each read and write and for a connection,
how long a whole message may take, and the largest message and the deepest
nesting it accepts, with the names and the defaults of
[a listener](#listeners): in Rust, in the `ListenerConfig` it is given; in
the other languages, in its own options. From 1.6.0 on, in every language, also:

- more files of the authorities of its clients (`ca_files`);
- the revocation lists in which its clients are looked for (`crl_file`, `crl_files`, `crl_pem`):
  without them, a program whose certificate was revoked is let in. With one that cannot
  be used, or whose *Next Update* has passed, nobody is;
- the names that the certificate of a client may be for (`server_names`): without them,
  any certificate of the authorities is let in;
- the most items of a message of a client (`max_message_items`), 16,384 by default.

It speaks TTLV over TLS and asks every client for its certificate, so the rest of a
listener (another encoding, HTTPS, accepting anyone) is not for it. What a client sends has
64 KiB at most, and the largest message is that of its answer to a
[check](agility/central-server.md#asking-what-the-kmss-can-do): 2 MiB by default, in the
program and in every language (in Rust, unless the listener is given its `limits`). How many
connections one client may
have open is `max_connections_per_client`, 256 by default, and `--max-connections-per-client`
in the program: the copies of a program that share a certificate are one client.

These defaults, those of the waits of a store and the shortest interval are constants in every
language: `DEFAULT_EVERY`, `DEFAULT_MAX_CONNECTIONS`, `SHORTEST_INTERVAL`... in Rust, and the same
in the form of each of the others from 1.6.0 on.

**Zero, and not given**, are the same in these settings, in every language: a
time, a number or a size of zero is the default (in Rust too for the times of the
`ListenerConfig` of a central server, from 1.6.0 on), and an interval of zero for
`StoreBuilder::every` is no periodic refresh. An interval above zero and under
10 ms is 10 ms.

In C++ the settings are the fields of `StoreOptions`, `ReencryptOptions`,
`VerifyOptions` and `CentralOptions` ([the page](cpp/agility.md)).

## What is not a setting

Not everything fixed is a decision of the client's:

- **What KMIP fixes.** The headers of an HTTPS request, the layout of a
  message, that TLS is 1.2 or later.
- **Forms that are not a choice.** A Long Integer beyond ±2^52 or a Big
  Integer is a hexadecimal string in JSON (a JSON number cannot hold it);
  hexadecimal digits are upper case; the optional `name` beside a tag in
  hexadecimal is left out ([profiles.md](profiles.md#how-json-and-xml-are-written)).
- **What protects the client from a broken server and no program needs to
  tune.** A line of an HTTP response longer than 8 KiB, or more than 100
  headers, is refused. From 1.6.0 on, so is an element of XML with more than four
  attributes, those KMIP writes, or in more than 32 declarations of namespaces; and
  looking whether an open connection can be used again [takes a second at
  most](connections.md#a-lost-connection-is-opened-again).
- **How large an answer to a server is** (from 1.6.0 on): what the *Maximum Response
  Size* of its request says, and at most `max_message_size`, or 64 KiB if that is more
  ([the requests of a server](rust/server-requests.md)).
- **How much of a text of the server is shown** (from 1.6.0 on). An item or a
  message as text is cut at 1 MiB, the message of an error in a line of the log
  at 8,192 characters, and an identifier in an error at 128. Each says so where
  it is cut, and the value itself has everything.
- **How large the file of a profile or of a vendor is**: 64 KiB, and lists of 256 items; and a
  program loads 256 of each at most ([a profile](profiles/format.md),
  [a vendor](../vendors/README.md#what-a-reader-refuses)).
- **What crypto-agility takes from outside** (from 1.6.0 on): its limits are in
  [its page](agility.md), in those of [the format of a policy](agility/policy-format.md)
  and of [certificates](certificates.md), and in that of
  [the central server](agility/central-server.md#limits). Data that is encrypted again
  without `old_keys` needs a tag of 12 bytes at least, and its key is looked for among the
  64 that the one in use replaced last
  ([what is refused](agility.md#re-encrypting-what-the-old-key-encrypted)).
- **How much is taken from a KMS that goes on giving** (from 1.6.0 on), which each page
  says: [a transfer](transfer.md), [the probe](probe.md), [the PKCS#11
  module](pkcs11.md), [the Terraform provider](terraform.md), [the operator and the
  provider of Kubernetes](kubernetes.md#what-one-namespace-may-take), and [the
  secrets](config-secrets.md#how-a-secret-is-named) of Spring Boot and ASP.NET Core. The
  time of [an inventory](agility.md#the-inventory), an hour, and that of [a search of the
  PKCS#11 module](pkcs11.md#how-long-a-search-may-take), a day, are settings.
- **`TCP_NODELAY`**, always on: a KMIP request is one small write that must
  leave at once.
- **How often a listener looks for a connection or a close**: every 10 ms.
  It bounds how long `close` takes to interrupt an `accept`, and keeps the
  library without `unsafe` code for it.
- **The `size` at the start of every C structure** a program gives or the
  library writes into (requests, options, `kmip_retry`, `kmip_vendor`,
  `kmip_transport`, `kmip_async_transport`, `kmip_handler`, responses, `kmip_buffer`): it is
  how the ABI grows without breaking, not a choice. Start each from its
  `_INIT` macro ([C memory](c/memory.md)).

If you need one of these changed, that is a reason to open an issue, not to
fork: the rule is that a decision of the client's is a setting
([decision 0017](decisions/0017-client-decisions-are-settings.md)).

## Tests

`crates/kmipkit/tests/settings.rs` checks every default listed here that can
be observed, and that each setting changes what it says, for both clients;
`crates/kmipkit/tests/s2c.rs` does it for the listener (the 5 minutes of
`accept_timeout`, a timeout that is accepted again, closing);
`crates/kmipkit/tests/profiles.rs` checks what reaches the wire for each
setting of [server compatibility](#server-compatibility),
for the connection and for a call, and which level wins.

## In Terraform

From 1.3.0 on, the [Terraform provider](terraform.md) has the settings a
connection needs, with the names and the environment variables of the
[command line](cli.md), but for `KMIP_PASSWORD_FILE`, `KMIP_CONFIG` and
`KMIP_SERVER`, which it does not read ([its arguments](../bindings/go-terraform/docs/index.md#arguments)).
It decides four itself: a pool of 10 connections, Terraform's own parallelism; an
attribute it cannot read is left out rather than an error; nothing connects until
an object needs it; and its OpenSSL is its own, so without `ca` it trusts what
`SSL_CERT_FILE` and `SSL_CERT_DIR` name and not the system's authorities.

## In Kubernetes

From 1.3.0 on, a [`KmipConnection`](kubernetes.md#connect) has the settings of a
connection, with the names of the command line in the form of Kubernetes
(`serverName`, `kmipVersion`). It decides three itself: a client for each look,
without a pool; no way to skip the verification of the server; and no authority
but the one given. From 1.6.0 on, whoever runs the program also sets
[what one namespace may take](kubernetes.md#what-one-namespace-may-take) of it, in its
environment: `KMIPKIT_LOOK_SECONDS` (120), `KMIPKIT_LOOK_BYTES` (1048576),
`KMIPKIT_LOOKS` (8) and `KMIPKIT_LOOKS_PER_NAMESPACE` (2).

## In the PKCS#11 module

From 1.3.0 on, the [PKCS#11 module](pkcs11.md#configure) reads the configuration
file of the command line, and four settings of its own in it: `pool`, `pool-wait` and, from 1.6.0 on,
`find-timeout`, [how long a whole search may take](pkcs11.md#how-long-a-search-may-take), a day if it is not said, and
`remember-labels`, [for how long it remembers which objects have a
label](pkcs11.md#a-program-that-looks-its-key-up-each-time): it asks each time if it is not said. As a
[provider of OpenSSL](pkcs11.md#as-a-provider-of-openssl) it has one more, in the configuration of OpenSSL: `keys`, the
keys that it may use, from 1.6.0 on. It decides three itself: a request that was lost is sent once more, also to sign, to
encrypt and to decrypt; an attribute it cannot read is left out; and, in the released
files, its OpenSSL is its own, so without `ca` it trusts what `SSL_CERT_FILE` and
`SSL_CERT_DIR` name and not the system's authorities.

## In Spring Boot and ASP.NET Core

From 1.1.0 on, the [Spring Boot starter](java/spring-boot.md#every-setting)
and [`KmipKit.AspNetCore`](csharp/aspnetcore.md#every-setting) make these
settings from the framework's configuration, with the names of the
[command line](cli.md). Skipping the verification of the server is only in code there. The few they decide themselves, each with its
setting:

| Setting | Default | Why |
|---|---|---|
| `kmipkit.pool.size`, `KmipKit:PoolSize` | 4 | A service uses the server from several threads; the library's own default is no pool. |
| `kmipkit.pool.connect-at-start`, `KmipKit:ConnectAtStart` | off: connect at the first use | An application starts when its KMS is down, and its health says so. |
| `kmipkit.health.timeout`, the `timeout` of `AddKmip` | 5 seconds | A health endpoint must answer soon, whatever the request timeout. |
| `kmipkit.exchange-timeout`, `KmipKit:ExchangeTimeout`, also for the objects that a server gives for the name of a [secret](config-secrets.md#how-a-secret-is-named) | 120 seconds | Each object is a request more, and the server says how many there are. From 1.6.0 on. |
