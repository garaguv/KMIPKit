# Every setting

Part of the [C++ guide](../cpp.md). For what each option means across every
language and when to change it, see [configuration.md](../configuration.md).

## `ClientOptions`

Given to `Client::connect`, `Pool::open` and `AsyncPool::open`. Only `host` is
required. With the host and the certificates set, a program gets: port 5696,
TTLV straight over TLS 1.2 or later, the KMIP version the server prefers of
those both speak, a connection that stays open and is opened again when lost, a
30-second timeout, and one retry of the requests that only read.

A field that is an empty `std::optional`, or a list with nothing in it, is
"not set": the default of the table holds. So is a 0 in
`max_message_size`, `max_depth` and `max_message_items`. A 0 in `port` is refused
(`InvalidArgumentError`).
In the others, the table says what 0 does.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `host` | `std::string` | none: required | A name, an IPv4 address or an IPv6 address without brackets, never with a port (`ConfigurationError` otherwise). |
| `port` | `std::optional<std::uint16_t>` | 5696 | The port of KMIP over TLS; a server's HTTPS port may be another. Zero is refused. |
| `ca_file` / `ca_pem` | `std::optional<std::string>` / `std::optional<std::vector<std::uint8_t>>` | the system's authorities | The authorities that may have signed the server's certificate, in PEM. Several go in one PEM, one after another. A revocation list in it is refused: that goes in `crl_file` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `ca_files` | `std::vector<std::string>` | none | More files of authorities: those of all of them are trusted. From 1.5.0 on. |
| `certificate_file` and `key_file` | `std::optional<std::string>` | no client certificate | The client's certificate and its private key, as PEM files. The two go together. |
| `certificate_pem` and `key_pem` | `std::optional<std::vector<std::uint8_t>>` / `std::optional<Secret>` | | The same two, in memory. |
| `key_passphrase` | `std::optional<Secret>` | none: an encrypted PEM key is a `ConfigurationError` | The passphrase of the private key. Nothing asks for it on the terminal. |
| `pkcs12` and `pkcs12_password` | `std::optional<Secret>` | | The certificate and key as a PKCS#12 archive, and its password. |
| `server_name` | `std::optional<std::string>` | `host` | The name the server's certificate must have, when it is not the host. |
| `insecure_skip_verification` | `bool` | `false` | Do not verify the server's certificate. For a test with throwaway certificates only. |
| `allow_common_name` | `bool` | `false` | Take by its *Common Name* a certificate that has no host name in its *Subject Alternative Name*, for a server with an old one. Without it, the name of the server is looked for only in the second ([decision 0095](../decisions/0095-the-name-of-the-server-as-rfc-9525-says.md)). From 2.0.0 on. |
| `minimum_tls_version` / `maximum_tls_version` | `std::optional<TlsVersion>` | TLS 1.2 / the newest OpenSSL has | `TlsVersion::Tls1_2` or `Tls1_3`. |
| `cipher_list` / `cipher_suites` | `std::optional<std::string>` | OpenSSL's | The cipher suites of TLS 1.2 and of TLS 1.3, in OpenSSL's syntax. |
| `groups` | `std::optional<std::string>` | OpenSSL's | The key exchange groups to offer, in OpenSSL's format (`"X25519MLKEM768:x25519"`); `Client::tls_details` says which one was agreed on ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)). |
| `signature_algorithms` | `std::optional<std::string>` | OpenSSL's | The signature algorithms of the handshake, by OpenSSL's names (`"ecdsa_secp384r1_sha384"`), of the server and of this client ([signature algorithms](connecting.md#signature-algorithms)). From 1.5.0 on. |
| `crl_file` | `std::optional<std::string>` | none: nothing is checked | A PEM file with the revocation lists of every authority of the server's chain; a certificate that was revoked, or that cannot be checked, does not connect ([revoked certificates](connecting.md#revoked-certificates)). From 1.5.0 on. |
| `crl_files` | `std::vector<std::string>` | none | More such files, each read again for each connection: the lists of all of them count. From 1.6.0 on. |
| `crl_pem` | `std::optional<std::vector<std::uint8_t>>` | none: nothing is checked | The same lists, in memory. With `crl_file` too, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. |
| `disable_tls_session_reuse` | `bool` | `false` | Make a whole TLS handshake for every connection, instead of offering the server the TLS session of an earlier one ([what is kept](connecting.md#reusing-tls-sessions)). From 1.6.0 on. |
| `https` / `https_path` | `bool` / `std::optional<std::string>` | `false` / `"/kmip"` | Send each message as an HTTPS `POST` request to that path, instead of straight over TLS. A path turns `https` on by itself. |
| `encoding` | `Encoding` | `Encoding::Ttlv` | `Ttlv`, `Json` or `Xml`. |
| `versions` | `std::vector<Version>` | 2.0, 2.1 and 3.0 | The KMIP versions accepted; the server's preference decides among them. It is asked also if there is one. |
| `version` | `std::optional<Version>` | one of `versions` is agreed on | The KMIP version to speak, without asking the server; `versions` does nothing then. From 1.5.0 on. |
| `timeout` | `std::optional<std::chrono::milliseconds>` | 30 seconds | The wait for each read and each write, not for a whole call. Negative: no limit. Zero is refused (`InvalidArgumentError`). |
| `connect_timeout` | the same | as `timeout` | The wait for the connection to open. |
| `exchange_timeout` | the same | 120 seconds | The wait for a whole exchange: writing a request and reading all of its response. Negative: no bound beyond `timeout`. |
| `pool_wait` | the same | 30 seconds without any coming back | The longest `Pool::acquire()` waits for a free connection. Negative: for ever. Zero does not wait. |
| `max_message_size` / `max_depth` | `std::size_t` | 16 MiB / 64 levels | The largest and the most deeply nested response read. A depth of more than 128 is taken as 128. |
| `max_message_items` | `std::size_t` | 262,144, or one for each 64 bytes of `max_message_size` if that is more | The most items a response may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `username` / `password` | `std::optional<std::string>` / `std::optional<Secret>` | no credential | A *Username and Password* credential sent with every request. |
| `credentials` | `std::vector<Item>` | none | From 1.4.0 on. More credentials, of any type, sent with every request: *Credential* structures ([how](connecting.md#user-names-passwords-and-other-credentials)). |
| `vendors` | `std::vector<Vendor>` | none, or the profile's product | The products the server is: `Vendor::of("cosmian")`, or with a version, `Vendor::of("cosmian", 5, 30, 0)` ([vendors](vendors.md)). |
| `connection` | `std::optional<ConnectionMode>` | `ConnectionMode::Persistent` | Or `PerRequest`: a connection opened and closed for each request. |
| `retry` | `std::optional<RetryPolicy>` | once, for the operations that only read | When a request is sent again after the connection failed ([below](#retrypolicy)). |
| `connect_retry` | `std::optional<RetryPolicy>` | one attempt | How connecting is tried again: for a server that is starting. Its `also` means nothing. |
| `header_fields` | `std::optional<HeaderFields>` | none | Fields of the header of every request, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `trace` | `TraceCallback` | empty: nothing | A function told every request, response, retry and failure ([diagnostics](diagnostics.md#tracing-exchanges)). |
| `request_hook` | `RequestHook` | empty: nothing | A function asked about every request before it leaves: send it, refuse it, or send it with fields added ([checking requests](request-hook.md)). `set_request_hook` of a `Client` or an `AsyncPool` changes it later. |
| `profile_product` / `profile_version` | `std::optional<std::string>` | no profile | The server's profile (`with_profile(Profile)` sets both). |

`opts.wipe()` overwrites the secrets of the options with zeros. What is sent
again and what is not: [connections.md](../connections.md#what-is-sent-again-and-what-is-not).

### A file read into memory

`ca_pem`, `certificate_pem`, `key_pem` and `pkcs12` are bytes, and those of a
file that could not be read are none: empty bytes are refused when connecting
(`ConfigurationError`). Give the path (`ca_file`) for an error that names the
file.

### `RetryPolicy`

| Field | Default | Meaning |
|---|---|---|
| `attempts` | 0: never | How many times more, at most. At 0 the other fields mean nothing: one that is given is refused when connecting (`InvalidArgumentError`). |
| `delay` | 0: no wait | The wait before the first. A negative delay is refused. |
| `backoff` | 2 | By how much the wait is multiplied each time; 1 waits the same every time. Zero is refused. |
| `max_delay` | 30 seconds | The longest wait. Zero is no wait. |
| `also` | none | Operations to repeat besides the ones that only read (`spec::Operation`). |

`RetryPolicy{}` means "never try again", which is not the default: the default is
an empty `retry`.

## Server compatibility

The default is what KMIP says. A server that reads only some of the forms KMIP
allows is told so with its [profile](connecting.md#a-servers-profile), or with
these settings, which `ClientOptions`, `CallOptions` and `Settings` all have.
An empty one leaves it to the next in line: the call, then the options of the
connection, then its profile, then the standard
([what each decides](../configuration.md#server-compatibility)).

| Field | Standard | The other value |
|---|---|---|
| `tag_names` | `TagNames::ByName` | `Hexadecimal` |
| `enumeration_names` | `EnumerationNames::ByName` | `Hexadecimal` |
| `mask_names` | `MaskNames::ByName` | `Number` |
| `extension_names` | `ExtensionNames::Hexadecimal` | `ByName` |
| `json_numbers` | `JsonNumbers::Number` | `Hexadecimal` |
| `json_date_times` | `JsonDateTimes::Text` | `Hexadecimal` |
| `structure_types` | `StructureTypes::Omitted` | `Written` |
| `xml_namespace` | `XmlNamespace::Omitted` | `Written` |
| `text_reading` | `TextReading::Lenient` | `Strict` |
| `unreadable_attributes` | `UnreadableAttributes::Fail` | `Keep`: they are in `info.unread_attributes` of the response |
| `identifier_check` | `IdentifierCheck::Match`: a response about another object than the request named throws `InvalidResponseError` | `Off` |
| `keep_unread_answer` | nothing is kept | A number of bytes, at most `UnreadAnswer::kMaxBytes` (1 MiB): the start of an answer that cannot be read is kept in the error ([diagnostics](diagnostics.md#keeping-unreadable-responses)). 0: nothing, to turn it off for one call; a negative one is refused. It can hold secrets: only while diagnosing. |
| `negotiation` (`ClientOptions` only) | `Negotiation::UnreadableIsRefusal` | `OnlyRefusals` |

`set_settings` changes them on a connected `Client` or an `AsyncPool`
([changing the pool](concurrency.md#changing-the-asynchronous-pool)), and
`settings()` reads back what one uses; a `Pool` has nothing to change once
made. `opts.with_settings(s)` and `call.with_settings(s)` copy the fields a
`Settings` has set, and `s.or_else(fallback)` gives a `Settings` whose empty
fields are those of `fallback`.

## `CallOptions`

Per-request overrides passed to `client.send(req, call)`,
`client.send_raw(req, call)`, `batch.call_options(call)`, or
`.call(call)` on any shortcut:

- `asynchronous` (`std::optional<spec::AsynchronousIndicator>`): whether the server may answer later: `Optional`, `Mandatory` or `Prohibited`.
- `extensions` (`std::vector<Item>`): vendor extension items appended to the payload. A batch refuses them (`InvalidArgumentError`): `Batch::extensions` gives them to one request.
- `values_as_given` (`bool`): send enumeration values and masks as given, without checking that the KMIP version of the connection has them. In a batch, from 1.5.0 on, it is for every request.
- `exchange_timeout` (`std::optional<std::chrono::milliseconds>`): the longest the exchange of this call may take, instead of the connection's; negative: no limit; zero is refused. `Client::over` refuses it, unless its transport has `limit_next_exchange`; `AsyncPool::over` does limit it.
- `client_correlation_value` (`std::optional<std::string>`): the *Client Correlation Value* of the request header: a text of the program's own, which a server may write in its logs, to find there what this request did. Not the correlation value of an asynchronous operation. From 1.2.0 on.
- `header_fields` (`std::optional<HeaderFields>`): other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on.
- `message_extensions` (`std::vector<types::MessageExtension>`): what a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `Batch::message_extensions` gives them to one request. From 1.5.0 on.
- All 12 `Settings` fields (or apply a bundle via `call.with_settings(s)`).

A batch has one more of its own: `batch.keep_payloads(bool)`, off by default, says
whether `BatchResults::payload` gives the payload of every answer, from 1.5.0 on
([batches](batches.md#sending-a-batch)).

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`ClientOptions::header_fields`), for a call (`CallOptions::header_fields`)
or for a batch (the `CallOptions` of a batch); the nearest that says one is heard, field by
field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `maximum_response_size` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReason::ResponseTooLarge`). It is never taken from `ClientOptions::max_message_size`, which is what the library reads. 0 is refused. |
| `attestation_capable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `attestation_types` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `server_correlation_value` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `time_stamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStamp::Omitted`, `TimeStamp::Now`, or `TimeStamp::At` with `time_stamp_at`. |

```cpp
// A server that would answer with more than 64 KiB refuses instead.
kmipkit::HeaderFields fields{};
fields.maximum_response_size = 65'536;
const auto got = client.get("payroll").header_fields(fields).send();
```

`fields.or_else(others)` gives these fields, and those of `others` for what these do not say. From 1.6.0 on.

## `ListenerOptions`

Given to `Listener::bind` ([answering the server](server-requests.md)). Zero in
`timeout`, `handshake_timeout` or `message_timeout` is refused (`InvalidArgumentError`). `lopts.wipe()`
overwrites its secrets with zeros.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `address` | `std::string` | none: required | Where to listen: `"0.0.0.0:5696"`. Port 0 lets the system choose: `listener.port()` says which. |
| `certificate_file` and `key_file`, or `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` | as in `ClientOptions` | none: one of the three is required | The certificate and private key this end presents. |
| `key_passphrase` | `std::optional<Secret>` | none | The passphrase of an encrypted PEM key. |
| `ca_file` / `ca_pem` | `std::optional<std::string>` / `std::optional<std::vector<std::uint8_t>>` | none: required, unless `insecure_accept_anyone` | The authorities whose servers are accepted. A revocation list in it is refused: that goes in `crl_file` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `ca_files` | `std::vector<std::string>` | none | More files of authorities: those of all of them are accepted. From 1.5.0 on. |
| `insecure_accept_anyone` | `bool` | `false` | Accepts any peer, with or without a certificate. Only for tests. `options.verifies_clients()` says whether a listener with the options asks for that certificate: true unless this is set (from 1.4.0 on). |
| `encoding` | `Encoding` | `Encoding::Ttlv` | The encoding of the messages. |
| `https` / `https_path` | `bool` / `std::optional<std::string>` | `false` / `"/kmip"` | Messages arrive as HTTPS `POST` requests to that path. A path turns `https` on by itself. |
| `timeout` | `std::optional<std::chrono::milliseconds>` | 30 seconds | How long to wait for a server to speak. Negative: for ever. |
| `accept_timeout` | the same | 5 minutes | How long `accept()` waits for a server to connect before it throws `TimeoutError`. 0 does not wait: it takes a server that has already connected. Negative: for ever. |
| `handshake_timeout` | the same | `timeout`, and 30 seconds at most | How long the whole TLS handshake may take. Negative: no bound beyond `timeout` for each read and write. |
| `server_names` | `std::vector<std::string>` | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses ([who gets in](server-requests.md#what-the-listener-accepts)). From 1.6.0 on. |
| `allow_common_name` | `bool` | `false` | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `crl_file` / `crl_files` / `crl_pem` | `std::optional<std::string>` / `std::vector<std::string>` / `std::optional<std::vector<std::uint8_t>>` | none: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in: all count. A file is read again for each connection. From 1.6.0 on. |
| `max_handshakes` / `max_handshakes_per_address` | `std::size_t` | 0: 64 and 16 | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). `SIZE_MAX`: no limit. From 1.6.0 on. |
| `message_timeout` | the same | 120 seconds, or `timeout` if that is longer; none if that is off | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `serve()` throws `TimeoutError` and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is `timeout`. Negative: no bound beyond `timeout` for each read and write. From 1.2.0 on. |
| `minimum_tls_version` | `std::optional<TlsVersion>` | none: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion::Tls1_3`, one that offers only TLS 1.2 fails the handshake (`TlsError` from `accept()`). From 1.2.0 on. |
| `cipher_list` / `cipher_suites` | `std::optional<std::string>` | none: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as in `ClientOptions`. Whoever shares none fails the handshake; a list OpenSSL does not accept is a `ConfigurationError` of `Listener::bind`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `hand_over_unreadable` | `bool` | `false` | Over HTTPS, whether the program is told of a request whose JSON or XML cannot be read, to answer it itself, instead of its being answered `400 Bad Request` ([one message at a time](server-requests.md#configuring-a-handler)). From 1.5.0 on. |
| `max_message_size` / `max_depth` | `std::size_t` | 16 MiB / 64 levels | The largest and the most deeply nested request read. 0: the default. A depth of more than 128 is taken as 128. |
| `max_message_items` | `std::size_t` | 0: 262,144, or one for each 64 bytes of `max_message_size` if that is more | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `naming` | `std::optional<Naming>` | none: the forms of the standard | In JSON and XML, a `Naming`: how the answers are written and the requests read. |

## `Naming`

Given to `Item::encode` and `Item::decode`, and to a listener: the forms of
JSON and XML outside a connection. Every field is `false` by default, which is
the standard.

| Field | When `true` |
|---|---|
| `vendors` (a list of names) | The names of those products are understood when reading. |
| `vendor_names` | Their items are written by name, not in hexadecimal. |
| `hexadecimal_enumerations` / `hexadecimal_tags` | The enumeration values and the tags of KMIP are written as numbers. |
| `mask_numbers` | Masks are written as numbers, not as the names of their bits. |
| `hexadecimal_numbers` / `hexadecimal_date_times` | JSON only: numbers and dates are hexadecimal strings. |
| `structure_types` | Structures are written with their type. |
| `xml_namespace` | XML only: the root element is in KMIP's namespace. |
| `strict_reading` | Only the forms of the Profiles are read. |

`client.settings().naming({"Cosmian KMS"})` gives the one that writes and reads as a client does, from its settings, with the
products whose names are understood. From 1.6.0 on.

## Environment variables

The binding reads none. `kmipkit_c` reads two, once, when it is first used:
`KMIPKIT_LOG`, the level of its logs, and `KMIPKIT_LOG_FILE`, the file they go to
instead of the standard error ([the library's logs](diagnostics.md#the-librarys-logs)).
`Probe::command` reads the options of the command from `KMIPKIT_PROBE_...` too
([the probe](probe.md#running-the-cli-entry-point)). OpenSSL reads its own
(`SSL_CERT_FILE`, `SSL_CERT_DIR`) to find the authorities of the system. The
examples read `KMIP_HOST` and its like
([examples](../../bindings/cpp/examples/README.md)).
