# Settings

Every setting of the package, with its default. The settings are dataclasses
with keyword arguments; a field left as it is (`0`, `None`, `False`, empty)
takes the library's default, the same in every language. Why each default
is what it is, and when to change it, is in
[configuration.md](../configuration.md).

| Class | Meaning | Given to |
|---|---|---|
| [`Options`](#options) | Everything about a connection to a server. | `Client`, `Pool`, `AsyncPool` |
| [`Retry`](#retry) | When to send a request again after the connection failed. | `Options.retry` |
| [`Vendor`](#vendor) | A product the server is. | `Options.vendors`, `Client.add_vendor` |
| [`Profile`](#profile) | A server product at a version, whose settings the library keeps. | `Options.profile` |
| [`Settings`](#settings-as-one-value) | The settings of `Options`, a `Call` or a profile as one value. | `Options.with_settings`, `Call.with_settings`, `Batch.set_settings`, `Client.set_settings` |
| [`Call`](#call) | What one request is sent with besides its fields, and its own settings. | `call=` of every operation |
| [`Batch`](#batch) | What the server does with a batch, and the batch's own settings. | `Client.send_batch` |
| [`ListenerOptions`](server-requests.md#what-the-listener-accepts) | Where servers connect to. | `Listener` |
| [`Naming`](#naming) | How names and numbers are written and read in JSON and XML, as flags. | `ListenerOptions.naming`, `Item.encode`, `Item.decode` |

`Options` is not frozen (a program may build it step by step), but a client
reads it once, when it is made: changing it afterwards changes nothing.
`dataclasses.replace(options, ...)` makes a changed copy for another client.
Values of the wrong type or out of range are refused when the client is
made, before anything is sent ([values](safety.md#values)).

## Options

### Server address and TLS

| Field | Default | Meaning |
|---|---|---|
| `host` | required | The server: a name, an IPv4 address, or an IPv6 address without brackets (`::1`, `fe80::1%eth0`). Never with a port, which is a setting of its own: `kms.example.com:5696`, `[::1]`, or a host with `/`, `?`, `#`, `@`, `\`, `%` (but for the zone of an IPv6 address), a space or a control character, is refused before connecting (`ConfigurationError`). |
| `port` | `None`: 5696 | Its port (KMIP's). A 0 is refused (`ValueError`). |
| `ca_file` | `None` | A PEM file of the authorities to trust. Several go in one PEM, one after another. With neither this nor `ca_pem`, the system's. A revocation list in it is refused: that goes in `crl_file` ([how](../tls-recipes.md#revoked-certificates); from 1.6.0 on). |
| `ca_files` | none | A list of more such files: the authorities of all of them are trusted. From 1.5.0 on. |
| `ca_pem` | `None` | The same, as `bytes`. |
| `certificate_file` | `None` | The client's certificate (and its chain), a PEM file. |
| `key_file` | `None` | Its private key, a PEM file. |
| `certificate_pem` | `None` | The certificate, as `bytes`. |
| `key_pem` | `None` | The key, as `bytes`. Not in the `repr`. |
| `pkcs12` | `None` | Certificate and key as the bytes of a PKCS #12 archive. Not in the `repr`. |
| `pkcs12_password` | `None` | The password of the archive. Not in the `repr`. |
| `key_passphrase` | `None`: an encrypted key is a `ConfigurationError` when connecting | The passphrase of the PEM private key, if it is encrypted. Nothing asks for it on the terminal. Not in the `repr`. |
| `server_name` | `None`: `host`, an IPv6 address without its zone | The name the server's certificate must have. |
| `insecure_skip_verification` | `False` | Do not verify the server's certificate. For tests only. |
| `require_subject_alt_name` | `False` | Look for the name of the server only in the *Subject Alternative Name* of its certificate ([decision 0090](../decisions/0090-the-name-of-the-server.md)). Without it, a certificate with no host name there is taken by its *Common Name*. From 1.6.0 on. |
| `minimum_tls_version` | `0`: TLS 1.2 | `TlsVersion.TLS_1_2` or `TlsVersion.TLS_1_3`. |
| `maximum_tls_version` | `0`: the newest | The newest TLS offered: `TlsVersion.TLS_1_2` or `TlsVersion.TLS_1_3`. |
| `cipher_list` | `None`: OpenSSL's | The TLS 1.2 ciphers, in OpenSSL's syntax. |
| `cipher_suites` | `None`: OpenSSL's | The TLS 1.3 suites, in OpenSSL's syntax. |
| `groups` | `None`: OpenSSL's | The key exchange groups to offer, in OpenSSL's syntax (`"X25519MLKEM768:x25519"`); `client.tls_details` says which one was agreed on ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)). |
| `signature_algorithms` | `None`: OpenSSL's | The signature algorithms of the handshake, by OpenSSL's names (`"ecdsa_secp384r1_sha384"`), of the server and of this client ([signature algorithms](connecting.md#signature-algorithms)). From 1.5.0 on. |
| `crl_file` | `None`: nothing is checked | A PEM file with the revocation lists of every authority of the server's chain; a certificate that was revoked, or that cannot be checked, does not connect ([revoked certificates](connecting.md#revoked-certificates)). From 1.5.0 on. |
| `crl_files` | none | A list of more such files, each read again for each connection: the lists of all of them count. From 1.6.0 on. |
| `crl_pem` | `None`: nothing is checked | The same lists, in memory. With `crl_file` too, the lists of both count. They do not change while the client or the pool lives. From 1.5.0 on. |
| `disable_tls_session_reuse` | `False` | Make a whole TLS handshake for every connection, instead of offering the server the TLS session of an earlier one ([what is kept](connecting.md#reusing-tls-sessions)). From 1.6.0 on. |

How to use them: [connecting](connecting.md).

### The protocol

| Field | Default | Meaning |
|---|---|---|
| `https` | `False` | Send the messages in HTTPS POST requests, not straight over TLS. |
| `https_path` | `None`: `/kmip` | The path of those requests. It turns `https` on by itself. |
| `encoding` | `0`: TTLV | `Encoding.TTLV`, `Encoding.JSON` or `Encoding.XML`. |
| `versions` | empty: the one the server prefers | The KMIP versions to accept (`Version`). The server is asked also if there is one. |
| `version` | `None`: one of `versions` is agreed on | The KMIP version to speak (`Version`), without asking the server; `versions` does nothing then. From 1.5.0 on. |
| `username` | `None` | The *Username* of a credential sent with every request. |
| `password` | `None` | Its *Password*. Not in the `repr`. |
| `credentials` | empty | More credentials, of any type, sent with every request: *Credential* structures ([how](connecting.md#user-names-passwords-and-other-credentials)). Not in the `repr`. From 1.4.0 on. |
| `connection` | `0`: persistent | `Connection.PERSISTENT`, or `Connection.PER_REQUEST`: one connection per request. |

### Timeouts

| Field | Default | Meaning |
|---|---|---|
| `timeout_ms` | `None`: 30 seconds | How long to wait for each read and each write (sending a request, each read of its answer), and for the whole TLS handshake. Also for the connection to open, unless `connect_timeout_ms` says otherwise. Negative: forever. 0 is refused, as in the two below. |
| `connect_timeout_ms` | `None`: `timeout_ms` | How long to wait for the connection to open (TCP), for each address the host has. Negative: for as long as the system waits. |
| `exchange_timeout_ms` | `None`: 120 seconds | The longest a whole exchange may take: writing a request and reading its whole answer. When it passes, the call raises `TimeoutFailure`, and is sent again only as `retry` says. Negative: no bound beyond `timeout_ms`. |
| `pool_wait_ms` | `None`: 30 seconds without any coming back | How long `Pool.get`, or a request of an `AsyncPool`, waits for a free connection before `PoolTimeout`; then the request has the waits above. Negative: forever. 0: it does not wait. |
| `retry` | `None`: once more, at once, the operations that only read | When to send again after the connection failed ([`Retry`](#retry)). |
| `connect_retry` | `None`: one attempt | How many more times connecting is tried when the first connection cannot be opened, and the waits ([`Retry`](#retry); `also` means nothing here). For a server that is starting or restarting ([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)). |
| `header_fields` | `None`: none | Fields of the header of every request, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |

Which wins: opening the connection waits `connect_timeout_ms` if it is set
and `timeout_ms` if not; everything after it (the handshake, and every
request and answer) waits `timeout_ms`, whatever `connect_timeout_ms` says.
Each is a bound on one wait, not on the whole call: a call that opens the
connection, sends and reads its answer in several reads, or is tried again
(`retry`), can take longer than either, and a server that answers a few
bytes at a time could stretch an exchange for as long as it liked.
`exchange_timeout_ms` (120 seconds by default) bounds each exchange as a whole (a request and its
whole answer), on top of `timeout_ms` for each read and write; opening the
connection is not part of it. When one runs out the call raises
`TimeoutFailure`, and the connection is closed (the next request opens
another). One request can have a limit of its own:
`Call(exchange_timeout_ms=...)` ([below](#call)). Nothing else bounds a call: a call cannot be interrupted
from Python ([concurrency](concurrency.md#a-call-cannot-be-interrupted)).

### Server compatibility

Where KMIP allows two forms, or a server does not follow KMIP, the default
is what KMIP says. What a known server needs is its `profile`; a field of
`Options` comes before the profile, and the same field of a [`Call`](#call)
or a [`Batch`](#batch) before `Options`. `0`, or `None` for `keep_unread_answer`, leaves it
unset: the next level decides. Every point, and the same names in the other languages:
[profiles.md](../profiles.md#in-each-language). Which profile a server
needs, `client.detect_profile()` asks it, and a profile the library does
not have is loaded from a file, `Profile.from_file(path, version)`
([connecting](connecting.md#detecting-a-servers-profile)): nothing is
applied by itself, the program gives the profile here.

| Field | Default | Meaning |
|---|---|---|
| `profile` | `None`: the standard | The server's [`Profile`](#profile), built in or loaded: `Profile.find("Cosmian KMS", "5.30.0")`. Its settings apply where these fields are `0`, and the product is declared as `vendors` would. |
| `enumeration_names` | `0`: `EnumerationNames.BY_NAME` | In JSON and XML, whether enumeration values are written by name or (`EnumerationNames.HEXADECIMAL`) as numbers. Both are always read. |
| `mask_names` | `0`: `MaskNames.BY_NAME` | In JSON and XML, whether a mask is written by the names of its bits (`"Encrypt\|Decrypt"`) or (`MaskNames.NUMBER`) as its number (`12`). Both are always read. |
| `tag_names` | `0`: `TagNames.BY_NAME` | In JSON and XML, whether KMIP's tags are written by name or (`TagNames.HEXADECIMAL`) as numbers (`"0x420001"`). |
| `json_numbers` | `0`: `JsonNumbers.NUMBER` | In JSON, whether Integer, Long Integer, Interval, Date-Time Extended and Boolean values are JSON numbers or (`JsonNumbers.HEXADECIMAL`) hexadecimal strings. |
| `json_date_times` | `0`: `JsonDateTimes.TEXT` | In JSON, whether Date-Time values are ISO 8601 text or (`JsonDateTimes.HEXADECIMAL`) hexadecimal. |
| `structure_types` | `0`: `StructureTypes.OMITTED` | In JSON and XML, whether a structure says its type (`StructureTypes.WRITTEN`). |
| `xml_namespace` | `0`: `XmlNamespace.OMITTED` | In XML, whether the message is in `urn:oasis:tc:kmip:xmlns` (`XmlNamespace.WRITTEN`). |
| `text_reading` | `0`: `TextReading.LENIENT` | Whether a response in JSON or XML may also use a name that differs from KMIP's only in underscores or in upper and lower case, or a short hexadecimal number; `TextReading.STRICT` reads only the Profiles' forms. |
| `unreadable_attributes` | `0`: `UnreadableAttributes.FAIL` | An attribute of a response that is not as KMIP defines it fails the response; with `UnreadableAttributes.KEEP` the response is read without it, and the attribute is kept, as it came, in `unread_attributes`. `Client.set_unreadable_attributes` changes it later. |
| `keep_unread_answer` | `None`: nothing is kept | The start of an answer that arrives whole and cannot be read, kept in the error, up to this many bytes: [below](#keeping-an-answer-that-cannot-be-read). For diagnosing only; no profile sets it. |
| `identifier_check` | `0`: `IdentifierCheck.MATCH` | Whether a response must be about the object its request named: [below](#a-response-about-another-object). `IdentifierCheck.OFF` does not compare. No profile sets it. |
| `negotiation` | `0`: `Negotiation.UNREADABLE_IS_REFUSAL` | Whether an answer to *Discover Versions* that cannot be read is a refusal of that version (the next is tried) or, with `Negotiation.ONLY_REFUSALS`, ends the agreement with its error. The connection's only: a call cannot change it. |
| `extension_names` | `0`: `ExtensionNames.HEXADECIMAL` | In JSON and XML, whether the items of the `vendors` are written as numbers or (`ExtensionNames.BY_NAME`) by their names. |
| `vendors` | empty | The products the server is ([`Vendor`](#vendor), or the name): [vendors](vendors.md). `Client.add_vendor` adds one later. |
| `max_message_size` | `0`: 16 MiB | The largest response read, in bytes. |
| `max_depth` | `0`: 64 | The deepest nesting of structures read. At most 128: more is taken as 128, so that no message can overflow the stack of the thread that reads it. |
| `max_message_items` | `0`: 262,144, or one for each 64 bytes of `max_message_size` if that is more | The most items a response may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `trace` | `None` | A function given an `Event` for every exchange ([diagnostics](diagnostics.md#tracing-every-exchange)). `set_trace` of a `Client` or an `AsyncPool` changes it later. |
| `request_hook` | `None` | A function asked about every request before it leaves: send it, refuse it, or send it with fields added ([checking requests](request-hook.md)). `set_request_hook` of a `Client` or an `AsyncPool` changes it later. |

Of these, the twelve that a [`Call`](#call) also has (`tag_names`,
`enumeration_names`, `mask_names`, `extension_names`, `json_numbers`,
`json_date_times`, `structure_types`, `xml_namespace`, `text_reading`,
`unreadable_attributes`, `keep_unread_answer`, `identifier_check`) change
on a connected client with
`Client.set_settings` ([below](#changing-a-connected-client)),
`vendors` with `Client.add_vendor`, `trace` with `Client.set_trace` and
`request_hook` with `Client.set_request_hook`. The
rest belongs to the connection, which is open already: TLS, the transport,
the version and `negotiation`. A call or a batch says otherwise for itself.

### Keeping an answer that cannot be read

When the server's answer arrives whole but cannot be read (TTLV that is
not valid, or JSON or XML that is not KMIP), the client raises
`InvalidResponse`, whose message says the reason and where in the answer.
Nobody sees the answer itself: a trace is made of messages that were read,
and `send_raw` fails the same way. `keep_unread_answer` keeps its start in
the error, as `KmipError.unread_answer`
([exceptions](errors.md#an-answer-that-cannot-be-read)):

| Value | Keeps |
|---|---|
| `None`, the default | What the next level says: a `Call` or `Batch` leaves it unset, and the connection decides; on `Options`, nothing. |
| `0` | Nothing: a call turns off what the connection keeps. A negative number is refused (`ValueError`). |
| positive | Up to that many bytes; a larger number keeps `UnreadAnswer.MAX` (1 MiB). |

It is off by default because the answer can hold secrets: a key, a
password, data. The kept bytes are in no message, hint, `str`, `repr`,
trace or log: only `KmipError.unread_answer` gives them, as Python `bytes`
and a `str` that cannot be erased ([safety](safety.md#what-is-erased)).
Keep it on while diagnosing a server, not in production. It is not a
property of a server, so no profile sets it. It also applies to `send_raw`,
to a batch, to the asynchronous pool, and to the agreement on the version
when the client connects with `negotiation=Negotiation.ONLY_REFUSALS`.

### A response about another object

KMIP says the response to an operation on one object (Get, Activate,
Revoke, Destroy, Encrypt, Decrypt, Sign, Get Attributes and the others whose
response returns the *Unique Identifier*) names the object its request
named. One that names another raises `InvalidResponse`, whose message names
both: the server may have mixed up two requests, and may have done what was
asked to either object. In a batch, the request that got such an answer has
that error (`BatchResults.get`), and an answer to a request by
`Id.placeholder()` or `Id.index(n)` must name an object that an earlier
request of the batch returned. A request with no identifier that goes on
with a multi-part operation (it has a *Correlation Value*) is not compared:
its key is the one of the operation it continues. Nothing changes on the
wire.

| Value | Meaning |
|---|---|
| `0`, the default | What the next level says: a `Call` or `Batch` leaves it unset, and the connection decides; on `Options`, `MATCH`. |
| `IdentifierCheck.MATCH` | The response must name the object of the request. |
| `IdentifierCheck.OFF` | Nothing is compared: for a server known to write identifiers in a form of its own. |

It is set on `Options`, on a connected client with `Client.set_settings`,
on a `Call` for one request and on a `Batch` for its message; a call's
`MATCH` comes before the connection's `OFF`. No profile sets it. The check
runs wherever a response is read: `send_raw`, a batch, and the requests
of an `AsyncPool` too
([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)).

```python
from kmipkit import Call
from kmipkit.constants import IdentifierCheck

# This one request is not compared; the connection's setting stays.
got = client.get(key, call=Call(identifier_check=IdentifierCheck.OFF))
```

### Changing a connected client

<!-- python-example: bindings/python/tests/guide.py#set-settings -->
```python
# From now on, masks as numbers; what Settings leaves at 0 stays as it was.
client.set_settings(Settings(mask_names=MaskNames.NUMBER))
print(client.settings().mask_names == MaskNames.NUMBER)
```

| Method | Meaning |
|---|---|
| `Client.set_settings(settings)` | What the [`Settings`](#settings-as-one-value) say, over what the client had (its `Options`, their profile, and what it was told since). A `Call` still comes first. `Client.set_unreadable_attributes(value)` is the same for that one setting. |
| `Client.settings()` | The client's settings now, as `Settings`: what it was told and, where it was told nothing, its profile's; `0` where neither says anything, which is the standard. |
| `Client.add_credential(item)`, `Client.remove_credential(item)` | One more credential in every request from now on, or one fewer (`True` if it was there). |
| `Client.add_vendor(vendor)` | One more product the server is, as `Options.vendors` says from the start. |
| `Client.set_trace(trace)`, `Client.set_request_hook(hook)` | Another trace or [request hook](request-hook.md), or `None` for none. |

A client is used by one call at a time: `set_settings` from another thread
waits for the call in progress, and the new settings apply to the calls
that start after it returns, and to the connections the client opens again.
On a client lent by a `Pool` they last until it is given back: the pool
lends it again with its own `Options`. A `Pool` has no settings to change
once made, since every thread shares them: a request that needs others says
so with `call=Call(...)`
([concurrency](concurrency.md#changing-the-settings-of-a-client)). An
`AsyncPool` has the same methods; they do not wait, and change it for every
task ([changing the pool](concurrency.md#changing-the-asynchronous-pool)).

### What `repr` shows

<!-- python-example: bindings/python/tests/guide.py#repr -->
```python
settings = Options(
    host="kms.example.com",
    username="backup-job",
    password="correct horse",
    pkcs12=b"...the archive...",
    pkcs12_password="battery staple",
)
print(settings)
```

<!-- python-output: guide#repr -->
```text
Options(host='kms.example.com', port=None, ca_file=None, ca_files=(), ca_pem=None, certificate_file=None, key_file=None, certificate_pem=None, server_name=None, insecure_skip_verification=False, cipher_list=None, cipher_suites=None, groups=None, minimum_tls_version=0, maximum_tls_version=0, https=False, https_path=None, encoding=0, versions=(), timeout_ms=None, connect_timeout_ms=None, exchange_timeout_ms=None, max_message_size=0, max_depth=0, pool_wait_ms=None, username='backup-job', vendors=(), extension_names=0, enumeration_names=0, unreadable_attributes=0, tag_names=0, mask_names=0, json_numbers=0, json_date_times=0, structure_types=0, xml_namespace=0, text_reading=0, keep_unread_answer=None, identifier_check=0, negotiation=0, profile=None, retry=None, connect_retry=None, connection=0, trace=None, request_hook=None, header_fields=None, signature_algorithms=None, crl_file=None, crl_files=(), crl_pem=None, version=None, max_message_items=0, disable_tls_session_reuse=False, require_subject_alt_name=False)
```

## Retry

| Field | Default | Meaning |
|---|---|---|
| `attempts` | `0`: never | How many times more, at most. At 0 the other fields mean nothing: one that is given is refused (`ValueError`). |
| `delay_ms` | `0`: at once | How long to wait before the first, in milliseconds. |
| `backoff` | `2` | By how much the wait is multiplied each time; 1 waits the same every time. 0 is refused. |
| `max_delay_ms` | `30_000`: 30 seconds | The longest wait. 0: no wait. |
| `also` | empty | Operations (`Operation`) sent again besides those that only read. |

`Options(retry=None)`, the default, is one more attempt at once; a `Retry`
given replaces it, so `Retry()` with its own defaults is **never**. What is
sent again, and why only what only reads: [connections.md](../connections.md#what-is-sent-again-and-what-is-not).

## Vendor

| Field | Default | Meaning |
|---|---|---|
| `product` | required | `"Cosmian KMS"`, or its first word, `"cosmian"`. |
| `version` | `None`: any | The version of the product, `(major, minor, patch)`. With it, what that version does not have is refused before it is sent. |

## Profile

A server product at one version, whose settings the library keeps:
built into the library, or loaded from a file
([profiles.md](../profiles.md#profiles)). A frozen dataclass.

| | Meaning |
|---|---|
| `Profile.find(product, version)` | The profile, or `InvalidArgument` if the library has none: the message names the products it has or the versions it knows, and suggests the nearest older one to ask for explicitly. The product is its name in any case (`"Cosmian KMS"`) or its name, in lower case with `_` between its words (`"cosmian_kms"`); the profile found has the product's own name. |
| `Profile.all()` | Every profile the library has, one per product and version: the built-in ones, then those loaded, in the order they were loaded. Read again at each call, so it has those loaded since. |
| `Profile.identify(answer)` | Which profile the server that gave an answer to *Query* needs: a `DetectedProfile`, as `client.detect_profile()` gives ([connecting](connecting.md#detecting-a-servers-profile)). |
| `Profile.from_file(path, version)`, `Profile.from_text(text, version)`, `Profile.load(path)`, `Profile.load_text(text)`, `Profile.validate(text)` | A profile from a file or a text, for the rest of the program ([connecting](connecting.md#loading-a-profile-from-a-file)); a refusal is `InvalidArgument` with the line and the key. |
| `product` | The product, as people call it: `"Cosmian KMS"`. |
| `version` | The version: `"5.30.0"`. |
| `name()` | The product in lower case with `_` between its words, which `find` also accepts, and the name of its Rust function if it is built in: `"cosmian_kms"`. |
| `built_in` | Whether it is built into the library; `False` for one loaded. |
| `source` | Where what it sets was measured: the `source` of its file. |
| `identifies` | How the server says it is the product in its answer to *Query*: a `ProfileIdentity` (`vendor_identification`, `server_name`, `product_name`, `version_from`), or `None` if the profile does not say. |
| `vendor()` | The product whose extensions the connection is told, at the profile's version (`Vendor("Cosmian KMS", (5, 30, 0))`), or `None`. |
| `entries()` | What it sets, each a `ProfileEntry`: `setting` (`"mask_names"`), `value` (`MaskNames.NUMBER`), `since` and `until` (the versions of the product that need it; `until` is `None` when the later ones do too), and `note`, a `ProfileNote` with why: `date`, `change`, `reason`, `standard`, `tested`. |
| `settings()` | What it sets, as [`Settings`](#settings-as-one-value). |
| `negotiation()` | What it says of the agreement on the version (`Negotiation`), or `0`. |
| `str(profile)` | `Cosmian KMS 5.30.0`. |

<!-- python-example: bindings/python/tests/guide.py#profile-entries -->
```python
for profile in Profile.all():
    for entry in profile.entries():
        print(f"{profile} sets {entry.setting}: {entry.note.reason[:40]}...")
```

A `Profile` made directly, without `find`, is checked when the client is
made: an unknown one is `InvalidArgument` then, `Options.profile: ...`;
its methods raise the same.

## Settings as one value

`Settings` holds the twelve settings that a call can also give (`tag_names`,
`enumeration_names`, `mask_names`, `extension_names`, `json_numbers`,
`json_date_times`, `structure_types`, `xml_namespace`, `text_reading`,
`unreadable_attributes`, `keep_unread_answer`, `identifier_check`), each `0`
(`None` for `keep_unread_answer`) or the value of the field of `Options` of the same name: for a program that
reads them from its configuration. A frozen dataclass; `negotiation` is not
in it, since the version is agreed once, when the connection opens. No
profile sets `keep_unread_answer` or `identifier_check`, so
`profile.settings()` never says them.

| | Meaning |
|---|---|
| `settings.or_(fallback)` | These settings, and those of `fallback` for what these do not say: a call's over a connection's. |
| `options.with_settings(settings)` | A copy of the `Options` with what `settings` says over its fields. |
| `call.with_settings(settings)` | The same for a [`Call`](#call). |
| `batch.set_settings(settings)` | The same for a [`Batch`](#batch), in place. |
| `client.set_settings(settings)`, `client.settings()` | A connected client's ([above](#changing-a-connected-client)). |
| `profile.settings()` | What a profile sets. |

## Call

| Field | Default | Meaning |
|---|---|---|
| `asynchronous` | `0`: not said (a server takes it as Prohibited) | `AsynchronousIndicator`: whether the server may answer later ([batches](batches.md#asynchronous-operations)). |
| `extensions` | empty | Items with a vendor's tag, sent after the request's fields. |
| `values_as_given` | `False` | Send enumeration values as given, without checking that the version has them. |
| `tag_names`, `enumeration_names`, `mask_names`, `extension_names`, `json_numbers`, `json_date_times`, `structure_types`, `xml_namespace`, `text_reading`, `unreadable_attributes`, `keep_unread_answer`, `identifier_check` | `0`, or `None` for `keep_unread_answer`: what the connection says | This request's own settings, before those of `Options` and its profile: the [fields of `Options`](#server-compatibility) of the same names, with the same values. `negotiation` is not among them: the version is agreed once, for the connection. |
| `exchange_timeout_ms` | `None`: what the connection says | The longest the exchange of this request may take, in milliseconds, instead of `Options.exchange_timeout_ms`; negative: no limit. When it passes the call raises `TimeoutFailure` and the connection is closed; the server may still do what was asked. Over a transport of the program's own (`Client.over`) the call fails before anything is sent, unless the transport has `limit_next_exchange`. An `AsyncPool` over one (`AsyncPool.over`) does limit it. |
| `client_correlation_value` | `None`: none is sent | The *Client Correlation Value* of the request header: a text of the program's own, which a server may write in its logs, to find there what this request did. Not the correlation value of an asynchronous operation. From 1.2.0 on. |
| `header_fields` | `None`: the connection's | Other fields of the request header, such as the *Maximum Response Size* ([below](#the-fields-of-the-request-header)). From 1.4.0 on. |
| `message_extensions` | none | What a vendor lets a client say of a request beside its payload ([vendors.md](vendors.md#message-extensions)). A batch refuses them: `Batch.message_extensions` gives them to one request. From 1.5.0 on. |

<!-- python-example: bindings/python/tests/guide.py#call-settings -->
```python
# This request writes its masks as numbers; the connection's others stay.
created = client.create_aes_key(256, usage=usage, call=Call(mask_names=MaskNames.NUMBER))
```

A call that keeps it while the connection does not, and what it prints:
[diagnostics](diagnostics.md#an-answer-that-cannot-be-read).

`validate_request`, `preview_request`, `send` and `send_raw` take the same
`Call`, and so do the methods of an `AsyncPool`.

## Batch

It has the fields of a `Call` (`values_as_given` from 1.5.0 on, for the requests
added after it is set) but `extensions`, which the method `batch.extensions(receipt, items)` gives
to one request.

| Field | Default | Meaning |
|---|---|---|
| `error_continuation` | `0`: not said (KMIP: stop) | `BatchErrorContinuationOption`: `STOP`, `CONTINUE` or `UNDO` after a request fails. |
| `asynchronous` | `0`: not said | `AsynchronousIndicator`, for the whole batch. |
| `tag_names`, `enumeration_names`, `mask_names`, `extension_names`, `json_numbers`, `json_date_times`, `structure_types`, `xml_namespace`, `text_reading`, `unreadable_attributes`, `keep_unread_answer`, `identifier_check` | `0`, or `None` for `keep_unread_answer`: what the connection says | The settings of the message of the batch, as those of a [`Call`](#call); keyword arguments of `Batch(...)`, and attributes. |
| `exchange_timeout_ms` | `None`: what the connection says | The longest the exchange of the batch may take, as that of a [`Call`](#call). |
| `client_correlation_value` | `None`: none is sent | The *Client Correlation Value* of the header of the batch, as that of a [`Call`](#call). |
| `header_fields` | `None`: the connection's | The same, for the header of the batch. From 1.4.0 on. |
| `any_order` | `False` | Lets the server perform the requests in any order ([batches](batches.md)). From 1.4.0 on. |
| `keep_payloads` | `False` | `BatchResults.payload` gives the payload of every answer ([batches](batches.md#several-requests-in-one-message)). From 1.5.0 on. |

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`Options.header_fields`), for a call (`Call.header_fields`)
or for a batch (`Batch(client, header_fields=...)`); the nearest that says one is heard, field by
field. From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `maximum_response_size` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReason.RESPONSE_TOO_LARGE`). It is never taken from `Options.max_message_size`, which is what the library reads. 0 is refused. |
| `attestation_capable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `attestation_types` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `server_correlation_value` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `time_stamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStamp.OMITTED`, `TimeStamp.NOW`, or `TimeStamp.AT` with `time_stamp_at`. |

```python
from kmipkit import Call, HeaderFields

# A server that would answer with more than 64 KiB refuses instead.
small = Call(header_fields=HeaderFields(maximum_response_size=65_536))
got = client.get("payroll", call=small)
```

`fields.or_(others)` gives these fields, and those of `others` for what these do not say. From 1.6.0 on.

## Naming

The same choices as flags, as the C library's `kmip_naming` has them: for
a listener (`ListenerOptions.naming`, [answering the server](server-requests.md#how-the-answers-are-written))
and for `Item.encode` and `Item.decode` ([vendors](vendors.md)). A frozen
dataclass; every flag is `False` by default, the standard's form.

| Field | Meaning, when `True` |
|---|---|
| `vendors` | (A list of products, `vendor_product`.) Their names are understood when reading. |
| `vendor_names` | Their items are written by name instead of in hexadecimal. |
| `hexadecimal_enumerations` | The values of KMIP's enumerations are written in hexadecimal instead of by name. |
| `hexadecimal_tags` | KMIP's tags are written in hexadecimal instead of by name. |
| `mask_numbers` | Masks are written as their numbers instead of the names of their bits. |
| `hexadecimal_numbers` | JSON only: Integer, Long Integer, Interval, Date-Time Extended and Boolean values are hexadecimal strings. |
| `hexadecimal_date_times` | JSON only: Date-Time values are written in hexadecimal. |
| `structure_types` | Structures are written with their type. |
| `xml_namespace` | XML only: the root element is in KMIP's namespace. |
| `strict_reading` | Only the forms the KMIP Profiles define are read. |

`client.settings().naming(["Cosmian KMS"])` gives the one that writes and reads as a client does, from its settings, with the
products whose names are understood. From 1.6.0 on.

## Environment variables

The package reads one: `KMIPKIT_LIBRARY`, the path of the native library
([install](install.md#how-the-library-is-found)). The native library reads
two, once, when it is first used: `KMIPKIT_LOG`, the level of its logs, and
`KMIPKIT_LOG_FILE`, the file they go to instead of the standard error
([the library's logs](diagnostics.md#the-librarys-logs)). The command
`kmipkit-probe` reads its options from `KMIPKIT_PROBE_...` too
([the probe](probe.md#the-command)). The examples read their
own (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`, `KMIP_CERT`, `KMIP_KEY`, ...;
[examples](../../bindings/python/examples/README.md)), and the tests read
`KMIPKIT_TEST_SERVER` ([internals](internals.md#the-tests)). OpenSSL reads
its own (`SSL_CERT_FILE`, `SSL_CERT_DIR`) when no authority is given.
