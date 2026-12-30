# Connecting

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/connect.cpp`](../../bindings/cpp/examples/connect.cpp).

## TLS and mutual TLS

A connection starts from `kmipkit::ClientOptions`:

```cpp
kmipkit::ClientOptions opts{};
opts.host = "kms.example.com";
opts.port = std::uint16_t{5696};
opts.ca_file = "/etc/kms/ca.pem";
opts.certificate_file = "/etc/kms/client.pem";
opts.key_file = "/etc/kms/client.key";

auto client = kmipkit::Client::connect(opts);
```

Certificates and keys can also be passed in memory (`ca_pem`, `certificate_pem`,
`key_pem`, `key_passphrase`) or as a PKCS#12 bundle (`pkcs12` + `pkcs12_password`).
Private keys and passwords are stored in `kmipkit::Secret` and zeroed on
destruction or `opts.wipe()`.

To verify the server certificate against a hostname different from `host`, set
`opts.server_name`. To restrict TLS versions or cipher suites, configure
`opts.minimum_tls_version`, `opts.maximum_tls_version`, `opts.cipher_list`
(TLS 1.2) and `opts.cipher_suites` (TLS 1.3).

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe even
if a quantum computer can later break the curve. The library offers the groups
OpenSSL offers by default (with OpenSSL 3.5 or later, that includes
`X25519MLKEM768`). Telling it which groups to offer, and checking which one was
agreed on, is a setting:

```cpp
opts.groups = "X25519MLKEM768:x25519"; // hybrid first, x25519 if not
auto client = kmipkit::Client::connect(opts);
if (const auto tls = client.tls_details()) { // nothing: no connection open
    std::cout << tls->version << ' ' << tls->group.value_or("none") << '\n';
}
```

`client.tls_details()` is an optional `kmipkit::TlsDetails`, with `version`,
`cipher_suite` and `group`.

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or OpenSSL's
  aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have throws
  `ConfigurationError` when connecting. With only hybrid groups, a server that
  has none of them refuses TLS 1.3; but TLS 1.2, allowed by default, can still
  agree on a key exchange without any group (RSA, finite-field Diffie-Hellman),
  which is not post-quantum. To require a hybrid group, set the minimum to TLS
  1.3 as well (`opts.minimum_tls_version = kmipkit::TlsVersion::Tls1_3`), and
  check the group agreed on.
- **The group agreed on** is read from the connection, with the version and the
  cipher suite. It has the same names, and a group with none is its number
  (`0x11ee`). There is no group when TLS 1.2 used RSA key transport or
  finite-field Diffie-Hellman. Over HTTPS, the details are those of the last
  connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

An `AsyncPool` has it too (`pool.tls_details()`, from 1.4.0 on): what was agreed on for its
connection used last, which is known from the moment the pool is made.

### Signature algorithms

`signature_algorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```cpp
opts.signature_algorithms = "ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256";
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `ConfigurationError` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `crl_file` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```cpp
opts.crl_file = "ca.crl";
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`TlsError`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `insecure_skip_verification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`crl_pem` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `crl_file`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `disable_tls_session_reuse` makes a whole handshake for every connection:

```cpp
opts.disable_tls_session_reuse = true;
```

From 1.6.0 on.

### Check the settings before connecting

`ClientOptions::check_tls` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration:

```cpp
try {
    opts.check_tls();
} catch (const kmipkit::ConfigurationError& error) {
    // key_file: KMIPKit: a setting cannot be used: cannot read the file ...
    std::cerr << (error.values() ? error.values()->setting : "") << ": " << error.what() << '\n';
}
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## Transports and encodings

The default is TTLV over TLS (`https = false`, `encoding = Encoding::Ttlv`,
port 5696). Enable HTTPS and select JSON, XML, or TTLV encoding on
`ClientOptions`. The port stays 5696 if it is not said; Eviden KMS (formerly Cosmian KMS) has HTTPS
on 9998, as here:

```cpp
kmipkit::ClientOptions opts{};
opts.host = "kms.example.com";
opts.port = std::uint16_t{9998};
opts.https = true;
opts.https_path = "/kmip";
opts.encoding = kmipkit::Encoding::Json;
opts.ca_file = "/etc/kms/ca.pem";
opts.certificate_file = "/etc/kms/client.pem";
opts.key_file = "/etc/kms/client.key";
```

Available values of `kmipkit::Encoding`:

- `Encoding::Ttlv`: binary TTLV.
- `Encoding::Json`: KMIP JSON.
- `Encoding::Xml`: KMIP XML.

Each one goes straight over TLS or over HTTPS, as `https` says; the profiles
of KMIP define JSON and XML over HTTPS, which is where servers read them.

## User names, passwords and other credentials

In addition to mutual TLS, pass a username and password on `ClientOptions`:

```cpp
opts.username = "service-account";
opts.password = kmipkit::Secret("s3cr3t");
```

The other types of KMIP (device, attestation, one-time password, hashed password,
ticket and, in KMIP 3.0, password and certificate) are *Credential* structures, given as items (from 1.4.0 on):

```cpp
using namespace kmipkit;
opts.credentials.push_back(Item::structure(
    Tag::Credential,
    {Item::enumeration(Tag::CredentialType, spec::CredentialType::Device),
     Item::structure(
         Tag::CredentialValue, {Item::text(Tag::DeviceSerialNumber, "SN-0042")})}));
```

Every connection made with the options sends them: those of a `Pool` or an
`AsyncPool`, and those opened again after a failure.

A credential the program gets later, such as the ticket of a *Login*, is attached
to an open connection with `client.add_credential(item)` and removed with
`client.remove_credential(item)`. An `AsyncPool` has both too, for every thread
that shares it ([changing the pool](concurrency.md#changing-the-asynchronous-pool)).
With a `Pool`, it is added to each client it lends, where it lasts until the
client is returned.

`Structures::username_password_credential` copies the password into an `Item`,
which erases it when destroyed.

## A transport of your own

`Client::over(transport, version)` speaks KMIP over a
`kmipkit::CustomTransport` instead of TLS. Without a `version` the client asks
the server which to speak; with one, it asks nothing. The messages are in TTLV unless the
transport says another encoding.

A transport that finds, before it writes anything, that it cannot send (a
message too large for the tunnel, a tunnel that is not up yet) says so with
`throw kmipkit::LibraryError(kmipkit::ErrorKind::Configuration, why)`. The call
fails with a `ConfigurationError` whose `nothing_was_sent()` is true. The
transport is not closed: the next call uses it. From 1.5.0 on.

Whatever else `exchange` throws is a `ConnectionError` in the call, and the
transport is closed. `kmipkit::LibraryError(kind, why)` of another kind that a
connection fails with is that of the call too, from 1.6.0 on: `Timeout`, `Tls`
(the handshake failed, so that nothing was sent), `Http` and `InvalidResponse`. A
`std::system_error` of `std::errc::timed_out` is `Timeout`.

Besides `exchange` and `close`, a transport may override these. From 1.4.0 on.

| Function | What it says | Without it |
|---|---|---|
| `encoding()` | `Encoding::Json` or `Encoding::Xml`: `exchange` is given that text, and what it returns is read as it. The library translates, with the names and settings of the client. | TTLV |
| `tls_details()` | What TLS agreed on for the connection the transport opened, for `client.tls_details()`. Asked each time that is. | None |
| `limit_next_exchange(timeout)` | Called before `exchange` for a call with `CallOptions::exchange_timeout`, with what that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `exchange`, and returns true. | Such a call throws a `ConfigurationError`, nothing sent |
| `responder()` | A `kmipkit::Responder` (often the transport itself, which derives from both): `receive()` gives the next request of the server, or none if it closed the connection, and `reply(response)` sends the response to it, for [`client.serve`](server-requests.md). | `serve` throws a `ConfigurationError`, nothing sent |
| `max_message_size()` and `max_depth()`, of `Responder` | The largest request `receive` may give, and its deepest nesting. A larger one ends `serve`. Asked once, by `over`. From 1.5.0 on. | 16 MiB and 64 levels |
| `max_message_items()`, of `Responder` | The most items of such a request, counting each structure and each field. Asked once, by `over`. From 1.6.0 on. | 262,144, or one for each 64 bytes of `max_message_size` if that is more |

A transport over a stream reads the first 8 bytes of the answer, asks `kmipkit::message_length(header)`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

For an `AsyncPool` there is `kmipkit::AsyncTransport`, which does not block a
thread, with the same `encoding()` and `tls_details()`. The pool keeps the time of
each call itself, and tells it to `limit_next_exchange(timeout)`, which returns
nothing here: [over a transport of your own](concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own).

## KMIP version negotiation

By default `Client::connect` sends *Discover Versions* and takes the first
version of the server's answer that the client also speaks (2.0, 2.1 and 3.0),
which is usually the newest. You can restrict the versions, or speak one
without asking the server:

```cpp
opts.versions = {kmipkit::Version::V2_1, kmipkit::Version::V2_0};
// or
opts.version = kmipkit::Version::V2_1;
```

`client.version()` says which one is spoken, also after the client is closed;
`version_name(client.version())` is its text.

## A server's profile

A profile says in what a server differs from the standard. Those of Eviden KMS, keytend-kmip-server, PyKMIP and Utimaco ESKM are built in
([profiles](../profiles.md)). Apply one by product name and version before
connecting:

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

```cpp
opts.with_profile(kmipkit::Profile::find("Cosmian KMS", "5.30.0"));
```

List every available profile with `kmipkit::Profile::all()`.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

### Detecting a server's profile

On an open connection, ask the server who it is and look up matching profiles:

```cpp
auto detected = client.detect_profile();
if (!detected.profiles.empty()) {
    const auto& p = detected.profiles.front();
    std::cout << "Matched profile: " << p.product() << " " << p.version() << '\n';
}
```

Detecting only suggests: nothing is applied to the connection. `detected.text`
says it in a sentence. When no profile is for the server's version,
`detected.profiles` is empty and `detected.nearest` is the profile of the
nearest older version: not one for this server, only what the program may
decide to try. `Profile::identify(answer)` does the same with a *Query* answer
the program already has.

`Profile::check(product, version)` throws, naming the products or the versions
the library knows, if it has no such profile: for a program that reads its
server from a configuration, to say so before it connects. A `Profile` has
`entries()`, each setting it changes with the note of why, and `settings()`.

### Loading a profile from a file

Custom profiles (for example generated by `kmipkit-probe` or `Probe::run`) can
be loaded from disk or YAML text and registered into the process registry:

```cpp
auto loaded = kmipkit::Profile::from_file("/etc/kms/my-server-profile.yaml", "1.2.0");
opts.with_profile(loaded);
```

The version is the one of your server: a file may have entries for several.
`Profile::from_string` does the same with a text. `Profile::load` and
`Profile::load_text` only register the profiles, for `Profile::find`. `Profile::validate(yaml)`
checks a text as they would, without loading it: it throws saying where and
what is wrong.

See [profiles.md](../profiles.md) for the profile file format and precedence.

## What the server supports

Use `Query` to inspect supported operations, object types and server
identification:

```cpp
kmipkit::QueryRequest req{};
req.query_functions = {
    kmipkit::spec::QueryFunction::QueryOperations,
    kmipkit::spec::QueryFunction::QueryServerInformation,
};
auto info = client.query(req);
```
