# Troubleshooting

Part of the [Rust guide](../rust.md). The things that go wrong first, in the
order they tend to: building, connecting, the first request, the requests
after it. Each entry has what is seen and what to do.

Every error and hint shown here is what the library printed when the case
was reproduced, with OpenSSL 3.5 on Linux, against the test server of this
repository. The text that starts with `error:` is OpenSSL's (its code,
its part, its function and its reason, as OpenSSL writes them, without
the file and line of its source) and changes with its version; the rest is
the library's.

Print both the error and its hint, as
[`quickstart.rs`](../../crates/kmipkit/examples/quickstart.rs) does. The hint
is often the answer:

```rust
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
}
```

A message that starts with `KMIP server: ` is the server's refusal; one
that starts with `KMIPKit: ` had no KMIP answer behind it
([which is which](errors.md#the-servers-or-the-librarys)). What OpenSSL or
the system said is in `error.detail()`. To see what the library did before
it failed, **turn on its logs**: with `env_logger` in the program, run it
again with `RUST_LOG=kmipkit=debug`
([the library's logs](diagnostics.md#the-librarys-logs)).

| What is seen | Go to |
|---|---|
| `Could not find directory of OpenSSL installation` when building | [The build does not find OpenSSL](#the-build-does-not-find-openssl) |
| `the certificate of the other end was not accepted` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted), [The name in the certificate is not the host](#the-name-in-the-certificate-is-not-the-host) |
| `alert certificate required`, `alert unknown ca`, `alert bad certificate` | [The server does not accept the client](#the-server-does-not-accept-the-client) |
| `the private key is encrypted`, `cannot decrypt the private key`, `the private key cannot be read as PEM`, `cannot read the file ...` | [The certificate or key files cannot be read](#the-certificate-or-key-files-cannot-be-read) |
| `is not a host name` | [The host is refused](#the-host-is-refused) |
| `could not connect to ... (connection refused)`, `could not find the address of` | [Nothing answers](#nothing-answers) |
| The first request waits and then fails, or `the server did not answer in time`, `the other end closed the connection`, `404 Not Found` | [The first request hangs, or the server closes the connection](#the-first-request-hangs-or-the-server-closes-the-connection) |
| `the server speaks no KMIP version this client does` | [No KMIP version in common](#no-kmip-version-in-common) |
| `... does not exist in KMIP 2.1` | [The request is not of the connection's version](#the-request-is-not-of-the-connections-version) |
| `Operation Not Supported`, `Item Not Found`, `Permission Denied` | [The server refuses](#the-server-refuses) |
| A response that cannot be read (`InvalidResponse`, `UnreadableAttributes`, `the server's answer is not KMIP in JSON`) | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read) |
| `the server's answer is about the object ..., not the one the request named` | [The response is about another object](#the-response-is-about-another-object) |
| `no server connected to the listener in time` from `listener.accept()` | Not a failure: [accept again](server-requests.md#stopping) |
| `the listener was closed` from `listener.accept()` | The listener was closed: [stop accepting](server-requests.md#stopping) |
| `no connection of the pool was free` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| `no method named extractable found`, `could not find aio in kmipkit` when compiling | [It does not compile](#it-does-not-compile) |

## The build does not find OpenSSL

The build stops in the crate `openssl-sys`, with a message that starts
`Could not find directory of OpenSSL installation`. The library links to the
system's OpenSSL and needs its headers ([platforms.md](../platforms.md)).

| System | What to do |
|---|---|
| Debian, Ubuntu | `sudo apt install build-essential pkg-config libssl-dev` |
| macOS | `brew install openssl@3`; the `openssl` crate looks in Homebrew by itself |
| Windows | Install an OpenSSL build and set `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR` to its `lib` and `include` directories, as [`ci.yml`](../../.github/workflows/ci.yml) does |
| Anywhere, OpenSSL in an unusual place | Set `OPENSSL_DIR` to the directory that has `lib` and `include` |

The variables are the `openssl` crate's, and
[its documentation](https://docs.rs/openssl/latest/openssl/#building) has
them all. Its `vendored` feature builds OpenSSL from source and puts it
inside the program ([installation](install.md#requirements)). No test of
this project runs with it: only the release workflow builds with it, for
the prebuilt C libraries of macOS and Windows and the Python wheels.

## The server's certificate is not trusted

```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `TlsConfig`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `identity_files` the certificate the server expects from this client.
```

The words in parentheses are OpenSSL's reason. `self-signed certificate in
certificate chain` and `unable to get local issuer certificate` mean that
the authority that signed the server's certificate is not one the client
trusts. Without `ca_file` the client trusts the system's authorities, and a
KMIP server's certificate is usually signed by a private one. Give it:

```rust
let tls = TlsConfig::new().ca_file("ca.pem");
```

To see the certificate the server presents:

```bash
openssl s_client -connect kms.example.com:5696 -showcerts </dev/null
```

`insecure_skip_verification()` makes the error go away by not checking who
the server is. It is for a test with throwaway certificates
([Connecting](connecting.md#the-servers-certificate)).

## The name in the certificate is not the host

```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (IP address mismatch)
```

`IP address mismatch` or `hostname mismatch`: the certificate is trusted but
was issued for another name than the one the client connected to. This is
usual when connecting by IP address or through a tunnel. Say which name the
certificate has:

```rust
let tls = TlsConfig::new().ca_file("ca.pem").server_name("kms.example.com");
let mut client = Client::builder("10.0.0.7").tls(tls).connect()?;
```

From 2.0.0 on, a certificate that has its name only in the *Common Name* is refused
with a message that says so. It needs another certificate, with the name in its
*Subject Alternative Name*; until there is one, `allow_common_name()` takes it.

## The server does not accept the client

```text
error: KMIPKit: the other end ended the TLS connection (tlsv13 alert certificate required)
hint: the server did not accept the client's certificate, or wants one: `TlsConfig::identity_files`.
```

The server asks every client for a certificate and this one sent none, or
sent one the server does not trust (`alert unknown ca`, `alert bad
certificate`, `alert certificate expired`). Most KMIP servers know the user
by that certificate:

```rust
let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
```

With TLS 1.3 the server's refusal arrives after the handshake, with the
first message, so the kind of this error is `Connection` and not `Tls`. If
the server has closed the connection before the client reads, the same
failure reads `the other end closed the connection`.

If the certificate is right and the server still refuses, the server's
own log says why: the library sees only the alert.

## The certificate or key files cannot be read

They are read when connecting, and the error is of the kind `Configuration`:
nothing was sent. `TlsConfig::check` says it before
([how](connecting.md#check-the-settings-before-connecting)).

```text
error: KMIPKit: a setting cannot be used: cannot read the file /nonexistent/ca.pem (it does not exist)
hint: check the files given to `TlsConfig`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

```text
error: KMIPKit: a setting cannot be used: the private key cannot be read as PEM
```

| Seen | Cause |
|---|---|
| `cannot read the file <path>` | The path is wrong or the program may not read the file. A relative path is relative to where the program runs. |
| `the private key cannot be read as PEM` | The file is not a PEM private key: the certificate was given twice, or the key is in DER. Convert it with `openssl pkey -inform DER -in key.der -out key.pem`. |
| `the private key is not the one of the certificate` | The two files of `identity_files` are not a pair. |
| `the private key is encrypted and no passphrase was given for it` | The PEM key is encrypted: give its passphrase with `TlsConfig::key_passphrase` ([Connecting](connecting.md#client-certificates-mutual-tls)). Nothing is asked on the terminal. |
| `cannot decrypt the private key with the passphrase` | The passphrase is not the key's, or the key file is not the one meant. |
| `the PKCS#12 archive is protected with an algorithm that the OpenSSL in use does not have`, or `the encrypted private key is ...` | With OpenSSL's FIPS provider: an archive without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive or key, with RC2 or DES. [How to write them again](../fips.md#keys-and-archives-that-cannot-be-read). |

## The host is refused

The host is a name or an address alone. A port in it, or an IPv6 address in
brackets, is refused before anything is looked up, with the kind
`Configuration`: nothing was sent.

```text
error: KMIPKit: a setting cannot be used: "kms.example.com:5696" is not a host name: a host has a ':' only if it is an IPv6 address, written without brackets; the port is a setting of its own
hint: the host is a name or an address alone: the port is a setting of its own (`ClientBuilder::port`), and an IPv6 address is written without brackets.
```

Give the port apart (`ClientBuilder::port`), and an IPv6 address as `::1` or
`fe80::1%eth0`.

## Nothing answers

```text
error: KMIPKit: could not connect to kms.example.com:5696 (connection refused)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
```

```text
error: KMIPKit: could not find the address of kms.example.invalid
hint: the name of the host has no address: check the host name, and that this machine's DNS (or hosts file) knows it.
```

The first is a wrong port, a server that is not running, or a firewall that
refuses. The second is a host name that does not resolve (the error is of
the `io::ErrorKind` `NotFound`; what the system said is in `error.detail()`).
In both, nothing was sent: `error.nothing_was_sent()` is true, and asking
again is safe whatever the operation. A firewall that
drops packets without refusing gives neither: `connect()` waits for the
connection timeout (30 seconds unless told otherwise) and fails with the
kind `Timeout`. `connect_timeout` makes that shorter
([configuration.md](../configuration.md#timeouts)).

## The first request hangs, or the server closes the connection

The client and the server do not speak the same thing on that port. KMIP
travels in two ways, each usually on its own port, and in three encodings:

| The client | The port | What is seen |
|---|---|---|
| Sends straight over TLS (the default) | Is the server's HTTPS port | Nothing, until the timeout (30 seconds by default): `the server did not answer in time`, kind `Timeout`. The server is waiting for an HTTP request. |
| Sends HTTPS (`.https()`) | Is the server's KMIP port | `the other end closed the connection` |
| Sends JSON or XML (`.encoding(..)`) | Reads only TTLV | `the other end closed the connection` |
| Sends HTTPS to a path the server does not have | Is HTTPS | `the HTTPS exchange failed: the server answered 404 Not Found`, kind `Http` |

The hint of the first case names both the timeout and HTTPS: when the very
first request to a server times out, look at the port and the transport
before making the timeout longer.

What to do: find out from the server's documentation which port takes what,
and say it in the builder ([Connecting](connecting.md#https-json-and-xml)):

```rust
use kmipkit::transport::Encoding;

let mut client = Client::builder("kms.example.com")
    .port(9998)
    .https()                    // and .https_path("/kmip") if it is not that
    .encoding(Encoding::Json)
    .tls(tls)
    .connect()?;
```

A connection that the server closes on the first request can also be a
client certificate it wanted and did not get
([above](#the-server-does-not-accept-the-client)).

## No KMIP version in common

```text
error: KMIPKit: the server speaks no KMIP version this client does; it offers 1.4, 1.3, 1.2, 1.1, 1.0
hint: this library speaks KMIP 2.0, 2.1 and 3.0, or those of them the client was limited to (`ClientBuilder::versions`); the server offers none of them.
```

`connect()` asks the server which versions it speaks (*Discover Versions*)
and takes the first of its list that the client has too. A server that speaks only KMIP 1.x
cannot be used with this library. If the builder was limited with
`.versions([...])`, widen it. A server that does not answer *Discover
Versions* can be told the version instead, which asks nothing:

```rust
use kmipkit::Version;

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .version(Version::V2_1)
    .connect()?;
```

(The message above is the library's, shown with the versions a KMIP 1.x
server would offer; that case was not reproduced against a server.)

## The request is not of the connection's version

```text
error: KMIPKit: the request cannot be sent: Operation Deactivate does not exist in KMIP 2.1
hint: the connection speaks the KMIP version `Client::version` says, agreed with the server when connecting; what the request uses belongs to another.
```

```text
error: KMIPKit: the request cannot be sent: a Name Reference does not exist in KMIP 2.1
```

Nothing was sent (kind `InvalidRequest`). The library knows what each KMIP
version has, and refuses to send a request the agreed version does not
define instead of letting the server answer something obscure.
`client.version()` says which version the connection speaks;
[operations.md](operations.md) marks the calls that are not in all three.
A program that must work with servers of several versions asks before:

```rust
use kmipkit::Version;

if client.version() >= Version::V3_0 {
    client.deactivate(&key).send()?;
} else {
    client.revoke(&key, reason).send()?;
}
```

## The server refuses

```text
error: KMIP server: Check refused (Operation Not Supported): "Check is not supported"
hint: the server does not offer what the request asks. `client.query([QueryFunction::QueryOperations])` lists the operations it has; if Query is what it refused, its documentation is where to look.
```

```text
error: KMIP server: Get refused (Item Not Found): "no object nothing"
hint: no object has that identifier for this client: `client.locate()` finds objects by name or other attributes.
```

The kind is `Server`: the request arrived, was understood and was refused.
The message names the operation and KMIP's *Result Reason*, and quotes the
server's own message.

| Reason | Usually |
|---|---|
| *Operation Not Supported* | No server has every operation. [Ask it](connecting.md#what-the-server-supports) what it has. |
| *Item Not Found*, *Object Not Found* | No such identifier, or the object belongs to another user: a server may answer the same to both. |
| *Wrong Key Lifecycle State* | The object's state does not allow it: a key that is not *Active* does not encrypt; an *Active* key is not destroyed before it is revoked. Revoke it first, or `client.retire(id, reason)`, which revokes it only if it is Active and then destroys it ([the life of a key](keys.md#the-life-of-a-key)). The hint says what each state allows. |
| *Permission Denied* | The user may not do that to that object (its certificate or credential), or the object belongs to another user; or the server's policy denies it in the object's state: Eviden KMS (formerly Cosmian KMS) 5.30.0 denies a *Get* of a Deactivated key, which every *Re-key* leaves behind, and gives it with `client.export(id)` ([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)). The hint names both causes. Which of these two reasons a server gives for a state can differ. |
| *Invalid Field*, "Certify from Subject: the subject name is not found" | Eviden KMS 5.30.0 reads the subject of *Certify* only from its own structure, `vendors::cosmian::CertificateAttributes`, given as an attribute (`.attribute(subject)`) ([vendors](../vendors.md#vendor-structures-by-name)). The hint says so, and names the profile if the connection has none. |
| *Invalid Field*, *Invalid Message*, *Feature Not Supported* | The server does not take something the request has: an attribute, a parameter, a key format. [A preview](../diagnostics.md#checking-and-previewing-a-request) shows what is sent. |

How to read the reason in code is in [errors](errors.md#what-the-server-said).

## The server answers something the library does not read

The kind `InvalidResponse` (`Error::InvalidResponse`,
`UnreadableAttributes`, `Decode`, `DecodeText`): the answer is not what KMIP
defines for that request. The server may have done what was asked.

1. Turn on [a trace](diagnostics.md#tracing-every-exchange) and
   look at the message. A message that does not give a tree (`Decode`,
   `DecodeText`) is not in it: the trace has only the failure, and the
   error says where in the message and what was found. To see such an
   answer, `.keep_unread_answer(4096)` on the builder or the call keeps its
   start in the error: `error.unread_answer()`
   ([errors](errors.md#an-answer-that-cannot-be-read)). It can hold
   secrets: turn it on only while diagnosing.
2. If the error is `UnreadableAttributes`, its hint names the setting:
   `.unreadable_attributes(UnreadableAttributes::Keep)` reads the rest and
   keeps those attributes as they arrived.
   If the error is `DecodeText`, the message is JSON or XML that is not
   KMIP, and the hint says what may cause it. A server that writes names
   of its own is read with its profile (`ClientBuilder::profile`,
   [profiles](../profiles.md#profiles)). The same request over TTLV, which
   has no names, may be read, and there `Client::send_raw` (below) shows
   what the server answered; in JSON or XML a raw send cannot read this
   answer either.
3. Over JSON or XML, a server that does not read every enumeration by name
   may take `.enumeration_names(EnumerationNames::Hexadecimal)`, and one
   that refuses masks by name, `.mask_names(MaskNames::Number)`. When the
   server's refusal says so, the hint of the error names the setting and
   the profiles.
4. If the server is a product with items of its own, see
   [vendor extensions](vendors.md).

To see what the server answered, as items, `Client::send_raw` sends the
request as always and gives the payload unread. Nothing is set apart or
rewritten, whatever `unreadable_attributes` says
([profiles](../profiles.md#what-a-raw-send-gives)):

```rust
use kmipkit::client::CallOptions;

let request = client.get_attributes(&id).into_request();
let payload = client.send_raw(&request, &CallOptions::new())?;
println!("{}", kmipkit::codec::describe(&payload)); // byte strings hidden
```

The asynchronous client has the same, `kmipkit::aio::Client::send_raw`,
with the same guarantee: `client.send_raw(&request, &options).await`.

These settings are off by default because the default is what KMIP says;
the server's profile (`ClientBuilder::profile`) sets those it needs, and
[profiles.md](../profiles.md) lists every point where servers differ.
`client.detect_profile()` asks the server what it is and names its
profile, if the library has one; a server it has none for gets one as a
file, loaded at run time
([profiles](../profiles.md#loading-a-profile-at-run-time)).
[interop.md](../interop.md#standard-first-flexible-on-request) has the rule
and what each tested server needed.

## The response is about another object

`Error::IdentifierMismatch`, of kind `InvalidResponse`:

```text
KMIPKit: the server's answer is about the object `b`, not the one the request named (`a`)
```

KMIP says the
response to an operation on one object (*Get*, *Activate*, *Destroy*,
*Encrypt*...) names that object, and this one names another. The request
was sent: the server may have mixed it up with another and done it to
either object. Check that object before going on.

A server that writes the identifier in a form of its own (the same object,
spelled another way) is told apart with
`.identifier_check(IdentifierCheck::Off)`, on the builder for the
connection or on one call ([configuration](../configuration.md#server-compatibility),
[decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)).

## The pool has no free connection

```text
error: KMIPKit: no connection of the pool was free after 200ms
hint: every connection was in use: make the pool larger, wait longer (`ClientBuilder::pool_wait`), or give clients back sooner.
```

By default `pool.acquire()` fails once 30 seconds pass without any
coming back; `pool_wait` says how long it waits in all. A client goes back to the pool when it is dropped,
so the usual cause is a client kept in a variable across work that does not
use it ([A pool for several threads](concurrency.md#a-pool-for-several-threads)).

## It does not compile

| The compiler says | Cause |
|---|---|
| No method named `extractable` (or `sensitive`, `comment`, `cryptographic_usage_mask`...) for a call | The methods named after an attribute come from a trait: add `use kmipkit::client::WithAttributes;`. |
| No method named `name` for `create_key_pair` | One name would go to both keys. Give each its own, with `private_key_attribute` and `public_key_attribute` ([why](../shortcuts.md#what-the-shortcuts-fill)). |
| It cannot find `aio` in `kmipkit`, or `connect_async` in `ClientBuilder` | The asynchronous client is behind a feature: `features = ["tokio"]` in `Cargo.toml`. |
| A call cannot be sent to another thread, or `client` is borrowed | A call borrows its client until `send`. One client is one connection, used by one thread at a time: use a pool ([safety](safety.md#threads)). |
| `` non-exhaustive patterns: `_` not covered `` on a `match` of `ErrorKind`, `transport::Error`, `End` or another enum of the library, or `cannot create non-exhaustive struct using struct expression` for `Limits`, `Naming`... | Those types are `#[non_exhaustive]`: add a `_` arm, and build the struct from `default()` (or `new`) and change its fields ([stability](stability.md#how-the-interface-grows-without-breaking)). |
| `?` cannot convert the error in `main` | `kmipkit::Error` implements `std::error::Error`: return `Result<(), Box<dyn std::error::Error>>` or `Result<(), kmipkit::Error>`. |

## Still stuck

- [Diagnostics](diagnostics.md): validating and previewing a request
  without a server, and a trace of every message sent and received.
- [`examples/diagnostics.rs`](../../crates/kmipkit/examples/diagnostics.rs)
  does both.
- The issue tracker of the repository. Say the server and its version, the
  KMIP version of the connection (`client.version()`), the error, its
  hint and its detail, and the library's logs at `debug` or the trace of
  the exchange. Neither shows key material
  ([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)),
  but read it before posting it: it has identifiers and names.
