# Connecting

Part of the [Rust guide](../rust.md). The program to start from is
[`connect.rs`](../../crates/kmipkit/examples/connect.rs): it connects with
mutual TLS and prints which KMIP versions, operations and object types the
server offers. Run it first against a new server; if it works, the
certificates are right.

```bash
KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
    cargo run -p kmipkit --example connect
```

Everything about a connection is said once, on `Client::builder(host)`, and
ends in `connect()`:

```rust
use kmipkit::Client;
use kmipkit::transport::tls::TlsConfig;

let tls = TlsConfig::new()
    .ca_file("ca.pem")                               // whom to trust
    .identity_files("client.pem", "client.key");     // who we are
let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
println!("speaking KMIP {}", client.version());
```

That is TTLV over TLS on port 5696, which every KMIP server offers. The
rest of this page is what to add when the server wants something else.
Every setting, with its default, is in
[configuration.md](../configuration.md).

When the server is a product the library has a profile for (today
Eviden KMS (formerly Cosmian KMS) 5.30.0, keytend-kmip-server 0.10.0, PyKMIP 0.11.0 and Utimaco ESKM 8.54.9), name it: the profile sets what that server needs
beyond KMIP, each setting with its reason, and a server that follows KMIP
needs none ([a server's profile](#a-servers-profile)).

```rust
use kmipkit::profiles;

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .profile(profiles::cosmian_kms("5.30.0")?)   // or profiles::find(product, version)
    .connect()?;
```

## The server's certificate

The client verifies the server's certificate and that it is for the host it
connected to. That is always on; what can be said is against what:

| The server's certificate is signed by | Say |
|---|---|
| An authority the system trusts | Nothing: `TlsConfig::new()` trusts the authorities OpenSSL finds on the system. |
| Your own authority, in a PEM file | `.ca_file("ca.pem")`. Then only that authority is trusted, not the system's. It may be called several times. |
| The same, held in memory | `.ca_pem(bytes)` |

When the certificate is for another name than the one used to connect (an
IP address, a tunnel), say the name it is for:

```rust
let tls = TlsConfig::new().ca_file("ca.pem").server_name("kms.internal");
let client = Client::builder("10.0.0.7").tls(tls).connect()?;
```

`TlsConfig::insecure_skip_verification()` accepts any certificate. The
connection is then encrypted but not authenticated: whoever can intercept
it reads and changes every message. It is for tests against servers with
throwaway certificates, and for nothing else.

## Client certificates: mutual TLS

Most KMIP servers identify the user by the certificate the client presents.
The certificate and its private key are given in one of three forms:

```rust
// Two PEM files: the certificate (followed by its chain, if any) and its
// private key.
let tls = TlsConfig::new().identity_files("client.pem", "client.key");

// The same, held in memory.
let tls = TlsConfig::new().identity_pem(certificate_pem, key_pem);

// A PKCS#12 archive (.p12, .pfx) and its password.
let archive = std::fs::read("client.p12")?;
let tls = TlsConfig::new().identity_pkcs12(archive, "the password");
```

A PEM private key that is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`, or
`Proc-Type: 4,ENCRYPTED` in OpenSSL's older form) needs its passphrase:

```rust
let passphrase = std::env::var("KMIP_KEY_PASSPHRASE")?;
let tls = TlsConfig::new()
    .identity_files("client.pem", "client-encrypted.key")
    .key_passphrase(passphrase);
```

Without `key_passphrase`, an encrypted key is an error of `connect()` at
once, of the kind `Configuration`, with a hint that names the setting. The
library never lets OpenSSL ask for the passphrase on the terminal, which
would block a program that has one. A key that is not encrypted ignores the
passphrase. The key, the password and the passphrase are erased from memory
when the configuration is dropped ([secrets.md](../secrets.md)), and `{:?}`
shows none of them.

Files are read when connecting, not when `TlsConfig` is built, so a file
that is missing or not PEM is an error of `connect()`, of the kind
`Configuration`.

### When the files are read

The clients of a builder, and of its clones, read the files of the
authorities and of the client's certificate and key once, when the first
of them connects, and make OpenSSL's context from them; every connection
after (again after one is lost, one for each request, those of a pool)
uses that context, without reading the files or the system's authorities
again ([performance](../performance.md#connections)). A certificate renewed
on disk is used by the clients of a builder given `.tls(...)` again. A
`TlsConfig` given straight to `TlsTransport::connect` is read for each
connection.
With [`crl_file`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

TLS 1.2 and 1.3 are accepted, with the cipher suites OpenSSL offers by
default. KMIP allows nothing older than 1.2, so nothing older can be asked
for.

```rust
use kmipkit::transport::tls::TlsVersion;

let tls = TlsConfig::new()
    .minimum_version(TlsVersion::Tls13)
    .cipher_suites("TLS_AES_256_GCM_SHA384");                   // TLS 1.3
let old = TlsConfig::new()
    .cipher_list("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256");  // TLS 1.2
```

`maximum_version(TlsVersion::Tls12)` offers nothing newer than TLS 1.2: a
way to see whether a server accepts it. A maximum older than the minimum is
an error of `connect()`, of the kind `Configuration`.

Both lists are in OpenSSL's format. The KMIP Profiles name suites that a
server must offer; whether the library should offer only those by default
is an open question
([decision 0008](../decisions/0008-tls-with-openssl.md)). Today it leaves
the choice to OpenSSL.

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe
even if a quantum computer can later break the curve. The library offers
the groups OpenSSL offers by default (with OpenSSL 3.5 or later, that
includes `X25519MLKEM768`). Telling it which groups to offer, and checking
which one was agreed on, is a setting:

```rust
let tls = TlsConfig::new().groups("X25519MLKEM768:x25519"); // hybrid first, x25519 if not
if let Some(details) = client.tls_details() {               // None: no connection open
    println!("{} {:?} {:?}", details.version, details.cipher_suite, details.group);
    // TLSv1.3 Some("TLS_AES_256_GCM_SHA384") Some("X25519MLKEM768")
}
```

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or
  OpenSSL's aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have is an
  error of the kind `Configuration` when connecting. With only hybrid
  groups, a server that has none of them refuses TLS 1.3; but TLS 1.2,
  allowed by default, can still agree on a key exchange without any group
  (RSA, finite-field Diffie-Hellman), which is not post-quantum. To require
  a hybrid group, set the minimum to TLS 1.3 as well
  (`.minimum_version(TlsVersion::Tls13)`), and check the group agreed on
  (`client.tls_details()`; `tls_details()` of an `aio::Pool`, from 1.4.0 on,
  gives that of the idle connection used last).
- **The group agreed on** is read from the connection, with the version and
  the cipher suite. It has the same names, and a group with none is its
  number (`0x11ee`). There is no group when TLS 1.2 used RSA key transport
  or finite-field Diffie-Hellman. Over HTTPS, the details are those of the
  last connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

### Signature algorithms

`signature_algorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```rust
let tls = TlsConfig::new().signature_algorithms("ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256");
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is an error of the kind `Configuration` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `crl_file` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```rust
let tls = TlsConfig::new().ca_file("ca.pem").crl_file("ca.crl");
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`ErrorKind::Tls`), and neither does one whose authority has no list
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
long](../tls-recipes.md#reusing-sessions). `disable_session_reuse` makes a whole handshake for every connection:

```rust
let tls = TlsConfig::new().ca_file("ca.pem").disable_session_reuse();
```

From 1.6.0 on.

### Check the settings before connecting

`TlsConfig::check` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration:

```rust
use kmipkit::transport::Error;
use kmipkit::transport::tls::TlsConfig;

let tls = TlsConfig::new().ca_file("ca.pem").identity_files("client.pem", "client.key");
if let Err(Error::Setting { setting, reason }) = tls.check() {
    eprintln!("{setting}: {reason}"); // key_file: cannot read the file client.key (...)
}
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## HTTPS, JSON and XML

A server may take messages as HTTPS requests, and in JSON or XML instead of
TTLV. Each is one line on the builder, and nothing else in the program
changes. The port is 5696 if it is not said, as over TLS;
Eviden KMS has HTTPS on 9998, as here:

```rust
use kmipkit::transport::Encoding;

let mut client = Client::builder("kms.example.com")
    .port(9998)
    .https()                       // POST to /kmip; .https_path("/other") for another
    .encoding(Encoding::Json)      // or Encoding::Xml; TTLV if not said
    .tls(tls)
    .connect()?;
```

The library sends any of the three encodings either way. Which
combinations a server takes is the server's to say: Eviden KMS 5.30.0, for
one, takes TTLV over both and JSON over HTTPS only
([interop.md](../interop.md)). A combination the server does not offer shows
as a closed connection, an HTTP status or a timeout
([troubleshooting](troubleshooting.md#the-first-request-hangs-or-the-server-closes-the-connection)).

### A server's profile

A server that reads JSON or XML but not every form KMIP allows is talked to
with its profile, or with the setting it needs:

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::client::MaskNames;
use kmipkit::profiles;
use kmipkit::transport::Encoding;

// What Cosmian KMS 5.30.0 needs, each setting with why.
let mut client = Client::builder("kms.example.com")
    .port(9998)
    .https()
    .encoding(Encoding::Json)
    .tls(tls)
    .profile(profiles::cosmian_kms("5.30.0")?)
    .connect()?;

// A setting of the builder comes before the profile, and one of a call
// before the builder.
let key = client.create_aes_key(256, KeyPurpose::Encrypt)?.mask_names(MaskNames::Number).send()?;
```

A version the profile was not prepared for is an error that names those it
knows. Every point where servers differ, its default and its setting:
[profiles.md](../profiles.md).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

Which profile a server needs, the library can ask it:
`client.detect_profile()` sends *Query Server Information* and names the
profile there is for the product and version the server says it is
(`profiles::identify` does the same with a *Query* answer the program
already has); nothing is applied by itself
([detecting](../profiles.md#detecting-the-profile-of-a-server)). A server
the library has no profile for gets one as a YAML file, loaded at run time
with the feature `profile-files`: `Profile::from_file(path, version)`, or
`profiles::load_file(path)` and then `profiles::find`
([loading](../profiles.md#loading-a-profile-at-run-time),
[the format](../profiles/format.md)).

A program that talks to several servers makes one client for each, each
with its server's profile, and the same calls go to all of them: it never
asks which server it is talking to. `profiles.rs` does it with two servers,
one as KMIP says and one with the profile of Eviden KMS 5.30.0, and one
request with a setting of its own. Against the test server of the
repository, its HTTPS port as the second server
(`KMIP_PROFILE_PORT=<HTTPS port> KMIP_PROFILE_HTTPS=1`), it prints what the
same program prints in every language
([C](../c/connecting.md#a-servers-profile)):

<!-- example: crates/kmipkit/examples/profiles.rs -->
```rust
//! Talk to two servers that need different things, with the same code.
//!
//! Each server gets its own builder; one of them a server profile, the
//! settings the library keeps for a product at a version (masks written as
//! numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0).
//! The code that uses them never asks which server it talks to. One request
//! then says something of its own, before what its connection says. Each
//! server is also asked which product it is, and which profile there is for
//! it: only a suggestion, which the program prints.
//!
//! ```text
//! KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
//!     cargo run --example profiles
//! ```
//!
//! The first server is the one `KMIP_HOST`, `KMIP_PORT`... name, taken as
//! one that follows KMIP. The second is on the same host, at
//! `KMIP_PROFILE_PORT` (the same port if not set; with `KMIP_PROFILE_HTTPS`
//! set, in HTTPS and JSON), with the profile `KMIP_PROFILE` names: the
//! product and its version (Cosmian KMS 5.30.0 if not set). With the
//! feature `profile-files`, `KMIP_PROFILE_FILE` is a profile to load first
//! (docs/profiles/format.md), which `KMIP_PROFILE` can then name.

mod common;

use std::process::ExitCode;

use kmipkit::client::{ClientBuilder, UnreadableAttributes};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::KeyFormatType;
use kmipkit::transport::Encoding;
use kmipkit::{Client, Error, profiles};

fn main() -> ExitCode {
    let servers = match servers() {
        Ok(servers) => servers,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    for (name, builder) in servers {
        println!("{name}:");
        let used = builder.connect().and_then(|mut client| {
            // What the server says it is, and its profile: the program
            // decides whether to use it.
            println!("  {}", client.detect_profile()?);
            example(&mut client)
        });
        if let Err(error) = used {
            return common::report(&error);
        }
    }
    ExitCode::SUCCESS
}

/// Each server, by what the program calls it, with its builder.
fn servers() -> Result<Vec<(String, ClientBuilder)>, profiles::Error> {
    let named = common::variable("KMIP_PROFILE").unwrap_or_else(|| "Cosmian KMS 5.30.0".into());
    let (product, version) = named.rsplit_once(' ').unwrap_or(("", &named));
    // A profile the library does not have, from a file.
    #[cfg(feature = "profile-files")]
    if let Some(path) = common::variable("KMIP_PROFILE_FILE") {
        profiles::load_file(&path)?;
    }
    // A profile the library does not have, or a version it was not prepared
    // for, is an error here, before anything is sent: its message names the
    // versions the library knows.
    let profile = profiles::find(product, version)?;
    let mut profiled = common::standard_builder().profile(profile);
    if let Some(port) = common::variable("KMIP_PROFILE_PORT") {
        profiled = profiled.port(port.parse().expect("KMIP_PROFILE_PORT is a number"));
    }
    if common::variable("KMIP_PROFILE_HTTPS").is_some() {
        profiled = profiled.https().encoding(Encoding::Json);
    }
    Ok(vec![
        ("the standard".into(), common::standard_builder()),
        (profile.to_string(), profiled),
    ])
}

/// The same work, whatever the server: create a key, read it back, destroy
/// it.
fn example(client: &mut Client) -> Result<(), Error> {
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)?
        .name(common::unique_name("profiles"))
        .send()?
        .unique_identifier;
    // One request may say more than its connection: this one keeps apart
    // the attributes of the answer it cannot read, instead of failing
    // (`UnreadableAttributes::Keep`), whatever the server's profile says.
    let got = client
        .get(&key)
        .key_format(KeyFormatType::Raw)
        .unreadable_attributes(UnreadableAttributes::Keep)
        .send();
    // The key goes whatever the answer was.
    common::retire(client, &key);
    let bits = 8 * got?.object.key_bytes().map_or(0, <[u8]>::len);
    println!("  created a key of {bits} bits and read it back");
    Ok(())
}
```

```text
the standard:
  the server does not say which product it is
  created a key of 256 bits and read it back
Cosmian KMS 5.30.0:
  the server does not say which product it is
  created a key of 256 bits and read it back
```

That is what the test server says (`kmipkit-test-server`), which does not
say which product it is. Eviden KMS 5.30.0 says it, and the line is
`the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0`
([detecting the profile of a server](../profiles.md#detecting-the-profile-of-a-server)).

`profiles::ALL` lists the profiles built into the library, and
`profiles::tables()` those loaded from files too;
`Profile::entries` says what each sets, with the note that says why.
`Client::set_settings` changes the settings of a client already connected,
for the calls that start after it; on a client of a pool, until it goes
back to the pool, whose own settings are those of its builder
([profiles.md](../profiles.md#three-levels)).

## User names, passwords and other credentials

Besides the certificate, a server may ask for a credential in every
request. Given to the builder, it is sent with each one:

```rust
use kmipkit::protocol::credential::Credential;

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .credential(Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("the password".into()),
    })
    .connect()?;
```

`Credential` has the other kinds KMIP defines: device, attestation, one-time
password, hashed password and ticket; and the two of KMIP 3.0 that it names
without saying their fields, password and certificate, which have those of the
*Password Credential* and *Certificate* objects. A ticket comes from the server
(`client.login().send()?.ticket`) and is added to a client that is already
connected with `client.add_credential(Credential::Ticket(ticket))`.
`client.remove_credential(&credential)` stops sending it, for example after
*Logout* ([Login](operations/login.md)).

Passwords are held in `Secret`s: erased from memory when dropped and never
shown by `{:?}`, in previews or in traces.

## The KMIP version

By default `connect()` asks the server which versions it speaks (*Discover
Versions*) and uses the first of its list that the client has too. The program can narrow that:

```rust
use kmipkit::Version;

// One of these two only, the one the server lists first.
let builder = Client::builder("kms.example.com").versions([Version::V2_0, Version::V2_1]);
// This one, without asking.
let builder = Client::builder("kms.example.com").version(Version::V2_1);
```

`versions` with only one asks the server all the same, and connecting fails if
the server does not have it.

The calls are the same in every version. What a version does not have is
refused before it is sent, with an error that says so
([versioning.md](../versioning.md)).

## What the server supports

```rust
use kmipkit::spec::QueryFunction;

let answer = client
    .query([QueryFunction::QueryOperations, QueryFunction::QueryObjects])
    .send()?;
for operation in &answer.operations {
    println!("{operation}");
}
```

`connect.rs` prints this and the versions. A server answers an operation it
does not have with an error of the kind `Server`, whose *Result Reason*
says so (*Operation Not Supported*).

## Timeouts, retries and reconnection

A client waits 30 seconds for each read and write unless told otherwise
(`.timeout(..)`, `.connect_timeout(..)`, `.exchange_timeout(..)`), opens
its connection again when it is lost, and by default sends again only the
requests that only read. The rules are in [connections.md](../connections.md); the
settings in [settings](settings.md) and, with when to change each, in
[configuration.md](../configuration.md).

One call can have a time limit of its own, instead of the connection's
`exchange_timeout`; a batch too (`Batch::timeout`):

```rust
use std::time::Duration;

client.ping().timeout(Some(Duration::from_secs(2))).send()?;
```

`None` is no limit, and a time of zero is refused before anything is sent.

When it passes the call fails with kind `Timeout` and the connection is
closed; the server may still do what was asked. A transport of the program's
own limits one exchange only if it implements
`Transport::limit_next_exchange`; if it does not, the call fails before it is
sent. For an asynchronous one the client keeps the time itself
([concurrency](concurrency.md#a-pool-over-a-transport-of-your-own)).

From 1.2.0 on, a call, or a batch (`Batch::client_correlation_value`), can
carry a text of the program's own in its header, KMIP's *Client Correlation
Value*. A server may write it in its logs, where it finds what the call did:

```rust
client.ping().client_correlation_value("order-1234").send()?;
```

Connecting is tried once. A program started with its server, or one that
connects while the server restarts, says how long to keep trying
([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)):

```rust
use std::time::Duration;
use kmipkit::client::Retry;

let client = Client::builder("kms.example.com")
    .tls(tls)
    .connect_retry(Retry::times(5).delay(Duration::from_millis(500))) // 0.5, 1, 2, 4, 8 s
    .connect()?;
```

`.retry(..)` says how a request is sent again when the connection fails
during an exchange; the default is one repetition, at once:

```rust
use std::time::Duration;
use kmipkit::client::Retry;

Client::builder("kms.example.com")
    .retry(Retry::times(3).delay(Duration::from_millis(100))) // 100, 200, 400 ms
    // .retry(Retry::never())
    .connect()?;
```

The wait doubles each time up to 30 seconds; `Retry::backoff` and
`Retry::max_delay` change both. A program for which repeating some other
operation is harmless says so
([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)):

```rust
use kmipkit::spec::Operation;

let retry = Retry::times(3).also([Operation::Encrypt, Operation::Decrypt]);
```

Naming an operation accepts that the server may perform it twice.
Without that, a request that changes something is not sent again. When
its answer was lost, the program finds out whether it was done; a key
given a name, for example, is found by that name:

```rust
use kmipkit::protocol::operations::KeyPurpose;

match client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send() {
    Err(error) if error.is_connection_failure() => {
        // Was it created? The name tells.
        let found = client.locate().name("backups").send()?;
        // ...
    }
    other => { other?; }
}
```

## Closing

There is nothing to call. Dropping the client closes the connection, telling
the server first as TLS asks ([connections.md](../connections.md#closing)).
An asynchronous client that is dropped closes its socket without that
notice, because a drop cannot wait for a write; it sends the notice when
it closes a connection itself (one connection per request, or after an
error). An asynchronous transport of your own closes in order by
implementing `AsyncTransport::close`; the ones of the library do. What
dropping each type does is in [safety](safety.md#closing).

## Custom transports

`Client::builder` covers TLS and HTTPS. For anything else (a tunnel, a test
double, a transport the library does not have) implement
`kmipkit::transport::Transport`, one method that takes an encoded request
and returns the encoded response, and give it to `Client::over` (the KMIP
version is said) or `Client::negotiate` (it is asked):

```rust
use kmipkit::Version;
use kmipkit::transport::tls::TlsTransport;

let transport = TlsTransport::connect("kms.example.com", 5696, &tls)?;
let mut client = Client::over(transport, Version::V2_1);
```

A client made this way was given its connection and cannot open another:
it does not reconnect and repeats nothing. After a failure that leaves the
connection in an unknown state (a timeout, a lost connection, an answer
that could not be framed), or an asynchronous call cancelled half way, it
drops the transport, and every later call fails at once with kind
`Connection` and nothing sent: make a new client. A refusal of the server,
a request that could not be written, or a JSON or XML answer that arrived
whole but is not KMIP leaves the connection as it was, and the client keeps
it. So does an `Error::Configuration` of the transport itself, which says that it sent
nothing (a message too large for the tunnel, a tunnel that is not up yet). The error of
the transport says the kind of the call's: an `Error::Io` of kind `TimedOut` is `Timeout`,
and any other `Connection`; `Error::Handshake` is `Tls`, `Error::Http` is `Http`, and
`Error::Framing(DecodeError::other(why))`, from 1.6.0 on, is `InvalidResponse`. The asynchronous
counterpart is `kmipkit::aio::AsyncTransport`, given to
`aio::Client::over` or, for several tasks, to
[`aio::Pool::over`](concurrency.md#a-pool-over-a-transport-of-your-own).

A transport may also say which encoding its messages travel in
(`Transport::encoding`; the library's own say it, and so does the C
transport of `kmip_client_over`). The client then knows
how a refused request was written, and the
[hint](errors.md#hints) of a refusal fits it; one that does not say gets a
hint that covers every encoding. What TLS agreed on (`Transport::tls_details`)
is a `TlsDetails::new(version)`, with its other two fields set after.

A transport over a stream reads the first 8 bytes of the answer, asks
`kmipkit::ttlv::message_length` how long the whole message is, and reads the
rest. It fails if what arrived is not the start of a KMIP message, or if the
message is larger than its `Limits` (16 MiB by default).
