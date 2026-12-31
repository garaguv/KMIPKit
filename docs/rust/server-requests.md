# Answering the server: Put, Notify, Query

Part of the [Rust guide](../rust.md). KMIP has five *server-to-client*
operations, in which the server sends the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `Handler::on_put`. |
| *Notify* | says attributes of an object changed or were deleted. | Your `Handler::on_notify`. |
| *Query* | asks what the client supports. | The library; `Handler::on_query` to say more. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0; `Handler::on_discover_versions` to say fewer. |
| *Set Endpoint Role* | exchanges the roles of the two ends of a connection. | The library; `Handler::on_set_endpoint_role` to refuse. |

Any other operation the server sends is refused with *Operation Not
Supported*. The module is `kmipkit::s2c`.

A batch of the server stops at the first request that fails, as KMIP says,
unless it asks to continue (*Batch Error Continuation Option*); one that asks
to undo is refused whole (*Feature Not Supported*), because what a handler
did cannot be undone.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. The library understands none: it ignores them, unless one is
marked critical; then the whole message is refused with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed. A handler that
knows some overrides `Handler::on_message_extensions`, which is asked
before anything is performed and returns the extensions to answer with, or
a `Refusal`; it gives those it does not know to
`s2c::default_message_extensions`.

A handler that needs the KMIP version a message is written in (to convert
the payloads further) also overrides `Handler::on_message(version)`,
called before the requests of each message are answered; by default it
does nothing.

## Running a listener

Program: [`listener.rs`](../../crates/kmipkit/examples/listener.rs).

```bash
KMIP_LISTEN=127.0.0.1:15696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
    cargo run -p kmipkit --example listener
```

```text
listening on 127.0.0.1:15696
connection from 127.0.0.1:48718
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 0 deleted)
the connection ended: Closed
not accepted: the TLS handshake failed: peer did not return a certificate: error:0A0000C7:SSL routines:tls_process_client_certificate:peer did not return a certificate
```

That is what it printed when a peer pushed a key and a notification, and
another connected without a certificate. The first peer was the library's
own client playing the server: no KMIP server that sends these requests
was at hand ([Limits](#limits)).

The application says what to do with what arrives by implementing
`Handler`:

```rust
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::spec::ResultReason;

struct Store;

impl Handler for Store {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        if put.object.key_bytes().is_none() {
            // What the server reads as Result Reason and Result Message.
            return Err(Refusal::new(ResultReason::InvalidField, "only keys are kept"));
        }
        // ... store put.object under put.unique_identifier ...
        Ok(())                // tells the server the client has it
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        // notification.attributes: the new values; .deleted_attributes: what went.
        Ok(())
    }
}
```

and accepts the connections the server opens:

```rust
use kmipkit::s2c;
use kmipkit::transport::Error;
use kmipkit::transport::listener::{Listener, ListenerConfig, is_accept_timeout};

let config = ListenerConfig::new()
    .identity_files("client.pem", "client.key")   // the certificate this end presents
    .ca_file("kms-ca.pem")                        // who signed the servers to accept
    .server_name("kms.example.com");              // and which of its certificates they have
let listener = Listener::bind("0.0.0.0:5696", &config)?;
loop {
    let mut connection = match listener.accept() {    // waits for a server
        Ok(connection) => connection,
        Err(error) if is_accept_timeout(&error) => continue, // nobody in 5 minutes
        Err(Error::Handshake(_)) => continue,                // a peer not accepted
        Err(Error::ListenerClosed) => break,                 // listener.close()
        Err(error) => return Err(error.into()),
    };
    // Until the server closes the connection; a connection that fails ends
    // only itself.
    if let Err(error) = s2c::serve(&mut connection, &mut handler) {
        eprintln!("the connection failed: {error}");
    }
}
```

`accept` waits at most 5 minutes for a server to connect (the
`accept_timeout`, below). That timeout is not a failure: the listener is
still usable, and a loop that serves accepts again, as this one does.
`s2c::serve` reads each request, calls the handler, writes the response and
returns when the server closes the connection; if the connection fails (the
server goes silent past the `timeout`, takes longer than the
`message_timeout` over one message, sends something that is not KMIP),
the loop goes on to the next one. An object that arrives in a
*Put* is key material: its bytes are erased from memory when the request is
dropped ([secrets.md](../secrets.md)).

### What the listener accepts

A listener is a TLS server. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `Listener::bind` fails. Whoever has no certificate of that
authority does not get in: what arrives here is key material to trust.

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `.server_name(name)` (from
> 1.6.0 on), or give an authority that signs nothing else.

```rust
use kmipkit::transport::listener::ListenerConfig;

let config = ListenerConfig::new()
    .identity_files("client.pem", "client.key")
    .ca_file("kms-ca.pem")
    .server_name("kms-1.example.com")
    .server_name("kms-2.example.com")
    .crl_file("kms-ca.crl");
```

`.server_name(name)` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `.allow_common_name()`, in its *Common Name*
if it has no host name there.

`.crl_file(path)`, or `.crl_pem(pem)` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`.max_handshakes(n)`), and
16 from one address (`.max_handshakes_per_address(n)`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

| Setting (`ListenerConfig`) | Default | What it decides |
|---|---|---|
| `.identity_files(..)`, `.identity_pem(..)`, `.identity_pkcs12(..)` | none: required | The certificate and private key this end presents. |
| `.key_passphrase(text)` | none: an encrypted PEM key is an error of `bind` | The passphrase of the private key, if it is encrypted. Nothing asks for it on the terminal. |
| `.ca_file(..)`, `.ca_pem(..)` | none: required | The authorities whose servers are accepted. May be called several times. A revocation list in them is refused by `bind`: nobody would look at it. |
| `.server_name(name)` | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses. May be called several times. From 1.6.0 on. |
| `.allow_common_name()` | the *Common Name* does not count | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `.crl_file(path)`, `.crl_pem(pem)` | nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in. May be called several times. From 1.6.0 on. |
| `.max_handshakes(n)`, `.max_handshakes_per_address(n)` | 64 (`listener::DEFAULT_MAX_HANDSHAKES`), 16 (`listener::DEFAULT_MAX_HANDSHAKES_PER_ADDRESS`) | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). 0 is the default; `usize::MAX`, no limit. From 1.6.0 on. |
| `.encoding(Encoding::..)` | TTLV | The encoding of the messages, straight over TLS. |
| `.https()`, `.https_path(path)` | straight over TLS | Messages arrive as HTTPS `POST` requests to `/kmip` or `path`, each in the encoding its `Content-Type` says. One that asks to be told before it sends its body (`Expect: 100-continue`) is told `100 Continue`, or the status that refuses it. |
| `.timeout(Some(d))` / `None` | 30 seconds | How long to wait for each read and write, and so for a server's next request. `None` waits forever. |
| `.handshake_timeout(Some(d))` / `None` | the `timeout`, and 30 seconds at most (`listener::DEFAULT_HANDSHAKE_TIMEOUT`) | How long the whole TLS handshake with a server that connected may take, however its bytes are spread: whoever sends one now and then cannot hold the connection. `None` bounds only each read and write, and then `accept` makes one handshake after another: a server that says nothing holds the rest. |
| `.message_timeout(Some(d))` / `None` | 120 seconds (`listener::DEFAULT_MESSAGE_TIMEOUT`), or the `timeout` if that is longer; none if that is `None` | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `serve` fails with a timeout and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is the `timeout`. `None` bounds only each read and write. From 1.2.0 on. |
| `.accept_timeout(Some(d))` / `None` | 5 minutes (`listener::DEFAULT_ACCEPT_TIMEOUT`) | How long `listener.accept()` waits for a server to connect before it fails with a timeout (`is_accept_timeout`). The listener is still usable: accept again. `None` waits for as long as it takes; closing the listener interrupts it either way ([stopping](#stopping)). |
| `.minimum_version(TlsVersion::..)` | TLS 1.2 | The oldest TLS accepted from whoever connects (`kmipkit::transport::tls::TlsVersion`). With `TlsVersion::Tls13`, one that offers only TLS 1.2 fails the handshake. |
| `.cipher_list(list)`, `.cipher_suites(suites)` | Mozilla's "intermediate" list; the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted, in OpenSSL's cipher list format, and the TLS 1.3 ones, separated by colons: two settings, as for the client. Whoever shares none fails the handshake; a list OpenSSL does not accept is an error of `bind`. |
| `.limits(limits)` | 16 MiB, 64 levels, 262,144 items (or one for each 64 bytes of `max_message_size` if that is more) | The largest and most deeply nested request read, and the most items it may have (from 1.6.0 on): `Limits::default()` with the fields changed; 0 is the default of each. The depth is at most `Limits::DEEPEST` (128). |
| `.naming(Naming)` | the forms of the standard, KMIP's names only | How the responses are written in JSON and XML, how strictly the requests are read, and which vendors' names are understood. To answer a server in the forms the client uses with it, give the client's settings: `.naming(settings.naming(&products))` ([profiles.md](../profiles.md)). Nothing changes in TTLV. |
| `.hand_over_unreadable(true)` | `false` | Over HTTPS, what becomes of a request whose JSON or XML cannot be read. By default it is answered `400 Bad Request` and the program does not hear of it. With `true`, `connection.receive()` gives `Error::DecodeText`, as it does without HTTPS, and the program answers it with `connection.reply()`, in the encoding `connection.encoding()` says; `s2c::serve` ends with that error. From 1.5.0 on. |
| `.insecure_accept_anyone()` | off | Accepts any peer, with or without a certificate. Whoever reaches the port can then push keys to the program. Only for tests. `config.verifies_clients()` says whether a client must show a certificate the authorities sign: true unless this was called. |

A `timeout`, `handshake_timeout` or `message_timeout` of zero is refused by
`Listener::bind`, with an `Error::Configuration` that names it (from 1.4.0
on): no limit is `None`. An `accept_timeout` of zero does not wait: `accept`
takes a server that has already connected, or fails with a timeout.

Unless set, TLS is 1.2 or later, with the cipher suites of Mozilla's
"intermediate" recommendation for servers (version 5), as the `openssl`
crate has them: ECDHE and DHE with AES-GCM or ChaCha20-Poly1305 for TLS
1.2, and `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
`TLS_CHACHA20_POLY1305_SHA256` for TLS 1.3. A program that must follow
another list sets it. The one of KMIP Profiles 2.1 (3.1.2), for instance,
requires two suites of TLS 1.2 that the default leaves out, and allows two
of TLS 1.3:

```rust
use kmipkit::transport::listener::ListenerConfig;

let config = ListenerConfig::new()
    .cipher_list("AES256-SHA256:AES128-SHA256")
    .cipher_suites("TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
```

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`insecure_accept_anyone()`), the certificate, its dates and its authority are
looked at each time.

A server that is not accepted makes `listener.accept()` return
`transport::Error::Handshake`; the listener is still usable, and the
example goes on to the next connection. `connection.peer_addr()` and
`connection.peer_certificate()` (DER) tell servers apart.
`listener.local_addr()` is the address the listener is bound to: after
binding to port 0, the port the system chose.

### More than one server at a time

`accept` hands out one connection, and `serve` stays on it until it ends.
To serve several at once, give each connection to a thread with a handler
of its own:

```rust
use kmipkit::s2c;
use kmipkit::transport::Error;
use kmipkit::transport::listener::is_accept_timeout;

loop {
    let mut connection = match listener.accept() {
        Ok(connection) => connection,
        Err(error) if is_accept_timeout(&error) => continue,
        Err(Error::Handshake(_)) => continue, // not accepted: go on with the others
        Err(Error::ListenerClosed) => break,
        Err(error) => return Err(error.into()),
    };
    std::thread::spawn(move || {
        let mut handler = new_handler();
        let _ = s2c::serve(&mut connection, &mut handler);
    });
}
```

The handshakes of several servers go on beside each other: one that
connects and says nothing holds no other. A program
that wants to look at who connected before it, or to make it on the connection's
own thread, takes the connection before its handshake with
`listener.incoming()`, which tells where it came from
(`incoming.peer_addr()`), and makes the handshake with `incoming.handshake()`.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.read_exact` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```rust
use kmipkit::transport::Error;
use kmipkit::transport::listener::{Connection, Listener};

/// The next server, and the header that the balancer sent.
fn balanced(listener: &Listener) -> Result<Option<(Connection, Vec<u8>)>, Error> {
    let mut incoming = listener.incoming()?;
    let mut start = [0; 16];
    incoming.read_exact(&mut start)?;
    let length = usize::from(u16::from_be_bytes([start[14], start[15]]));
    if start[..12] != *b"\r\n\r\n\0\r\nQUIT\n" || length > 512 {
        return Ok(None); // not the balancer: the connection is closed
    }
    let mut rest = vec![0; length];
    incoming.read_exact(&mut rest)?;
    Ok(Some((incoming.handshake()?, rest)))
}
```

The first of these reads starts the time of the handshake (`ListenerConfig::handshake_timeout`),
which is for all of them and the handshake together. Past it, the read fails
with a `transport::Error::Io` of kind `TimedOut`; if the other end closes the connection before, with
one of kind
`UnexpectedEof`. After either the connection is of no use: drop it.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

`incoming.stream()` is the connection itself, a `TcpStream`, for a program that
needs more than that. What it reads there has the same rule, and not the time of
the handshake.

### Stopping

`listener.close()` stops a listener from any thread: an `accept` that waits
returns `transport::Error::ListenerClosed` within a few milliseconds (the
listener looks every 10 ms), and every `accept` after it returns that at
once. It is the end of accepting, not a failure and not a timeout. The servers
whose handshake `accept` had not finished are closed, and the connections already
accepted are not touched; the port is released when the listener is
dropped. `listener.is_closed()` says whether `close` was called. Share the
listener in an `Arc` to close it from another thread:

```rust
use std::sync::Arc;

use kmipkit::s2c;
use kmipkit::transport::Error;
use kmipkit::transport::listener::{Listener, ListenerConfig, is_accept_timeout};

let config = ListenerConfig::new()
    .identity_files("client-cert.pem", "client-key.pem")
    .ca_file("kms-ca.pem");
let listener = Arc::new(Listener::bind("0.0.0.0:5696", &config)?);
let serving = {
    let listener = Arc::clone(&listener);
    std::thread::spawn(move || -> Result<(), Error> {
        loop {
            let mut connection = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if is_accept_timeout(&error) => continue, // nobody connected
                Err(Error::Handshake(_)) => continue,                // not accepted
                Err(Error::ListenerClosed) => return Ok(()),         // closed: stop
                Err(error) => return Err(error),
            };
            if let Err(error) = s2c::serve(&mut connection, &mut handler) {
                eprintln!("the connection failed: {error}"); // it ends only itself
            }
        }
    })
};
// ... later, from this thread:
listener.close();
serving.join().unwrap()?;
```

The accept timeout (5 minutes unless told otherwise) is something else: it
bounds how long one `accept` waits with nothing to show for it, and
`is_accept_timeout` tells it from the other failures. Inside a
`kmipkit::Error` (`Error::Transport`, as the C ABI and the bindings see it),
the timeout is of the [kind](errors.md) `Timeout`, and no other failure of
`accept` is; a closed listener is of the kind `ListenerClosed`. Each comes
with a hint: "accept again" for the timeout, "stop accepting" for the
closed listener.

Closing the listener leaves the connections it accepted. To end one that
another thread serves, from 1.2.0 on, take its `Closer` before serving it.
What the connection is doing, reading or writing, fails at once with an
error that `is_closed_here` tells from the others; a handler that is
running finishes first. A handler closes its own connection the same way, with a
`Closer` it was given: what it answers is not sent.

```rust
use kmipkit::s2c;
use kmipkit::transport::listener::is_closed_here;

let mut connection = listener.accept()?;
let closer = connection.closer();
let serving = std::thread::spawn(move || {
    match s2c::serve(&mut connection, &mut handler) {
        Err(error) if is_closed_here(&error) => {} // closed below: the end
        Err(error) => eprintln!("the connection failed: {error}"),
        Ok(_) => {}
    }
});
// ... later, from this thread:
closer.close();
serving.join().unwrap();
```

A server that must stop within a limit closes the listener, then the
`Closer` of each connection it still serves.

## Answering on the client's connection

A server can also send its requests on a connection the client opened,
after the two exchange roles with *Set Endpoint Role*. `Client::serve` asks
for the exchange and answers until the server gives the role back or closes:

```rust
use kmipkit::s2c::End;

match client.serve(&mut handler)? {
    End::RolesRestored => { /* the client can send requests again */ }
    End::Closed => { /* the server closed the connection */ }
    _ => { /* End is #[non_exhaustive]: a later release may add an end */ }
}
```

It needs a persistent connection (the default), and waiting for each
request is subject to the client's timeout: build the client with
`.timeout(None)` to wait for as long as it takes.
With `Connection::PerRequest`, or over HTTPS, `serve` fails before anything
is sent. A connection that closes or fails while it serves is not used
again: the next request opens another.

## Customising the Query answer

By default the library answers *Query* with the five operations above and
every object type of the connection's KMIP version. Override
`Handler::on_query` to say more (a *Vendor Identification*, profiles) or
less; `s2c::default_query` is the default answer to start from.

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 1.7.0 on.

## Answering Discover Versions and Set Endpoint Role

From 1.7.0 on, `Handler::on_discover_versions` answers *Discover Versions* and `Handler::on_set_endpoint_role`
*Set Endpoint Role*, as `on_query` answers *Query*.

The first starts from the versions of the library that the server lists, or all if it
lists none, and may leave some out; with another, the server is told *General Failure*.

The second is asked to take a role, and the roles of the request and of the answer are
**of this program**, not of the server. The end that is the client sends the next
request. An example, while `serve` answers a server:

1. The server has no more to send, and asks this program to be the client
   (`EndpointRole::Client`).
2. If the answer is `EndpointRole::Client`, as the library's is, this program is the client
   again: `serve` ends with `End::RolesRestored`, and the next request is this program's
   to send.
3. If the function refuses, or answers `EndpointRole::Server`, this program goes on as the
   server: `serve` does not end, and the next request is still the other end's.

A refusal leaves the role as it was, and what counts is the role at the end of the
message. If a server asks twice in one message, and this program takes the role of the
client in the first and refuses the second, it is the client.

This handler says only the newest version, and does not take the role back:

```rust
use kmipkit::Version;
use kmipkit::protocol::operations::{
    DiscoverVersionsRequest, DiscoverVersionsResponse, NotifyRequest, PutRequest,
    SetEndpointRoleRequest, SetEndpointRoleResponse,
};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::ResultReason;

struct Newer;

impl Handler for Newer {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_discover_versions(
        &mut self,
        request: DiscoverVersionsRequest,
        _: Version,
    ) -> Result<DiscoverVersionsResponse, Refusal> {
        let mut answer = s2c::default_discover_versions(&request);
        answer.protocol_versions.truncate(1);
        Ok(answer)
    }

    fn on_set_endpoint_role(
        &mut self,
        _: SetEndpointRoleRequest,
        _: Version,
    ) -> Result<SetEndpointRoleResponse, Refusal> {
        Err(Refusal::new(ResultReason::PermissionDenied, "not now"))
    }
}
```

## Limits

- **Synchronous only.** The asynchronous client (`kmipkit::aio`) does not
  answer the server's requests yet; a tokio program runs a listener on a
  blocking thread.
- **Credentials in the server's requests are not looked at.** The server is
  authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests was
  at hand: the tests play the server's part with the library's own client,
  over real TLS and HTTPS on the loopback interface
  (`crates/kmipkit/tests/s2c.rs`).

To do the I/O yourself, `s2c::respond(handler, request_bytes, now)` turns
one encoded request message into its encoded response, without touching a
connection, reading the request within `Limits::default()`;
`s2c::respond_with(handler, request_bytes, now, &limits)` takes others.
`s2c::serve`, `Client::serve` and a listener's connections read each
request within the limits the connection was made with
(`Responder::limits`). From 1.6.0 on an answer has at most the bytes that the
*Maximum Response Size* of the request says, and at most `max_message_size`, or
64 KiB if that is more: what does not fit is refused with *Response Too Large*.
`kmipkit::protocol::message::request_version` reads,
from 1.2.0 on, only the version of a decoded request, for a program that
answers one it cannot otherwise read.
