# Answering the server: Put, Notify, Query

A KMIP server can send requests to a client: *Put* gives it an object (a
new key, or one that replaces another), *Notify* tells it that attributes
of an object changed, and *Query* and *Discover Versions* ask what it
supports. The program says what to do with *Put* and *Notify* in a
`Handler`; the library answers the rest and writes the responses. The
requests arrive over a connection the server opens to a `Listener` of the
program, or over the client's own connection after the two exchange roles.

A batch of the server stops at the first request that fails, as KMIP says,
unless it asks to continue (*Batch Error Continuation Option*); one that asks
to undo is refused whole (*Feature Not Supported*), because what a handler
did cannot be undone.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. Unless the program reads them, the library ignores them, or, if one
is marked critical, refuses the whole message with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed.

To read them (from 1.5.0 on), define `on_message_extensions` in the `Handler`.
It is called once for each request that has any, before any request of the
message is performed, with the operation, the list of its extensions (each a
`MessageExtension` of `kmipkit.structures`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. It
returns the extensions to put in the response, or `None`. If it does not
understand one that is critical, it raises `Refusal` with
`ResultReason.UNKNOWN_MESSAGE_EXTENSION`, and the whole message is refused; the
same refusal when none is critical means that they are ignored. Any other
refusal refuses the whole message.

```python
import kmipkit
from kmipkit.constants import ResultReason


class Acme(kmipkit.Handler):
    def on_message_extensions(self, operation, extensions, version):
        for extension in extensions:
            if extension.vendor_identification == "acme":
                print(extension.vendor_extension)
            elif extension.criticality_indicator:
                raise kmipkit.Refusal(ResultReason.UNKNOWN_MESSAGE_EXTENSION)
        return None  # no extension in the response
```

| To | Read |
|---|---|
| Accept the connections a server opens | [Running a listener](#running-a-listener) |
| Know what a handler's methods may do | [What a handler does](#what-a-handler-does) |
| Choose the address and certificates of the listener | [What the listener accepts](#what-the-listener-accepts) |
| Serve several servers; stop | [More than one server, and stopping](#more-than-one-server-and-stopping) |
| Answer on the client's own connection | [Answering on the client's connection](#answering-on-the-clients-connection) |
| Change the answer to *Query* | [Customising the Query answer](#customising-the-query-answer) |
| Answer messages carried some other way | [Carrying the messages yourself](#carrying-the-messages-yourself) |
| Know what is not done | [Limits](#limits) |

## Running a listener

[`examples/listener.py`](../../bindings/python/examples/listener.py)
accepts the connections a server opens and prints what it is sent:

<!-- python-example: bindings/python/examples/listener.py -->
```python
"""Be the end a KMIP server sends requests to: accept the connections it
opens and answer its *Put*, *Notify*, *Query* and *Discover Versions*.

A server pushes objects (*Put*) and tells that attributes changed
(*Notify*) to clients that listen for it. The program says what to do with
those two; the library answers the rest and writes the responses.

    KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \\
        python listener.py

    KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
    KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
                           end presents and its key.
    KMIP_CA                PEM file with the authority that        required
                           signed the certificates of the servers
                           to accept.
    KMIP_SERVER_NAME       The name their certificate must be for. any of that
                                                                   authority

It runs until it is stopped. Like quickstart.py, it uses nothing of the
other examples.
"""

from __future__ import annotations

import os
import sys

from kmipkit import (
    Handler,
    KmipError,
    Listener,
    ListenerClosed,
    ListenerOptions,
    TimeoutFailure,
    TlsError,
    tag_name,
    value_name,
)
from kmipkit.constants import Tag
from kmipkit.operations import NotifyRequest, PutRequest


class Print(Handler):
    """What this program does with what a server sends: it prints it. A real
    one would store the object, or drop its copy of what changed. A method
    that returns accepts the request; one that raises `Refusal` refuses it.
    `on_query` is not defined: the library answers *Query* itself."""

    def on_put(self, request: PutRequest) -> None:
        # `request.object` holds the key material. It is a copy that
        # belongs to Python: it can be kept after this method returns.
        put = request.object
        material = put.find(Tag.KEY_MATERIAL) if put is not None else None
        size = len(material.get_bytes() or b"") if material is not None else 0
        function = value_name(Tag.PUT_FUNCTION, request.put_function) or "?"
        kind = (tag_name(put.tag) if put is not None else None) or "?"
        print(f"put: {request.unique_identifier} ({function}, {kind}, {size} bytes of key)")
        sys.stdout.flush()

    def on_notify(self, request: NotifyRequest) -> None:
        changed = len(request.attributes) if request.attributes is not None else 0
        deleted = len(request.deleted_attributes or ())
        print(
            f"notify: {request.unique_identifier} ({changed} attributes changed, {deleted} deleted)"
        )
        sys.stdout.flush()


def required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        sys.exit(f"error: {name} is not set")
    return value


def main() -> int:
    # Like any TLS server, the listener presents a certificate. It accepts
    # only servers whose own certificate is signed by the authority given and,
    # if that authority signs others too, is for the name of the server: what
    # arrives here is key material to trust.
    address = os.environ.get("KMIP_LISTEN", "127.0.0.1:5696")
    name = os.environ.get("KMIP_SERVER_NAME")
    options = ListenerOptions(
        address=address,
        certificate_file=required("KMIP_CERT"),
        key_file=required("KMIP_KEY"),
        ca_file=required("KMIP_CA"),
        server_names=[name] if name is not None else [],
    )
    try:
        with Listener(options) as listener:
            # The port is the one asked for, or the one the system chose for port 0.
            print(f"listening on {address} (port {listener.port})")
            sys.stdout.flush()
            handler = Print()
            while True:
                try:
                    connection = listener.accept()
                except TimeoutFailure:
                    # Nobody connected in the accept timeout (5 minutes unless
                    # told otherwise): the listener is still usable, accept again.
                    continue
                except TlsError as refused:
                    # A peer that was not accepted: the listener is still usable.
                    print(f"not accepted: {refused.message}", file=sys.stderr)
                    continue
                except ListenerClosed:
                    # Another thread closed it: the end of accepting.
                    return 0
                with connection:
                    print(f"connection from {connection.peer}")
                    sys.stdout.flush()
                    # Answers every request until the server closes the connection.
                    try:
                        end = connection.serve(handler)
                        print(f"the connection ended: {end.name}")
                        sys.stdout.flush()
                    except KmipError as error:
                        print(f"the connection failed: {error.message}", file=sys.stderr)
    except KmipError as error:
        print(f"error: {error.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
```

What it printed in the tests, where this package's own client played the
server's part on the loopback interface (the addresses and ports are the
ones of that run):

<!-- python-output: listener -->
```text
listening on 127.0.0.1:0 (port 51989)
connection from 127.0.0.1:57854
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 1 deleted)
the connection ended: CLOSED
```

To try it by hand, any certificate and key do for the listener, and the
authority is the one that signed the certificates of the servers to accept:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs     # for its certificates
KMIP_LISTEN=127.0.0.1:5697 KMIP_CERT=/tmp/kmipkit-certs/server.pem \
    KMIP_KEY=/tmp/kmipkit-certs/server.key KMIP_CA=/tmp/kmipkit-certs/ca.pem \
    python bindings/python/examples/listener.py
```

## What a handler does

A `Handler` is subclassed with the methods of the operations to answer:

| Method | Called with | To accept | To refuse |
|---|---|---|---|
| `on_put(request)` | a `PutRequest`: `unique_identifier`, `put_function` (`PutFunction.NEW` or `REPLACE`), `replaced_unique_identifier`, `object` (an `Item`), `attributes` | return | raise `Refusal(reason, message)` |
| `on_notify(request)` | a `NotifyRequest`: `unique_identifier`, `attributes` (the changed ones, with their new values), `deleted_attributes` | return | raise `Refusal` |
| `on_query(request, version, response)` | a `QueryRequest`, the KMIP version (a `Version`), and the library's answer | return `None`, or another `QueryResponse` ([below](#customising-the-query-answer)) | raise `Refusal` |
| `on_discover_versions(request, version, response)`, `on_set_endpoint_role(request, version, response)` | the same, of a *Discover Versions* and of a *Set Endpoint Role* | the same ([below](#answering-discover-versions-and-set-endpoint-role)) | raise `Refusal` |
| `on_message(version)` | the KMIP version (a `Version`) of each message the server sends, before the methods above are called for its requests | return | nothing to refuse: an exception is logged, and the serving goes on |
| `on_message_extensions(operation, extensions, version)` | the operation, the list of its *Message Extensions* (each a `MessageExtension`) and the version, before the requests of the message | return `None`, or the *Message Extensions* to answer with | raise `Refusal`: with `UNKNOWN_MESSAGE_EXTENSION`, only if one is critical |

- The methods are functions, not coroutines (`async def`): a `TypeError`
  when the handler is given. One that returns an awaitable refuses the
  request, since nobody would await it.
- A method the handler does not define is refused as not supported (*Put*,
  *Notify*) or answered by the library (the others).
- What a method receives is a copy in Python's memory: it can be kept
  after the method returns. The library's own copy of the key material is
  erased when the method returns.
- `Refusal(reason, message)` answers with that *Result Reason*
  (`ResultReason`, default `GENERAL_FAILURE`) and *Result Message*. A zero
  byte in the message becomes a space; a reason that is not a number of 32
  bits becomes *General Failure*.
- **Any other exception** is answered as *General Failure* with a fixed
  message, `the client failed to handle the request`, the same in every
  language: its own text is not sent, because it may tell the server what
  it should not know. It is logged, with its traceback, to the logger
  `kmipkit` at `ERROR` (`a handler failed; the request is refused`).
  Whatever the handler does, the library gets a defined answer and the
  connection goes on. So it does if a signal arrives as the method is about to
  start, and it never runs: the request is refused (from 1.6.0 on).
- A method runs on the thread that called `serve`, and cannot use the
  `Connection` or `Client` that is serving, nor close the `Client`
  (`RuntimeError`). It can read `connection.peer` and
  `connection.peer_certificate`, and [close the
  connection](#more-than-one-server-and-stopping).

## What the listener accepts

`ListenerOptions` says where to listen and whom to accept:

| Option | Default | Meaning |
|---|---|---|
| `address` | required | Where to listen: `"0.0.0.0:5697"`, `"127.0.0.1:0"` (any free port; `listener.port` says which, and `listener.address` gives the whole address, from 1.4.0 on). |
| `certificate_file` and `key_file`, or `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` | required | The certificate the listener presents, as for a client ([connecting](connecting.md#client-certificates-mutual-tls)). |
| `key_passphrase` | `None`: an encrypted key is a `ConfigurationError` of `Listener` | The passphrase of the PEM private key, if it is encrypted. |
| `ca_file`, `ca_files` (a list) or `ca_pem` | required, unless `insecure_accept_anyone` | The authorities whose servers are accepted: what connects must present a certificate they signed. A revocation list in them is refused by `Listener`: nobody would look at it. |
| `server_names` (a list) | empty: every certificate of the authorities | The names of the servers accepted: host names or IP addresses. From 1.6.0 on. |
| `allow_common_name` | false | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `crl_file`, `crl_files` (a list), `crl_pem` | `None`: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in. The lists of all three count. From 1.6.0 on. |
| `max_handshakes`, `max_handshakes_per_address` | `0`: 64 and 16 | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). From 1.6.0 on. |
| `insecure_accept_anyone` | `False` | Accept whoever connects, with or without a certificate. For tests. `options.verifies_clients` says whether a listener with the options asks for that certificate: true unless this is set (from 1.4.0 on). |
| `encoding` | `Encoding.TTLV` | The encoding the servers speak. |
| `https`, `https_path` | `False`, `/kmip` | Expect the messages in HTTPS POST requests, at that path. A path turns `https` on by itself. |
| `timeout_ms` | the library's (30 s) | How long to wait for a server to speak; negative: forever. |
| `accept_timeout_ms` | `None`: 5 minutes | How long `accept` waits for a server to connect before it raises `TimeoutFailure` (hint: "accept again"); the listener is still usable, and a loop that serves accepts again. 0: it does not wait, and takes a server that has already connected. Negative: for as long as it takes. `listener.close()` interrupts the wait either way. |
| `handshake_timeout_ms` | `None`: `timeout_ms`, and 30 seconds at most | How long the whole TLS handshake with a server that connected may take, however its reads and writes are spread: past it, the handshake fails and the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `timeout_ms` for each read and write, and then `accept` makes one handshake after another: a server that says nothing holds the rest. |
| `message_timeout_ms` | `None`: 120 seconds, or `timeout_ms` if that is longer; none if that is off | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `serve` raises `TimeoutFailure` and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is `timeout_ms`. Negative: no bound beyond `timeout_ms` for each read and write. From 1.2.0 on. |
| `minimum_tls_version` | `0`: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion.TLS_1_3`, one that offers only TLS 1.2 fails the handshake (`TlsError` from `accept`). From 1.2.0 on. |
| `cipher_list`, `cipher_suites` | `None`: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as in `Options`. Whoever shares none fails the handshake; a list OpenSSL does not accept is a `ConfigurationError` of `Listener`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `max_message_size`, `max_depth` | the library's (16 MiB, 64) | The largest and most deeply nested message accepted. The depth is at most 128. |
| `max_message_items` | `0`: 262,144, or one for each 64 bytes of `max_message_size` if that is more | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `naming` | `None`: the standard's forms, KMIP's names only | How the answers are written in JSON and XML, how strictly the requests are read, and which products' names are understood: a [`Naming`](settings.md#naming) ([below](#how-the-answers-are-written)). |

In the other three times a 0 is refused (`ValueError`): `None` is the default.

`listener.closed` says whether `close` was called: nothing is accepted any
more.

Whoever has no certificate of the authority does not get in: what arrives is key
material, to be trusted only from a server the program trusts. `key_pem`, `pkcs12`,
`pkcs12_password` and `key_passphrase` are left out of the `repr` of
`ListenerOptions`.

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `server_names` (from
> 1.6.0 on), or give an authority that signs nothing else.

```python
from kmipkit import ListenerOptions

only_the_kms = ListenerOptions(
    address="0.0.0.0:5697",
    certificate_file="listener.pem",
    key_file="listener.key",
    ca_file="kms-ca.pem",
    server_names=["kms-1.example.com", "kms-2.example.com"],
    crl_file="kms-ca.crl",
)
```

`server_names` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `allow_common_name`, in its *Common Name*
if it has no host name there.

`crl_file`, or `crl_pem` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`max_handshakes`), and
16 from one address (`max_handshakes_per_address`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`insecure_accept_anyone`), the certificate, its dates and its authority are
looked at each time. This is in the native library: the one inside a wheel
does it, and another ([which is used](install.md#how-the-library-is-found))
has to be `kmipkit_c` 1.5.1 or newer.

### How the answers are written

Over JSON or XML, a listener writes its answers in the forms of the
standard, as a client writes its requests. A server that reads only the
other forms KMIP allows gets them from a `Naming`, the same choices as the
settings of a client ([profiles.md](../profiles.md#in-each-language)), as
flags:

```python
from kmipkit import Listener, ListenerOptions, Naming
from kmipkit.constants import Encoding

listen = ListenerOptions(
    address="0.0.0.0:5697",
    certificate_file="listener.pem",
    key_file="listener.key",
    ca_file="servers-ca.pem",
    encoding=Encoding.JSON,
    # Masks as numbers, enumeration values in hexadecimal; the requests are
    # read in either form.
    naming=Naming(mask_numbers=True, hexadecimal_enumerations=True),
)
with Listener(listen) as listener:
    print(listener.port)
```

## More than one server, and stopping

`listener.accept()` waits for a server to connect and does the TLS
handshake; it returns a `Connection`, whose `serve(handler)` answers until
the server closes the connection (`ServeEnd.CLOSED`) or gives the roles
back (`ServeEnd.ROLES_RESTORED`). `connection.peer` is the server's address
and `connection.peer_certificate` the certificate it presented, in DER. From
1.3.0 on both answer in any thread, inside a method of the handler too, and
once the connection is closed.

A server that fails the handshake makes `accept` raise `TlsError`, and an
accept timeout (5 minutes unless `accept_timeout_ms` says otherwise)
`TimeoutFailure`, whose hint says "accept again": the listener can go on
accepting either way. Several threads may call `accept` on one listener,
each serving what it got, to serve several servers at once:

```python
import threading

from kmipkit import Handler, KmipError, Listener, ListenerClosed, TimeoutFailure, TlsError


def serve_forever(listener: Listener, handler: Handler) -> None:
    while True:
        try:
            connection = listener.accept()
        except (TimeoutFailure, TlsError):
            continue  # nobody connected, or not accepted: accept again
        except ListenerClosed:
            return  # the listener was closed
        with connection:
            try:
                connection.serve(handler)
            except KmipError:
                pass  # this connection failed; the thread accepts the next


def start(listener: Listener, handler: Handler, threads: int) -> list[threading.Thread]:
    started = [
        threading.Thread(target=serve_forever, args=(listener, handler), daemon=True)
        for _ in range(threads)
    ]
    for thread in started:
        thread.start()
    return started
```

`accept` does two things: it waits for a server to connect, and makes
the TLS handshake with it. The handshakes of several servers go on beside each other: one that
connects and says nothing holds no other. From 1.4.0 on `listener.incoming()` only
waits, and gives an `Incoming`, for a program that looks at who connected first:
its `peer` is the address of the server, and
its `handshake()`, in a thread of its own, gives the `Connection`:

```python
import threading

from kmipkit import Handler, Incoming, KmipError, Listener


def serve_next(listener: Listener, handler: Handler) -> None:
    def serve(incoming: Incoming) -> None:
        try:
            with incoming.handshake() as connection:
                connection.serve(handler)
        except KmipError as error:
            print(f"{incoming.peer}: {error}")

    threading.Thread(target=serve, args=(listener.incoming(),), daemon=True).start()
```

`incoming` fails as `accept` does, but for the handshake. `close` of an
`Incoming` whose handshake was not made closes its connection.

`incoming.fileno()`, from 1.6.0 on, is the number of its socket, for an option
that the listener has no setting for:
`socket.socket(fileno=socket.dup(incoming.fileno()))` has the methods. The socket
stays the library's: do not close it, read from it or write to it,
nor use it after the handshake.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.read_exactly(length)` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```python
from kmipkit import Connection, Listener

SIGNATURE = b"\r\n\r\n\0\r\nQUIT\n"


def balanced(listener: Listener) -> Connection | None:
    """The next server, or None if it did not come through the balancer."""
    incoming = listener.incoming()
    try:
        start = incoming.read_exactly(16)
        length = int.from_bytes(start[14:], "big")
        if start[:12] != SIGNATURE or length > 512:
            return None
        rest = incoming.read_exactly(length)  # the addresses are here
        return incoming.handshake()
    finally:
        incoming.close()
```

The first of these reads starts the time of the handshake (`handshake_timeout_ms`),
which is for all of them and the handshake together. Past it, the read fails
with a
`TimeoutFailure`; if the other end closes the connection before, with
a `ConnectionFailure`. After either the connection is of no use: close it.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

**Stopping**: `listener.close()`, from any thread, interrupts an `accept`
that waits within a few milliseconds (the library looks every 10 ms),
whatever `accept_timeout_ms` says: that `accept` raises `ListenerClosed`,
and so does every `accept` after it, which is where the loops above end.
`close` waits for those calls to return, then releases the port; the
connections already accepted are not touched:

```python
import threading

from kmipkit import Listener


def stop(listener: Listener, accepting: list[threading.Thread]) -> None:
    listener.close()  # each accept that waits raises ListenerClosed
    for thread in accepting:
        thread.join()
```

The servers whose handshake was under way when the listener is closed are closed.

`Connection.close()`, from another thread, ends a `serve` in progress: it
raises `ConnectionFailure` at once, or when the handler's method it is in
returns, and `close` waits for that. A method of the handler may call it for
its own connection: it returns at once, and `serve` raises when that method has
returned. `closed_here` of the exception is true in both cases: the program
closed the connection, it was not lost.

## Answering on the client's connection

A server may ask a client it is connected to for the roles to be exchanged
(*Set Endpoint Role*), and then send its requests over the same connection.
`client.serve(handler)` does that and answers with the handler until the
server closes the connection or gives the roles back, which it returns.
Only a connection over TLS that stays open can receive the server's
requests: over HTTPS, with a connection per request
(`Connection.PER_REQUEST`), or over a
[transport of the program's](connecting.md#custom-transports) without
`receive` and `reply`, it raises
`ConfigurationError` (`this transport cannot receive requests from the
server`) before anything is sent. A server that takes another role than the one asked makes it
raise `InvalidResponse`. Waiting for each request is subject to the client's
timeout (30 seconds): connect with a negative `timeout_ms` to wait for as long as
it takes.

## Customising the Query answer

The library answers *Query* with what it supports. `on_query` can change
that answer, with `dataclasses.replace` of the response it is given:

```python
import dataclasses

from kmipkit import Handler
from kmipkit.constants import Version
from kmipkit.operations import QueryRequest, QueryResponse


class Described(Handler):
    def on_query(
        self, request: QueryRequest, version: Version, response: QueryResponse
    ) -> QueryResponse | None:
        return dataclasses.replace(response, vendor_identification="payments-service 4.2")
```

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 1.7.0 on.

## Answering Discover Versions and Set Endpoint Role

From 1.7.0 on, `on_discover_versions` answers *Discover Versions* and `on_set_endpoint_role`
*Set Endpoint Role*, as `on_query` answers *Query*.

The first starts from the versions of the library that the server lists, or all if it
lists none, and may leave some out; with another, the server is told *General Failure*.

The second is asked to take a role, and the roles of the request and of the answer are
**of this program**, not of the server. The end that is the client sends the next
request. An example, while `client.serve` answers a server:

1. The server has no more to send, and asks this program to be the client
   (`EndpointRole.CLIENT`).
2. If the answer is `EndpointRole.CLIENT`, as the library's is, this program is the client
   again: `client.serve` ends with `ServeEnd.ROLES_RESTORED`, and the next request is this program's
   to send.
3. If the function refuses, or answers `EndpointRole.SERVER`, this program goes on as the
   server: `client.serve` does not end, and the next request is still the other end's.

A refusal leaves the role as it was, and what counts is the role at the end of the
message. If a server asks twice in one message, and this program takes the role of the
client in the first and refuses the second, it is the client.

This handler says only the newest version, and does not take the role back:

```python
import dataclasses

from kmipkit import Handler, Refusal
from kmipkit.constants import ResultReason, Version
from kmipkit.operations import (
    DiscoverVersionsRequest,
    DiscoverVersionsResponse,
    SetEndpointRoleRequest,
    SetEndpointRoleResponse,
)


class Newer(Handler):
    def on_discover_versions(
        self,
        request: DiscoverVersionsRequest,
        version: Version,
        response: DiscoverVersionsResponse,
    ) -> DiscoverVersionsResponse | None:
        newest = (response.protocol_versions or ())[:1]
        return dataclasses.replace(response, protocol_versions=newest)

    def on_set_endpoint_role(
        self, request: SetEndpointRoleRequest, version: Version, response: SetEndpointRoleResponse
    ) -> SetEndpointRoleResponse | None:
        raise Refusal(ResultReason.PERMISSION_DENIED, "not now")
```

## Carrying the messages yourself

`respond(handler, message)` answers one request message (TTLV bytes) of a
server and returns the response message and the role the client has after
it (`EndpointRole`): for a program that receives the messages its own way.
Here it answers the messages of a client in the same process, as a
[transport](connecting.md#custom-transports) would carry them:

<!-- python-example: bindings/python/tests/guide.py#handler -->
```python
class LoopBack:
    """A transport that hands each message to `respond`."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler

    def exchange(self, request: bytes) -> bytes:
        response, _role = respond(self.handler, request)
        return response

class Keys(Handler):
    def __init__(self) -> None:
        self.received: dict[str, Item] = {}

    def on_put(self, request: PutRequest) -> None:
        if request.put_function == PutFunction.REPLACE:
            raise Refusal(ResultReason.PERMISSION_DENIED, "keys are not replaced here")
        if request.object is not None:
            # A copy that belongs to Python: it can be kept.
            self.received[str(request.unique_identifier)] = request.object

# The server's side of it, in this process: a client whose messages
# `respond` answers with the handler.
handler = Keys()
block = KeyBlock(KeyFormatType.RAW, bytes(32), CryptographicAlgorithm.AES, 256)
key = SymmetricKey(block).to_item()
with Client.over(LoopBack(handler), Version.V2_1) as server:
    server.put(unique_identifier="key-1", put_function=PutFunction.NEW, object=key)
    try:
        server.put(
            unique_identifier="key-2",
            put_function=PutFunction.REPLACE,
            replaced_unique_identifier="key-1",
            object=key,
        )
    except ServerError as refused:
        print(value_name(Tag.RESULT_REASON, refused.result_reason), refused.result_message)
print(list(handler.received))
```

<!-- python-output: guide#handler -->
```text
Permission Denied keys are not replaced here
['key-1']
```

`respond` also takes `time_stamp`, the *Time Stamp* of the response in seconds
since 1970 (`None`: now), and `max_message_size` and `max_depth`, the limits the
request is read with (0: 16 MiB and 64 levels). A request over them is answered
with *Invalid Message*.
The request may have 262,144 items, or one for each 64 bytes of
`max_message_size` if that is more. `max_message_items`, from 1.6.0 on, sets it. From 1.6.0 on the
answer has at most the bytes that the *Maximum Response Size* of
the request says, and at most `max_message_size`, or 64 KiB if that is more:
what does not fit is refused with *Response Too Large*.

On a connection of a listener, `receive()` and `reply(response)` do what `serve`
does, one message at a time: for a program that does something between two of
them. `receive()` returns `None` when the server closed the connection. The times
and the limits are those of the listener.

```python
from kmipkit import Connection, Handler, respond

def serve_by_hand(connection: Connection, handler: Handler) -> None:
    while (request := connection.receive()) is not None:
        response, _role = respond(handler, request)
        connection.reply(response)
```

Over HTTPS each request chooses its encoding: `encoding` says that of the last
one received, which its answer goes in, also in a function of the handler. It
is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With
`ListenerOptions.hand_over_unreadable`, `receive()` raises `InvalidResponse`,
as it does without HTTPS, and the connection goes on: answer with `reply`, and
receive again. `serve` ends with that error, unanswered; after `reply` it can
be called again. The answer to give is that of `respond` to what is not KMIP,
*Invalid Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then `receive()` and
`serve` fail with `HttpError`, and the connection is over: the next
`receive()` gives `None`.

All of it is from 1.5.0 on.

## Limits

- **Blocking only.** `AsyncPool` does not answer the server's requests: an
  `asyncio` program runs a listener on a thread of its own
  (`asyncio.to_thread`).
- **Credentials in the server's requests are not looked at.** The server is
  authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests was
  at hand: the tests play the server's part with the library's own client,
  over real TLS on the loopback interface.
