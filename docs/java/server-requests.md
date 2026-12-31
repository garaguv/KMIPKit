# Answering the server: Put, Notify, Query

Part of the [Java guide](../java.md). KMIP has five *server-to-client*
operations, in which the server sends the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `Handler.onPut`. |
| *Notify* | says attributes of an object changed or were deleted. | Your `Handler.onNotify`. |
| *Query* | asks what the client supports. | The library; `Handler.onQuery` to say more. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0; `Handler.onDiscoverVersions` to say fewer. |
| *Set Endpoint Role* | exchanges the roles of the two ends of a connection. | The library; `Handler.onSetEndpointRole` to refuse. |

Any other operation the server sends is refused with *Operation Not
Supported*.

A batch of the server stops at the first request that fails, as KMIP says,
unless it asks to continue (*Batch Error Continuation Option*); one that asks
to undo is refused whole (*Feature Not Supported*), because what a handler
did cannot be undone.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. Unless the program reads them, the library ignores them, or, if one
is marked critical, refuses the whole message with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed.

To read them (from 1.5.0 on), set `onMessageExtensions` of the `Handler`. It is
called once for each request that has any, before any request of the message is
performed, with the operation, the list of its extensions (each a
`MessageExtension`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. It
returns the extensions to put in the response, or null for none. If it does
not understand one that is critical, it throws `KmipRefusal` with
`ResultReason.UNKNOWN_MESSAGE_EXTENSION`, and the whole message is refused;
the same refusal when none is critical means that they are ignored. Any other
refusal refuses the whole message.

```java
handler.onMessageExtensions((operation, extensions, version) -> {
    for (MessageExtension extension : extensions) {
        if ("acme".equals(extension.vendorIdentification())) {
            System.out.println(extension.vendorExtension());
        } else if (Boolean.TRUE.equals(extension.criticalityIndicator())) {
            throw new KmipRefusal(ResultReason.UNKNOWN_MESSAGE_EXTENSION, "not ours");
        }
    }
    return null; // no extension in the response
});
```

A `Handler` says what to do with them. It serves in one of three places:
connections a server opens to a `Listener`, the client's own connection
(`client.serve`), or message by message (`Kmip.respond`).

## Running a listener

Program: [`ListenerExample.java`](../../bindings/java/examples/ListenerExample.java).
It needs a certificate to present and the authority that signed the servers
it accepts:

```bash
export KMIP_LISTEN=127.0.0.1:15696
export KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=target/release/libkmipkit_c.so \
     -cp bindings/java/target/kmipkit-1.6.1.jar \
     bindings/java/examples/ListenerExample.java
```

With a server that connects, pushes a key and then says an attribute of it
changed, it prints:

<!-- output: ListenerExample -->
```text
listening on 127.0.0.1:15696
connection from 127.0.0.1:48718
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 0 deleted)
the connection ended: CLOSED
```

The program gives the handler one function per request it wants to answer:

```java
Handler printing = new Handler()
    .onPut(put -> {
        // put.object(): the managed object, as an item. put.putFunction():
        // New or Replace. put.replacedUniqueIdentifier(): what it replaces.
        // Returning accepts it.
        System.out.println("put: " + put.uniqueIdentifier());
    })
    .onNotify(notification -> {
        // notification.attributes(): the new values, or null.
        // notification.deletedAttributes(): what went.
        if (notification.uniqueIdentifier() == null) {
            throw new KmipRefusal(ResultReason.INVALID_FIELD, "which object?");
        }
    });
```

and accepts the connections the server opens:

```java
static void listen(Handler handler) {
    ListenerOptions options = new ListenerOptions("0.0.0.0:5696")
        .certificateFile(Path.of("client.pem"))      // the certificate this end presents
        .keyFile(Path.of("client.key"))
        .caFile(Path.of("kms-ca.pem"))               // who signed the servers to accept
        .serverNames("kms.example.com");             // and which of its certificates they have
    try (Listener listener = Listener.bind(options)) {
        while (true) {
            Connection connection;
            try {
                connection = listener.accept();                    // waits for a server
            } catch (KmipException e) {
                if (e.kind() == ErrorKind.TIMEOUT || e.kind() == ErrorKind.TLS) {
                    continue;                                      // nobody in 5 minutes, or not accepted
                }
                if (e.kind() == ErrorKind.LISTENER_CLOSED) {
                    return;                                        // another thread closed it: the end
                }
                throw e;
            }
            try (connection) {
                ServeEnd end = connection.serve(handler);          // until it closes
                System.out.println(connection.peer() + ": " + end);
            } catch (KmipException e) {                            // it ends only this connection
                System.err.println("the connection failed: " + e.getMessage());
            }
        }
    }
}
```

`connection.serve(handler)` reads each request, calls the handler, writes
the response and returns when the server closes the connection.
`accept()` waits for the accept timeout, 5 minutes unless
`ListenerOptions.acceptTimeout` says otherwise, and then throws a
`KmipException` of kind `TIMEOUT`, whose hint says "accept again": nothing
is wrong and the listener is still usable, so a loop that serves goes on.
With `Duration.ZERO` it does not wait: it takes a server that has already
connected, or throws `TIMEOUT` at once.
A server that is not accepted is the kind `TLS`
([below](#what-the-listener-accepts)), and a listener closed by another
thread is `LISTENER_CLOSED`, the end of the loop ([stopping](#stopping)).

### What a handler's function does

| The function | The server is answered |
|---|---|
| returns | Success. |
| throws `new KmipRefusal(reason, message)` | *Operation Failed* with that *Result Reason* (`io.github.kmipkit.spec.ResultReason`) and message. |
| throws anything else | *Operation Failed*, *General Failure*, with the fixed message "the client failed to handle the request". |
| was not set | *Put* and *Notify*: *Operation Not Supported*. The others: the library's own answer. |

What a function throws by accident may say what the server should not know
(a path, a stack trace), so it is not sent: it is logged, with its stack
trace, at `ERROR` on the `System.Logger` named `io.github.kmipkit`
(`a handler failed; the request is refused`), and the connection goes on.
The fixed message and the log are the same in Python and Go; C# writes the
line to `System.Diagnostics.Trace`, and C++ to the library's logs, if they are
on.

The request a function receives (`PutRequest`, `NotifyRequest`) is a copy in
Java; it stays valid after the function returns. An object that arrives in a
*Put* is key material, now in Java's memory ([secrets](safety.md#secrets)).
`Kmip.objectKeyBytes(object, version)` or `object.find(Tag.KEY_MATERIAL)`
reads its bytes.

`onMessage`, if set, is told the KMIP version (`KmipVersion`) of each
message the server sends, before the other functions are called for its
requests: a *Put* or a *Notify* is written in that version, which
`Kmip.objectKeyBytes` needs. It answers nothing; what it throws is logged,
and the serving goes on.

```java
java.util.concurrent.atomic.AtomicReference<KmipVersion> current =
    new java.util.concurrent.atomic.AtomicReference<>();
Handler told = new Handler()
    .onMessage(current::set)
    .onPut(put -> {
        byte[] material = Kmip.objectKeyBytes(put.object(), current.get());
        System.out.println(material.length + " bytes of key material");
    });
```

The functions run on the thread that called `serve`, inside that call:
[what they may do](safety.md#functions-the-library-calls).

### What the listener accepts

A listener is a TLS server. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `Listener.bind` throws a `KmipException` of the kind
`CONFIGURATION`. Whoever has no certificate of that authority does not get in: what
arrives here is key material to trust.

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `serverNames(...)` (from
> 1.6.0 on), or give an authority that signs nothing else.

```java
static ListenerOptions onlyTheKms(ListenerOptions options) {
    return options.caFile(Path.of("kms-ca.pem"))
        .serverNames("kms-1.example.com", "kms-2.example.com")
        .crlFile(Path.of("kms-ca.crl"));
}
```

`serverNames(...)` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `allowCommonName(true)`, in its *Common Name*
if it has no host name there.

`crlFile(Path)`, or `crlPem(byte[])` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`maxHandshakes(long)`), and
16 from one address (`maxHandshakesPerAddress(long)`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

Every setter of `ListenerOptions` and its default is in
[settings](settings.md#a-listener); TLS is OpenSSL's, as for a client, with
the versions and cipher suites the
[Rust guide](../rust/server-requests.md#what-the-listener-accepts) says.

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`insecureAcceptAnyone(true)`), the certificate, its dates and its authority
are looked at each time. This is in the native library: the one inside the jar
does it, and one of your own, or installed on the system ([which is
used](install.md#finding-the-native-library)), has to be `kmipkit_c` 1.5.1 or
newer.

A server that is not accepted makes `listener.accept()` throw a
`KmipException` of the kind `TLS`; the listener is still usable, and the
example goes on to the next connection:

```text
not accepted: KMIPKit: the TLS handshake failed: peer did not return a certificate
```

`connection.peer()` (the address, as text) and
`connection.peerCertificate()` (DER, or null) tell servers apart. From 1.3.0 on
both answer in any thread, inside a function of the handler too, and once the
connection is closed.
`listener.port()` is the port it listens on, for an address given with port
0, and `listener.address()` the whole address (`"127.0.0.1:5697"`, from 1.4.0
on).

### The forms of JSON and XML

In JSON or XML, the listener answers in the forms of the standard and reads
the requests leniently, as a client does unless told otherwise. A server
that reads only some of the forms KMIP allows is answered in those with a
`Naming` ([settings](settings.md#naming),
[profiles.md](../profiles.md#in-each-language)):

```java
static ListenerOptions forAServerOfNumbers(ListenerOptions options) {
    return options.encoding(Encoding.JSON)
        .naming(new Naming().maskNumbers(true).hexadecimalEnumerations(true).vendor(Cosmian.PRODUCT));
}
```

A listener has no profile: what a profile sets for a client, the `Naming`
says with flags of the same meaning (`maskNumbers` for
`MaskNames.NUMBER`...).

### More than one server at a time

`accept` hands out one connection, and `serve` stays on it until it ends.
To serve several at once, give each connection to a thread. One `Handler`
can serve them all, once its functions are set; the functions are then
called from each thread and must be safe for that.

```java
static void listenToMany(Listener listener, Handler handler, Executor threads) {
    while (true) {
        Connection connection;
        try {
            connection = listener.accept();
        } catch (KmipException e) {
            if (e.kind() == ErrorKind.TIMEOUT || e.kind() == ErrorKind.TLS) {
                continue; // accept again
            }
            if (e.kind() == ErrorKind.LISTENER_CLOSED) {
                return; // closed by another thread: the end
            }
            throw e;
        }
        threads.execute(() -> {
            try (connection) {
                connection.serve(handler);
            }
        });
    }
}
```

Use platform threads for this: `serve` waits in native code, which pins a
virtual thread to its carrier
([virtual threads](concurrency.md#virtual-threads)).

### The handshake apart

`accept()` does two things: it waits for a server to connect, and makes
the TLS handshake with it. The handshakes of several servers go on beside each other: one that
connects and says nothing holds no other. From 1.4.0 on `incoming()` only
waits, and gives an `Incoming`, for a program that looks at who connected
first: its `peer()` is the address of the server, and
its `handshake()`, in a thread of its own, gives the `Connection`:

```java
import io.github.kmipkit.Connection;
import io.github.kmipkit.Handler;
import io.github.kmipkit.Incoming;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Listener;

class HandshakeApart {
    static void serveNext(Listener listener, Handler handler) {
        Incoming incoming = listener.incoming();
        // A platform thread: the handshake and `serve` wait in native code.
        Thread.ofPlatform().start(() -> {
            try (incoming; Connection connection = incoming.handshake()) {
                connection.serve(handler);
            } catch (KmipException e) {
                System.err.println(incoming.peer() + ": " + e.getMessage());
            }
        });
    }
}
```

`incoming()` fails as `accept()` does, but for the handshake. Closing an
`Incoming` whose handshake was not made closes its connection, and
`isClosed()` says whether the handshake can no longer be made.

`incoming.socket()`, from 1.6.0 on, is the number of its socket (a file
descriptor or, on Windows, a `SOCKET`), for an option that the listener has no
setting for. Java has no socket made from a number: the system's `setsockopt` is
called with `java.lang.foreign`. The socket stays the library's: do not close it, read from it or write to it,
nor use it after the handshake.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.readExactly(length)` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```java
import io.github.kmipkit.Connection;
import io.github.kmipkit.Incoming;
import io.github.kmipkit.Listener;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

class Balanced {
    static final byte[] SIGNATURE = "\r\n\r\n\0\r\nQUIT\n".getBytes(StandardCharsets.US_ASCII);

    /** The next server, or null if it did not come through the balancer. */
    static Connection next(Listener listener) {
        try (Incoming incoming = listener.incoming()) {
            byte[] start = incoming.readExactly(16);
            int length = (start[14] & 0xff) << 8 | start[15] & 0xff;
            if (!Arrays.equals(start, 0, 12, SIGNATURE, 0, 12) || length > 512) {
                return null;
            }
            byte[] rest = incoming.readExactly(length); // the addresses are here
            return incoming.handshake();
        }
    }
}
```

The first of these reads starts the time of the handshake (`handshakeTimeout`),
which is for all of them and the handshake together. Past it, the read fails
with a
`KmipException` of kind `TIMEOUT`; if the other end closes the connection before, with
one of kind
`CONNECTION`. After either the connection is of no use: close it.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

### Stopping

`listener.close()`, from any thread, stops a loop that accepts: an
`accept()` that waits is interrupted within a few milliseconds (the library
looks every 10 ms), whatever the accept timeout, and throws a
`KmipException` of kind `LISTENER_CLOSED`; so does every `accept()` after
it. `close()` waits for that `accept()` to return, then releases the port,
and `listener.isClosed()` is true from then on.
The connections already accepted are not touched: `connection.close()`,
from another thread, ends its `serve`, which throws a `KmipException` of the
kind `CONNECTION` at once (or when the handler's function it is in returns),
and waits for that. A handler's function may call it for its own connection:
it returns at once, and `serve` throws when that function has returned.
`closedHere()` of the exception is true in both cases: the program closed the
connection, it was not lost.

```java
static Thread acceptInTheBackground(Listener listener, Handler handler) {
    Thread accepting = new Thread(() -> {
        while (true) {
            Connection connection;
            try {
                connection = listener.accept();
            } catch (KmipException failure) {
                if (failure.kind() == ErrorKind.TIMEOUT || failure.kind() == ErrorKind.TLS) {
                    continue; // nobody connected, or a peer that was not accepted
                }
                if (failure.kind() == ErrorKind.LISTENER_CLOSED) {
                    return; // listener.close() was called: the end
                }
                throw failure;
            }
            try (connection) {
                connection.serve(handler);
            } catch (KmipException failure) {    // it ends only this connection
                System.err.println("the connection failed: " + failure.getMessage());
            }
        }
    });
    accepting.start();
    return accepting;
}

static void stop(Listener listener, Thread accepting) throws InterruptedException {
    listener.close(); // the accept that waits throws LISTENER_CLOSED
    accepting.join();
}
```

The servers whose handshake was under way when the listener is closed are
closed. `Thread.interrupt()` does not interrupt
`accept()` or `serve`, which wait in native code: `close()` is the way.
`ListenerOptions.timeout` bounds how long `serve` waits for a server's next
request (30 seconds unless said otherwise): past it, `serve` throws a
`KmipException` of the kind `TIMEOUT`. `ListenerOptions.messageTimeout`
(120 seconds, or the `timeout` if that is longer; none if that is off) bounds a
whole message, however its bytes are spread.

## Answering on the client's connection

A server can also send its requests on a connection the client opened,
after the two exchange roles with *Set Endpoint Role*. `client.serve` asks
for the exchange and answers until the server gives the role back or
closes:

```java
switch (client.serve(handler)) {
    case ROLES_RESTORED -> System.out.println("the client can send requests again");
    case CLOSED -> System.out.println("the server closed the connection");
}
```

It needs a persistent connection straight over TLS (the default): over HTTPS, or
with a connection per request, it fails with the kind `CONFIGURATION` before
anything is sent. Waiting for each
request is subject to the client's timeout: make the client with
`.timeout(Duration.ofSeconds(-1))` to wait for as long as it takes.

## Customising the Query answer

By default the library answers *Query* with the five operations above and
every object type of the connection's KMIP version. `onQuery` receives that
answer and returns the one to send; `QueryResponse` is a record, and its
`with...` methods copy it with one field changed:

```java
Handler named = new Handler()
    .onQuery((query, version, answer) -> answer.withVendorIdentification("my client"));
```

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 2.0.0 on.

## Answering Discover Versions and Set Endpoint Role

From 2.0.0 on, `onDiscoverVersions` answers *Discover Versions* and `onSetEndpointRole`
*Set Endpoint Role*, as `onQuery` answers *Query*.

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

```java
Handler newer = new Handler()
    .onDiscoverVersions((request, version, answer) -> answer.withProtocolVersions(
        answer.protocolVersions().stream().limit(1).toList()))       // the newest of them alone
    .onSetEndpointRole((request, version, answer) -> {
        throw new KmipRefusal(ResultReason.PERMISSION_DENIED, "not now");
    });
```

## Carrying the messages yourself

For a program that carries the messages itself, `Kmip.respond(handler,
requestBytes)` turns one request message, in TTLV, into its response
message, without touching a connection:

```java
static byte[] answer(Handler handler, byte[] requestMessage) {
    Kmip.Reply reply = Kmip.respond(handler, requestMessage);
    // reply.role(): the role this end has after the message (EndpointRole).
    return reply.reply();
}
```

`Kmip.respond(handler, requestBytes, timeStamp, maxMessageSize, maxDepth)`
says the *Time Stamp* of the response (null: now) and the limits the request is
read with (0: 16 MiB and 64 levels). A request over them is answered with
*Invalid Message*.
The request may have 262,144 items, or one for each 64 bytes of
`maxMessageSize` if that is more. `respond` with `maxMessageItems` too, from 1.6.0 on, sets it. From 1.6.0 on the
answer has at most the bytes that the *Maximum Response Size* of the
request says, and at most `maxMessageSize`, or 64 KiB if that is more: what
does not fit is refused with *Response Too Large*.

On a connection of a listener, `receive()` and `reply(response)` do what
`serve` does, one message at a time: for a program that does something
between two of them. `receive()` returns null when the server closed the
connection. The times and the limits are those of the listener.

```java
static void serveByHand(Connection connection, Handler handler) {
    byte[] request;
    while ((request = connection.receive()) != null) {
        connection.reply(Kmip.respond(handler, request).reply());
    }
}
```

Over HTTPS each request chooses its encoding: `encoding()` says that of the
last one received, which its answer goes in, also in a function of the
handler. It is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With
`ListenerOptions.handOverUnreadable(true)`, `receive()` throws a
`KmipException` of the kind `INVALID_RESPONSE`, as it does without HTTPS, and
the connection goes on: answer with `reply`, and receive again. `serve` ends
with that error, unanswered; after `reply` it can be called again. The answer
to give is that of `respond` to what is not KMIP, *Invalid Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then `receive()` and
`serve` fail with the kind `HTTP`, and the connection is over: the next
`receive()` gives null.

All of it is from 1.5.0 on.

## Limits

- **Blocking only.** `AsyncPool` does not answer the server's requests.
- **Credentials in the server's requests are not looked at.** The server is
  authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests was
  at hand: the tests play the server's part with the library's own client,
  over real TLS on the loopback interface.
