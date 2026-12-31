# Answering the server: Put, Notify, Query

Part of the [C# guide](../csharp.md). KMIP defines five *server-to-client*
operations in which the server initiates the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `Handler.OnPut` (`PutHandler`). |
| *Notify* | reports that attributes of an object changed or were deleted. | Your `Handler.OnNotify` (`NotifyHandler`). |
| *Query* | asks what the client supports. | The library; `Handler.OnQuery` (`QueryHandler`) to customize. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0; `Handler.OnDiscoverVersions` to say fewer. |
| *Set Endpoint Role* | exchanges endpoint roles on an existing connection. | The library; `Handler.OnSetEndpointRole` to refuse. |

Any other operation sent by the server is refused with *Operation Not Supported*.

A batch of the server stops at the first request that fails, as KMIP says,
unless it asks to continue (*Batch Error Continuation Option*); one that asks
to undo is refused whole (*Feature Not Supported*), because what a handler
did cannot be undone.

A `Handler` defines how to answer them, and works in three modes: inbound
connections accepted by a `Listener`, role reversal on a `Client`
(`client.Serve`), or message-by-message (`Kmip.Respond`).

## Running a listener

Program: [`ListenerExample.cs`](../../bindings/csharp/examples/ListenerExample.cs).
It requires a certificate/key pair to present and the CA that signed the servers
allowed to connect:

```bash
cargo build -p kmipkit-ffi
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIP_LISTEN=127.0.0.1:15696
export KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem
dotnet run --project bindings/csharp/examples -- ListenerExample
```

Configure a `Handler` with callbacks for the operations you want to accept:

```csharp
var handler = new Handler()
    .OnPut(put =>
    {
        // put.Object: the managed object Item; put.PutFunction: New or Replace;
        // put.ReplacedUniqueIdentifier: what it replaces. Returning accepts it.
        Console.WriteLine($"put: {put.UniqueIdentifier}");
    })
    .OnNotify(notification =>
    {
        if (notification.UniqueIdentifier is null)
        {
            throw new KmipRefusal(ResultReason.InvalidField, "which object?");
        }
        Console.WriteLine($"notify: {notification.UniqueIdentifier}");
    });
```

Bind a `Listener` and accept connections in a loop:

```csharp
static void Listen(Handler handler)
{
    var options = new ListenerOptions("0.0.0.0:5696")
        .WithCertificateFile("client.pem")
        .WithKeyFile("client.key")
        .WithCaFile("kms-ca.pem")             // who signed the servers to accept
        .WithServerNames("kms.example.com");  // and which of its certificates they have
    using var listener = Listener.Bind(options);
    while (true)
    {
        Connection connection;
        try
        {
            connection = listener.Accept();
        }
        catch (KmipLibraryException ex) when (ex.Kind is ErrorKind.Timeout or ErrorKind.Tls)
        {
            continue; // nobody connected in 5 minutes, or TLS peer was rejected
        }
        catch (KmipLibraryException ex) when (ex.Kind == ErrorKind.ListenerClosed)
        {
            return;   // another thread disposed the listener
        }
        using (connection)
        {
            try
            {
                ServeEnd end = connection.Serve(handler);
                Console.WriteLine($"{connection.Peer}: {end}");
            }
            catch (KmipException e)   // it ends only this connection
            {
                Console.Error.WriteLine($"{connection.Peer}: {e.Message}");
            }
        }
    }
}
```

`connection.Serve(handler)` processes requests until the server closes the
connection or restores roles. `listener.Accept()` waits up to `AcceptTimeout`
(5 minutes by default) and then throws `KmipLibraryException` with
`ErrorKind.Timeout` — the listener remains usable, so simply call `Accept()`
again. With `TimeSpan.Zero` it does not wait: it takes a server that has
already connected, or throws `Timeout` at once. An untrusted peer throws `ErrorKind.Tls`, and disposing the listener from
another thread causes `Accept()` to throw `ErrorKind.ListenerClosed`
([stopping](#stopping)). A peer that connected has `HandshakeTimeout` for its whole
TLS handshake: `ListenerOptions.Timeout` unless it is set, and 30 seconds at most.

### What a handler's function does

| Callback outcome | KMIP answer sent to server |
|---|---|
| returns normally | Success. |
| throws `new KmipRefusal(reason, message)` | *Operation Failed* with that `KmipKit.Spec.ResultReason` and message. |
| throws any other `Exception` | *Operation Failed*, `ResultReason.GeneralFailure`, with the fixed message `"the client failed to handle the request"`. |
| callback not set (`null`) | *Put* and *Notify*: `ResultReason.OperationNotSupported`. The others: the library's default answer. |

Unexpected exceptions are never forwarded verbatim to the server (preventing
file paths, stack traces, or internal details from leaking over the wire):
`Upcalls` catches them at the `[UnmanagedCallersOnly]` boundary and replies with
the redacted generic refusal `"the client failed to handle the request"`, while
keeping the connection intact. The exception itself, with its stack trace, is
written to `System.Diagnostics.Trace`, on this side only; from 1.6.0 on in one
line, with a line break as `\n`: what the exception quotes of the request cannot
pass for another line.

Requests passed to callbacks (`PutRequest`, `NotifyRequest`, `QueryRequest`) are
managed copies valid even after the callback returns. An object delivered by
*Put* contains key material in .NET memory ([secrets](safety.md#secrets)); extract
key bytes with `Kmip.ObjectKeyBytes(put.Object!, version)` or
`put.Object!.Find(Tag.KeyMaterial)`.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. Unless the program reads them, the library ignores them, or, if one
is marked critical, refuses the whole message with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed.

To read them (from 1.5.0 on), set `OnMessageExtensions` of the `Handler`. It is
called once for each request that has any, before any request of the message is
performed, with the operation, the list of its extensions (each a
`MessageExtension`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. It
returns the extensions to put in the response, or null for none. If it does
not understand one that is critical, it throws `KmipRefusal` with
`ResultReason.UnknownMessageExtension`, and the whole message is refused; the
same refusal when none is critical means that they are ignored. Any other
refusal refuses the whole message.

```csharp
handler.OnMessageExtensions((operation, extensions, version) =>
{
    foreach (var extension in extensions)
    {
        if (extension.VendorIdentification == "acme")
        {
            Console.WriteLine(string.Join(", ", extension.VendorExtension));
        }
        else if (extension.CriticalityIndicator == true)
        {
            throw new KmipRefusal(ResultReason.UnknownMessageExtension);
        }
    }
    return null; // no extension in the response
});
```

`OnMessage` (`Action<KmipVersion>`) fires when each server message arrives,
before its items are dispatched, so your `OnPut` callback knows the message's
`KmipVersion`:

```csharp
KmipVersion currentVersion = KmipVersion.V2_1;
var told = new Handler()
    .OnMessage(v => currentVersion = v)
    .OnPut(put =>
    {
        byte[] material = Kmip.ObjectKeyBytes(put.Object!, currentVersion);
        Console.WriteLine($"{material.Length} bytes of key material");
    });
```

It has nothing to refuse: what it throws is written to
`System.Diagnostics.Trace`, and the message is answered.

Callbacks run synchronously on the thread calling `Serve` or `Kmip.Respond`
([what they may do](safety.md#functions-the-library-calls)).

### What the listener accepts

A listener is a TLS server requiring both a certificate/key pair to present and
trusted CA certificates for verifying connecting KMIP servers; omitting either
makes `Listener.Bind` fail with `ErrorKind.Configuration`. Whoever has no
certificate of that CA does not get in (unless `WithInsecureAcceptAnyone()`
is enabled for tests): what arrives here is key material to trust.

> [!WARNING]
> **Every certificate of that CA gets in**, not only the one of the KMS. If the
> CA also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `WithServerNames(...)` (from
> 1.6.0 on), or give a CA that signs nothing else.

```csharp
static ListenerOptions OnlyTheKms(ListenerOptions options) =>
    options.WithCaFile("kms-ca.pem")
        .WithServerNames("kms-1.example.com", "kms-2.example.com")
        .WithCrlFile("kms-ca.crl");
```

`WithServerNames(...)` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `WithAllowCommonName()`, in its *Common Name*
if it has no host name there.

`WithCrlFile(path)`, or `WithCrlPem(pem)` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`MaxHandshakes`), and
16 from one address (`MaxHandshakesPerAddress`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`WithInsecureAcceptAnyone()`), the certificate, its dates and its authority
are looked at each time. This is in the native library: the one inside the
package does it, and one of your own, or installed on the system ([which is
used](install.md#finding-the-native-library)), has to be `kmipkit_c` 1.5.1 or
newer.

Every option on `ListenerOptions` is listed in
[settings](settings.md#a-listener). `connection.Peer` returns the peer's
`host:port`, `connection.PeerCertificate()` returns the peer's DER certificate
(or `null`), and `listener.Port` returns the bound port (useful when binding to
port `0`), and `listener.Address` the whole address (from 1.4.0 on). From 1.3.0 on the two of the peer answer in any thread, inside a function
of the handler too, and once the connection is disposed.

### The forms of JSON and XML

When serving over JSON or XML, customize wire formatting with
`ListenerOptions.WithNaming(Naming)` ([settings](settings.md#naming)):

```csharp
static ListenerOptions ForAServerOfNumbers(ListenerOptions options) =>
    options.WithEncoding(Encoding.Json)
        .WithNaming(new Naming()
            .WithMaskNumbers()
            .WithHexadecimalEnumerations()
            .WithVendor(KmipKit.Vendors.Cosmian.Product));
```

### More than one server at a time

`Accept()` yields one `Connection`, and `Serve(handler)` runs until that
connection ends. To handle multiple servers concurrently, dispatch each
`Connection` to a dedicated worker thread (`new Thread(...) { IsBackground = true }`
or `TaskCreationOptions.LongRunning`), sharing a thread-safe `Handler`:

```csharp
static void ListenToMany(Listener listener, Handler handler)
{
    while (true)
    {
        Connection connection;
        try
        {
            connection = listener.Accept();
        }
        catch (KmipLibraryException ex) when (ex.Kind is ErrorKind.Timeout or ErrorKind.Tls)
        {
            continue;
        }
        catch (KmipLibraryException ex) when (ex.Kind == ErrorKind.ListenerClosed)
        {
            return;
        }
        var worker = new Thread(() =>
        {
            using (connection)
            {
                try
                {
                    connection.Serve(handler);
                }
                catch (KmipException e)   // not caught, it would end the process
                {
                    Console.Error.WriteLine($"{connection.Peer}: {e.Message}");
                }
            }
        }) { IsBackground = true };
        worker.Start();
    }
}
```

### The handshake apart

`Accept()` does two things: it waits for a server to connect, and makes
the TLS handshake with it. The handshakes of several servers go on beside each other: one that
connects and says nothing holds no other. From 1.4.0 on `Incoming()` only waits, and gives an
`Incoming`, for a program that looks at who connected first: its `Peer` is the
address of the server, and its `Handshake()`, in a
thread of its own, gives the `Connection`:

```csharp
using KmipKit;

static void ServeNext(Listener listener, Handler handler)
{
    Incoming incoming = listener.Incoming();
    new Thread(() =>
    {
        try
        {
            using Connection connection = incoming.Handshake();
            connection.Serve(handler);
        }
        catch (KmipException e)
        {
            Console.Error.WriteLine($"{incoming.Peer}: {e.Message}");
        }
    }).Start();
}
```

`Incoming()` fails as `Accept()` does, but for the handshake. Disposing an
`Incoming` whose handshake was not made closes its connection, and
`IsClosed` says whether the handshake can no longer be made.

`incoming.SocketHandle`, from 1.6.0 on, is the number of its socket, for an
option that the listener has no setting for: `new Socket(new
SafeSocketHandle(incoming.SocketHandle, ownsHandle: false))` has the methods.
The socket stays the library's: do not close it, read from it or write to it,
nor use it after the handshake.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.ReadExactly(length)` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```csharp
using KmipKit;

/// <summary>The next server, or null if it did not come through the balancer.</summary>
static Connection? Balanced(Listener listener)
{
    using Incoming incoming = listener.Incoming();
    byte[] start = incoming.ReadExactly(16);
    int length = (start[14] << 8) | start[15];
    if (!start.AsSpan(0, 12).SequenceEqual("\r\n\r\n\0\r\nQUIT\n"u8) || length > 512)
    {
        return null;
    }
    byte[] rest = incoming.ReadExactly(length); // the addresses are here
    return incoming.Handshake();
}
```

The first of these reads starts the time of the handshake (`HandshakeTimeout`),
which is for all of them and the handshake together. Past it, the read fails
with a
`KmipException` of kind `Timeout`; if the other end closes the connection before, with
one of kind
`Connection`. After either the connection is of no use: dispose of it.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

### Stopping

Calling `listener.Dispose()` from another thread signals `kmip_listener_close`
immediately: any waiting `listener.Accept()` wakes within milliseconds and
throws `KmipLibraryException` with `ErrorKind.ListenerClosed`, and every
subsequent `Accept()` throws the same. `Dispose()` waits for `Accept()` to
return and releases the listening socket; `listener.IsClosed` is true from
then on. Already-accepted `Connection`s are
unaffected; `ListenerOptions.Timeout` (30 s default) bounds how long
`connection.Serve` waits for the next request, and
`ListenerOptions.MessageTimeout` (120 s, or `Timeout` if that is longer; none if
that is off) a whole message, however its bytes are spread.

To end a connection another thread serves, call `connection.Dispose()`: its
`Serve` fails with `ErrorKind.Connection` at once (or when the handler's
function it is in returns), and `Dispose()` waits for that. A handler's function
may call it for its own connection: it returns at once, and `Serve` fails when
that function has returned. `ClosedHere` of the exception is true in both cases:
the program closed the connection, it was not lost.

## Answering on the client's connection

A server can send server-to-client requests over a persistent connection opened
by the client after exchanging roles via *Set Endpoint Role*. `client.Serve(handler)`
performs the role switch and serves until the server restores roles or closes:

```csharp
switch (client.Serve(handler))
{
    case ServeEnd.RolesRestored:
        Console.WriteLine("the client can send requests again");
        break;
    case ServeEnd.Closed:
        Console.WriteLine("the server closed the connection");
        break;
}
```

`client.Serve` requires `ConnectionMode.Persistent` (the default) straight over
TLS: over HTTPS, or with a connection per request, it fails before anything is
sent. It honors
`ClientOptions.Timeout` (use `.WithTimeout(TimeSpan.FromSeconds(-1))` to wait
indefinitely).

## Customising the Query answer

By default the library answers *Query* with the five server-to-client operations
and every object type of the connection's KMIP version. `OnQuery` receives
`(QueryRequest request, KmipVersion version, QueryResponse current)` and returns
a modified copy (using `QueryResponse.With...` methods) or `null`/the original
instance to keep the default:

```csharp
var named = new Handler()
    .OnQuery((_, _, answer) => answer.WithVendorIdentification("my .NET client"));
```

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 2.0.0 on.

## Answering Discover Versions and Set Endpoint Role

From 2.0.0 on, `OnDiscoverVersions` answers *Discover Versions* and `OnSetEndpointRole`
*Set Endpoint Role*, as `OnQuery` answers *Query*.

The first starts from the versions of the library that the server lists, or all if it
lists none, and may leave some out; with another, the server is told *General Failure*.

The second is asked to take a role, and the roles of the request and of the answer are
**of this program**, not of the server. The end that is the client sends the next
request. An example, while `client.Serve` answers a server:

1. The server has no more to send, and asks this program to be the client
   (`EndpointRole.Client`).
2. If the answer is `EndpointRole.Client`, as the library's is, this program is the client
   again: `client.Serve` ends with `ServeEnd.RolesRestored`, and the next request is this program's
   to send.
3. If the function refuses, or answers `EndpointRole.Server`, this program goes on as the
   server: `client.Serve` does not end, and the next request is still the other end's.

A refusal leaves the role as it was, and what counts is the role at the end of the
message. If a server asks twice in one message, and this program takes the role of the
client in the first and refuses the second, it is the client.

This handler says only the newest version, and does not take the role back:

```csharp
var newer = new Handler()
    .OnDiscoverVersions((_, _, answer) => answer.WithProtocolVersions(
        answer.ProtocolVersions?.Take(1).ToList()))                  // the newest of them alone
    .OnSetEndpointRole((_, _, _) => throw new KmipRefusal(ResultReason.PermissionDenied, "not now"));
```

## Carrying the messages yourself

`Kmip.Respond(handler, requestBytes)` handles a single raw TTLV server-to-client
request message without any socket, returning a `Reply` with `Bytes` and the
resulting `Role` (`KmipKit.Spec.EndpointRole`):

```csharp
static byte[] Answer(Handler handler, byte[] requestMessage)
{
    Reply reply = Kmip.Respond(handler, requestMessage);
    return reply.Bytes;
}
```

It also takes `timeStamp`, the *Time Stamp* of the response (null: now), and
`maxMessageSize` and `maxDepth`, the limits the request is read with (0: 16 MiB
and 64 levels). A request over them is answered with *Invalid Message*.
The request may have 262,144 items, or one for each 64 bytes of
`maxMessageSize` if that is more. The overload with `maxMessageItems`, from 1.6.0 on, sets it. From 1.6.0 on the
answer has at most the bytes that the *Maximum Response Size* of the
request says, and at most `maxMessageSize`, or 64 KiB if that is more: what
does not fit is refused with *Response Too Large*.

On a connection of a listener, `Receive()` and `Reply(response)` do what
`Serve` does, one message at a time: for a program that does something
between two of them. `Receive()` returns null when the server closed the
connection. The times and the limits are those of the listener.

```csharp
static void ServeByHand(Connection connection, Handler handler)
{
    while (connection.Receive() is { } request)
    {
        connection.Reply(Kmip.Respond(handler, request).Bytes);
    }
}
```

Over HTTPS each request chooses its encoding: `Encoding` says that of the last
one received, which its answer goes in, also in a function of the handler. It
is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With
`ListenerOptions.HandOverUnreadable`, `Receive()` throws a `KmipException`
with `ErrorKind.InvalidResponse`, as it does without HTTPS, and the connection
goes on: answer with `Reply`, and receive again. `Serve` ends with that error,
unanswered; after `Reply` it can be called again. The answer to give is that
of `Kmip.Respond` to what is not KMIP, *Invalid Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then `Receive()` and
`Serve` fail with `ErrorKind.Http`, and the connection is over: the next
`Receive()` gives null.

All of it is from 1.5.0 on.

## Limits

- **Blocking only.** `AsyncPool` does not serve server-to-client requests.
- **Server-request credentials are ignored.** Authentication happens via mTLS
  when the connection is accepted.
- **Vendor extension fields in inbound server requests are not retained**
  ([vendors.md](../vendors.md#limits)).
- **Tested over loopback TLS** using KMIPKit's own client acting as the server.
