# Answering the server: Put, Notify, Query

Part of the [Go guide](../go.md). KMIP has five *server-to-client*
operations, in which the server sends the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `Handler.OnPut`. |
| *Notify* | says attributes of an object changed or were deleted. | Your `Handler.OnNotify`. |
| *Query* | asks what the client supports. | The library; `Handler.OnQuery` to say more. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0; `Handler.OnDiscoverVersions` to say fewer. |
| *Set Endpoint Role* | exchanges the roles of the two ends of a connection. | The library; `Handler.OnSetEndpointRole` to refuse. |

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

To read them (from 1.5.0 on), set `OnMessageExtensions` of the `Handler`. It is
called once for each request that has any, before any request of the message is
performed, with the operation, the slice of its extensions (each a
`MessageExtension`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. It
returns the extensions to put in the response, or nil. If it does not
understand one that is critical, it returns a `Refusal` with
`ResultReasonUnknownMessageExtension`, and the whole message is refused; the
same refusal when none is critical means that they are ignored. Any other
refusal refuses the whole message.

```go
var handler = &kmipkit.Handler{OnMessageExtensions: onExtensions}

func onExtensions(operation kmipkit.Operation, extensions []*kmipkit.MessageExtension,
	version kmipkit.Version) ([]*kmipkit.MessageExtension, *kmipkit.Refusal) {
	for _, extension := range extensions {
		if extension.VendorIdentification == "acme" {
			fmt.Println(extension.VendorExtension)
		} else if extension.CriticalityIndicator {
			return nil, &kmipkit.Refusal{Reason: kmipkit.ResultReasonUnknownMessageExtension}
		}
	}
	return nil, nil // no extension in the response
}
```

A `*kmipkit.Handler` says what to do with them. It serves in one of three
places: connections a server opens to a `Listener`, the client's own
connection (`client.Serve`), or message by message (`kmipkit.Respond`).

## Running a listener

The program is
[`examples/listener`](../../bindings/go/examples/listener/main.go). It
needs a certificate to present and the authority that signed the servers
it accepts:

<!-- go-example: bindings/go/examples/listener/main.go -->
```go
// Be the end a KMIP server sends requests to: accept the connections it
// opens and answer its Put, Notify, Query and Discover Versions.
//
// A server pushes objects (Put) and tells that attributes changed (Notify)
// to clients that listen for it. The program says what to do with those
// two; the library answers the rest and writes the responses.
//
//	KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
//	    go run ./examples/listener
//
//	KMIP_LISTEN            Address and port to listen on.        127.0.0.1:5696
//	KMIP_CERT, KMIP_KEY    PEM files with the certificate this   required
//	                       end presents and its key.
//	KMIP_CA                PEM file with the authority that      required
//	                       signed the certificates of the
//	                       servers to accept.
//	KMIP_SERVER_NAME       The name their certificate must be    any of that
//	                       for.                                  authority
//
// It runs until it is stopped. It uses nothing of the other examples.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// onPut is what this program does with an object a server pushes: it
// prints it. A real one would store it. Returning nil tells the server we
// have it; a *kmipkit.Refusal would refuse it.
func onPut(put *kmipkit.PutRequest) *kmipkit.Refusal {
	// The object is an item: a Symmetric Key, with its Key Material
	// somewhere inside. Wipe erases this program's copy of the key.
	defer put.Wipe()
	material, _ := put.Object.Find(kmipkit.TagKeyMaterial).AsBytes()
	fmt.Printf("put: %s (%s, %s, %d bytes of key)\n",
		put.UniqueIdentifier, put.PutFunction, put.Object.Tag, len(material))
	return nil
}

// onNotify is told what changed; a real program would drop its copy.
func onNotify(notification *kmipkit.NotifyRequest) *kmipkit.Refusal {
	// The new values; nil if the server sent none (Len is then 0).
	fmt.Printf("notify: %s (%d attributes changed, %d deleted)\n",
		notification.UniqueIdentifier, notification.Attributes.Len(),
		len(notification.DeletedAttributes))
	return nil
}

func required(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fmt.Fprintf(os.Stderr, "error: %s is not set\n", name)
		os.Exit(1)
	}
	return value
}

func run() error {
	address := os.Getenv("KMIP_LISTEN")
	if address == "" {
		address = "127.0.0.1:5696"
	}

	// Like any TLS server, the listener presents a certificate. It accepts
	// only servers whose own certificate is signed by the authority given and,
	// if that authority signs others too, is for the name of the server: what
	// arrives here is key material to trust.
	var names []string
	if name, given := os.LookupEnv("KMIP_SERVER_NAME"); given {
		names = append(names, name)
	}
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         address,
		CertificateFile: required("KMIP_CERT"),
		KeyFile:         required("KMIP_KEY"),
		CAFile:          required("KMIP_CA"),
		ServerNames:     names,
	})
	if err != nil {
		return err
	}
	defer listener.Close()
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	fmt.Println("listening on", net.JoinHostPort(host, strconv.Itoa(int(listener.Port()))))

	handler := &kmipkit.Handler{OnPut: onPut, OnNotify: onNotify}
	for {
		connection, err := listener.Accept()
		if errors.Is(err, kmipkit.StatusTimeout) {
			// Nobody connected in the accept timeout (5 minutes unless told
			// otherwise): the listener is still usable, accept again.
			continue
		}
		if errors.Is(err, kmipkit.StatusTLS) {
			// A peer that was not accepted: the listener is still usable.
			fmt.Fprintln(os.Stderr, "not accepted:", err)
			continue
		}
		if errors.Is(err, kmipkit.StatusListenerClosed) {
			// Another goroutine closed it: the end of accepting.
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Println("connection from", connection.Peer())
		// Answers every request until the server closes the connection.
		how, err := connection.Serve(handler)
		if err != nil {
			fmt.Fprintln(os.Stderr, "the connection failed:", err)
		} else {
			fmt.Println("the connection ended:", how)
		}
		connection.Close()
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
```

```bash
export KMIP_LISTEN=127.0.0.1:15696
export KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem
go run ./examples/listener
```

A server that connects, pushes a 256-bit key with *Put*, says with
*Notify* that its state changed, and closes, makes it print (the tests of
the binding play that server, with the library's own client, and compare;
the ports differ from run to run):

<!-- go-output: listener -->
```text
listening on 127.0.0.1:15696
connection from 127.0.0.1:41822
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 0 deleted)
the connection ended: CLOSED
```

`connection.Serve(handler)` reads each request, calls the handler, writes
the response and returns when the server closes the connection
(`ServeEndClosed`) or gives the roles back (`ServeEndRolesRestored`).
A `ServeEnd` prints as `CLOSED` or `ROLES_RESTORED`, the names Java and
Python give them.

### What a handler's function does

| The function | The server is answered |
|---|---|
| returns `nil` | Success. |
| returns `&kmipkit.Refusal{Reason: ..., Message: ...}` | *Operation Failed* with that *Result Reason* (a `kmipkit.ResultReason`; `0` is *General Failure*) and message. |
| panics | *Operation Failed*, *General Failure*, with the fixed message `the client failed to handle the request`. The connection goes on. |
| was not set (`nil`) | *Put* and *Notify*: *Operation Not Supported*. The others: the library's own answer. |

The value of a panic may say what the server should not know (a path, a
key), so it is not sent. It is logged instead, with the stack of the
panic, on the default `log/slog` logger at `Error`: the message
`a handler failed; the request is refused` and the attributes
`package=kmipkit`, `panic` (the value) and `stack`. `slog.SetDefault`
says where that goes. A function that wants the server to read a reason
returns a `Refusal` of its own.

`Serve` and `Respond` use the functions the `Handler` has when they start: a
change of them is for the next call.

The request a function receives (`*kmipkit.PutRequest`,
`*kmipkit.NotifyRequest`) is Go memory: it stays valid after the function
returns. An object that arrives in a *Put* is key material, now in Go's
memory, which Go does not erase: `put.Wipe()` does
([secrets](safety.md#secrets)). `kmipkit.ObjectKeyBytes(object, version)`
or `object.Find(kmipkit.TagKeyMaterial)` reads its bytes.

`OnMessage`, if set, is told the KMIP version of each message the server
sends, before the other functions are called for its requests: a *Put* or
a *Notify* is written in that version, which `kmipkit.ObjectKeyBytes`
needs. It answers nothing; a panic in it is logged as above, and the
serving goes on.

The functions run on the goroutine that called `Serve`, inside that call:
[what they may do](safety.md#functions-the-library-calls).

### What the listener accepts

A listener is a TLS server, made by `kmipkit.Listen` with
`*kmipkit.ListenerOptions`. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `Listen` fails with `StatusConfiguration`. Whoever has no
certificate of that authority does not get in: what arrives here is key
material to trust. `InsecureAcceptAnyone` accepts whoever connects, for
tests; `options.VerifiesClients()` says whether a listener with the options
asks for that certificate: true unless it is set (from 1.4.0 on).

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `ServerNames` (from
> 1.6.0 on), or give an authority that signs nothing else.

```go
func onlyTheKMS(options *kmipkit.ListenerOptions) {
	options.CAFile = "kms-ca.pem"
	options.ServerNames = []string{"kms-1.example.com", "kms-2.example.com"}
	options.CRLFile = "kms-ca.crl"
}
```

`ServerNames` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `AllowCommonName`, in its *Common Name*
if it has no host name there.

`CRLFile`, or `CRLPEM` in memory, has the revocation lists of the authorities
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

Every field of `ListenerOptions` and its default is in
[settings](settings.md#a-listener); TLS is OpenSSL's, as for a client, with
the versions and cipher suites the
[Rust guide](../rust/server-requests.md#what-the-listener-accepts) says.

In JSON or XML, the listener writes its answers in the forms of the
standard and reads every form the KMIP Profiles define. A server that reads
only some forms is answered in those with `ListenerOptions.Naming`: the
same choices a client makes with its settings
([profiles.md](../profiles.md#in-each-language)), as the flags of a
`*kmipkit.Naming` ([settings](settings.md#naming)):

```go
func listenForJSON(options *kmipkit.ListenerOptions) (*kmipkit.Listener, error) {
	options.Encoding = kmipkit.EncodingJSON
	options.Naming = &kmipkit.Naming{
		MaskNumbers:             true, // masks as numbers
		HexadecimalEnumerations: true, // enumeration values in hexadecimal
		Vendors:                 []string{"Cosmian KMS"},
	}
	return kmipkit.Listen(options)
}
```

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`InsecureAcceptAnyone`), the certificate, its dates and its authority are
looked at each time. This is in the native library, which `go get` does not
bring: the `kmipkit_c` the program runs with has to be 1.5.1 or newer. An
older one of the same ABI loads too, and does not do it.

A server that is not accepted makes `listener.Accept()` fail with an
`*Error` of the kind `StatusTLS`, and an accept timeout (5 minutes unless
`ListenerOptions.AcceptTimeout` says otherwise) with one of the kind
`StatusTimeout`, whose hint says "accept again": the listener is still
usable either way, and the example goes on to the next connection. With an
`AcceptTimeout` of `kmipkit.NoWait` it does not wait: it takes a server that has
already connected, or fails with `StatusTimeout` at once.
`StatusListenerClosed` is the end: another goroutine closed the listener.

`connection.Peer()` (the address, as text) and
`connection.PeerCertificate()` (DER, or `nil`; `x509.ParseCertificate`
reads it) tell servers apart. From 1.3.0 on both answer in any goroutine,
inside a function of the handler too, and once the connection is closed;
before, they gave `""` and `nil` there. `listener.Port()` is the port it
listens on, for an address given with port 0, and `listener.Address()` the whole
address (`"127.0.0.1:5697"`, from 1.4.0 on).

### More than one server at a time

`Accept` hands out one connection, and `Serve` stays on it until it ends.
To serve several at once, give each connection to a goroutine. One
`Handler` can serve them all; its functions are then called from each
goroutine and must be safe for that.

```go
func listenToMany(listener *kmipkit.Listener, handler *kmipkit.Handler) error {
	for {
		connection, err := listener.Accept()
		if errors.Is(err, kmipkit.StatusTimeout) || errors.Is(err, kmipkit.StatusTLS) {
			continue // nobody connected, or a server that was not accepted
		}
		if errors.Is(err, kmipkit.StatusListenerClosed) {
			return nil // closed by another goroutine: the end
		}
		if err != nil {
			return err
		}
		go func() {
			defer connection.Close()
			if _, err := connection.Serve(handler); err != nil {
				log.Printf("%s: %v", connection.Peer(), err)
			}
		}()
	}
}
```

Each goroutine in `Serve` waits in C and holds an OS thread for as long as
its connection lasts ([what blocks in C](concurrency.md#what-blocks-in-c)):
as many threads as servers connected.

### The handshake apart

`Accept` does two things: it waits for a server to connect, and makes
the TLS handshake with it. The handshakes of several servers go on beside each other: one that
connects and says nothing holds no other. From 1.4.0 on `Incoming` only waits, and
gives an `*Incoming`, for a program that looks at who connected first: its `Peer()`
is the address of the server, and its
`Handshake()`, in a goroutine of its own, gives the `*Connection`:

```go
func serveNext(listener *kmipkit.Listener, handler *kmipkit.Handler) error {
	incoming, err := listener.Incoming()
	if err != nil {
		return err
	}
	go func() {
		connection, err := incoming.Handshake()
		if err != nil {
			log.Printf("%s: %v", incoming.Peer(), err)
			return
		}
		defer connection.Close()
		if _, err := connection.Serve(handler); err != nil {
			log.Printf("%s: %v", connection.Peer(), err)
		}
	}()
	return nil
}
```

`Incoming` fails as `Accept` does, but for the handshake. `Close` of an
`*Incoming` whose handshake was not made closes its connection, and `Closed()`
says whether the handshake can no longer be made.

`incoming.Fd()`, from 1.6.0 on, is the number of its socket, for
`syscall.SetsockoptInt` of what the listener has no setting for. The socket
stays the library's: do not close it, read from it or write to it,
nor use it after the handshake.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.ReadExactly(n)` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```go
// balanced is the next server that came through the balancer.
func balanced(listener *kmipkit.Listener) (*kmipkit.Connection, error) {
	incoming, err := listener.Incoming()
	if err != nil {
		return nil, err
	}
	defer incoming.Close()
	start, err := incoming.ReadExactly(16)
	if err != nil {
		return nil, err
	}
	length := int(start[14])<<8 | int(start[15])
	if string(start[:12]) != "\r\n\r\n\x00\r\nQUIT\n" || length > 512 {
		return nil, errors.New("it did not come through the balancer")
	}
	// The addresses are in what this gives.
	if _, err := incoming.ReadExactly(length); err != nil {
		return nil, err
	}
	return incoming.Handshake()
}
```

The first of these reads starts the time of the handshake (`HandshakeTimeout`),
which is for all of them and the handshake together. Past it, the read fails
with an
error of kind `StatusTimeout`; if the other end closes the connection before, with
one of kind
`StatusConnection`. After either the connection is of no use: close it.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

### Stopping

`listener.Close()`, from any goroutine, stops a loop that accepts: an
`Accept` that waits is interrupted within a few milliseconds (the library
looks every 10 ms), whatever the `AcceptTimeout`, and fails with
`StatusListenerClosed`; so does every `Accept` after it. `Close` waits for
that `Accept` to return, then releases the port, and `listener.Closed()` is
true from then on. The connections already
accepted are not touched: `connection.Close()`, from another goroutine, ends
its `Serve`, which fails with `StatusConnection` at once (or when the
function of the handler it is in returns), and waits for that. A function of
the handler may call it for its own connection: it returns at once, and `Serve`
fails when that function has returned. `ClosedHere` of the error is true in
both cases: the program closed the connection, it was not lost. A context does
not interrupt `Accept` or `Serve`, which wait in C; `Close` is the way, and a
context can say when:

```go
func acceptUntilDone(ctx context.Context, listener *kmipkit.Listener, handler *kmipkit.Handler) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		connection, err := listener.Accept()
		if errors.Is(err, kmipkit.StatusTimeout) || errors.Is(err, kmipkit.StatusTLS) {
			continue // nobody connected, or a peer that was not accepted
		}
		if errors.Is(err, kmipkit.StatusListenerClosed) {
			return nil // the context ended: Close was called
		}
		if err != nil {
			return err
		}
		if _, err := connection.Serve(handler); err != nil {
			log.Printf("%s: %v", connection.Peer(), err)
		}
		connection.Close()
	}
}
```

The servers whose handshake was under way when the listener is closed are closed.
`ListenerOptions.Timeout` bounds how long `Serve` waits for
a server's next request (30 seconds unless said otherwise; negative: for
ever): past it, `Serve` fails with `StatusTimeout`. So it does when a whole
message takes longer than `ListenerOptions.MessageTimeout` (120 seconds, or
`Timeout` if that is longer; no limit if that is off), however its bytes are
spread.

## Answering on the client's connection

A server can also send its requests on a connection the client opened,
after the two exchange roles with *Set Endpoint Role*. `client.Serve` asks
for the exchange and answers until the server gives the role back or
closes:

```go
func serveOnClient(client *kmipkit.Client, handler *kmipkit.Handler) error {
	how, err := client.Serve(handler)
	if err != nil {
		return err
	}
	switch how {
	case kmipkit.ServeEndRolesRestored:
		fmt.Println("the client can send requests again")
	case kmipkit.ServeEndClosed:
		fmt.Println("the server closed the connection")
	}
	return nil
}
```

It needs a connection straight over TLS that stays open (the default):
over HTTPS, with a connection per request (`ConnectionPerRequest`) or over
a [transport of the program's](connecting.md#custom-transports) that is no
`Responder`, it fails with `StatusConfiguration` before anything is sent. Waiting for each
request is subject to the client's timeout: make the client with
`Timeout: -1` to wait for as long as it takes. The client is busy
meanwhile: its other methods and `Close` wait for `Serve` to return.

## Customising the Query answer

By default the library answers *Query* with the five operations above and
every object type of the connection's KMIP version. `OnQuery` receives that
answer, filled, and changes what it wants:

```go
func namedHandler() *kmipkit.Handler {
	return &kmipkit.Handler{
		OnQuery: func(query *kmipkit.QueryRequest, version kmipkit.Version, answer *kmipkit.QueryResponse) *kmipkit.Refusal {
			name := "my client"
			answer.VendorIdentification = &name
			return nil
		},
	}
}
```

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 1.7.0 on.

## Answering Discover Versions and Set Endpoint Role

From 1.7.0 on, `OnDiscoverVersions` answers *Discover Versions* and `OnSetEndpointRole`
*Set Endpoint Role*, as `OnQuery` answers *Query*.

The first starts from the versions of the library that the server lists, or all if it
lists none, and may leave some out; with another, the server is told *General Failure*.

The second is asked to take a role, and the roles of the request and of the answer are
**of this program**, not of the server. The end that is the client sends the next
request. An example, while `client.Serve` answers a server:

1. The server has no more to send, and asks this program to be the client
   (`EndpointRoleClient`).
2. If the answer is `EndpointRoleClient`, as the library's is, this program is the client
   again: `client.Serve` ends with `ServeEndRolesRestored`, and the next request is this program's
   to send.
3. If the function refuses, or answers `EndpointRoleServer`, this program goes on as the
   server: `client.Serve` does not end, and the next request is still the other end's.

A refusal leaves the role as it was, and what counts is the role at the end of the
message. If a server asks twice in one message, and this program takes the role of the
client in the first and refuses the second, it is the client.

This handler says only the newest version, and does not take the role back:

```go
func newerHandler() *kmipkit.Handler {
	return &kmipkit.Handler{
		OnDiscoverVersions: func(asked *kmipkit.DiscoverVersionsRequest, version kmipkit.Version, answer *kmipkit.DiscoverVersionsResponse) *kmipkit.Refusal {
			if len(answer.ProtocolVersions) > 1 {
				answer.ProtocolVersions = answer.ProtocolVersions[:1] // the newest of them alone
			}
			return nil
		},
		OnSetEndpointRole: func(asked *kmipkit.SetEndpointRoleRequest, version kmipkit.Version, answer *kmipkit.SetEndpointRoleResponse) *kmipkit.Refusal {
			return &kmipkit.Refusal{Reason: kmipkit.ResultReasonPermissionDenied, Message: "not now"}
		},
	}
}
```

## Carrying the messages yourself

For a program that carries the messages itself, `kmipkit.Respond(handler,
request)` turns one request message, in TTLV, into its response message,
without touching a connection:

```go
func answer(handler *kmipkit.Handler, requestMessage []byte) ([]byte, error) {
	reply, role, err := kmipkit.Respond(handler, requestMessage)
	if err != nil {
		return nil, err
	}
	_ = role // the role this end has after the message (EndpointRoleClient...)
	return reply, nil
}
```

`kmipkit.RespondWith` takes a `*kmipkit.RespondOptions` too: `TimeStamp`, the
*Time Stamp* of the response (zero: now), and `MaxMessageSize` and `MaxDepth`,
the limits the request is read with (0: 16 MiB and 64 levels). A request over
them is answered with *Invalid Message*.
The request may have 262,144 items, or one for each 64 bytes of
`MaxMessageSize` if that is more. `MaxMessageItems`, from 1.6.0 on, sets it. From 1.6.0 on the
answer has at most the bytes that the *Maximum Response Size* of the
request says, and at most `MaxMessageSize`, or 64 KiB if that is more: what
does not fit is refused with *Response Too Large*.

On a connection of a listener, `Receive()` and `Reply(response)` do what `Serve`
does, one message at a time: for a program that does something between two of
them. `Receive` returns nil when the server closed the connection. The times and
the limits are those of the listener.

```go
func serveByHand(connection *kmipkit.Connection, handler *kmipkit.Handler) error {
	for {
		request, err := connection.Receive()
		if err != nil || request == nil {
			return err
		}
		response, _, err := kmipkit.Respond(handler, request)
		if err != nil {
			return err
		}
		if err := connection.Reply(response); err != nil {
			return err
		}
	}
}
```

Over HTTPS each request chooses its encoding: `Encoding` says that of the last
one received, which its answer goes in, also in a function of the handler. It
is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With
`ListenerOptions.HandOverUnreadable`, `Receive` gives an error of kind
`StatusInvalidResponse`, as it does without HTTPS, and the connection goes on:
answer with `Reply`, and receive again. `Serve` ends with that error,
unanswered; after `Reply` it can be called again. The answer to give is that
of `Respond` to what is not KMIP, *Invalid Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then `Receive` and `Serve`
fail with the kind `StatusHTTP`, and the connection is over: the next
`Receive` gives nil.

All of it is from 1.5.0 on.

`Respond` also makes a `Transport` that answers like a client
([connecting](connecting.md#custom-transports)), which is how a test
plays a server without one.

## Limits

- **Blocking only.** `AsyncPool` does not answer the server's requests.
- **Credentials in the server's requests are not looked at.** The server is
  authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests was
  at hand: the tests play the server's part with the library's own client,
  over real TLS on the loopback interface.
