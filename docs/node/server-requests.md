# Answering the server: Put, Notify, Query

Part of the [Node.js guide](../node.md).

A KMIP server can send requests to a client: *Put* gives it an object,
*Notify* tells it that attributes of an object changed, and *Query* and
*Discover Versions* ask what it supports. The program says what to do with
*Put* and *Notify* in a `Handler`; the library answers the rest and writes
the responses. The requests arrive over a connection that the server opens to
a `Listener` of the program, or over the client's own connection after the
two exchange roles.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. Unless the program reads them, the library ignores them, or, if one
is marked critical, refuses the whole message with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed.

To read them (from 1.5.0 on), set `onMessageExtensions` of the handler. It is
called once for each request that has any, before any request of the message is
performed, with the operation, the array of its extensions (each a
`MessageExtension`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. It
returns the extensions to put in the response, or nothing. If it does not
understand one that is critical, it throws `Refusal` with
`ResultReason.UNKNOWN_MESSAGE_EXTENSION`, and the whole message is refused; the
same refusal when none is critical means that they are ignored. Any other
refusal refuses the whole message.

```js
const handler = {
  onMessageExtensions(operation, extensions, version) {
    for (const extension of extensions) {
      if (extension.vendorIdentification === 'acme') {
        console.log(extension.vendorExtension);
      } else if (extension.criticalityIndicator) {
        throw new Refusal(ResultReason.UNKNOWN_MESSAGE_EXTENSION);
      }
    }
  },
};
```

| To | Read |
|---|---|
| Accept the connections a server opens | [Running a listener](#running-a-listener) |
| Know what the functions of a handler may do | [What a handler does](#what-a-handler-does) |
| Choose the address and certificates | [What the listener accepts](#what-the-listener-accepts) |
| Answer on the client's own connection | [On the client's connection](#answering-on-the-clients-connection) |
| Change the answer to *Query* | [Customising the Query answer](#customising-the-query-answer) |
| Answer messages carried some other way | [Carrying the messages yourself](#carrying-the-messages-yourself) |
| Know what is not done | [Limits](#limits) |

## Running a listener

[`examples/listener.ts`](../../bindings/node/examples/listener.ts) accepts
the connections a server opens and prints what it is sent. A loop that serves
several servers at once, and ends when the listener is closed:

```ts
import {
  type AcceptedConnection,
  Listener,
  ListenerClosed,
  TimeoutFailure,
  TlsError,
} from 'kmipkit';

const listener = await Listener.bind({
  address: '0.0.0.0:5697',
  certificateFile: 'listener.pem',
  keyFile: 'listener.key',
  caFile: 'servers-ca.pem', // who signed the servers to accept
  serverNames: ['kms.example.com'], // and which of its certificates they have
});
process.once('SIGTERM', () => void listener.close());

async function serve(connection: AcceptedConnection): Promise<void> {
  try {
    await connection.serve(handler); // until the server closes the connection
  } catch (error) {
    console.error(connection.peer, String(error)); // this connection only
  } finally {
    await connection.close();
  }
}

for (;;) {
  try {
    void serve(await listener.accept()); // and accept the next one
  } catch (error) {
    if (error instanceof ListenerClosed) break; // the end of accepting
    // Nobody connected for a while, or one that was not accepted: go on.
    if (error instanceof TimeoutFailure || error instanceof TlsError) continue;
    throw error;
  }
}
```

- `accept()` does the TLS handshake and gives an `AcceptedConnection`, with
  `peer` (the address of the server) and `peerCertificate` (in DER). The
  handshakes of several servers go on beside each other: one that connects and says
  nothing holds no other.
- From 1.5.1 on, every connection makes a whole handshake: the listener keeps
  no TLS session and gives no ticket for one. Unless it accepts anyone
  (`insecureAcceptAnyone`), the certificate, its dates and its authority are
  looked at each time. This is in the native library: the one inside the
  package does it, and one of your own ([which is
  used](install.md#how-the-library-is-found)) has to be `kmipkit_c` 1.5.1 or
  newer.
- `incoming()`, from 1.4.0 on, only waits for a server to connect, and gives an
  `Incoming`: its `peer` is the address of the server, and its
  `handshake()` gives the `AcceptedConnection`: for a program that looks at who
  connected first. `close()` of one whose handshake was not made closes its connection,
  and `closed` says whether the handshake can no longer be made.
- `serve(handler)` gives a `ServeEnd`: the server closed the connection
  (`CLOSED`), or gave the roles back (`ROLES_RESTORED`).
- `listener.close()` ends the `accept` that waits, and releases the port. The
  connections accepted before go on: `connection.close()` ends each. Its
  `serve` fails with a `ConnectionFailure` whose `closedHere` is true: the
  program closed the connection, it was not lost. A function of the handler may
  call it for its own connection: it does not wait, and `serve` fails when that
  function has ended.
  `listener.closed` and `connection.closed` say whether `close` was called.

`incoming.socket`, from 1.6.0 on, is the number of its socket (a file descriptor
or, on Windows, a `SOCKET`), for an option that the listener has no setting for.
It is for a native module: Node.js sets no option of a socket it did not open.
The socket stays the library's: do not close it, read from it or write to it,
nor use it after the handshake.

## Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.readExactly(length)` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```ts
import type { AcceptedConnection, Listener } from 'kmipkit';

const signature = Buffer.from('\r\n\r\n\0\r\nQUIT\n');

/** The next server, or null if it did not come through the balancer. */
async function balanced(listener: Listener): Promise<AcceptedConnection | null> {
  using incoming = await listener.incoming();
  const start = await incoming.readExactly(16);
  const length = start.readUInt16BE(14);
  if (!start.subarray(0, 12).equals(signature) || length > 512) return null;
  const rest = await incoming.readExactly(length); // the addresses are here
  return await incoming.handshake();
}
```

The first of these reads starts the time of the handshake (`handshakeTimeoutMs`),
which is for all of them and the handshake together. Past it, the read fails
with a
`TimeoutFailure`; if the other end closes the connection before, with
a `ConnectionFailure`. After either the connection is of no use: close it.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

## What a handler does

A `Handler` is an object, or an instance of a class, with a function for each
operation to answer:

| Function | Is given | To accept | To refuse |
|---|---|---|---|
| `onPut(request)` | a `PutRequest`: `uniqueIdentifier`, `putFunction` (`PutFunction.NEW` or `REPLACE`), `replacedUniqueIdentifier`, `object`, `attributes` | return | throw `new Refusal(reason, message)` |
| `onNotify(request)` | a `NotifyRequest`: `uniqueIdentifier`, `attributes` (those that changed), `deletedAttributes` | return | the same |
| `onQuery(request, version, response)` | a `QueryRequest`, the KMIP version, and the library's answer | return nothing, or another `QueryResponse` | the same |
| `onDiscoverVersions(request, version, response)`, `onSetEndpointRole(request, version, response)` | the same, of a *Discover Versions* and of a *Set Endpoint Role* ([below](#answering-discover-versions-and-set-endpoint-role)) | the same | the same |
| `onMessage(version)` | the KMIP version of each message, before the others | | nothing waits for it |
| `onMessageExtensions(operation, extensions, version)` | the *Message Extensions* of a request, before the requests of the message | nothing, or an array of those to answer with | `throw new Refusal(reason, message)` |

- They may be asynchronous: the answer to the server waits for the promise.
- A function that is not there is refused as not supported (*Put*, *Notify*)
  or answered by the library (the others).
- What they are given is a copy, key material included: it may be kept, and
  is then the program's to erase (`request.object?.dispose()`).
- `Refusal` answers with that *Result Reason* (`ResultReason`) and *Result
  Message*.
- **Any other error** is answered as *General Failure* with a fixed message.
  Its own text is not sent, because it may tell the server what it should not
  know. It is a warning of the process (`KmipkitWarning`).
- They cannot use the client or the connection that is serving: a
  `StateError`. They can close the connection.

A batch of the server stops at the first request that fails, unless it asks
to continue; one that asks to undo is refused whole.

## What the listener accepts

`ListenerOptions`:

| Option | Default | Meaning |
|---|---|---|
| `address` | required | Where to listen: `'0.0.0.0:5697'`, or `'127.0.0.1:0'` for any free port (`listener.port` says which, and `listener.address` gives the whole address, from 1.4.0 on) |
| `certificateFile` and `keyFile`, or `certificatePem` and `keyPem`, or `pkcs12` and `pkcs12Password` | required | The certificate the listener presents |
| `keyPassphrase` | none | The passphrase of the private key |
| `caFile`, `caFiles` (a list) or `caPem` | required | The authorities whose servers are accepted. A revocation list in them is refused by `Listener.bind`: nobody would look at it |
| `serverNames` (a list) | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses. From 1.6.0 on |
| `allowCommonName` | false | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `crlFile`, `crlFiles` (a list), `crlPem` | none: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in. The lists of all three count. From 1.6.0 on |
| `maxHandshakes`, `maxHandshakesPerAddress` | 64, 16 | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). 0 is the default. From 1.6.0 on |
| `insecureAcceptAnyone` | `false` | Accept whoever connects. For tests only: what arrives is key material to trust. `verifiesClients(options)` says whether a listener with the options asks for a certificate: true unless this is set (from 1.4.0 on). |
| `encoding`, `https`, `httpsPath` | TTLV over TLS | What the servers speak. A path turns `https` on by itself |
| `timeoutMs` | 30 seconds | How long to wait for a server to speak |
| `acceptTimeoutMs` | 5 minutes | How long `accept` waits before a `TimeoutFailure`; accept again. 0 does not wait: it takes a server that has already connected |
| `handshakeTimeoutMs` | `timeoutMs`, and 30 seconds at most | The longest a whole TLS handshake may take. Negative: each read and write has `timeoutMs`, and `accept` makes one handshake after another |
| `messageTimeoutMs` | 120 seconds, or `timeoutMs` if that is longer; none if that is off | The longest a whole message may take, so that who sends a byte now and then cannot hold a connection |
| `minimumTlsVersion` | TLS 1.2 | The oldest TLS accepted |
| `cipherList`, `cipherSuites` | Mozilla's "intermediate" list | The TLS 1.2 and TLS 1.3 suites accepted |
| `maxMessageSize`, `maxDepth` | 16 MiB, 64 | The largest and most deeply nested message accepted |
| `maxMessageItems` | 262,144, or one for each 64 bytes of `maxMessageSize` if that is more | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `naming` | the standard's forms | How the answers are written in JSON and XML ([`Naming`](settings.md#naming)) |
| `handOverUnreadable` | `false` | Whether the program is told of a request over HTTPS whose JSON or XML cannot be read, to answer it itself, instead of its being answered `400 Bad Request`. From 1.5.0 on. |

A negative time is no limit. A time of 0 is refused, but in `acceptTimeoutMs`,
where it does not wait.

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `serverNames` (from
> 1.6.0 on), or give an authority that signs nothing else.

```ts
import type { ListenerOptions } from 'kmipkit';

const onlyTheKms: ListenerOptions = {
  address: '0.0.0.0:5697',
  certificateFile: 'listener.pem',
  keyFile: 'listener.key',
  caFile: 'kms-ca.pem',
  serverNames: ['kms-1.example.com', 'kms-2.example.com'],
  crlFile: 'kms-ca.crl',
};
```

`serverNames` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `allowCommonName`, in its *Common Name*
if it has no host name there.

`crlFile`, or `crlPem` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`maxHandshakes`), and
16 from one address (`maxHandshakesPerAddress`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

## Answering on the client's connection

A server may ask a client for the roles to be exchanged (*Set Endpoint
Role*), and then send its requests over the same connection.
`client.serve(handler)` does that, and gives the `ServeEnd`. It needs a
connection straight over TLS that stays open: over HTTPS, with
`Connection.PER_REQUEST` or over a
[transport of the program](connecting.md#custom-transports) without `receive`
and `reply`, it is a `ConfigurationError` before anything is sent. Waiting for
each request is subject to the client's timeout (30 seconds): connect with a
negative `timeoutMs` to wait for as long as it takes.

## Customising the Query answer

```ts
import { type Handler, QueryResponse } from 'kmipkit';

const described: Handler = {
  onQuery: (_request, _version, response) =>
    new QueryResponse({ ...response, vendorIdentification: 'payments-service 4.2' }),
};
```

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 1.7.0 on.

## Answering Discover Versions and Set Endpoint Role

From 1.7.0 on, `onDiscoverVersions` answers *Discover Versions* and `onSetEndpointRole`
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

```ts
import { DiscoverVersionsResponse, type Handler, Refusal, ResultReason } from 'kmipkit';

const newer: Handler = {
  onDiscoverVersions: (_request, _version, response) =>
    new DiscoverVersionsResponse({
      ...response,
      protocolVersions: response.protocolVersions?.slice(0, 1) ?? null, // the newest of them alone
    }),
  onSetEndpointRole: () => {
    throw new Refusal(ResultReason.PERMISSION_DENIED, 'not now');
  },
};
```

## Carrying the messages yourself

`respond(handler, message)` answers one request message (TTLV) and gives
`response`, the message to send back, and `role`, the `EndpointRole` that the
client has after it: for a program that receives the messages in its own way.
A third argument, a `RespondOptions`, has `timeStamp`, the *Time Stamp* of the
response in seconds since 1970 (not given: now), and `maxMessageSize` and
`maxDepth`, the limits the request is read with (not given: 16 MiB and 64
levels). A request over them is answered with *Invalid Message*.
The request may have 262,144 items, or one for each 64 bytes of
`maxMessageSize` if that is more. `maxMessageItems`, from 1.6.0 on, sets it. From 1.6.0 on the
answer has at most the bytes that the *Maximum Response Size* of the
request says, and at most `maxMessageSize`, or 64 KiB if that is more: what
does not fit is refused with *Response Too Large*.

On a connection of a listener, `receive()` and `reply(response)` do what `serve`
does, one message at a time: for a program that does something between two of
them. `receive()` gives null when the server closed the connection. The times
and the limits are those of the listener.

```ts
import { type AcceptedConnection, type Handler, respond } from 'kmipkit';

async function serveByHand(connection: AcceptedConnection, handler: Handler) {
  for (;;) {
    const request = await connection.receive();
    if (request === null) return;
    await connection.reply((await respond(handler, request)).response);
  }
}
```

Over HTTPS each request chooses its encoding: `encoding` says that of the last
one received, which its answer goes in, also in a function of the handler. It
is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With
`ListenerOptions.handOverUnreadable`, `receive()` fails with an
`InvalidResponse`, as it does without HTTPS, and the connection goes on:
answer with `reply`, and receive again. `serve` ends with that error,
unanswered; after `reply` it can be called again. The answer to give is that
of `respond` to what is not KMIP, *Invalid Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then `receive()` and
`serve` fail with an `HttpError`, and the connection is over: the next
`receive()` gives null.

All of it is from 1.5.0 on.

`respond` also serves to test a handler, without a network:

<!-- node-example: bindings/node/tests/guide.ts#handler -->
```ts
const received = new Map<string, Item | null>();
const handler: Handler = {
  onPut(request) {
    if (request.putFunction === PutFunction.REPLACE) {
      throw new Refusal(ResultReason.PERMISSION_DENIED, 'keys are not replaced here');
    }
    received.set(String(request.uniqueIdentifier), request.object ?? null); // a copy, to keep
  },
};
// The server's side of it, in this process: a client whose messages the handler answers.
const server = await Client.over(
  { exchange: async (request) => (await respond(handler, request)).response },
  Version.V2_1,
);
const object = symmetricKey({
  keyFormatType: KeyFormatType.RAW,
  keyMaterial: Buffer.alloc(32),
});
await server.put({ uniqueIdentifier: 'key-1', putFunction: PutFunction.NEW, object });
try {
  await server.put({
    uniqueIdentifier: 'key-2',
    putFunction: PutFunction.REPLACE,
    replacedUniqueIdentifier: 'key-1',
    object,
  });
} catch (error) {
  if (!(error instanceof ServerError)) throw error;
  console.log(valueName(Tag.RESULT_REASON, error.resultReason), error.resultMessage);
}
await server.close();
console.log([...received.keys()]);
```

<!-- node-output: guide#handler -->
```text
Permission Denied keys are not replaced here
[ 'key-1' ]
```

## Limits

- An `AsyncPool` does not answer the server's requests: use a listener, or a
  client of its own.
- Credentials in the server's requests are not looked at: TLS authenticates
  the server when the connection is opened.
- Vendor fields in the server's requests are not kept
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests was
  at hand: the tests play its part with the library's own client.
