# Pools and the event loop

Part of the [Node.js guide](../node.md).

No call that waits for the server blocks the event loop: each gives a
promise, and runs on a thread of the library. What a program chooses is how
many connections it has.

| | A `Client` | An `AsyncPool` | A `Pool` |
|---|---|---|---|
| Connections | 1 | up to `size` | up to `size` |
| Many requests at once | one after the other, in the order of the calls | as many as `size` at once; the rest wait for their turn | one for each client lent |
| For | A script, a job, a program with little to do | **A server**, and anything with many requests | Several requests that need the same connection, and the [envelope](envelope.md)'s fields |
| Has | every operation | every operation | `acquire`, `tryAcquire` and `use`, which lend clients |

## The asynchronous pool

[`async-pool.ts`](../../bindings/node/examples/async-pool.ts) is a whole
program.

```ts
import { AsyncPool } from 'kmipkit';

const kms = await AsyncPool.connect(options, 8); // one for the program, made when it starts
try {
  const sealed = await Promise.all(
    ['one', 'two', 'three'].map((text) => kms.encrypt(key, Buffer.from(text))),
  );
  console.log(sealed.length);
} finally {
  await kms.close(); // waits for what was sent
}
```

- `AsyncPool.connect` opens the first connection and agrees on the version;
  the others are opened when they are needed, and opened again when they are
  lost. `AsyncPool.connect(options, 8, { signal })`, from 1.6.0 on, ends with a
  `CancelledError` when the `AbortSignal` is aborted.
- A few connections serve many requests: start with 4 to 8, and look at
  how long requests wait (`EventKind.POOL_WAITED` of the
  [trace](diagnostics.md#tracing-every-exchange), or the
  [metrics](telemetry.md)) before asking for more. A server may limit how many
  it accepts.
- A request waits for a connection until 30 seconds pass without any coming back, or
  what `poolWaitMs` says, and then it is a `PoolTimeout`.
- `size`, `idle`, `inUse` and `inFlight` say how the pool is now. `inFlight` can
  still count a request for a moment after its promise resolves: `close()` is
  what waits for all of them. Once it is closed, `size` is as before and the rest are 0.
- `send`, `sendRaw`, `batch.send`, `retire`, `detectProfile`,
  `validateRequest` and `previewRequest` are there too. `serve` is not: it
  needs a connection of its own.
- `sendOperation` and `exchange` send
  [a payload you write yourself](requests.md#a-payload-you-write-yourself) and
  [a message already encoded](requests.md#a-message-already-encoded), and
  `acquire` gives [one connection to keep](#keeping-one-connection).
- `close()` closes the clients taken with `acquire`, and waits for every
  request in flight.
- `closeNow()`, from 1.6.0 on, does not wait. The requests under way end as they
  would; those that wait for a connection reject with a `ConfigurationError` and
  are not sent; those made later, with a `StateError`.
- In `Promise.all`, the first request that fails rejects, and the others go
  on: `Promise.allSettled` tells the outcome of each.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
`await pool.acquire()` gives an `AsyncClient`, and its `close()` gives the
connection back. (`pool.get` is the operation *Get*.) From 1.5.0 on.

```ts
import type { AsyncPool } from 'kmipkit';
import { QueryFunction } from 'kmipkit';

async function overOneConnection(pool: AsyncPool, key: string): Promise<void> {
  const client = await pool.acquire();
  try {
    await client.query({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] });
    const answer = await client.get(key);
    console.log(answer.object.describe());
  } finally {
    await client.close();
  }
}
```

- **It is an `AsyncPool` of one connection**, with every method of a pool. Its
  requests go one after the other, however many you send at once.
- **It is one connection less for the others** until it is closed. If all are in
  use, `acquire` waits for one, as long as `Options.poolWaitMs` says.
- **A wait that is cancelled** (`pool.acquire({ signal })`) loses no connection:
  a client that was already on its way goes back by itself.
- **What you change on it is its own** (a credential, the settings, the trace,
  the request hook) and ends when it is closed.
- **If its connection is lost**, or a request of it is cancelled half way, the
  next one opens another, as in a pool. What the server kept of the first is
  gone.
- **Closing it** gives the connection back once its requests in flight end,
  which is when the promise of `close()` is kept. Do not wait for it inside a
  request hook of the pool or of the client: it is a `StateError`. One that is
  lost without closing goes back when the garbage collector takes it.

### Changing the asynchronous pool

`setSettings`, `addCredential`,
`removeCredential`, `addVendor`, `setTrace` and `setRequestHook` act at once,
without a promise, on the requests that take a connection after them.
`settings()` gives the settings, without a promise too.

### The asynchronous pool over a transport of your own

`AsyncPool.over(transport, version)`, with the same `Transport` as a client
([connecting](connecting.md#custom-transports)). It has one connection. The
`signal` that `exchange` receives is aborted when nobody waits for the answer
any more. An exchange may take what `exchangeTimeoutMs` of the transport (from 1.6.0 on; not given, or 0, 120 seconds; negative, no limit)
says, or the `exchangeTimeoutMs` of its
call, which `limitNextExchange` is told before it. A `ConfigurationError` that
`exchange` throws says that nothing was sent, and the transport stays for the
next request.

## A pool that lends clients

[`pool.ts`](../../bindings/node/examples/pool.ts) is a whole program.

```ts
import { CryptographicUsageMask, KeyPurpose, Pool } from 'kmipkit';

const connections = await Pool.connect(options, 4);
await connections.use(async (lent) => {
  const made = await lent.createAesKey(256, KeyPurpose.ENCRYPT, { usage: CryptographicUsageMask.ENCRYPT });
  await lent.activate(made.uniqueIdentifier);
}); // given back here, also after an error
await connections.close();
```

`pool.acquire()` gives a client that `close()` gives back, and `pool.tryAcquire()`
gives `null` instead of waiting. A client that is never closed is never given
back: prefer `use`. What a program changes in a lent client lasts until it is
given back.

`await pool.send(request, call)` (from 1.5.0 on) sends one request, made with the
class of its operation (`new EncryptRequest({...})`), without taking a client:
the pool takes one for it and has it back at the end.

`await pool.validateRequest(request)` and `await pool.previewRequest(request)`
(from 1.4.0 on) check and show a request without a client of the pool: they
need no connection, and send nothing. The request is checked for the KMIP
version the first connection agreed on; before there is one, for the newest of
`Options.versions`
([diagnostics](../diagnostics.md#checking-and-previewing-a-request)).

`pool.close()` closes the clients it lent, each after the call it is in, and
waits for them. A closed pool still says its `size`, and its `idle` and
`inUse` are 0; an `acquire` that waits for a client rejects with a `StateError`. Do not call it, nor `acquire`, inside a function that a call is
waiting for (a request hook): it is a `StateError`. `pool.closeNow()`, from
1.6.0 on, does not wait: the calls under way end as they would, and every other
rejects with a `StateError`.

## One client from several places

The calls of a client wait for each other, in the order they were made, so
`Promise.all` over one client is correct and gains nothing. To change its
[settings](settings.md#changing-a-connected-client) for some requests while
others use it, give them in the `call` of each request.

## Changing the settings of a client

`await client.setSettings(...)` waits for the calls before it, and holds for
those after it.

## Cancelling a request

A request of an `AsyncPool` takes the `signal` of an `AbortController` in its
call, and fails with a `CancelledError` when it is aborted, unless its answer
arrived first:

```ts
import { CancelledError } from 'kmipkit';

try {
  await asyncPool.get(key, { call: { signal: AbortSignal.timeout(2_000) } });
} catch (error) {
  if (!(error instanceof CancelledError)) throw error;
  console.log(error.nothingWasSent ? 'given up' : 'given up; the server may have done it');
}
```

One that was waiting for a connection is not sent. The connection of one
already sent is closed, and the next request opens another. A connection with
nothing under way stays open. **The server may
have done it all the same**: nothing is undone there. To find
out, *Locate* what it made by the name it was given, or read the state of what
it changed, before you send it again
([was anything sent](errors.md#was-anything-sent)).

A `CancelledError` is a `KmipError` of the kind `CANCELLED`. Its
`nothingWasSent` says whether the request had not left, as when the signal was
aborted before the call; and its `cause` is the `reason` of the signal: the
`AbortError` of `abort()`, the `TimeoutError` of `AbortSignal.timeout`, or what
the program gave `abort`. So an `AbortError` thrown as it is comes from something
else that the program aborted with the same signal, a `fetch` for example, and
not from this library. `retire`, `batch.send` and
`detectProfile` take the signal in an object of their own, as last argument:
`batch.send({ signal })`.

Nothing interrupts a request of a `Client`, nor of one lent by a `Pool`: a
`signal` in its call is an error. What bounds it is its time,
`exchangeTimeoutMs`, for the connection or in one `call`.

## Threads

The package makes its own threads, one for each call in progress of a
`Client`, and one for all the requests of an `AsyncPool`; a thread without
work ends after ten seconds. Calls that wait for their turn in a client, or
for a client of a `Pool`, have none: a list of thousands of values opened at
once through a pool of 4 uses 4 threads. What has no such turn takes one for
each call in progress, however many there are: the `accept()` of a listener,
the `serve` of each connection, and `validateRequest` and `previewRequest`
of an `AsyncPool`. A call for which the system gives no
thread rejects, and nothing was sent. The threads are not those of libuv
(`UV_THREADPOOL_SIZE` does not matter), so a slow KMS does not hold up files
or DNS.

A listener has 64 servers at most between connecting and the end of their
handshake, and 16 from one address, those of `incoming()` too
([`maxHandshakes`](server-requests.md#what-the-listener-accepts), from 1.6.0
on). The connections it has let in have no such limit: the program says how many
it serves at once.

What runs on the event loop is short: checking and copying the arguments,
and copying the answer. What asks nothing of the network is synchronous:
`Item`, `Attributes`, `Envelope.info`, the profiles. So is what reads a small
file: `Envelope.infoFile`, `Profile.fromFile`.

**Worker threads.** Each loads the package for itself; the native library is
one for the process. An object of the package cannot be sent to another
thread: connect in each. Close what a worker opened before it ends. One that
is terminated, or calls `process.exit()`, during a call does no harm to the
rest of the process: the call goes on without it until it ends, a request
hook or a transport of the worker counts as failed (a request it had not
judged is not sent), and the connections it left open stay so until the
process ends.

**`cluster` and child processes.** Connect in the child: a connection is not
shared.

## When the process ends

An open client or pool does not keep the process running; a call in progress
does, and so does a `Listener` that waits in `accept()`. Close the pool when the server stops, so that the
requests in progress end:

```ts
process.once('SIGTERM', () => {
  void asyncPool.close(); // after the HTTP server stopped taking requests
});
```
