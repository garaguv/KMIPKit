# Threads, pools and tasks

Part of the [C# guide](../csharp.md). What can be shared across threads, what
blocks, and the three ways to talk to a KMIP server concurrently.

| You have | Use | A request |
|---|---|---|
| One thread / sequential code | `Client` | blocks the calling thread until the answer arrives. |
| Dedicated worker threads | `Pool`: borrow a `Client`, use it, dispose it to return | blocks the calling thread. |
| `async`/`await`, ASP.NET Core, high concurrency | `AsyncPool`: returns `Task<T>` without blocking threads | blocks no .NET thread. |

Reconnection and retry rules are identical across all three:
[connections.md](../connections.md).

## One client, one connection

A `Client` holds one connection and runs one request at a time, guarded by an
internal `HandleLock`. Two threads sharing a single `Client` will not corrupt
state — they wait in turn. Sharing one `Client` is therefore safe but serial;
for parallel requests, use `Pool` or `AsyncPool`.

Thread-safety of every type in the binding:

| Type | Concurrent use from multiple threads |
|---|---|
| `Client` | Safe; serialized one call at a time. `SetSettings`, `AddCredential`, `SetTrace`, etc. wait their turn and apply to subsequent calls. |
| `Pool`, `AsyncPool` | Thread-safe by design. |
| `Batch` | Synchronized internally, but intended to be built and sent by one caller at a time. |
| `ClientOptions`, `ListenerOptions`, `Call`, `Handler`, `*Request`, `Attributes`, `Retry`, `Settings` | Plain mutable objects with no lock. Configure on one thread; once no longer mutated, safe to pass across calls. |
| `*Response`, `Item`, `Id`, `OperationData`, `Vendor`, `Event`, `Profile`, `DetectedProfile` | Safe to read: nothing in the library changes them. The arrays of a `*Response` (`DecryptResponse.Data`) and its `Attributes` are its own, not copies: what you write in them, every thread that has the response sees. Its `RawTtlv`, `RawJson` and `RawXml`, and the bytes of an `Item` or an `OperationData`, are copies. |
| `Listener`, `Connection` | One thread calls `Accept()`; each accepted `Connection` is served on its own thread ([answering the server](server-requests.md#more-than-one-server-at-a-time)). |

## A request cannot be interrupted

A thread blocked inside a synchronous `Client` call or `Pool.Acquire()` is waiting
inside native code. `Dispose()` from another thread waits for the active call to
finish rather than aborting the socket. Bound waits with `ClientOptions.Timeout`
(30 s per read/write by default) and `ClientOptions.ExchangeTimeout` (120 s per
exchange by default) ([settings](settings.md#timeouts)). Do not configure
infinite timeouts in services that need bounded shutdown. A request of an
`AsyncPool` is cancelled with a `CancellationToken`.

## Several threads: a pool

Program: [`PoolExample.cs`](../../bindings/csharp/examples/PoolExample.cs).

`Pool.Open(options, size)` manages up to `size` connections opened on demand:

```csharp
static Item[] FetchAll(ClientOptions options, IReadOnlyList<string> keys)
{
    using var pool = Pool.Open(options.WithPoolWait(TimeSpan.FromSeconds(5)), size: 4);
    var results = new Item[keys.Count];
    Parallel.For(0, keys.Count, i =>
    {
        using Client client = pool.Acquire(); // waits up to PoolWait; Dispose returns to pool
        results[i] = client.Get(keys[i]).Send().Object!;
    });
    return results;
}
```

- `pool.Acquire()` waits for an available connection; `pool.TryAcquire()` returns `null`
  immediately if all connections are busy. Exceeding `ClientOptions.PoolWait`
  throws `KmipLibraryException` with `ErrorKind.PoolTimeout`.
- `pool.Send(request)` and `pool.Send(request, call)` send one request without taking a client:
  the pool takes one for it and has it back at the end. For several requests one
  after another, or for the short calls (`client.Encrypt(...)`), take a client. From 1.5.0 on.
- `pool.ValidateRequest(request)` and `pool.PreviewRequest(request)`
  check and show a request without a client of the pool: they need no
  connection, and send nothing. The request is checked for the KMIP version the
  first connection agreed on; before there is one, for the newest of those the
  options allow. From 1.4.0 on
  ([diagnostics](../diagnostics.md#checking-and-previewing-a-request)).
- Disposing a borrowed `Client` returns the connection to the pool without
  closing the TCP/TLS session.
- The first connection negotiates the KMIP version; subsequent connections reuse
  it without re-asking.
- A dropped connection reconnects automatically on its next use.
- Borrow a `Client` only for the duration of the KMIP work, never for the
  lifetime of a thread.
- Mutations on a lent `Client` (`SetSettings`, `AddCredential`, `AddVendor`,
  `SetTrace`, `SetRequestHook`) last only until the
  client is disposed back to the pool.
- `pool.Size` is the maximum capacity; `pool.Idle` is the number of those that
  nobody is using, closed and to be opened again or not, and `pool.InUse` (from 1.2.0 on) that of the lent ones.
  A closed pool still says its size, and the other two are 0.
- `pool.Dispose()` closes the clients it lent, waiting for a call one of them is
  making, then the pool. Using such a client afterwards throws
  `ObjectDisposedException`; disposing it does nothing. A `pool.Acquire()` that
  waits in another thread throws `ObjectDisposedException` too.
- `pool.CloseNow()`, from 1.6.0 on, closes it without waiting: the calls under
  way end as they would, and what the pool has is freed then, on the thread
  pool. Every other call of the pool and of its clients throws
  `ObjectDisposedException`. A `Dispose()` after it waits.

## Without blocking: the asynchronous pool

Program: [`AsyncPoolExample.cs`](../../bindings/csharp/examples/AsyncPoolExample.cs).

In `async`/`await` code (ASP.NET Core, background services, high fan-out),
prefer `AsyncPool` over `Pool` so you never block .NET thread-pool threads on
native I/O or wait locks.

All in-flight requests on an `AsyncPool` are multiplexed onto a single native
worker thread inside `kmipkit_c`. Every completion uses
`TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously)` so
`await` continuations resume on the .NET thread pool rather than blocking the
native worker thread.

`AsyncPool` implements `IAsyncOperations` (`CreateAsync`, `GetAsync`,
`EncryptAsync`..., each accepting an optional `CancellationToken`),
and has all the shortcuts, whose `.Send()` returns `Task<TResponse>`,
`Retire(...)`, `DetectProfileAsync(...)`, `SendRawAsync(...)`, `Batch()`,
`AcquireAsync()` for [one connection to keep](#keeping-one-connection),
`IDisposable`, and `IAsyncDisposable`:

```csharp
static async Task CreateManyAsync(ClientOptions options, CreateRequest request, CancellationToken ct)
{
    await using AsyncPool pool = await AsyncPool.OpenAsync(options, size: 4, ct);
    var tasks = new List<Task<Id>>();
    for (int i = 0; i < 100; i++)
    {
        tasks.Add(CreateAndDestroyAsync(pool, request, ct));
    }
    await Task.WhenAll(tasks);
}

static async Task<Id> CreateAndDestroyAsync(AsyncPool pool, CreateRequest request, CancellationToken ct)
{
    CreateResponse created = await pool.CreateAsync(request, ct);
    DestroyResponse destroyed = await pool.Destroy(created.UniqueIdentifier!).Send();
    return destroyed.UniqueIdentifier!;
}
```

- **Opening connects.** `AsyncPool.Open(options, size)` opens the first
  connection synchronously to negotiate the KMIP version. Use
  `await AsyncPool.OpenAsync(options, size, cancellationToken)` in async code so
  the initial handshake runs off the caller's thread.
- **Failures fault the returned `Task`.** Both server refusals
  (`KmipServerException`) and library errors (`KmipLibraryException`, including
  validation errors) fault the `Task`. `await` throws the `KmipException`
  directly. If you observe a task synchronously with `.Wait()` or `.Result`, use
  `KmipException.From(ex)` to unwrap single-inner `AggregateException`s. Calling
  a disposed pool faults the task with `ObjectDisposedException`.
- **`CancellationToken` behavior.** `SendAsync`, `SendRawAsync`,
  `DetectProfileAsync`, every `*Async` operation method, `Send(cancellationToken)`
  of a shortcut and of `Retire`, and `Batch.SendAsync(cancellationToken)` take
  one. When it is cancelled the request is abandoned, and with it the task: one
  that was waiting for a connection is not sent; the connection
  of one already sent is closed, and the next request opens another. A
  connection with nothing under way stays open. The `TaskCanceledException`
  says which it was: its `InnerException` is a `KmipException` of the kind
  `Cancelled`, whose `NothingWasSent` is true if the request had not left
  (from 1.4.0 on). **The server
  may have done it all the same**: nothing is undone there. To find
  out, *Locate* what it made by the name it was given, or read the state of what
  it changed, before you send it again
  ([was anything sent](errors.md#was-anything-sent)). With a token cancelled
  before the call nothing is sent, and a batch keeps its requests.
- **Batches.** `using var batch = pool.Batch();` creates a batch sent with
  `await batch.SendAsync()`, or `SendAsync(cancellationToken)`.
- **Counters.** `pool.Version`, `pool.Size`, `pool.Idle`, `pool.InUse` (from 1.2.0
  on), and `pool.InFlight`, the requests and batches not answered yet. Once the
  pool is closed, the version and the size are as before and the rest are 0.
- **Closing safely (`Dispose` / `DisposeAsync`).** `Dispose()` gives back the
  clients taken with `AcquireAsync()`, waits for all
  in-flight operations to finish, closes every connection, and stops the native
  worker thread. Use `await using` (`DisposeAsync()`) in async methods so
  shutdown does not block the caller's thread.
- **Closing without waiting (`CloseNow`).** From 1.6.0 on, and from any
  function. The requests under way end as they would; those that wait for a
  connection fail with `ErrorKind.Configuration` and are not sent; those sent
  later fault with `ObjectDisposedException`.
- **Ending an opening.** Cancelling the token of `OpenAsync` ends the opening of
  the first connection too, from 1.6.0 on, and the task is cancelled.
- **Avoiding deadlocks on the pool thread.** `AsyncPool.Dispose()` and
  `DisposeAsync()` throw `InvalidOperationException` if called from a function
  that an `AsyncPool` calls, this or another: its trace, its request hook (also
  when `ValidateRequest` or `PreviewRequest` asks it) or its transport; or from a
  `LogSink`, which may run on the pool's native thread. So they do in what the
  transport of the pool does after an `await`, or in a task it started, while its
  exchange is not answered. It could wait for itself.
  Any other function, such as a trace of a `Client`, may close it.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
`pool.AcquireAsync()` gives an `AsyncClient`. Dispose of it to give the connection
back. From 1.5.0 on.

```csharp
static async Task OverOneConnectionAsync(AsyncPool pool, QueryRequest first, GetRequest second, CancellationToken ct)
{
    await using AsyncClient client = await pool.AcquireAsync(ct);
    await client.QueryAsync(first, ct);
    GetResponse answer = await client.GetAsync(second, ct);
    Console.WriteLine(answer.Object);
}
```

- **It is an `AsyncPool` of one connection**, with every method of a pool. Its
  requests go one after the other, however many you send at once.
- **It is one connection less for the others** until it is closed. If all are in
  use, `AcquireAsync` waits for one, as long as `WithPoolWait` says.
- **A token that is cancelled** ends the waiting and never loses a connection:
  if the client was already on its way, the task gives it, to be disposed of as
  any other. `Task.WaitAsync` does not cancel: a client that arrives later goes
  back when the garbage collector finds it.
- **What you change on it is its own** (a credential, the settings, the trace,
  the request hook) and ends when it is closed.
- **If its connection is lost**, or a request of it is cancelled half way, the
  next one opens another, as in a pool. What the server kept of the first is
  gone.
- **Closing it does not wait**, and may be done on the pool's native thread: its
  requests in flight end first. A client that is lost without closing goes back
  when the garbage collector finds it, which may be never.

### Changing the asynchronous pool

What the options said can be changed while the pool is used, with the methods of
a connected client: `AddCredential`, `RemoveCredential`, `AddVendor`,
`SetSettings`, `Settings`, `SetTrace` and
`SetRequestHook` ([what each does](settings.md#changing-a-connected-client)). To
renew a ticket, for one:

```csharp
static void RenewTicket(AsyncPool pool, Item old, Item renewed)
{
    // First the new one, so that no request goes without a ticket.
    pool.AddCredential(renewed);
    pool.RemoveCredential(old);
}
```

- They send nothing and do not wait, whatever is in flight. Any thread may call
  them, the library's own (a trace, for one) included, and so may the request
  hook when `ValidateRequest` or `PreviewRequest` asks it. The hook cannot call
  those two itself: it throws `InvalidOperationException`.
- A change holds for the requests that take a connection after it, whoever sends
  them. A request already on a connection keeps what it had.
- The old trace may still be called by the requests sent before `SetTrace`
  returned, until each is answered. Then it is let go. So it is with the old
  request hook: no request is sent unjudged because of the change.

### The asynchronous pool over a transport of your own

`AsyncPool.Over(transport, version)` is
[`Client.Over`](connecting.md#custom-transports) for an `AsyncPool`. The
transport is an `IAsyncTransport`: `ExchangeAsync` starts sending the message and
returns the `Task<byte[]>` of the answer.

```csharp
sealed class Tunnel(Func<byte[], Task<byte[]>> carry) : IAsyncTransport
{
    public Task<byte[]> ExchangeAsync(byte[] request) => carry(request);
}
```

```csharp
await using var pool = AsyncPool.Over(
    new Tunnel(request => Task.FromResult(Kmip.Respond(handler, request).Bytes)), KmipVersion.V2_1);
```

- The pool has one connection: `ExchangeAsync` is called for one request at a
  time, on the library's thread, and must not block. The task may end at once or
  later, on any thread.
- What `ExchangeAsync` throws, or what its task fails with, fails the request
  with `ErrorKind.Connection` and its message; so does an answer of null.
- If that is a `KmipException` with `ErrorKind.Configuration`, it says that
  nothing was sent: the request fails with that kind, `NothingWasSent` is true,
  and the transport stays for the next one.
- An exchange that is not answered in the time that `ExchangeTimeout` of the transport (from 1.6.0 on; null: 120 seconds; negative: no limit)
  says, or in the `WithExchangeTimeout` of its `Call`, fails with `ErrorKind.Timeout`. An answer
  that comes later is dropped. A transport that passes the limit of a call on
  implements `LimitNextExchange(timeout)`, which is called before
  `ExchangeAsync`.
- The array `ExchangeAsync` is given is filled with zeros when the task ends, or
  when the transport is closed.
- `Dispose()` of the transport is called once: when an exchange fails or runs out
  of time, before the task of its request ends, or when the pool is closed.
- The pool cannot open the transport again: after a failure every request fails
  with `ErrorKind.Connection` without sending anything. Make a new pool over a
  new transport.
- Without a version (null), `AsyncPool.Over` asks the other end and waits for the
  answer: it must not need the thread that made the call.

## Which thread runs your callbacks

| Callback | Runs on |
|---|---|
| `ClientOptions.Trace` / `Client.SetTrace` on a `Client` or `Pool` | The thread calling the client. |
| `ClientOptions.Trace` / `AsyncPool.SetTrace` on an `AsyncPool` | The native pool worker thread: must be fast, must not block, and must not dispose the pool. |
| A request hook (`ClientOptions.RequestHook`, `Client.SetRequestHook`) of a `Client` or `Pool` | The thread calling the client, before the request is sent. |
| A request hook of an `AsyncPool` | The native pool worker thread, with the same rules as its trace. In `ValidateRequest` and `PreviewRequest`, the thread that calls them. |
| `ITransport.Exchange` / `Dispose` | The thread calling the client; `Dispose`, of a `Client` nobody disposed, the .NET thread pool. |
| `IAsyncTransport.ExchangeAsync` / `Dispose` | The native pool worker thread; `Dispose` also on the thread that closes the pool. Neither may block. |
| `Handler` callbacks (`OnPut`, `OnNotify`, `OnQuery`, `OnMessage`) | The thread calling `Serve` or `Kmip.Respond`. |
| `await` continuations on `AsyncPool` tasks | Where `await` resumes: the context of the caller, if it has one (a user interface's thread), or the .NET thread pool. Never the library's thread (`RunContinuationsAsynchronously`). |
| `ProbeOptions.Progress` | The thread calling `Probe.Run` or `Probe.Cleanup`. It must not call `Environment.Exit` ([the probe](probe.md#probeoptions)). |

Rules for all callbacks invoked from native code are in
[safety](safety.md#functions-the-library-calls).
