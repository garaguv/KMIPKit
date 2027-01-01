# Threads, pools and futures

Part of the [Java guide](../java.md). What can be shared between threads,
what blocks, and the three ways to talk to a server from more than one
place at once.

| You have | Use | A request |
|---|---|---|
| One thread | `Client` | blocks the thread until the answer. |
| Several platform threads | `Pool`: each takes a `Client`, uses it, gives it back | blocks its thread. |
| Virtual threads, or many requests in flight | `AsyncPool`: every method returns a `CompletableFuture` | blocks no thread of yours. |

What the library does when a connection is lost, and what it sends again,
is the same for the three: [connections.md](../connections.md).

## One client, one connection

A `Client` is one connection and serves one request at a time. It has a
lock: two threads that share a client do not corrupt anything, they wait for
each other. Sharing one client is therefore safe and slow; to work in
parallel, each thread needs its own, and a pool is how they get one.

Every other object of the binding:

| | From several threads at once |
|---|---|
| `Client` | Safe; one request at a time. `setSettings` and the other changes wait their turn like a request, and apply to the requests that start after. |
| `Pool`, `AsyncPool` | Safe: that is what they are for. |
| `Batch` | Its methods are synchronized, but a batch is built and sent by one piece of code: do not share it. |
| `ClientOptions`, `ListenerOptions`, `ProbeOptions`, `TransferOptions`, `Call`, `Handler`, a request, `Attributes` | Plain mutable objects with no lock. Build them in one thread; once built and no longer changed, any thread may read them. |
| A response, `Item`, `Id`, `Retry`, `Vendor`, `Event`, `Settings`, `Profile`, `Profile.Detected`, `ProbeResult`, `TransferReport` | Immutable. (The `byte[]` a response returns is the response's own array: a thread that changes it changes it for all.) |
| `Envelope`, `BlindIndex` | Safe, each call with a client of its own. A setting of an `Envelope` waits for the calls running. |
| `JwsKey`, `KmipKey` | Immutable: any thread signs with them. |
| `Listener`, `Connection` | One thread accepts; each connection is served by one thread ([answering the server](server-requests.md#more-than-one-server-at-a-time)). |

## A request cannot be interrupted

A thread that is waiting for an answer is waiting inside native code.
`Thread.interrupt()` does not wake it, and neither does closing the client
from another thread: `close()` waits for the request to end. What bounds
the wait are the timeouts of the options: `timeout`, 30 seconds for each
read and write unless said otherwise, and `exchangeTimeout`, 120 seconds
for a whole exchange unless said otherwise, which a server that answers a few bytes at a time cannot stretch
([settings](settings.md#timeouts)). Choose them with that in mind; do not set it to wait forever in a service that must shut
down in bounded time. A request of an [`AsyncPool`](#without-blocking-the-asynchronous-pool)
can be cancelled.

## Several threads: a pool

Program: [`PoolExample.java`](../../bindings/java/examples/PoolExample.java).

`Pool.open(options, size)` gives up to `size` connections, opened when first
needed and lent to whichever thread asks:

```java
static List<Item> fetchAll(ClientOptions options, List<String> keys) throws Exception {
    try (Pool pool = Pool.open(options.poolWait(Duration.ofSeconds(5)), 4);
         ExecutorService threads = Executors.newFixedThreadPool(8)) {
        List<Future<Item>> objects = new ArrayList<>();
        for (String key : keys) {
            objects.add(threads.submit(() -> {
                try (Client client = pool.acquire()) { // waits for a free connection; closing gives it back
                    return client.get(key).send().object();
                }
            }));
        }
        List<Item> fetched = new ArrayList<>();
        for (Future<Item> object : objects) {
            fetched.add(object.get());
        }
        return fetched;
    }
}
```

- `pool.acquire()` waits for a connection; `pool.tryAcquire()` returns an empty
  `Optional` instead. `ClientOptions.poolWait` bounds the wait: past it,
  `acquire` throws a `KmipException` of the kind `POOL_TIMEOUT`. By default,
  once 30 seconds pass without any coming back.
- `pool.send(request)` and `pool.send(request, call)` send one request without
  taking a client: the pool takes one for it and has it back at the end. For
  several requests one after another, or for the short calls
  (`client.encrypt(...)`), take a client. From 1.5.0 on.
- `pool.validateRequest(request)` and `pool.previewRequest(request)`
  check and show a request without a client of the pool: they need no
  connection, and send nothing. The request is checked for the KMIP version the
  first connection agreed on; before there is one, for the newest of those the
  options allow. From 1.4.0 on
  ([diagnostics](../diagnostics.md#checking-and-previewing-a-request)).
- A client of a pool is a `Client` like any other. Closing it gives the
  connection back; it does not close the connection.
- The first connection agrees the KMIP version with the server; the others
  speak it without asking.
- A client whose connection fails is not thrown away: it reconnects by
  itself when next used.
- Hold a client for one unit of work, not for the life of a thread, or the
  other threads wait.
- What is changed on a lent client (`setSettings`, `addCredential`,
  `addVendor`, `setTrace`, `setRequestHook`) lasts until it is
  given back: the next borrower has the pool's settings. The pool itself
  has no settings to change once opened: its threads share them, and a
  request that needs others says so with a `Call`. An `AsyncPool`
  [can be changed](#changing-the-asynchronous-pool).
- `pool.size()` is the most connections it may have; `pool.idle()` how many
  nobody is using, closed and to be opened again or not; `pool.inUse()` (from 1.2.0 on) how many are lent.
  A closed pool still says its size, and the other two are 0.
- Closing the pool closes the clients it lent first, waiting for a request
  one of them is making. Using one afterwards throws
  `IllegalStateException`, and so does a `pool.acquire()` that waits in another
  thread when the pool is closed.
- `pool.closeNow()`, from 1.6.0 on, closes it without waiting: the calls under
  way end as they would, and what the pool has is freed then, on another thread.
  Every other call of the pool and of its clients throws
  `IllegalStateException`. A `close()` after it waits.

How many connections: as many as requests should be in flight at once. More
threads than connections is fine with platform threads; the others wait in
`pool.acquire()`.

## Virtual threads

A call into the native library **pins** the virtual thread to its carrier
thread for as long as the call lasts: the JVM cannot unmount a thread that
is inside native code. A request to the server is such a call, and so is
the wait inside `pool.acquire()`. Two consequences:

1. **A virtual thread in a request holds a carrier thread** until the
   server answers. With the default scheduler there are as many carriers as
   processors, so at most that many requests are in flight from virtual
   threads, whatever the size of the pool.
2. **Many virtual threads waiting in `pool.acquire()` can stop the program.**
   Each waiter pins a carrier. When every carrier is pinned by a waiter,
   the threads that hold the connections cannot be scheduled to give them
   back, and nothing moves again.

The second was reproduced on this project's machine (Java 25, 20
processors) with 2000 virtual threads, each doing
`try (Client client = pool.acquire()) { ... }` over a `Pool` of 4. It depends on
timing: three of six runs stopped for good, the others finished. With 20
threads it never stopped. With `poolWait` set to two seconds no run stopped
for good, but in four of five some threads (20 to 139 of the 2000) failed
with `POOL_TIMEOUT` while connections sat unused: the timeout breaks the
standstill, it does not remove the cause.

So, from virtual threads, do not wait in `pool.acquire()`. Either of these two
was run five times with the same 2000 threads and finished every time:

**Use the asynchronous pool, and wait on its future.** Waiting on a
`CompletableFuture` is Java's own wait: the virtual thread unmounts, and no
carrier is held.

```java
static void fromVirtualThreads(AsyncPool pool, List<String> keys) {
    try (ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor()) {
        for (String key : keys) {
            threads.submit(() -> pool.get(key).send().join().object());
        }
    }
}
```

**Or keep the `Pool` and wait in Java before asking it.** A `Semaphore` with
as many permits as the pool has connections makes the wait a Java wait;
`pool.acquire()` then returns at once. The request itself still pins a carrier
while it lasts.

```java
static Item fetch(Pool pool, Semaphore permits, String key) throws InterruptedException {
    permits.acquire();                 // new Semaphore(pool.size()), shared by all
    try (Client client = pool.acquire()) {
        return client.get(key).send().object();
    } finally {
        permits.release();
    }
}
```

Which to choose, measured with 1000 virtual threads against the test
server, 8 connections ([decision 0048](../decisions/0048-no-more-native-async-in-python-and-java.md)):
the `Semaphore` and `Pool` gave about twice the requests per second of the
`AsyncPool`, but each request held a carrier, and with 4 carriers other
virtual threads waited up to 26 ms for one; with the `AsyncPool`, under 1
ms. Take the `AsyncPool` when the virtual threads do other work, or the
server is slow; the `Pool` when they only call the server.

Neither pattern is part of the project's automated tests. Holding the
carrier in native calls is how the JVM works in every version that has
virtual threads so far. Flight Recorder does **not** report it: a thread
that waits in native code never tries to park, so there is no
`jdk.VirtualThreadPinned` event. `jcmd <pid> Thread.dump_to_file` lists the
virtual threads and where each one is.

## Without blocking: the asynchronous pool

Program: [`AsyncPoolExample.java`](../../bindings/java/examples/AsyncPoolExample.java).

An `AsyncPool` sends a request and returns at once with a
`CompletableFuture` of its response. All the requests in flight advance on
one thread the library owns: a thousand requests are one thread, not a
thousand. It has the `send` of `Client` (the interface `AsyncOperations`), and
the same
[shortcuts](shortcuts.md#without-waiting-an-asyncpool) (the interface
`AsyncShortcuts`), whose `send()` returns the future; `pool.retire(id,
reason).send()` too ([retiring](shortcuts.md#retiring-an-object)), and
`pool.detectProfile()`, the future of `Client.detectProfile()`
([a server's profile](connecting.md#detecting-a-servers-profile)).

```java
static void createMany(ClientOptions options, CreateRequest request) {
    try (AsyncPool pool = AsyncPool.open(options, 4)) {
        List<CompletableFuture<Id>> created = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            created.add(pool.send(request)
                .thenCompose(response -> pool.destroy(response.uniqueIdentifier()).send())
                .thenApply(DestroyResponse::uniqueIdentifier));
        }
        CompletableFuture.allOf(created.toArray(CompletableFuture[]::new)).join();
    }
}
```

- **Opening connects.** `AsyncPool.open` opens the first connection, to
  agree on the KMIP version: a server that cannot be reached fails here,
  with a `KmipException`. (`Pool.open` opens nothing until the first `acquire`.)
- **The options are the same** as for a `Client`, and mean the same.
  `size` is the most connections, and so the most requests on the wire at
  once; the rest wait their turn inside the library, without a thread each.
- **Failures arrive in the future.** A refusal of the server completes the
  future exceptionally with a `KmipException`, and so does a request the
  library refuses to send (one the connection's KMIP version does not have):
  the method itself does not throw. `join()` throws the failure wrapped in a
  `CompletionException`, `get()` in an `ExecutionException`: `getCause()`
  is the `KmipException`. On a pool that is closed, the future has failed
  already, with an `IllegalStateException`.
- **Where the future completes.** The response is read on the library's
  thread and the future is completed on an `Executor`: by default
  `ForkJoinPool.commonPool()`, or the one given to
  `AsyncPool.open(options, size, executor)`. So what is chained to a future
  (`thenApply`, `thenCompose`) runs on that executor and cannot hold up the
  other answers. `Runnable::run` as the executor completes futures on the
  library's own thread: what is chained must then never block. If the
  executor throws instead of taking a completion (it is full, or shut down),
  the common pool completes that future.
- **Cancelling a future cancels its request.** After `future.cancel(true)`
  one that was waiting for a connection is not sent; the connection of one
  already sent is closed, and the next request opens another. A connection
  with nothing under way stays open. **The server may
  have done it all the same**: nothing is undone there. To find
  out, *Locate* what it made by the name it was given, or read the state of what
  it changed, before you send it again
  ([was anything sent](errors.md#was-anything-sent)). The `CancellationException`
  is Java's own and does not say whether the request had left, because `cancel`
  answers before the library knows it. `AsyncPool.wasSent(future)` (from 1.5.0 on)
  gives a future that says it soon after: `false` is that the server received
  nothing. **What is several requests says what was done** (from 2.0.0 on): a purge,
  a `waitFor` and data in parts. There `cancel` waits for the library, for a second at
  most, and among the causes of the `CancellationException` is the `KmipException` that
  says it. It is not always the first, because `join` and `get` wrap the exception in
  the newer versions of Java. What was done is in the `done()` of its `values()`, an
  `Optional` that is empty if no step had been sent: nothing was changed.
  There is no such cause if `cancel` was called on the library's own thread, where it
  does not wait, or if a request hook or a trace took more than that second: take it as
  sent. If a good answer had just come, `cancel` gives `false` and the future has it;
  a file whose parts had just ended is cancelled, without a cause. Cancel the future that the
  pool returned: `thenApply` and its like give another, whose `cancel` does not
  reach the request, and `orTimeout` stops the waiting, not the request.
- **A call's settings.** `pool.send(request, call)` sends one request with
  a `Call`, as `client.send` does; the pool's own settings
  [can be changed](#changing-the-asynchronous-pool) too.
- **A response the library will not read.** `pool.sendRaw(request)` (or
  `sendRaw(request, call)`) completes with the payload as the server sent it
  ([requests](requests.md#payloads-the-library-does-not-read)).
- **Batches.** `pool.batch()` makes a batch whose `sendAsync()` gives a
  `CompletableFuture<BatchResults>` ([batches](batches.md)).
- **Counters.** `pool.inFlight()` is how many requests have not been
  answered, 0 once the pool is closed; `pool.size()`, `pool.idle()` and `pool.inUse()` are as in `Pool`.
- **Opening without waiting**: `AsyncPool.openAsync(options, size)`, from 1.6.0
  on, gives a future of the pool, opened on a thread of its own. Cancelling the
  future ends the opening.
- **Closing waits** for every answer, then stops the library's thread. The
  clients taken with [`pool.acquire()`](#keeping-one-connection) are closed. From
  the moment closing starts, a request sent through the pool (also from
  what is chained to its futures) fails with `IllegalStateException` instead
  of waiting. Closing it on the library's thread (in a function chained with
  `Runnable::run`, a trace, a request hook or a transport of this or of
  another `AsyncPool`), or in the request hook its own `validateRequest` or
  `previewRequest` asks, throws `IllegalStateException`, since it would wait
  for itself. Any other function, such as a trace of a `Client`, may close it.
- **`pool.closeNow()`**, from 1.6.0 on, does not wait, and may be called on the
  library's thread. The requests under way end as they would; those that wait
  for a connection fail with the kind `CONFIGURATION` and are not sent; those
  sent later fail with `IllegalStateException`.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
`pool.acquire()` gives an `AsyncClient`. Close it to give the connection back. From
1.5.0 on.

```java
static CompletableFuture<Void> overOneConnection(AsyncPool pool, QueryRequest first, GetRequest second) {
    return pool.acquire().thenCompose(client -> client.send(first)
        .thenCompose(answer -> client.send(second))
        .thenAccept(answer -> System.out.println(answer.object()))
        .whenComplete((nothing, failure) -> client.close()));
}
```

- **It is an `AsyncPool` of one connection**, with every method of a pool. Its
  requests go one after the other, however many you send at once.
- **It is one connection less for the others** until it is closed. If all are in
  use, `acquire` waits for one, as long as `poolWait` says.
- **Cancelling the future of `acquire`** never loses a connection: a client that was
  on its way goes back by itself. `orTimeout` does not cancel, but a client that
  arrives after it goes back too.
- **What you change on it is its own** (a credential, the settings, the trace, the
  request hook) and ends when it is closed.
- **If its connection is lost**, or a request of it is cancelled half way, the next
  one opens another, as in a pool. What the server kept of the first is gone.
- **Closing it does not wait**, and may be done on the library's thread: its
  requests in flight end first. A client that is lost without closing goes back
  when the garbage collector finds it, which may be never.

### Changing the asynchronous pool

What the options said can be changed while the pool is used, with the
methods of a connected client: `addCredential`, `removeCredential`,
`addVendor`, `setSettings`, `settings`,
`setTrace` and `setRequestHook`
([what each does](settings.md#changing-a-connected-client)). To renew a
ticket, for one:

```java
static void renewTicket(AsyncPool pool, Item old, Item renewed) {
    // First the new one, so that no request goes without a ticket.
    pool.addCredential(renewed);
    pool.removeCredential(old);
}
```

- They send nothing and do not wait, whatever is in flight. Any thread may
  call them, the library's own (a trace, a future completed there) included.
- A change holds for the requests that take a connection after it, whoever
  sends them. A request already on a connection keeps what it had.
- The old trace may still be called by the requests sent before `setTrace`
  returned, until each is answered. Then it is let go. So it is with the old
  request hook: no request is sent unjudged because of the change.

### The asynchronous pool over a transport of your own

`AsyncPool.over(transport, version)` is
[`Client.over`](connecting.md#custom-transports) for an `AsyncPool`. The
transport is an `AsyncTransport`: `exchange` starts sending the message and
returns the `CompletionStage` of the answer.

```java
static AsyncPool over(Function<byte[], CompletableFuture<byte[]>> tunnel) {
    return AsyncPool.over(tunnel::apply, KmipVersion.V2_1);
}
```

- The pool has one connection: `exchange` is called for one request at a
  time, on the library's thread, and must not block. The stage may be
  completed at once or later, on any thread.
- What `exchange` throws, or what the stage fails with, fails the request
  with the kind `CONNECTION` and its message; so does an answer of null.
- If that failure is a `KmipException` of the kind `CONFIGURATION`, it says
  that nothing was sent: the request fails with that kind,
  `nothingWasSent()` is true, and the transport stays for the next one.
- An exchange that is not answered in the time that `exchangeTimeout()` of the transport (from 1.6.0 on; null: 120 seconds; negative: no limit)
  says, or in the `exchangeTimeout` of its `Call`, fails with the kind `TIMEOUT`. An answer
  that comes later is dropped. A transport that passes the limit of a call on
  implements `limitNextExchange(timeout)`, which is called before `exchange`.
- The array `exchange` is given is filled with zeros when the stage ends, or
  when the transport is closed.
- `close()` is called once: when an exchange fails, runs out of time or is cancelled,
  before the future of its request completes, or when the pool is closed. It cannot close an
  `AsyncPool`, this or another ([rules](safety.md#functions-the-library-calls)).
- The pool cannot open the transport again: after a failure every request
  fails with the kind `CONNECTION` without sending anything. Make a new pool
  over a new transport.
- Without a version (null), `AsyncPool.over` asks the other end and waits for
  the answer: it must not need the thread that made the call.

### Failures and other libraries

**Unwrapping a failure.** What fails in a future is a `KmipException`, but
the method that waits for the future throws it wrapped: `join()` in a
`CompletionException` (unchecked), `get()` in an `ExecutionException`
(checked). The `KmipException`, with its kind, its hint and what the server
said, is the cause. `KmipException.from(failure)` gives it, as an
`Optional`, whichever of the two wraps it (and however many times), or
the failure itself if it is not wrapped; it is empty for any other
failure (an `IllegalStateException` of a closed pool, say):

```java
static Id createOrReport(AsyncPool pool, CreateRequest request) {
    try {
        return pool.send(request).join().uniqueIdentifier();
    } catch (CompletionException failure) {
        KmipException error = KmipException.from(failure).orElseThrow(() -> failure);
        System.err.println(error.kind() + ": " + error.getMessage());
        if (error.hint() != null) {
            System.err.println("hint: " + error.hint());
        }
        return null;
    }
}
```

With `get()`, catch `ExecutionException` (and `InterruptedException`) and
unwrap it the same way. Inside a chain, `exceptionally` and `handle`
receive the failure wrapped in a `CompletionException` when it comes
through a stage before them, and unwrapped when it does not:
`KmipException.from` takes both.

```java
static CompletableFuture<Id> createOrNull(AsyncPool pool, CreateRequest request) {
    return pool.send(request)
        .thenApply(CreateResponse::uniqueIdentifier)
        .exceptionally(failure -> {
            // A refusal of the server gives null; anything else fails the chain.
            KmipException error = KmipException.from(failure)
                .orElseThrow(() -> new CompletionException(failure));
            System.err.println(error.kind() + ": " + error.getMessage());
            return null;
        });
}
```

`getCause()` and `instanceof` do the same by hand.
`AsyncPoolExample.java` unwraps in its `main`.

The library's thread is a daemon thread it starts itself; it is not a
thread of any Java executor, and it does not keep the JVM alive.

**From a reactive library.** A `CompletableFuture` is what
`Mono.fromFuture`, Kotlin's `await()` and Scala's `FutureConverters` take.
None of those is tested by this project.

## Which thread runs your functions

| Function | Runs on |
|---|---|
| A trace (`ClientOptions.trace`, `client.setTrace`) of a `Client` | The thread that called the client. |
| A trace of an `AsyncPool` | The library's thread: it must be quick and must not block. |
| A request hook (`ClientOptions.requestHook`, `client.setRequestHook`) of a `Client` or `Pool` | The thread that called the client, before the request is sent. |
| A request hook of an `AsyncPool` | The library's thread: it must be quick and must not block. In `validateRequest` and `previewRequest`, the thread that calls them. |
| A `Transport` | The thread that called the client. |
| An `AsyncTransport` | The library's thread; its `close` too, or the thread that closes the pool. Neither may block. |
| The functions of a `Handler` | The thread that called `serve` (or `Kmip.respond`). |
| `ProbeOptions.Progress` | The thread that measures, `kmipkit-probe`. |
| The `System.Logger` of the library's logs | The thread that writes the line: the caller's, or one of the library's. |
| The streams of `Envelope.sealStream` and `openStream` | The thread that called it. |
| What is chained to a future of an `AsyncPool` | The pool's executor. |

What these functions may and may not do is in
[safety](safety.md#functions-the-library-calls).
