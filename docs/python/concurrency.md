# Threads and asyncio

How the package behaves with threads, the GIL, callbacks and `asyncio`.
What happens to the connection itself (reconnecting, retries, what is sent
again) is the same in every language and is in
[connections.md](../connections.md).

| To know | Read |
|---|---|
| Whether a client can be shared between threads | [One client, one connection](#one-client-one-connection) |
| Whether other threads run while a request waits | [The GIL](#the-gil) |
| Whether a call can be stopped, by Ctrl+C or otherwise | [A call cannot be interrupted](#a-call-cannot-be-interrupted) |
| How to serve many threads | [Several threads: a pool](#several-threads-a-pool) |
| Whether the settings of a client in use can change | [Changing the settings of a client](#changing-the-settings-of-a-client) |
| How to use it from `asyncio` | [asyncio: the asynchronous pool](#asyncio-the-asynchronous-pool) |
| How to send several requests over the same connection | [Keeping one connection](#keeping-one-connection) |
| How to change an `AsyncPool` in use: a new ticket, its settings, its trace | [Changing the asynchronous pool](#changing-the-asynchronous-pool) |
| How to carry its messages over something else than TLS | [The asynchronous pool over a transport of your own](#the-asynchronous-pool-over-a-transport-of-your-own) |
| What a cancelled coroutine does to its request | [Cancelling](#cancelling) |
| What happens to an `AsyncPool` that is not closed | [An `AsyncPool` nobody closed](#an-asyncpool-nobody-closed) |
| On which thread a trace, a transport or a handler runs | [Which thread runs your functions](#which-thread-runs-your-functions) |
| Processes | [Processes and fork](#processes-and-fork) |

## One client, one connection

A `Client` is one connection and sends one request at a time. Several
threads may share one: it has a lock, and a thread that calls while another
is in a call waits for it. That is correct but serial; to send from several
threads at once, give each its own connection with a [pool](#several-threads-a-pool).

An `Item` and an `Attributes` may be read by several threads while one adds
to it, and a request is sent with what they held when it was written.

## Changing the settings of a client

`Client.set_settings` (and `add_credential`,
`remove_credential`, `add_vendor`, `set_trace`, `set_request_hook`) takes the same lock as a call: called while another thread is
in a call on that client, it waits for the call to end, and what it sets
applies to the calls that start after it returns. A call never sees half of
it. On a client lent by a `Pool`, what is set lasts until the client is
given back: the next thread gets the connection as the pool's `Options`
say. A `Pool` itself has no settings to change once made: every thread
shares them, and what a request would use would depend on when it ran. A
request that needs other settings says so itself, with `call=Call(...)`
([settings](settings.md#changing-a-connected-client)). An `AsyncPool`
[can be changed](#changing-the-asynchronous-pool).

## The GIL

Each call into the native library releases the GIL for as long as it lasts
(`ctypes` does so for every function of a `CDLL`): while one thread waits
for the server, the other threads of the program run Python. A function the
library calls back (a trace, a transport's `exchange`, a handler's method)
takes the GIL again to run, and so waits for it like any other Python code.

The free-threaded build of Python (`python3.13t` and later) is not tested.

## A call cannot be interrupted

A call blocks its thread until the server answers, the connection fails, or
a timeout runs out. Nothing in Python can stop it before that: not
`KeyboardInterrupt` (Ctrl+C), which Python raises in the main thread only
after the call returns (and which then replaces the call's own outcome),
and not another thread. Measured on Linux: with `timeout=3` and a
server that never answers, Ctrl+C sent half a second into the call raised
`KeyboardInterrupt` 3.6 seconds after the call started.

So the timeouts are what bound a call: `timeout` for each read and
write, `exchange_timeout` for a request and its whole answer,
`connect_timeout` for connecting, `pool_wait` for waiting for a
connection of a pool ([settings](settings.md#timeouts)). The defaults are
30 seconds, 120 seconds for a whole exchange and, for the pool, until 30
seconds pass without a connection coming back.

## Several threads: a pool

`Pool(options, size)` keeps up to `size` connections to one server, opened
as they are needed, and lends them to whichever thread asks:

<!-- python-example: bindings/python/tests/guide.py#pool -->
```python
with Pool(dataclasses.replace(options, pool_wait=5), 2) as pool:

    def work() -> None:
        with pool.acquire() as client:  # waits for a free connection
            key = client.create_aes_key(256, KeyPurpose.ENCRYPT)
            client.destroy(key.unique_identifier)
        # the connection went back to the pool with the end of `with`

    threads = [threading.Thread(target=work) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # How many it opened depends on timing; never more than its size.
    print(f"{len(threads)} threads, {pool.size} connections at most:", pool.idle <= pool.size)
```

<!-- python-output: guide#pool -->
```text
6 threads, 2 connections at most: True
```

| | |
|---|---|
| `pool.acquire()` | A client of the pool, waiting for one if all are in use, for as long as `Options.pool_wait` says (by default 30 seconds without any coming back); past it, `PoolTimeout`. |
| `pool.try_acquire()` | The same without waiting: `None` if every connection is in use. |
| `pool.send(request, call=None)` | Sends one request without taking a client, and gives its response: the pool takes a client for it and has it back at the end. For several requests one after another, or for the methods of each operation (`client.encrypt(...)`), take a client. From 1.5.0 on. |
| `pool.validate_request(request)`, `pool.preview_request(request)` | Check and show a request without a client of the pool: they need no connection, and send nothing. The request is checked for the KMIP version the first connection agreed on; before there is one, for the newest of `Options.versions`. From 1.4.0 on. |
| `client.close()`, or the end of its `with` | Gives the connection back. |
| `pool.size`, `pool.idle`, `pool.in_use` | How many connections it may have; how many nobody is using; how many are lent (from 1.2.0 on). On a closed pool, its `size`, and 0. |
| `pool.close()`, or the end of its `with` | Closes the clients it lent, each after the call it is in, waits for an `acquire` in progress, and closes the connections. |
| `pool.close_now()` | The same without waiting, from 1.6.0 on: the calls in progress end as they would, and what the pool has is freed then, on another thread. Every other call of the pool and of its clients raises `ClosedError`. |

- The first connection agrees the KMIP version with the server; the others
  speak it without asking.
- A client whose connection failed is not thrown away: it reconnects when
  next used.
- Hold a client for one unit of work, not for the life of a thread, or the
  other threads wait.
- A lent client can be changed (`set_trace`, `set_request_hook`,
  `add_vendor`...); when it is
  given back, the pool's own settings come back with it, whatever the
  borrower changed.
- With `concurrent.futures.ThreadPoolExecutor`, a pool the size of the
  executor's workers is the usual fit.

[`examples/pool.py`](../../bindings/python/examples/pool.py) is a complete
program, with retries.

## asyncio: the asynchronous pool

`AsyncPool` sends requests without blocking a thread per request: every
operation is a coroutine of it, as `send` is, and `send` of its batches.

<!-- python-example: bindings/python/tests/guide.py#asyncio -->
```python
async def create_and_destroy(pool: AsyncPool) -> None:
    created = await pool.create_aes_key(
        256, KeyPurpose.ENCRYPT
    )  # the methods of Client, as coroutines
    await pool.destroy(created.unique_identifier)

async def main() -> None:
    async with await AsyncPool.connect(options, 4) as pool:
        await asyncio.gather(*(create_and_destroy(pool) for _ in range(20)))
        print(f"20 keys made and destroyed over at most {pool.size} connections")

asyncio.run(main())
```

<!-- python-output: guide#asyncio -->
```text
20 keys made and destroyed over at most 4 connections
```

How it works: the pool has a thread of its own, started by the native
library, where every request in flight advances (a hundred requests are one
thread, not a hundred). A coroutine hands its request to that thread and
returns to the event loop at once; when the answer arrives, it is read and
converted into Python on the pool's thread and handed to the event loop
that awaits it (`loop.call_soon_threadsafe`). Nothing of the event loop is
blocked meanwhile.

| | |
|---|---|
| `await AsyncPool.connect(options, size)` | Makes the pool and opens its first connection (agreeing on the version) on another thread. `AsyncPool(options, size)` does the same, blocking. If the task that awaits `connect` is cancelled, the opening ends, from 1.6.0 on. |
| `await AsyncPool.over(transport, version)` | The same [over a transport of yours](#the-asynchronous-pool-over-a-transport-of-your-own). |
| `pool.add_credential(...)`, `pool.set_settings(...)`, `pool.set_trace(...)`... | [Change the pool](#changing-the-asynchronous-pool). Not coroutines. |
| `await pool.create(...)`, `await pool.create_aes_key(256, KeyPurpose.ENCRYPT)`, `await pool.send(request)`, `await batch.send()` | A request, without blocking: every method of an operation of `Client`, and its shortcuts ([shortcuts](shortcuts.md)), as a coroutine. |
| `await pool.retire(unique_identifier, reason)` | [`Client.retire`](shortcuts.md#retiring-an-object) without blocking: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless the reason is a compromise), *Destroy*, one after the other on one connection of the pool. |
| `await pool.detect_profile()` | Which profile the server needs: [`Client.detect_profile`](connecting.md#detecting-a-servers-profile) without blocking. Only a suggestion: the pool goes on as it was. |
| `await pool.send_raw(request)` | The payload of the response as the server sent it, as an `Item`, without reading it: [`Client.send_raw`](requests.md#requests-as-objects) without blocking. |
| `await pool.send_operation(number, fields)`, `await pool.exchange(message)` | [A payload you write yourself](requests.md#a-payload-you-write-yourself) and [a message already encoded](requests.md#a-message-already-encoded), without blocking. |
| `await pool.acquire()` | [One connection to keep](#keeping-one-connection) for several requests. |
| `await pool.validate_request(request)`, `await pool.preview_request(request)` | As for a client, in the version the pool speaks. They need no connection: they neither open one nor wait for one, send nothing, and return at once. |
| `pool.version`, `pool.size`, `pool.idle`, `pool.in_use`, `pool.in_flight` | The version agreed; the most connections; those nobody is using; those lent to a request (from 1.2.0 on); the requests taken and not yet finished with. On a closed pool, the version, the size, and 0. |
| `await pool.aclose()`, or the end of `async with` | Closes the clients taken with `acquire`, waits for every request in flight (on another thread), closes the connections and stops the pool's thread. `close()` is the same, blocking. |
| `pool.close_now()` | Closes it without waiting, in a coroutine or not, from 1.6.0 on. The requests under way end as they would; those that wait for a connection raise `ConfigurationError` and are not sent; those made later raise `ClosedError`. |

- A pool can be used from several threads and several event loops at once.
- `in_flight` counts a request until its answer has been handed over, and
  the coroutine that awaits it is resumed during that hand-over: right
  after an `await` it may still count. It is a gauge of the load, not a
  way to know that everything is done; `aclose` is.
- A library built without its asynchronous pool
  ([install](install.md#building-the-library)) makes `AsyncPool` raise
  `RuntimeError`.

A blocking `Client` or `Pool` in a coroutine blocks the event loop for the
whole request. If the asynchronous pool is not wanted, run the blocking
call on a thread, with a `Pool` the size of the requests in flight:

```python
import asyncio

from kmipkit import Pool


async def fetch(pool: Pool, key: str) -> bytes:
    def blocking() -> bytes:
        with pool.acquire() as client:
            return client.get(key).object.key_bytes(client.version)

    return await asyncio.to_thread(blocking)
```

Measured with 1000 concurrent *Get* against the test server, 8 connections
([decision 0048](../decisions/0048-no-more-native-async-in-python-and-java.md)):
the `AsyncPool` made about 3900 requests a second, `asyncio.to_thread` about
2000, with twice the latency; the blocking `Pool` in the coroutine held
the loop for the whole run.

[`examples/async_pool.py`](../../bindings/python/examples/async_pool.py) is
a complete program.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
`await pool.acquire()` gives an `AsyncClient`. The end of its `async with` gives
the connection back. (`pool.get` is the operation *Get*.) From 1.5.0 on.

```python
from kmipkit import AsyncPool
from kmipkit.constants import QueryFunction


async def over_one_connection(pool: AsyncPool, key: str) -> None:
    async with await pool.acquire() as client:
        await client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
        answer = await client.get(key)
        print(answer.object)
```

- **It is an `AsyncPool` of one connection**, with every method of a pool. Its
  requests go one after the other, however many you send at once.
- **It is one connection less for the others** until it is closed. If all are in
  use, `acquire` waits for one, as long as `Options.pool_wait` says.
- **A wait that is cancelled** (`task.cancel()`, `asyncio.wait_for`) loses no
  connection: a client that was already on its way goes back by itself.
- **What you change on it is its own** (a credential, the settings, the trace,
  the request hook) and ends when it is closed.
- **If its connection is lost**, or a request of it is cancelled half way, the
  next one opens another, as in a pool. What the server kept of the first is
  gone.
- **Closing it does not wait**, and may be done in a function the library calls,
  but for the request hook that its own `validate_request` or `preview_request`
  asks: its requests in flight end first. One that is lost without closing goes
  back when the garbage collector takes it.

### Changing the asynchronous pool

What the `Options` said can be changed while the pool is used, with the
methods of a connected client: `add_credential`, `remove_credential`,
`add_vendor`, `set_settings`, `settings`,
`set_trace` and `set_request_hook`
([settings](settings.md#changing-a-connected-client)). To renew a ticket, for
one:

```python
from kmipkit import AsyncPool, Item


def renew_ticket(pool: AsyncPool, old: Item, new: Item) -> None:
    # First the new one, so that no request goes without a ticket.
    pool.add_credential(new)
    pool.remove_credential(old)
```

- They are not coroutines: they send nothing and do not wait, whatever is in
  flight. Any thread may call them, the pool's own (its trace) included.
- A change holds for the requests that take a connection after it, whoever
  sends them. A request already on a connection keeps what it had.
- The old trace may still be called by the requests sent before `set_trace`
  returned, until each is answered. Then it is let go. So it is with the old
  request hook: no request is sent unjudged because of the change.

### The asynchronous pool over a transport of your own

`await AsyncPool.over(transport, version)` is
[`Client.over`](connecting.md#custom-transports) for an `AsyncPool`. The
transport is an `AsyncTransport`: its `exchange` is a coroutine.

```python
import asyncio

from kmipkit import AsyncPool, message_length
from kmipkit.constants import Version


class Stream:
    """Carries each message over a stream of the program's own."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    async def exchange(self, request: bytes) -> bytes:
        self.writer.write(request)
        await self.writer.drain()
        header = await self.reader.readexactly(8)
        length = message_length(header)  # an error if it is larger than 16 MiB
        return header + await self.reader.readexactly(length - len(header))

    def close(self) -> None:  # optional, and not a coroutine
        self.writer.close()


async def through(host: str, port: int) -> AsyncPool:
    return await AsyncPool.over(Stream(*await asyncio.open_connection(host, port)), Version.V2_1)
```

- The transport runs on the event loop that awaited `over`, so that loop must
  keep running while the pool is used. The pool itself can be used from any
  loop.
- The pool has one connection: `exchange` runs for one request at a time.
- An exception `exchange` raises fails the request as a `ConnectionFailure`
  with its text; so does returning something that is not bytes.
- A `ConfigurationError` that `exchange` raises says that nothing was sent: the
  request raises one too, its `nothing_was_sent` is true, and the transport
  stays for the next one.
- An exchange that is not answered in the time that `exchange_timeout` of the transport (from 1.6.0 on; without it, or 0, 120 seconds; negative, no limit)
  says, or in the `exchange_timeout` of its `Call`, raises `TimeoutFailure`, and the
  coroutine is cancelled. A transport that passes the limit of a call on
  defines `limit_exchange(seconds)`, which is called before `exchange`
  on a thread of the pool.
- `close()` is called once: when an exchange fails or runs out of time,
  before its request is answered on that loop, or when the pool is closed
  (on the loop, or on the thread that closes the pool if the loop is not
  running).
- The pool cannot open the transport again: after a failure every request
  raises `ConnectionFailure` without sending anything. Make a new pool over a
  new transport.
- Version `None`, the default, asks the other end.
- Close it with `aclose()`. `close()` on the loop of the transport raises
  `RuntimeError`: it would block the loop the last answers need. So does
  `aclose()` in an exchange, which it would wait for.
- `exchange` must not await another request of its own pool: it would wait
  for the only connection, which is this one, until its time runs out.

## Cancelling

A coroutine of the pool that is cancelled (`task.cancel()`,
`asyncio.wait_for` running out, a `TaskGroup` that fails) abandons its
request: one that was waiting for a connection of the pool is not sent; the
connection of one already sent is closed, and the next request opens another.
A connection with nothing under way stays open.
**The server may have done it all the same**: nothing is undone there. To find
out, *Locate* what it made by the name it was given, or read the state of what
it changed, before you send it again
([was anything sent](errors.md#was-anything-sent)).

From 1.5.0 on, the `CancelledError` says whether the request had left: its
`__cause__` is the `KmipError` of the library, and
`cancelled.__cause__.nothing_was_sent` is true if nothing was. With no
`__cause__` take it as sent: its answer arrived at that moment, or a request
hook of the pool took more than a second to return.

```python
import asyncio

from kmipkit import AsyncPool, KmipError
from kmipkit.constants import KeyPurpose


async def create(pool: AsyncPool) -> None:
    try:
        await pool.create_aes_key(256, KeyPurpose.ENCRYPT, name="k")
    except asyncio.CancelledError as cancelled:
        cause = cancelled.__cause__
        if not (isinstance(cause, KmipError) and cause.nothing_was_sent):
            print("the key k may exist")
        raise
```

From 2.0.0 on, if the answer of `pool.wait_for` or of `pool.purge` had come when the
task was cancelled, the `__cause__` is an `AnswerKept`, which has it in `answer`: the
server gives the answer to a *Poll* once. Keep it, and let the cancellation go up:

```python
import asyncio

from kmipkit import AnswerKept, AsyncPool
from kmipkit.operations import PollResponse


async def wait(pool: AsyncPool, value: bytes, kept: list[PollResponse]) -> None:
    try:
        kept.append(await pool.wait_for(value, seconds=60))
    except asyncio.CancelledError as cancelled:
        cause = cancelled.__cause__
        if isinstance(cause, AnswerKept) and isinstance(cause.answer, PollResponse):
            kept.append(cause.answer)
        raise
```

Catch it there, in the coroutine that calls `wait_for`: outside it may be lost.
`asyncio.gather(..., return_exceptions=True)` and `asyncio.TaskGroup` do not give the
exception of a task that was cancelled, and of a task only the first that awaits it
gets it.

`asyncio.timeout` and `asyncio.wait_for` raise their `TimeoutError` from that
`CancelledError`: it is the `__cause__` of theirs.

```python
import asyncio

from kmipkit import AsyncPool, Id
from kmipkit.constants import KeyPurpose


async def create_within(pool: AsyncPool, seconds: float) -> str | Id | None:
    try:
        created = await asyncio.wait_for(pool.create_aes_key(256, KeyPurpose.ENCRYPT, name="k"), seconds)
    except TimeoutError:
        # The key may exist all the same: look for it by name before trying again.
        return None
    return created.unique_identifier
```

If the event loop is closed while requests are in
flight, their answers are dropped and nothing is left registered. If an
answer cannot be converted into Python, the coroutine that awaits it gets
the exception.

A request in flight keeps its pool alive, cancelled or not: a program that
cancels its coroutines and drops its last reference to the pool does not
free the pool under its requests. The pool is collected when the last of them
has ended; see [an `AsyncPool` nobody closed](#an-asyncpool-nobody-closed).

## An `AsyncPool` nobody closed

`aclose()` or the end of `async with` is the way to end a pool: it waits for
every request in flight, and the program knows when the connections are
closed. A pool nobody closed is freed when the garbage collector takes it,
like the other objects ([closing](safety.md#closing)), with
three differences, because freeing it waits for its requests and for its
own thread:

- It is not collected while a request of it is in flight, even one whose
  coroutine was cancelled: the request keeps it.
- It is never freed on the thread where it was collected, which may be the
  event loop's (the loop would stop until the requests end) or the pool's
  own (which would wait for itself). A thread named `kmipkit-free` frees
  it, and is not a daemon: the interpreter waits for it at exit. At the
  exit itself, when no thread can be started, the pool is freed by the
  thread that exits, unless that is the pool's own thread: then it is
  left to the end of the process.
- Its trace is not called any more once the pool is collected: what the
  library traces while it frees the pool (connections closing) is
  dropped. A request its hook would still be asked about is refused. Either
  may refer to its pool; that does not keep the pool alive.

## Which thread runs your functions

| Function | Runs on | While |
|---|---|---|
| A trace of a `Client` or a `Pool` (`Options.trace`) | The thread that made the call | the call |
| A trace of an `AsyncPool` | The pool's own thread | it works on a request |
| A request hook of a `Client` or a `Pool` (`Options.request_hook`) | The thread that made the call | the call, before the request is sent |
| A request hook of an `AsyncPool` | The pool's own thread; in `validate_request` and `preview_request`, the one that calls them | it works on a request |
| `exchange` and `close` of a transport (`Client.over`) | The thread that made the call, or closed the client | the call |
| `exchange` and `close` of a transport of an `AsyncPool` (`AsyncPool.over`) | The event loop that awaited `over` | it works on a request, or is closed |
| The methods of a `Handler` | The thread that called `serve` (or `respond`) | serving |
| What resumes a coroutine of an `AsyncPool` | Its event loop, through `call_soon_threadsafe` | |

Rules for all of them:

- A function the library calls cannot use, or close, the object that is
  calling it: that raises `RuntimeError` (`the client is already in a call
  on this thread...`). It would deadlock or free what is in use. Nor can one
  that a client lent by a `Pool` calls close the pool, or wait in its `acquire`.
- An `AsyncPool` cannot be closed, by `close()` or `aclose()`, from its own
  thread (from a trace of it,
  or from what runs while an answer is delivered), nor from a handler of the
  [library's logs](diagnostics.md#the-librarys-logs), which may run on it:
  `RuntimeError`. A trace of
  it may [change it](#changing-the-asynchronous-pool).
- An exception a trace raises does not reach the client: it is logged on
  `kmipkit` (`a trace failed; the call goes on`), Python reports it through
  `sys.unraisablehook` too, and the request goes on. An exception a
  transport raises fails that request; one a handler raises refuses the
  server's request ([answering the server](server-requests.md#what-a-handler-does)).
- A function given to a client lives as long as the client; one that refers
  to its client does not keep it alive forever.

## Processes and fork

Nothing is done about `fork`: a client, pool or listener made before a
`fork` must not be used in the child (the connection, and the TLS state in
it, would be shared by two processes). Make them after the fork, or start
processes with `spawn` (`multiprocessing.set_start_method("spawn")`), the
default on macOS and Windows: each new process loads the library when it
first uses the package.
