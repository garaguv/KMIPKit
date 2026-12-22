# 0048. No more native async in Python and Java: the asynchronous pool already is it

**Status:** Accepted · 2026-12-19. Adds to
[0015](0015-async-is-a-second-client.md) and
[0041](0041-the-asynchronous-pool-changes-and-takes-a-transport.md)

## Context

Should Python get an `asyncio` client of its own, and Java a way for virtual
threads to call the server without holding a carrier thread? The condition
was: only if the gain is significant, and only if nothing changes outside
that binding (no change of the C ABI, nothing in the other languages).

What a program does today:

- **Python, from `asyncio`.** `AsyncPool` exists since 1.0.0
  ([threads and asyncio](../python/concurrency.md#asyncio-the-asynchronous-pool)).
  Its methods are coroutines over the asynchronous pool of the C ABI: a
  request is handed to the pool's thread, and the answer comes back to the
  event loop with `loop.call_soon_threadsafe`. A cancelled coroutine drops
  its answer. The alternatives are a blocking `Pool` called from the
  coroutine (it blocks the loop) or run through `asyncio.to_thread`.
- **Java, from virtual threads.** A request of a `Client` is a downcall
  that waits in native code, so the virtual thread holds its carrier thread
  for as long as the server takes. `AsyncPool` returns a
  `CompletableFuture`; a virtual thread that calls `join()` on it unmounts,
  and holds no carrier
  ([virtual threads](../java/concurrency.md#virtual-threads)).

So both "native" designs exist already: an `AsyncClient` in Python would be
`AsyncPool` again, and in Java a blocking call that does not hold a carrier
is `AsyncPool.get(...).send().join()`. What was left to know was whether
they are worth their cost, measured.

## Measurements

1000 concurrent *Get* of one AES key against the in-repo test server
(`kmipkit-test-server`, KMIP 2.1 over TLS on the loopback interface),
release build of the library, 8 connections in every pool, on the
project's machine (WSL 2, 20 processors). Two rounds each; the second is
given, after the first warmed up. The two programs are in the description
of the pull request that added this record.

The test server answers in microseconds. Against a real server a request
waits for the network and the server: what holds a thread or a carrier for
a request holds it that much longer, and the differences below that come
from waiting grow; those that come from overhead shrink.

**Python 3.10**, `asyncio`. "Loop lag" is how late a task that sleeps 1 ms
wakes up: how long the event loop was blocked.

| How | Calls/s | p50 | p99 | Worst loop lag |
|---|---|---|---|---|
| blocking `Pool` in the coroutine | 3442 | 0.2 ms | 0.5 ms | 290 ms (the whole run) |
| blocking `Pool` in `asyncio.to_thread` | 2041 | 246 ms | 472 ms | 13 ms |
| `AsyncPool` | 3892 | 125 ms | 190 ms | 46 ms |

The `AsyncPool` does not block the loop for a request: its worst lag is
the one turn of the loop that hands all 1000 requests to the pool at once.
It has twice the throughput of `to_thread`, and more than the blocking
calls, which do one request at a time.

**Java 25**, 1000 virtual threads (one per call) unless said. "Lag" is how
late a virtual thread that sleeps 1 ms wakes up: whether a carrier was
free for it. With 20 carriers (the default here) and with 4
(`-Djdk.virtualThreadScheduler.parallelism=4`):

| How | Carriers | Calls/s | p50 | p99 | Worst lag |
|---|---|---|---|---|---|
| 8 platform threads, `Pool` | 20 | 9617 | 0.3 ms | 0.7 ms | 0.4 ms |
| virtual threads, `Semaphore` + `Pool` | 20 | 20379 | 19.9 ms | 40.8 ms | 0.3 ms |
| virtual threads, `AsyncPool` + `join()` | 20 | 7410 | 80.2 ms | 130.6 ms | 2.5 ms |
| the same, futures completed on the library's thread (`Runnable::run`) | 20 | 9091 | 74.9 ms | 106.5 ms | 2.1 ms |
| 8 platform threads, `Pool` | 4 | 9900 | 0.3 ms | 0.7 ms | 0.5 ms |
| virtual threads, `Semaphore` + `Pool` | 4 | 17065 | 0.2 ms | 0.4 ms | 26.1 ms |
| virtual threads, `AsyncPool` + `join()` | 4 | 9180 | 67.9 ms | 103.4 ms | 0.4 ms |
| the same, `Runnable::run` | 4 | 8430 | 74.6 ms | 114.9 ms | 0.6 ms |

- With a `Pool`, a virtual thread in a request holds its carrier: with 4
  carriers, other virtual threads waited up to 26 ms (63 ms in the first
  round) for one. With the `AsyncPool` they did not.
- The blocking `Pool` has the most throughput against a server that answers
  at once: every connection has a thread of its own. The `AsyncPool`
  advances every request on one thread, and its futures hop to an executor.
- Flight Recorder recorded **no** `jdk.VirtualThreadPinned` event in any of
  these runs: a virtual thread that waits inside a downcall never tries to
  park, so the JVM does not report it as pinned. It is seen only as a
  carrier that is busy, as the lag above shows.

## Decision

1. **Nothing is built for Python.** `AsyncPool` is the native `asyncio`
   API: coroutines, no blocked event loop, answers dropped on cancellation.
   An `AsyncClient` would be the same object under another name.
2. **Nothing is built for Java.** A virtual thread that must not hold a
   carrier waits on the `AsyncPool`'s future; one that may hold it uses the
   `Pool` behind a `Semaphore`, the fastest of all here. The one change
   that would make a blocking `Client` call free its carrier, sending it
   through the asynchronous pool and parking, is `AsyncPool.join()` again,
   with the `AsyncPool`'s lower throughput for every caller of `Client`.
   The JVM may one day unmount a virtual thread in a downcall; nothing
   here would need to change for it.
3. **The guides say what was measured**, and the Java guide no longer says
   that Flight Recorder shows the pinning: it does not.

## Consequences

- The C ABI, the other bindings and the packages do not change: there is
  no changelog line.
- The two patterns of the Java guide, and `AsyncPool` against
  `asyncio.to_thread` in Python, now have numbers. They are not automated
  tests: they depend on the machine, and a test of throughput that fails
  on a busy machine would teach nothing.
- If a program shows that the `AsyncPool`'s one thread is its limit, the
  answer is in the library (more threads in the asynchronous pool), for
  every language at once, not a second async API in one binding.
