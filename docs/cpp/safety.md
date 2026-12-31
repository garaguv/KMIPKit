# What is safe

Part of the [C++ guide](../cpp.md). See also [secrets in memory](../secrets.md).

## RAII and ownership

Every native handle (`Client`, `Pool`, `AsyncPool`, `Batch`, `Listener`,
`Connection`, `ProbeStop`, `ScopedLogger`) is a move-only RAII type. The
`close()` of a `Client`, a `Pool`, an `AsyncPool`, a `Listener` or a
`Connection` releases the handle early and is idempotent; the others are
released when they are destroyed. An operation on a closed or moved-from handle
throws `kmipkit::LibraryError` (`Listener::accept`, `ListenerClosedError`)
rather than dereferencing null or freed memory; what only looks, such as
`is_open()` (from 1.3.0 on also of a `Pool`, a `Listener` and a `Connection`) or
`Listener::port()`, answers false or 0. `Connection::peer()` and
`peer_certificate()` still answer once it is closed.

Objects may be destroyed in any order: a borrowed `Client` keeps its `Pool`
alive, and a `Batch` keeps its client or pool. `pool.close()` waits for the
calls in progress of other threads and closes the clients still borrowed; so does
`close()` of an `AsyncPool` with its `AsyncClient`s. Closing or destroying an
`AsyncClient` waits for nothing.

A function that the library calls (trace, request hook, transport, handler) cannot use or
close the client or connection it runs under: that would wait for itself, so it
throws `LibraryError`. So does closing the `Pool` of that client, or waiting in its
`get()`. Destroying an object from there is allowed. The functions of
an `AsyncPool` (trace, `TraceContext`, request hook, `AsyncTransport`) may use the pool
([change it](concurrency.md#changing-the-asynchronous-pool), send a request), but not
close it nor another `AsyncPool`, nor wait for an answer; nor may a logger close one,
since it may run on the pool's thread. Any other function, such as a trace of a
`Client`, may close it. An `AsyncClient` may be closed from any of them, but the request hook
that its own `validate_request` or `preview_request` asks. A trace or a request hook replaced on one is
destroyed once no request can call it, perhaps on the library's thread.

Response structs, `Item` trees, `Attributes`, `BatchResults`, and `Error`
objects copy all data into standard C++ containers before returning, so they
remain valid after the `Client` or `Pool` that produced them is destroyed.

## Header hygiene

Public headers under `include/kmipkit/` never include `<kmipkit.h>` or any
platform-specific C ABI headers. All C FFI types stay isolated inside the
compiled `.cpp` translation units, preventing macro leakage into user code.

## Thread safety

| Type | Thread safety |
|---|---|
| `Client` | Calls on a single `Client` are serialized with an internal mutex; use `Pool` or `AsyncPool` for concurrent throughput. |
| `Pool` | Thread-safe: concurrent `acquire()` / `try_acquire()` from any number of threads. |
| `AsyncPool` | Thread-safe: concurrent calls returning `std::future<T>` from any thread, and changes (`set_trace`, `add_credential`...) meanwhile. |
| `AsyncClient` | Thread-safe, as the pool it was taken from; its requests go one after the other. |
| `AsyncReply` | Thread-safe: the answer may be given from any thread, and the first one counts. |
| `Listener` | `close()` may be called from another thread while `accept()` is blocked. |
| `Incoming` | One thread at a time, which need not be the one that accepted it. |
| `Connection` | `close()` may be called from another thread while `serve()` runs: it ends it. Other calls are serialized. |
| `ProbeStop` | Thread-safe: `stop()` may be called from any thread. |
| `set_logger` / `ScopedLogger` | Process-wide; synchronized internally, also from inside a callback. From outside, it waits for the calls of the previous logger: hold no lock that it takes. |

## Callbacks and exceptions

Exceptions thrown from C++ callbacks passed across the FFI boundary
(`Handler`, `TraceCallback`, `RequestHook`, `LogCallback`, `CustomTransport`,
`AsyncTransport`, and the two functions given to a function of an `AsyncPool` whose name ends in `_then` or to
`Batch::send_async_then`) are caught
before crossing back into C: `Refusal` exceptions in `Handler` turn into the
corresponding KMIP refusal, and what a request hook throws refuses the request,
with its `what()` as the reason; what a transport throws fails the exchange, with its
`what()` in the message; any other exception of a `Handler` is
[logged on this side](server-requests.md#configuring-a-handler), and so is what a trace or a function given for an answer throws; any other exception is redacted to a generic error
so internal details are never leaked and undefined behavior never occurs across
`extern "C"`.

## Secrets

Sensitive byte buffers (key material, plaintext, passwords, PEM private keys,
PKCS#12 passphrases) are held in `kmipkit::Secret`. `Secret` zeroes its buffer
with `secure_zero` on destruction, reassignment, or explicit `.wipe()`. An
`Item` does the same with its text and bytes, and the raw bytes of a response
are a `Secret`. The request a transport is handed is the library's own buffer, which it
erases; a copy that the transport keeps is its own to erase. Plain copies are yours to erase: `Item::encode`,
`Secret::to_utf8`, and a preview. Every
request struct, response struct, `ClientOptions` and `ListenerOptions` has
`.wipe()`, and `UnreadAnswer` has `.erase()`, to clear the secrets in place.
