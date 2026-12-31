# What is safe: closing, callbacks, native code, secrets

Part of the [C# guide](../csharp.md). The binding calls native Rust and OpenSSL
code inside the .NET process. This page explains handle lifetimes, callback
re-entry protection, NativeAOT safety, native failure modes, and how secrets are
handled in memory and logs. Concurrency and pooling are in
[threads, pools and tasks](concurrency.md).

## Native code in .NET

Every call that talks to a server crosses into `kmipkit_c` via .NET 10
source-generated `[LibraryImport("kmipkit_c")]` P/Invoke and
`[UnmanagedCallersOnly]` function pointers. There is no custom C glue layer: the
native side is KMIPKit's Rust library and the OpenSSL it links to.

| Aspect | Pure managed .NET | `KmipKit` |
|---|---|---|
| TLS | `SslStream`, `X509Store` | OpenSSL, PEM / PKCS#12 ([connecting](connecting.md#openssl-not-nets-tls)). |
| Blocking I/O | `CancellationToken` interrupts sockets | Native blocking calls are bounded by `Timeout` and `ExchangeTimeout`; use `AsyncPool` for non-blocking `Task<T>` ([concurrency](concurrency.md)). |
| Native memory | GC heap only | Temporary per-call arenas wiped and freed immediately; connection handles freed by `Dispose()` ([below](#closing)). |
| NativeAOT | Full AOT | `IsAotCompatible=true`, zero reflection marshalling ([NativeAOT safety](#nativeaot-safety)). |
| Uncaught native fault | Managed exception | Rust panics are caught at the C ABI boundary (`ErrorKind.Internal`); an actual memory fault (e.g. inside OpenSSL) terminates the process. |

## Closing

Nine types own native handles and implement `IDisposable` (`AsyncPool` also
implements `IAsyncDisposable`). Always wrap them in `using` or `await using`:

| `Dispose()` of | Does | Waits for |
|---|---|---|
| `Client` | Sends TLS `close_notify`, closes socket, frees handle, unregisters the trace callback and the request hook. | Any active call on another thread. |
| `Client` borrowed from `Pool` | Returns the connection to the pool (connection stays open). | Any active call on another thread. |
| `Pool` | Closes the clients it lent, then the pool. | Any active call of the pool or of a lent `Client` on another thread. |
| `AsyncClient`, taken from an `AsyncPool` | Returns the connection to the pool once its requests in flight end. | Nothing. |
| `AsyncPool` (`Dispose` / `DisposeAsync`) | Closes the clients it lent, stops accepting new requests, closes connections, stops native worker thread. | Every in-flight request and batch. |
| `Batch` | Frees native batch handle. | Any active call on the batch. |
| `Listener` | Signals `kmip_listener_close` so waiting `Accept()` throws `ErrorKind.ListenerClosed` promptly, then frees listener. | Any in-progress `Accept()`. Accepted `Connection`s are not touched. |
| `Incoming` | Closes the inbound connection, if its handshake was not made. | Nothing. |
| `Connection` | Ends an active `Serve(...)` (it fails with `ErrorKind.Connection`), then closes the accepted inbound connection. | That `Serve(...)`, which returns at once unless a handler's function is running. |
| `Envelope` | Frees the envelope and erases the data keys it kept. | The calls running with it. |
| `BlindIndex` | Frees the index and erases its key. | The calls running with it. |

`KmipRsa` and `KmipECDsa` are `IDisposable` as every `RSA` and `ECDsa`:
`Dispose()` frees their copy of the public key, and leaves the pool open. They,
and a `KmipEd25519` and a `JwsKey`, which have no `Dispose()`, also have a native
handle, with nothing secret in it: the garbage collector frees it.

How `HandleLock` guards every handle:

- **Disposing twice is a no-op.** `IsClosed` says whether it is disposed (not on
  `Batch` nor `BlindIndex`).
- **Use-after-dispose is impossible in native code:** once `Dispose()` starts,
  `HandleLock` rejects new calls with `ObjectDisposedException` before touching
  native code (for `Listener.Accept()`, it throws `KmipLibraryException` with
  `ErrorKind.ListenerClosed`).
- **Parents and children:** a `Pool` closes the clients it lent before its
  native handle is freed. A `Batch` does not hold its `Client` or `AsyncPool`:
  sending it once they are closed throws `ObjectDisposedException`. A
  `Connection` does not need its `Listener`.
- **Finalizer safety net:** all nine types define finalizers, so leaked handles
  are still freed by GC, a `Pool` after the clients it lent. An `Incoming`, which
  calls nothing of the program, is freed by its finalizer; the others
  (`HandleLock.FreeFromFinalizer()`) are freed on the `ThreadPool`, where
  the `Dispose()` of a transport is then called: that never blocks the GC
  finalizer thread. A trace, a request hook or a transport that refers to its own
  `Client` or pool does not keep it alive. Always dispose explicitly rather than
  relying on finalizers.
- **Disposing at once from several threads** frees the handle once; each returns
  when it is freed. A transport whose `Dispose()` disposes its own `Client` does
  nothing more: it is being closed.

Requests, responses, `Item`, `Attributes`, `Profile`, `DetectedProfile`, and
`ProbeResult` hold **no** native handles and do not need disposal.

## Functions the library calls

Native code invokes managed callbacks through static `[UnmanagedCallersOnly]`
trampolines in `Upcalls`:

| Callback | Invoked during |
|---|---|
| `Action<Event>` trace callback | Any call on `Client`, `Pool`, or `AsyncPool`. |
| `Func<Item, Verdict>` request hook | Any request of the `Client`, `Pool`, or `AsyncPool` it was given to, before it is sent ([checking requests](request-hook.md)). |
| `ITransport.Exchange` / `Dispose` | Calls on `Client.Over(...)`. |
| `IAsyncTransport.ExchangeAsync` / `Dispose` | Any request of a pool made with `AsyncPool.Over(...)`. |
| `Handler` (`OnPut`, `OnNotify`, `OnQuery`, `OnMessage`) | `Client.Serve`, `Connection.Serve`, `Kmip.Respond`. |
| `ProbeOptions.Progress` | `Probe.Run` / `Probe.Cleanup`. |
| `LogSink` | Any native log line when `Kmip.EnableLogging` is active. |
| The two `Stream`s given to an `Envelope` | `SealStream` and `OpenStream`. |

Safety guarantees on every upcall:

- **Re-entry prevention:** `HandleLock` tracks the managed thread ID of active
  calls. Re-entering the same `Client`, `Batch` or `Connection` from inside its
  own callback, or calling `Dispose()` on the first two, throws
  `InvalidOperationException`
  instead of deadlocking or corrupting memory, and so does calling
  `Pool.Dispose()` or `Pool.Acquire()`, which could wait for the connection of that
  call, from a callback of a client it lent. Similarly, calling
  `AsyncPool.Dispose()` from a function that an `AsyncPool` calls, this or
  another (its trace, its request hook, its transport), or from a `LogSink`,
  throws `InvalidOperationException`, and so does calling it from what its own
  transport does after an `await`, or in a task it started, while the exchange is
  not answered; any other function, such as a trace of a
  `Client`, may close it. What an `AsyncPool` calls on its own thread may
  [change the pool](concurrency.md#changing-the-asynchronous-pool) or send a
  request, but not wait for an answer.
- **No managed exception crosses into C:** every `[UnmanagedCallersOnly]`
  trampoline runs inside `Upcalls.Guarded(...)`. Progress and log
  exceptions are swallowed; those of a trace are written to
  `System.Diagnostics.Trace`; what a request hook throws refuses the request, with
  what it threw as the reason; what `ITransport.Exchange` or
  `IAsyncTransport.ExchangeAsync` throws, or the task of the latter fails with,
  fails the call with `KmipLibraryException`; what a stream of an `Envelope`
  throws, `SealStream` or `OpenStream` throws; `Handler` exceptions either translate `KmipRefusal` to
  the chosen KMIP `ResultReason` or redact unexpected exceptions to
  `ResultReason.GeneralFailure` with `"the client failed to handle the request"`,
  and write them to `System.Diagnostics.Trace`.
- **No GC pointers passed to C:** `Upcalls` maps a monotonic integer ID to the
  managed target in a `ConcurrentDictionary<nint, object>`. Native code never
  holds raw pointers into the .NET GC heap. The table refers weakly to what a
  client or a pool was given, which that object keeps alive.

## NativeAOT safety

`KmipKit` is built with `<IsAotCompatible>true</IsAotCompatible>` and
`<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`:

- All P/Invoke imports use `[LibraryImport("kmipkit_c")]` (compile-time source
  generation, zero runtime marshalling stubs).
- All native callbacks use `[UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]`
  static function pointers (`delegate* unmanaged[Cdecl]<...>`).
- No code is generated at run time, and no member is looked up by reflection:
  `ToString()` and `Equals()` are written out for each type. What the library
  asks of reflection is the name of a type (`GetType().Name`, in the
  `ToString()` of an exception and of a shortcut), the version of its assembly
  and the resource `c-names.txt` embedded in it.
- The analyzers of trimming and of NativeAOT run in every build, where a
  warning is an error. No job of CI publishes a program with
  `<PublishAot>true</PublishAot>` ([install](install.md)).

## When native code fails

1. **Normal errors** return a C status code and native error object, converted
   to `KmipServerException` or `KmipLibraryException` ([errors](errors.md)).
2. **Rust panics** are caught at every `extern "C"` boundary in `kmipkit_c`:
   status-returning calls throw `KmipLibraryException` (`ErrorKind.Internal`)
   and the process remains alive.
3. **Native memory faults** (e.g. a bug in OpenSSL or a mismatched native binary
   bypassing ABI checks) terminate the .NET process with a fatal signal
   (`SIGSEGV` / `0xC0000005`). Always match `kmipkit_c`'s ABI to `Abi.AbiVersion`.

## Secrets

The library-wide secret-erasure design is in [secrets.md](../secrets.md). Here
is what happens on the .NET side:

**In memory.**

| Location | Behavior |
|---|---|
| `kmipkit_c` native buffers | Zeroed with `zeroize` before freeing ([secrets.md](../secrets.md#what-is-erased-and-when)). |
| Temporary native memory allocated per call (`MarshalArena`) | Every native block (`NativeMemory.AllocZeroed`) — including UTF-8 strings, byte arrays, passwords, and request structs — is overwritten with `CryptographicOperations.ZeroMemory` in `MarshalArena.Dispose()` before calling `NativeMemory.Free`. |
| Temporary native buffers from `ObjectKeyBytes` and `Item.Encode` | Wiped via `NativeRead.WipeBuffer` before calling `kmip_buffer_free`. |
| Request `byte[]` passed to `ITransport.Exchange` | Wiped with `CryptographicOperations.ZeroMemory` in a `finally` block as soon as `Exchange` returns or throws. |
| Request `byte[]` passed to `IAsyncTransport.ExchangeAsync` | The same, when its task ends, when it throws, or when the transport is closed. |
| `UnreadAnswer` | Internal `_bytes` and `_textBytes` arrays are wiped with `CryptographicOperations.ZeroMemory` when you call `error.UnreadAnswer.Erase()`. |
| Managed `byte[]` returned by `Client.KeyBytes`, `DecryptResponse.Data`, `Response.RawTtlv` | Lives on the .NET GC heap. Wipe arrays you hold with `CryptographicOperations.ZeroMemory(bytes)` when done. `DecryptResponse.Data`, as every array of a response but the `Raw*` ones, is the response's own: wiping it wipes the response's. The `Raw*` ones are copies, and the response and an `Item` keep theirs until garbage collected. |
| `KeyPem` and `Pkcs12` of `ClientOptions` and `ListenerOptions` | The options keep a copy, erased when you set another or null; the getter gives a copy, which is yours to wipe. |
| Managed `string` values (`Password`, `KeyPassphrase`, `Pkcs12Password`, `UnreadAnswer.Text()`) | Immutable in .NET and cannot be erased until collected. |

To avoid keeping key bytes on the managed heap at all, perform cryptographic
operations on the server ([cryptography](cryptography.md)) rather than calling
*Get*.

**In logs and `ToString()`.**

- `ClientOptions.ToString()` and `ListenerOptions.ToString()` redact `KeyPem`,
  `Pkcs12`, `KeyPassphrase`, and `Password` as `<set>`. From 1.6.0 on they
  show `HttpsPath` without its query, which may hold a token.
- Request and response `ToString()` methods show `<N bytes>` in place of byte
  arrays, and a text on one line: a line break is written `\n`.
- `Item.ToString()` and `Item.Describe()` hide byte strings, passwords and one
  time passwords, and a vendor's texts and numbers, which KMIP does not say what
  they are.
- `UnreadAnswer.ToString()` prints only encoding and sizes, never content.
- Traces, `PreviewRequest`, and native logs (`Kmip.EnableLogging` / `KMIPKIT_LOG`)
  never emit keys, passwords, plaintexts, or ciphertexts.
- **Never log** `Response.RawTtlv`/`RawJson`/`RawXml`, `Item.Encode(...)`,
  `UnreadAnswer.Bytes()`/`Text()`, or raw `byte[]` buffers.
