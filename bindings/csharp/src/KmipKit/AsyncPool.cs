#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit;

/// <summary>
/// A non-blocking pool of KMIP connections (<c>kmip_async_pool</c> in C) returning <see cref="Task{TResult}"/>.
/// All requests in flight advance on a single native worker thread; task continuations run asynchronously on the .NET thread pool.
/// <see cref="AcquireAsync(CancellationToken)"/> takes one of its connections for several requests.
/// </summary>
public partial class AsyncPool : IAsyncOperations, IDisposable, IAsyncDisposable
{
    private readonly HandleLock _lock;
    /// <summary>Guards which functions the pool has: to replace one, and to hold on to them for a request.</summary>
    private readonly object _functions = new();
    private Registered _trace;
    private Registered _hook;

    /// <summary>The transport of the program, which the library closes; null for TLS.</summary>
    private readonly Upcalls.Carrier? _carrier;
    private readonly Registration? _transport;

    /// <summary>The pool that has the requests in flight: this one, or the one a client was taken from.</summary>
    private readonly nint _requests;
    private readonly Lent<AsyncClient> _lent = new();

    /// <summary>Of a client taken from a pool (<see cref="AsyncClient"/>): that pool; else null.</summary>
    private readonly AsyncPool? _from;
    private readonly nint _client;

    private AsyncPool(
        nint handle, Registered trace, Registered hook, Upcalls.Carrier? carrier = null, Registration? transport = null)
    {
        _carrier = carrier;
        _transport = transport;
        _trace = trace;
        _hook = hook;
        _requests = handle;
        Version = KmipVersionExtensions.FromNumber(Native.kmip_async_pool_version(handle));
        Size = checked((int)Native.kmip_async_pool_size(handle));
        _lock = new HandleLock(handle, Free, "asynchronous pool", nests: true);
    }

    /// <summary>The one connection a client taken from <paramref name="pool"/> is.</summary>
    private protected AsyncPool(AsyncPool pool, nint client, Registered trace, Registered hook)
    {
        _trace = trace;
        _hook = hook;
        _from = pool;
        _client = client;
        _requests = pool._requests;
        Version = pool.Version;
        nint of = Native.kmip_async_client_pool(client);
        Size = checked((int)Native.kmip_async_pool_size(of));
        _lock = new HandleLock(of, Free, "asynchronous client", nests: true, from: pool._lock);
    }

    /// <summary>
    /// A trace or a request hook given to a pool, registered while something holds it: the pool, or a request.
    /// A request may call the one the pool had when it was sent, and those given since, until its completion is
    /// called. So each holds the one that replaced it, and a request the first: a function that was replaced goes
    /// with the last request that could call it, and no list of them grows.
    /// </summary>
    internal sealed class Registered
    {
        /// <summary>Those a connection may have; the last is that of this.</summary>
        private readonly Function[] _functions;
        private int _holders = 1;

        internal Registered(object? function) => _functions = [new(function)];

        private Registered(Function[] functions) => _functions = functions;

        internal nint User => _functions[^1].User;

        /// <summary>
        /// What a client has that was asked for with this one: the last of those that replaced it until now, whose
        /// functions it holds, and not what holds those given later. Under the lock of the functions of the pool.
        /// </summary>
        internal Registered Share()
        {
            var those = new List<Function>();
            for (Registered? one = this; one is not null; one = one.Next)
            {
                those.AddRange(one._functions);
            }
            those.ForEach(static function => function.Hold());
            return new([.. those]);
        }

        private Registered? Next { get; set; }

        /// <summary>Only while something else holds it.</summary>
        internal Registered Hold()
        {
            Interlocked.Increment(ref _holders);
            return this;
        }

        internal void ReplacedBy(Registered next) => Next = next.Hold();

        internal void Release()
        {
            for (Registered? one = this; one is not null && Interlocked.Decrement(ref one._holders) == 0; one = one.Next)
            {
                Array.ForEach(one._functions, static function => function.Release());
            }
        }

        /// <summary>One function, registered while a link of a chain has it.</summary>
        private sealed class Function(object? function)
        {
            private readonly Registration _registration = new(function);
            private int _holders = 1;

            internal nint User => _registration.User;

            internal void Hold() => Interlocked.Increment(ref _holders);

            internal void Release()
            {
                if (Interlocked.Decrement(ref _holders) == 0)
                {
                    _registration.Release();
                }
            }
        }
    }

    ~AsyncPool() => _lock.FreeFromFinalizer(this);

    private void Free(nint handle)
    {
        if (_from is null)
        {
            Native.kmip_async_pool_free(handle);
        }
        else
        {
            Native.kmip_async_client_free(_client);
        }
        _trace.Release();
        _hook.Release();
        _transport?.Release();
        if (_from is not null)
        {
            _from._lent.Remove((AsyncClient)this);
            _from._lock.Release();
        }
    }

    /// <summary>
    /// Opens an asynchronous pool of at most <paramref name="size"/> connections.
    /// Establishes the first connection to negotiate the KMIP version.
    /// </summary>
    public static AsyncPool Open(ClientOptions options, int size) => Open(options, size, CancellationToken.None);

    private static unsafe AsyncPool Open(ClientOptions options, int size, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (size < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(size), "pool size cannot be negative");
        }
        Library.RequireAsync();
        var trace = new Registered(options.Trace);
        var hook = new Registered(options.RequestHook);
        nint opening = Native.kmip_async_opening_new();
        try
        {
            // Unregistered before the opening is freed, waiting for it if it runs.
            using CancellationTokenRegistration registration =
                cancellationToken.Register(() => Native.kmip_async_opening_cancel(opening));
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            var given = (KmipOptions*)options.Write(arena, trace.User, hook.User);
            given->Trace = trace.User == 0 ? 0 : Upcalls.PoolTracePtr;
            given->RequestHook = hook.User == 0 ? 0 : Upcalls.PoolRequestHookPtr;
            uint status = Native.kmip_async_pool_new((nint)given, (nuint)size, opening, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            return new AsyncPool(*(nint*)outPtr, trace, hook);
        }
        catch
        {
            trace.Release();
            hook.Release();
            throw;
        }
        finally
        {
            Native.kmip_async_opening_free(opening);
        }
    }

    /// <summary>
    /// Opens an asynchronous pool without blocking the caller's thread. When <paramref name="cancellationToken"/> is
    /// cancelled the opening ends, from 1.6.0 on, and the task is cancelled.
    /// </summary>
    public static Task<AsyncPool> OpenAsync(ClientOptions options, int size, CancellationToken cancellationToken = default) =>
        OrCanceled(Task.Run(() => Open(options, size, cancellationToken), cancellationToken), cancellationToken);

    /// <summary>
    /// An asynchronous pool over a transport of the program instead of TLS: a tunnel, a test double.
    /// </summary>
    /// <remarks>
    /// It has one connection: its requests go one after the other. The pool cannot open the transport again, and
    /// repeats nothing. Once an exchange fails or runs out of time, the transport is closed
    /// (<see cref="IDisposable.Dispose"/> is called then, not when the pool is closed), and every later request
    /// fails with <see cref="ErrorKind.Connection"/> without sending anything: make a new pool over a new transport
    /// then. An answer that comes back keeps the transport, even one that cannot be read.
    /// </remarks>
    /// <param name="transport">What carries the messages. The pool closes it, also if this fails.</param>
    /// <param name="version">
    /// The version of KMIP to speak, or null to ask the server: then this waits for the answer, which must not need
    /// the thread that called this.
    /// </param>
    public static unsafe AsyncPool Over(IAsyncTransport transport, KmipVersion? version = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        Library.RequireAsync();
        var carrier = new Upcalls.Carrier(transport);
        var given = new Registration(carrier);
        try
        {
            using var arena = new MarshalArena();
            var cTransport = (KmipAsyncTransport*)arena.Alloc((nuint)sizeof(KmipAsyncTransport));
            cTransport->Size = (nuint)sizeof(KmipAsyncTransport);
            cTransport->User = given.User;
            cTransport->Exchange = Upcalls.AsyncTransportExchangePtr;
            cTransport->Close = Upcalls.AsyncTransportClosePtr;
            cTransport->Encoding = (uint)transport.Encoding;
            cTransport->TlsDetails = Upcalls.AsyncTransportTlsDetailsPtr;
            cTransport->LimitNextExchange = Upcalls.AsyncTransportLimitPtr;
            cTransport->ExchangeTimeoutMs = ClientOptions.ToMillis(
                ClientOptions.NotZero(transport.ExchangeTimeout, nameof(transport.ExchangeTimeout)));
            cTransport->PoolWaitMs = ClientOptions.PoolWaitToMillis(transport.PoolWait);
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(
                Native.kmip_async_pool_over((nint)cTransport, version.HasValue ? (uint)version.Value : 0u, outPtr, errPtr),
                errPtr);
            return new AsyncPool(*(nint*)outPtr, new Registered(null), new Registered(null), carrier, given);
        }
        catch
        {
            Upcalls.CloseAsyncTransport(given.User);
            throw;
        }
    }

    /// <summary>Whether the pool has been closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>The KMIP protocol version of this pool, also after it is closed.</summary>
    public KmipVersion Version { get; }

    /// <summary>
    /// What TLS agreed on for the pool's connections: that of the one used last, known from the moment the pool is
    /// opened. Null when the transport is not TLS. From 1.4.0 on.
    /// </summary>
    public unsafe TlsDetails? TlsDetails()
    {
        return _lock.Use(h =>
        {
            nint version = 0, suite = 0, group = 0;
            Native.kmip_async_pool_copy_tls_details(h, (nint)(&version), (nint)(&suite), (nint)(&group));
            return KmipKit.TlsDetails.Of(version, suite, group);
        });
    }

    /// <summary>Maximum number of concurrent connections, also once the pool is closed.</summary>
    public int Size { get; }

    /// <summary>How many connections nobody is using. One that was closed, after a failure, a cancelled
    /// request or each request, counts too: its next request opens it again. 0 once the pool is closed.</summary>
    public int Idle => _lock.Count(Native.kmip_async_pool_idle);

    /// <summary>Number of connections lent and not given back yet: 0 once the pool is closed. From 1.2.0 on.</summary>
    public int InUse => _lock.Count(Native.kmip_async_pool_in_use);

    /// <summary>Number of requests and batches currently in flight: 0 once the pool is closed.</summary>
    public int InFlight => _lock.Count(Native.kmip_async_pool_in_flight);

    /// <summary>
    /// Sends a request without blocking and returns a task for its response. If
    /// <paramref name="cancellationToken"/> is cancelled before it is answered, the task is cancelled, and so is the
    /// request: one that waits for a connection is not sent; one already sent is abandoned, its connection closed, and
    /// the server may have done it. From 1.4.0 on.
    /// </summary>
    public Task<TResponse> SendAsync<TResponse>(Request<TResponse> request, CancellationToken cancellationToken = default)
        where TResponse : Response =>
        SendAsync(request, null, cancellationToken);

    /// <summary>Sends a request with per-call overrides without blocking.</summary>
    public Task<TResponse> SendAsync<TResponse>(Request<TResponse> request, Call? call, CancellationToken cancellationToken = default)
        where TResponse : Response
    {
        ArgumentNullException.ThrowIfNull(request);
        return Start(request.ReadResponse, (h, arena, user, errPtr) => Native.kmip_async_send_with(
            h,
            request.Operation,
            request.Write(arena),
            arena.WriteCall(call),
            Upcalls.CompletionPtr,
            user,
            errPtr), cancellationToken);
    }

    /// <summary>
    /// Sends what <paramref name="send"/> does, and gives what <paramref name="read"/> makes of the answer, which
    /// lives only while it is read. The functions the pool may call for it are kept until it is answered. When
    /// <paramref name="cancellationToken"/> is cancelled the library abandons the request, and then the task is
    /// cancelled.
    /// </summary>
    private Task<T> Start<T>(
        Func<nint, T> read, Func<nint, MarshalArena, nint, nint, uint> send, CancellationToken cancellationToken) =>
        Start((answer, _, _) => read(answer), send, cancellationToken);

    private Task<T> Start<T>(
        Func<nint, Registered, Registered, T> read,
        Func<nint, MarshalArena, nint, nint, uint> send,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<T>(cancellationToken);
        }

        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        // Until it is answered the library has the request, and so its pool, closing or not.
        var answering = new object();
        bool answered = false;
        nint pool = 0;
        Registered trace, hook;
        lock (_functions)
        {
            trace = _trace.Hold();
            hook = _hook.Hold();
        }
        void LetGo()
        {
            trace.Release();
            hook.Release();
        }
        nint user = Upcalls.Register(new Upcalls.Pending((status, answerPtr, errorPtr) =>
        {
            lock (answering)
            {
                answered = true;
            }
            try
            {
                if (status == 0)
                {
                    tcs.TrySetResult(read(answerPtr, trace, hook));
                }
                else
                {
                    tcs.TrySetException(KmipException.Lent(status, errorPtr));
                }
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
            finally
            {
                LetGo();
            }
        }, trace.User == 0 ? null : ExecutionContext.Capture()));

        try
        {
            _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                // If the call itself fails, the completion is never called.
                KmipException.Check(send(h, arena, user, errPtr), errPtr);
                pool = _requests;
            });
        }
        catch (Exception ex)
        {
            Upcalls.Unregister(user);
            LetGo();
            tcs.TrySetException(ex);
            return tcs.Task;
        }

        if (cancellationToken.CanBeCanceled)
        {
            CancellationTokenRegistration registration = cancellationToken.Register(() =>
            {
                lock (answering)
                {
                    if (!answered)
                    {
                        Native.kmip_async_pool_cancel(pool, user);
                    }
                }
            });
            _ = tcs.Task.ContinueWith(
                _ => registration.Unregister(),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            return OrCanceled(tcs.Task, cancellationToken);
        }
        return tcs.Task;
    }

    /// <summary>What <paramref name="sent"/> gives; one the token cancelled is canceled, with the library's error inside.</summary>
    private static async Task<T> OrCanceled<T>(Task<T> sent, CancellationToken cancellationToken)
    {
        try
        {
            return await sent.ConfigureAwait(false);
        }
        catch (KmipException failure) when (failure.Kind == ErrorKind.Cancelled)
        {
            throw new TaskCanceledException(failure.Message, failure, cancellationToken);
        }
    }

    /// <summary>Sends a request without blocking and returns the raw decoded Response Payload <see cref="Item"/>.</summary>
    public Task<Item> SendRawAsync(Request request, Call? call = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Start(Item.FromNative, (h, arena, user, errPtr) => Native.kmip_async_send_raw(
            h,
            request.Operation,
            request.Write(arena),
            arena.WriteCall(call),
            Upcalls.CompletionPtr,
            user,
            errPtr), cancellationToken);
    }

    /// <summary>
    /// <see cref="Client.SendOperation"/> without waiting: asks for an operation by its number, with a payload the
    /// program writes, and gives the payload of the response as the server sent it. From 1.4.0 on; the number of an
    /// operation of KMIP, from 1.5.0 on.
    /// </summary>
    public Task<Item> SendOperationAsync(
        uint operation,
        IReadOnlyList<Item> payload,
        Call? call = null,
        CancellationToken cancellationToken = default)
    {
        return Start(Item.FromNative, (h, arena, user, errPtr) => Native.kmip_async_send_operation(
            h,
            operation,
            arena.WriteVendorPayload(payload),
            arena.WriteCall(call),
            Upcalls.CompletionPtr,
            user,
            errPtr), cancellationToken);
    }

    /// <summary>
    /// <see cref="Client.Exchange"/> without waiting: sends a message the program encoded itself, as it is, and gives the
    /// answer as it is. <b>The credentials of the pool are not added.</b> From 1.5.0 on.
    /// </summary>
    /// <param name="message">The request message, in TTLV; it is copied.</param>
    /// <param name="call">Its time limit and the settings of JSON and XML, or null.</param>
    /// <param name="cancellationToken">Cancels it, as a request.</param>
    public Task<byte[]> ExchangeAsync(
        byte[] message, Call? call = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        return Start(ReadBytes, (h, arena, user, errPtr) => Native.kmip_async_exchange(
            h,
            arena.WriteBytes(message).Data,
            (nuint)message.Length,
            arena.WriteCall(call),
            Upcalls.CompletionPtr,
            user,
            errPtr), cancellationToken);
    }

    /// <summary>Runs <paramref name="body"/> with the client that this is, which is not freed meanwhile.</summary>
    internal T WithClient<T>(Func<nint, T> body) => _lock.Use(_ => body(_client));

    /// <summary>Sends a part of data; what the server gives for it.</summary>
    internal Task<byte[]> PartAsync(
        Func<MarshalArena, nint, nint, uint> send, CancellationToken cancellationToken) =>
        PartAsync(ReadBytes, send, cancellationToken);

    /// <summary>The same, for what <paramref name="read"/> reads.</summary>
    internal Task<T> PartAsync<T>(
        Func<nint, T> read, Func<MarshalArena, nint, nint, uint> send, CancellationToken cancellationToken) =>
        Start(read, (_, arena, user, error) => send(arena, user, error), cancellationToken);

    private static unsafe byte[] ReadBytes(nint bytes) => NativeRead.Bytes(*(KmipBytes*)bytes) ?? [];

    /// <summary>
    /// Takes a connection of the pool for several requests that go over the same one, such as those of a session the
    /// server ties to its connection. If all are in use it waits for one, as long as <see cref="ClientOptions.PoolWait"/>
    /// says. Dispose of the client to give it back. From 1.5.0 on.
    /// </summary>
    /// <param name="cancellationToken">
    /// Stops the waiting. The task may still give a client that was on its way: it is to be disposed of as any other.
    /// </param>
    /// <exception cref="KmipException">
    /// None could be had (<see cref="ErrorKind.PoolTimeout"/>), or this is a client itself
    /// (<see cref="ErrorKind.InvalidArgument"/>).
    /// </exception>
    public Task<AsyncClient> AcquireAsync(CancellationToken cancellationToken = default)
    {
        return Start(
            Lend,
            (h, _, user, errPtr) => Native.kmip_async_pool_acquire(h, Upcalls.CompletionPtr, user, errPtr),
            cancellationToken);
    }

    private AsyncClient Lend(nint pointer, Registered trace, Registered hook)
    {
        _lock.Hold();
        AsyncClient client;
        lock (_functions)
        {
            client = new AsyncClient(this, pointer, trace.Share(), hook.Share());
        }
        _lent.Add(client);
        if (IsClosed)
        {
            // It waited when the pool began to close.
            client.Dispose();
            throw new ObjectDisposedException("asynchronous pool", "the asynchronous pool is closed");
        }
        return client;
    }

    /// <summary>Revokes the object if Active, then destroys it, asynchronously on a pooled connection.</summary>
    public RetireCall<Task<DestroyResponse>> Retire(string id, Item reason) =>
        Retire(Id.Of(id), reason);

    /// <summary>
    /// Retires the object of any <see cref="Id"/>: in KMIP 3.0, also a Reference or a Name. A place in a batch
    /// (<see cref="Id.Placeholder"/>, <see cref="Id.Index"/>) names nothing here, and the call fails with
    /// <see cref="ErrorKind.InvalidRequest"/>.
    /// </summary>
    public RetireCall<Task<DestroyResponse>> Retire(Id id, Item reason) =>
        new(SendRetireAsync, id, reason);

    /// <summary>
    /// Says what <see cref="PurgeAsync"/> would do to the object, and changes nothing: it reads who the server is, what it
    /// does and what the object is, on a pooled connection. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// <code>
    /// PurgePlan plan = await pool.PlanPurgeAsync(key);
    /// Console.WriteLine(plan);
    /// if (yes)
    /// {
    ///     Purged purged = await pool.PurgeAsync(plan);
    /// }
    /// </code>
    /// The steps depend on the <em>State</em>: <em>Deactivate</em> if it is <em>Active</em>, or <em>Revoke</em> if
    /// <paramref name="reason"/> is a compromise; <em>Destroy</em>, unless it is destroyed already; and
    /// <em>Obliterate</em>. The reason is sent only with the first.
    /// <para>
    /// KMIP 3.0 only: before it there is no <em>Obliterate</em>, and it is <see cref="ErrorKind.InvalidRequest"/> with
    /// nothing sent; so is a server that does not list one of the steps in its <em>Query</em>. A type, a state, a date
    /// or a name that the server does not say, or that cannot be read, is <see cref="ErrorKind.InvalidResponse"/>.
    /// </para>
    /// </remarks>
    /// <param name="id">The object.</param>
    /// <param name="reason">A <em>Revocation Reason</em>, or null.</param>
    /// <param name="call">What each request is sent with: settings, a time limit and fields of the header.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    public Task<PurgePlan> PlanPurgeAsync(
        Id id, Item? reason = null, Call? call = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        return Start(PurgePlan.Read, (h, arena, user, errPtr) => Native.kmip_async_plan_purge(
            h,
            arena.IdPointer(id, nameof(id)),
            arena.WriteItem(reason),
            arena.WriteCall(call),
            Upcalls.CompletionPtr,
            user,
            errPtr), cancellationToken);
    }

    /// <summary>
    /// Destroys the object of <paramref name="plan"/> and has the server erase all trace of it, <strong>for
    /// ever</strong>: the steps of the plan, all of them and no other, on a pooled connection. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// Before the first it reads again who the server is and what the object is. If anything is not as in the plan
    /// (another server or version, another state, a name that it did not have, no such object), it is
    /// <see cref="ErrorKind.PlanChanged"/>, and nothing was touched. Every step is sent once. If one is refused or has no
    /// answer no other is sent, and the error has <see cref="ErrorValues.Interrupted"/>, with what was done and whether
    /// it is sure. After either, make another plan.
    /// <para>
    /// <strong>KMIP has no request that compares and destroys.</strong> Between the last reading and <em>Destroy</em>
    /// there is a moment in which another program can begin to use the object, or give it a name, and it is destroyed
    /// all the same; or put another in its place with the same identifier, and then that one is. While a purge runs,
    /// nobody else should change the object.
    /// </para>
    /// <para>
    /// <strong>What only the object opens is lost</strong>: data, and every key that was wrapped with it, which KMIP
    /// does not list. The audit log and the backups of the server stay, and so do the links of other objects to it, the
    /// keys derived from it and the copies given out or wrapped.
    /// </para>
    /// </remarks>
    /// <param name="plan">What <see cref="PlanPurgeAsync"/> gave.</param>
    /// <param name="call">What each request is sent with: settings, a time limit and fields of the header.</param>
    /// <param name="cancellationToken">
    /// Cancels it: no other step is sent, and what was done stays done. The <see cref="Exception.InnerException"/> of
    /// the <see cref="TaskCanceledException"/> is the <see cref="KmipException"/> that says it, in
    /// <see cref="ErrorValues.Done"/>.
    /// </param>
    public Task<Purged> PurgeAsync(PurgePlan plan, Call? call = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        return Start(Purged.Read, (h, arena, user, errPtr) => Native.kmip_async_purge(
            h, plan.Write(arena), arena.WriteCall(call), Upcalls.CompletionPtr, user, errPtr), cancellationToken);
    }

    /// <summary>
    /// Replaces a key with a new one of the same kind, which takes its name: a symmetric key with <em>Re-key</em>, and a
    /// pair, by its private key, with <em>Re-key Key Pair</em>, on a pooled connection. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// <see cref="Client.RotateKey"/> says what it reads before, what it gives and when it fails.
    /// </remarks>
    /// <param name="key">The key, or an <see cref="Id.Name"/>; of a pair, the private one.</param>
    /// <param name="call">What each request is sent with: settings, a time limit and fields of the header.</param>
    /// <param name="cancellationToken">
    /// Cancels it: no other request is sent. If the <em>Re-key</em> had been sent, the <see cref="Exception.InnerException"/>
    /// of the <see cref="TaskCanceledException"/> is the <see cref="KmipException"/> that says how to know whether there is a
    /// new key.
    /// </param>
    public Task<RotatedKey> RotateKeyAsync(Id key, Call? call = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Start(RotatedKey.Read, (h, arena, user, errPtr) => Native.kmip_async_rotate_key(
            h, arena.IdPointer(key, nameof(key)), arena.WriteCall(call), Upcalls.CompletionPtr, user, errPtr),
            cancellationToken);
    }

    private Task<DestroyResponse> SendRetireAsync(Id id, Item reason, uint state, CancellationToken cancellationToken) =>
        Start(new DestroyRequest().ReadResponse, (h, arena, user, errPtr) => Native.kmip_async_retire(
            h,
            arena.IdPointer(id, "id"),
            arena.WriteItem(reason),
            state,
            Upcalls.CompletionPtr,
            user,
            errPtr), cancellationToken);

    /// <summary>
    /// <see cref="Client.EncapsulateAesKey(Id, int, byte[], uint?, Call?)"/> over one connection of the pool. A task that is
    /// cancelled half way leaves in the server what it had made, whose names begin with <c>kmipkit-kem-</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="publicKey">The ML-KEM public key of the other side, in this server.</param>
    /// <param name="bits">How long the key is: 128, 192 or 256; the same on both sides.</param>
    /// <param name="information">What the key is for: not empty, no secret, and the same on both sides.</param>
    /// <param name="usage">
    /// What the key may be used for (<see cref="Spec.CryptographicUsageMask"/>); null: <em>Encrypt</em> and <em>Decrypt</em>.
    /// </param>
    /// <param name="call">What each request is sent with. What is of one request alone is refused.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    public Task<SharedKey> EncapsulateAesKeyAsync(
        Id publicKey,
        int bits,
        byte[] information,
        uint? usage = null,
        Call? call = null,
        CancellationToken cancellationToken = default) =>
        Start(SharedKey.Read, new SharedKeyRequest(publicKey, null, bits, information, usage, call).Later, cancellationToken);

    /// <inheritdoc cref="EncapsulateAesKeyAsync(Id, int, byte[], uint?, Call?, CancellationToken)"/>
    public Task<SharedKey> EncapsulateAesKeyAsync(
        string publicKey,
        int bits,
        byte[] information,
        uint? usage = null,
        Call? call = null,
        CancellationToken cancellationToken = default) =>
        EncapsulateAesKeyAsync(Id.Of(publicKey), bits, information, usage, call, cancellationToken);

    /// <summary>
    /// <see cref="Client.DecapsulateAesKey(Id, byte[], int, byte[], uint?, Call?)"/> over one connection of the pool. A task that is
    /// cancelled half way leaves in the server what it had made, whose names begin with <c>kmipkit-kem-</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="privateKey">The ML-KEM private key.</param>
    /// <param name="encapsulated">What the other side sent.</param>
    /// <param name="bits">How long the key is: 128, 192 or 256; the same on both sides.</param>
    /// <param name="information">What the key is for: not empty, no secret, and the same on both sides.</param>
    /// <param name="usage">
    /// What the key may be used for (<see cref="Spec.CryptographicUsageMask"/>); null: <em>Encrypt</em> and <em>Decrypt</em>.
    /// </param>
    /// <param name="call">What each request is sent with. What is of one request alone is refused.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    public Task<SharedKey> DecapsulateAesKeyAsync(
        Id privateKey,
        byte[] encapsulated,
        int bits,
        byte[] information,
        uint? usage = null,
        Call? call = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(encapsulated);
        var request = new SharedKeyRequest(privateKey, encapsulated, bits, information, usage, call);
        return Start(SharedKey.Read, request.Later, cancellationToken);
    }

    /// <inheritdoc cref="DecapsulateAesKeyAsync(Id, byte[], int, byte[], uint?, Call?, CancellationToken)"/>
    public Task<SharedKey> DecapsulateAesKeyAsync(
        string privateKey,
        byte[] encapsulated,
        int bits,
        byte[] information,
        uint? usage = null,
        Call? call = null,
        CancellationToken cancellationToken = default) =>
        DecapsulateAesKeyAsync(Id.Of(privateKey), encapsulated, bits, information, usage, call, cancellationToken);

    /// <summary>
    /// Waits for the answer of a request that the server performs asynchronously: <paramref name="value"/> is
    /// <see cref="KmipException.CorrelationValue"/> of an error of the kind <see cref="ErrorKind.Pending"/>. It sends
    /// <em>Poll</em> until the server has the answer, a convenience of this library and not an operation of KMIP.
    /// Each <em>Poll</em> takes a connection of the pool, and gives it back before the pause.
    /// From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// Every error has the value, to wait again with. <see cref="ErrorKind.Pending"/>: the time ended, and the server
    /// had not done it. <paramref name="cancellationToken"/>
    /// cancels the task, as in any request, whose inner exception has what was done. Any other has
    /// <see cref="ErrorValues.Interrupted"/>: if <see cref="ErrorValues.Done"/> has a <em>Poll</em>, the answer may have
    /// been lost with it. A <em>Poll</em> is never sent again by <see cref="Retry"/>.
    /// </remarks>
    /// <param name="value">The <em>Asynchronous Correlation Value</em>.</param>
    /// <param name="upTo">
    /// How long all of it may take: opening a connection, each <em>Poll</em> and the pauses. Zero is one <em>Poll</em>;
    /// <see cref="Timeout.InfiniteTimeSpan"/>, no limit. Any other negative is a time that has ended: <see
    /// cref="ErrorKind.Pending"/>, and nothing is sent.
    /// </param>
    /// <param name="cancellationToken">Stops the wait.</param>
    /// <param name="every">The pause between two; null: 200 ms, doubling up to 5 seconds.</param>
    /// <param name="silence">
    /// How long without any answer of the server before it gives up; null: 60 seconds. <see
    /// cref="Timeout.InfiniteTimeSpan"/>, never.
    /// </param>
    /// <param name="call">What each <em>Poll</em> is sent with: settings, a time limit and fields of the header.</param>
    public Task<PollResponse> WaitForAsync(
        byte[] value,
        TimeSpan upTo,
        CancellationToken cancellationToken = default,
        TimeSpan? every = null,
        TimeSpan? silence = null,
        Call? call = null)
    {
        var waiting = new Waiting(value, upTo, every, silence, call);
        return Start(new PollRequest().ReadResponse, (h, arena, user, errPtr) =>
            waiting.Write(arena, 0, (bytes, len, how, with) => Native.kmip_async_wait_for(
                h, bytes, len, how, with, Upcalls.CompletionPtr, user, errPtr)), cancellationToken);
    }

    /// <summary>Queries the server for its identity and returns matching profiles asynchronously.</summary>
    public Task<DetectedProfile> DetectProfileAsync(CancellationToken cancellationToken = default) =>
        Start(DetectedProfile.Read, (h, _, user, errPtr) =>
            Native.kmip_async_detect_profile(h, Upcalls.CompletionPtr, user, errPtr), cancellationToken);

    internal Task<BatchResults> SendBatchAsync(
        nint batchPtr,
        IReadOnlyList<Receipt> receipts,
        bool keepPayloads,
        CancellationToken cancellationToken) =>
        Start(results => BatchResults.Read(results, receipts, keepPayloads), (h, _, user, errPtr) =>
            Native.kmip_async_batch_send(h, batchPtr, Upcalls.CompletionPtr, user, errPtr), cancellationToken);

    /// <summary>
    /// Sends <paramref name="credential"/> with every request that takes a connection from now on, as
    /// <see cref="Client.AddCredential"/>.
    /// </summary>
    /// <remarks>
    /// This and the methods below that change the pool send nothing and do not wait, whatever is in flight, and any
    /// thread may call them, the library's own included. A request already on a connection keeps what it had.
    /// </remarks>
    public void AddCredential(Item credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        Change((h, arena, errPtr) => Native.kmip_async_pool_add_credential(h, arena.WriteItem(credential), errPtr));
    }

    /// <summary>
    /// Stops sending every credential equal to <paramref name="credential"/>; returns whether there was one. To renew
    /// a ticket, add the new one first, so that no request goes without.
    /// </summary>
    public unsafe bool RemoveCredential(Item credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        bool removed = false;
        Change((h, arena, errPtr) =>
        {
            nint removedPtr = arena.Alloc(1);
            uint status = Native.kmip_async_pool_remove_credential(h, arena.WriteItem(credential), removedPtr, errPtr);
            removed = *(byte*)removedPtr != 0;
            return status;
        });
        return removed;
    }

    /// <summary>Tells the pool one more product the server is, as <see cref="Client.AddVendor"/>.</summary>
    public unsafe void AddVendor(Vendor vendor)
    {
        ArgumentNullException.ThrowIfNull(vendor);
        Change((h, arena, errPtr) =>
        {
            var v = (KmipVendor*)arena.Alloc((nuint)sizeof(KmipVendor));
            *v = arena.WriteVendor(vendor, "vendor");
            return Native.kmip_async_pool_add_vendor(h, (nint)v, errPtr);
        });
    }

    /// <summary>
    /// Changes the settings of the pool from now on: what <paramref name="settings"/> says over what the pool had; what
    /// it does not say stays as it was. A <see cref="Call"/> still comes before them.
    /// </summary>
    public void SetSettings(Settings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        Change((h, arena, errPtr) => Native.kmip_async_pool_set_settings(h, arena.WriteSettings(settings), errPtr));
    }

    /// <summary>The settings of the pool as they are now.</summary>
    public unsafe Settings Settings()
    {
        Settings? read = null;
        Change((h, arena, errPtr) =>
        {
            var s = (KmipSettings*)arena.Alloc((nuint)sizeof(KmipSettings));
            s->Size = (nuint)sizeof(KmipSettings);
            uint status = Native.kmip_async_pool_settings(h, (nint)s, errPtr);
            read = KmipKit.Settings.FromNative(*s);
            return status;
        });
        return read!;
    }

    /// <summary>
    /// Sets the function told what the requests do from now on; null for none. It runs on the library's thread, which
    /// every answer needs: it must not block, and must not close the pool. The requests sent before may still call the
    /// old function until they are answered; then it is let go. From 1.4.0 on it runs in the
    /// <see cref="ExecutionContext"/> of the code that made the request: its <c>Activity.Current</c> and its
    /// <see cref="AsyncLocal{T}"/> values are those of there.
    /// </summary>
    public void SetTrace(Action<Event>? trace) => Replace(
        trace,
        given => Interlocked.Exchange(ref _trace, given),
        (h, user, errPtr) =>
            Native.kmip_async_pool_set_trace(h, trace is null ? 0 : Upcalls.PoolTracePtr, user, errPtr));

    /// <summary>
    /// Sets the function asked about every request message from now on (<see cref="ClientOptions.RequestHook"/>), by
    /// <see cref="ValidateRequest"/> and <see cref="PreviewRequest"/> too; null stops asking. For those two it
    /// runs on the thread that calls them, for the rest on the library's, which every answer needs: it must not block, and must not close the pool. No request is sent unjudged
    /// because of the change: one already on a connection is judged by the old function, which is let go once the
    /// requests sent before are answered.
    /// </summary>
    public void SetRequestHook(Func<Item, Verdict>? hook) => Replace(
        hook,
        given => Interlocked.Exchange(ref _hook, given),
        (h, user, errPtr) =>
            Native.kmip_async_pool_set_request_hook(h, hook is null ? 0 : Upcalls.PoolRequestHookPtr, user, errPtr));

    private void Change(Func<nint, MarshalArena, nint, uint> change) => _lock.Use(h =>
    {
        using var arena = new MarshalArena();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(change(h, arena, errPtr), errPtr);
    });

    /// <summary>
    /// Gives the pool <paramref name="function"/> with <paramref name="give"/>, in the place of the one that
    /// <paramref name="swap"/> takes out.
    /// </summary>
    private void Replace(object? function, Func<Registered, Registered> swap, Func<nint, nint, nint, uint> give)
    {
        var given = new Registered(function);
        try
        {
            // All in the call, so that closing the pool, which releases what it has, comes before or after.
            _lock.Use(h =>
            {
                // One at a time, and no request starts holding the old one once the pool has the new.
                lock (_functions)
                {
                    using var arena = new MarshalArena();
                    nint errPtr = arena.AllocPointer();
                    KmipException.Check(give(h, given.User, errPtr), errPtr);
                    Registered old = swap(given);
                    old.ReplacedBy(given);
                    old.Release();
                }
            });
        }
        catch
        {
            given.Release();
            throw;
        }
    }

    /// <summary><see cref="HandleLock.Use{T}"/> for a call that asks the request hook itself, which is kept until it ends.</summary>
    private T Judged<T>(Func<nint, T> action)
    {
        if (_lock.IsInCallHere)
        {
            throw new InvalidOperationException(
                "the request hook of an asynchronous pool cannot ask it to judge a request: it would ask itself");
        }
        Registered hook;
        lock (_functions)
        {
            hook = _hook.Hold();
        }
        try
        {
            return _lock.Use(action);
        }
        finally
        {
            hook.Release();
        }
    }

    /// <summary>Validates a request locally against the pool's KMIP version, vendors, and limits.</summary>
    public void ValidateRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        Judged(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_async_request_validate(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                errPtr);
            KmipException.Check(status, errPtr);
            return 0;
        });
    }

    /// <summary>Returns the redacted human-readable preview of the message that would be sent, without sending it.</summary>
    public unsafe string PreviewRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Judged(h =>
        {
            using var arena = new MarshalArena();
            nint textPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_async_request_preview(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                textPtr,
                errPtr);
            KmipException.Check(status, errPtr);
            return NativeRead.OwnedText(*(nint*)textPtr) ?? string.Empty;
        });
    }

    /// <summary>Starts a new empty <see cref="Batch"/> to send through this pool with <see cref="Batch.SendAsync()"/>.</summary>
    public Batch Batch()
    {
        return _lock.Use(h =>
        {
            nint batchPtr = Native.kmip_async_batch_new(h);
            if (batchPtr == 0)
            {
                throw new InvalidOperationException("the library made no batch");
            }
            return new Batch(batchPtr, null, this);
        });
    }

    /// <summary>
    /// Gives back the clients taken from the pool, waits for all in-flight operations to finish, closes all connections,
    /// and stops the worker thread. An <see cref="AsyncClient"/> only goes back to its pool: it does not wait, and may be
    /// closed anywhere but in the request hook that its own <see cref="ValidateRequest"/> or
    /// <see cref="PreviewRequest"/> asks.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// In a function an asynchronous pool calls, this or another (its trace, its request hook, its transport), or in a
    /// log sink; or in what its own transport does, after an <c>await</c> too, for an exchange not answered yet: it
    /// could wait for itself.
    /// </exception>
    public void Dispose()
    {
        RefuseOnAPoolThread();
        _lock.Close(() => _lent.All().ForEach(client => client.Dispose()));
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// <see cref="Dispose"/> without waiting, from anywhere. The requests under way end as they would, and what the pool
    /// has is freed then, on the thread pool; those that wait for a connection fail with
    /// <see cref="ErrorKind.Configuration"/>, and are not sent; those made from now on throw
    /// <see cref="ObjectDisposedException"/>. <see cref="Dispose"/> and <see cref="DisposeAsync"/> after it wait. From
    /// 1.6.0 on.
    /// </summary>
    public void CloseNow()
    {
        _lock.Stop(Native.kmip_async_pool_close_now);
        // It is not in the exchange that may have called this.
        ThreadPool.UnsafeQueueUserWorkItem(static pool => pool.Dispose(), this, preferLocal: false);
    }

    /// <summary>Closing a pool waits for its thread, and for the calls that ask its hook.</summary>
    private void RefuseOnAPoolThread()
    {
        if (_from is not null)
        {
            return;
        }
        if (Upcalls.MayBeOnAPoolThread || _carrier?.IsExchangingHere == true)
        {
            throw new InvalidOperationException(
                "an asynchronous pool cannot be closed by a function an asynchronous pool calls, nor by a log sink");
        }
    }

    /// <summary>Asynchronously waits for all in-flight operations to finish and closes the pool.</summary>
    public ValueTask DisposeAsync()
    {
        RefuseOnAPoolThread();
        if (_from is not null)
        {
            // It does not wait; and on another thread it could not know that it is in a call of its own.
            Dispose();
            return default;
        }
        return new(Task.Run(Dispose));
    }

    /// <inheritdoc />
    public override string ToString()
    {
        return IsClosed
            ? $"{GetType().Name}[closed]"
            : $"{GetType().Name}[{Version}, size={Size}, in flight={InFlight}]";
    }
}
