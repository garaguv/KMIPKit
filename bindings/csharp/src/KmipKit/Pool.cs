#nullable enable

using System;
using System.Threading;

namespace KmipKit;

/// <summary>
/// A thread-safe pool of synchronous KMIP connections (<c>kmip_pool</c> in C), opened on demand.
/// Borrow a <see cref="Client"/> with <see cref="Get"/> or <see cref="TryGet"/> and dispose it to return it to the pool.
/// </summary>
public sealed class Pool : IDisposable
{
    private readonly HandleLock _lock;
    private readonly Registration _trace;
    private readonly Registration _hook;

    /// <summary>Until each is given back, not only being closed: one may still be in a callback.</summary>
    private readonly Lent<Client> _lent = new();

    private Pool(nint handle, Registration trace, Registration hook)
    {
        _trace = trace;
        _hook = hook;
        _lock = new HandleLock(handle, Free, "pool");
    }

    ~Pool() => _lock.FreeFromFinalizer(this);

    private void Free(nint handle)
    {
        Native.kmip_pool_free(handle);
        _trace.Release();
        _hook.Release();
    }

    /// <summary>Opens a pool of at most <paramref name="size"/> connections.</summary>
    public static unsafe Pool Open(ClientOptions options, int size)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (size < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(size), "pool size cannot be negative");
        }
        Library.EnsureLoaded();
        var trace = new Registration(options.Trace);
        var hook = new Registration(options.RequestHook);
        try
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_new(options.Write(arena, trace.User, hook.User), (nuint)size, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            return new Pool(*(nint*)outPtr, trace, hook);
        }
        catch
        {
            trace.Release();
            hook.Release();
            throw;
        }
    }

    internal void ReleaseChild(Client client)
    {
        _lent.Remove(client);
        _lock.Release();
    }

    private Client Lend(nint handle)
    {
        _lock.Hold();
        var client = Client.Lent(handle, this);
        _lent.Add(client);
        if (IsClosed)
        {
            // Had by a call that waited when the pool began to close: given back, for the next that waits.
            client.Dispose();
            throw new ObjectDisposedException("pool", "the pool is closed");
        }
        return client;
    }

    private void RefuseInACall(string what)
    {
        if (_lent.All().Exists(client => client.IsInCallHere))
        {
            throw new InvalidOperationException(
                $"a client of the pool is in a call on this thread: a callback cannot {what}");
        }
    }

    /// <summary>Whether the pool has been closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>Maximum number of connections this pool may open.</summary>
    public int Size => _lock.Use(h => checked((int)Native.kmip_pool_size(h)));

    /// <summary>How many connections nobody is using. One that was closed, after a failure, a cancelled
    /// request or each request, counts too: its next request opens it again.</summary>
    public int Idle => _lock.Use(h => checked((int)Native.kmip_pool_idle(h)));

    /// <summary>Number of connections lent and not given back yet. From 1.2.0 on.</summary>
    public int InUse
    {
        get
        {
            return _lock.Use(h => checked((int)Native.kmip_pool_in_use(h)));
        }
    }

    /// <summary>
    /// Borrows a <see cref="Client"/> from the pool, waiting up to <see cref="ClientOptions.PoolWait"/>.
    /// Throws <see cref="InvalidOperationException"/> from a callback of a call on this thread with the pool or a
    /// client it lent: it could wait for the connection of that call.
    /// </summary>
    public unsafe Client Get()
    {
        RefuseInACall("take another connection and wait for it");
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_get(h, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            return Lend(*(nint*)outPtr);
        });
    }

    /// <summary>Borrows a <see cref="Client"/> without waiting; returns null if all connections are busy.</summary>
    public unsafe Client? TryGet()
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_try_get(h, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            nint clientPtr = *(nint*)outPtr;
            if (clientPtr == 0)
            {
                return null;
            }
            return Lend(clientPtr);
        });
    }

    /// <summary>
    /// Sends a request through a client of the pool, taken for it with <see cref="Get"/> and given back at the end,
    /// as <see cref="Client.Send{TResponse}(Request{TResponse}, Call?)"/> sends it. For several requests one after
    /// another take a client. From 1.5.0 on.
    /// </summary>
    public TResponse Send<TResponse>(Request<TResponse> request, Call? call = null) where TResponse : Response
    {
        ArgumentNullException.ThrowIfNull(request);
        using Client client = Get();
        return client.Send(request, call);
    }

    /// <summary>
    /// Waits for the answer of a request that the server performs asynchronously: <paramref name="value"/> is
    /// <see cref="KmipException.CorrelationValue"/> of an error of the kind <see cref="ErrorKind.Pending"/>. It sends
    /// <em>Poll</em> until the server has the answer, a convenience of this library and not an operation of KMIP.
    /// Each <em>Poll</em> takes a client of the pool, and gives it back before the pause.
    /// From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// Every error has the value, to wait again with. <see cref="ErrorKind.Pending"/>: the time ended, and the server
    /// had not done it. <see cref="ErrorKind.Cancelled"/>: <paramref
    /// name="cancellationToken"/> said so; a <em>Poll</em> under way ends by its own limit. Any other has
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
    public PollResponse WaitFor(
        byte[] value,
        TimeSpan upTo,
        CancellationToken cancellationToken = default,
        TimeSpan? every = null,
        TimeSpan? silence = null,
        Call? call = null)
    {
        RefuseInACall("wait for an answer");
        var waiting = new Waiting(value, upTo, every, silence, call);
        return _lock.Use(h => waiting.Blocking(
            () => cancellationToken.IsCancellationRequested || IsClosed,
            (bytes, len, how, with, polled, error) =>
                Native.kmip_pool_wait_for(h, bytes, len, how, with, polled, error)));
    }

    /// <summary>
    /// <see cref="Client.ValidateRequest"/> for a request that would go through a client of the pool. It needs no
    /// connection: it neither opens one nor waits for one, and sends nothing. The request is checked for the version of
    /// KMIP the first connection agreed on; before the pool has opened one, for the newest the options allow. From 1.4.0 on.
    /// </summary>
    public void ValidateRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_request_validate(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                errPtr);
            KmipException.Check(status, errPtr);
            return 0;
        });
    }

    /// <summary>
    /// <see cref="Client.PreviewRequest"/> for a request that would go through a client of the pool: like
    /// <see cref="ValidateRequest"/>, it needs no connection. From 1.4.0 on.
    /// </summary>
    public unsafe string PreviewRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint textPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_request_preview(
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

    /// <summary>
    /// <see cref="Dispose"/> without waiting for the calls under way, which end as they would: what the pool has is freed
    /// then, on the thread pool. Every other call, of the clients it lent too, throws
    /// <see cref="ObjectDisposedException"/> from now on, and a <see cref="Get"/> that waits for a connection a
    /// <see cref="KmipException"/> with <see cref="ErrorKind.Configuration"/>. <see cref="Dispose"/> after it waits. Not
    /// from a callback of a call on this thread, as <see cref="Dispose"/>. From 1.6.0 on.
    /// </summary>
    public void CloseNow()
    {
        RefuseInACall("close the pool");
        _lock.Stop(Native.kmip_pool_close);
        _lent.All().ForEach(client => client.Stop());
        ThreadPool.UnsafeQueueUserWorkItem(static pool => pool.Dispose(), this, preferLocal: false);
    }

    /// <summary>
    /// Closes the clients it lent, waiting for a call one of them is making, then the pool. A <see cref="Get"/> that
    /// waits in another thread throws <see cref="ObjectDisposedException"/>.
    /// Throws <see cref="InvalidOperationException"/> from a callback of a call on this thread
    /// with the pool or one of those clients. <see cref="CloseNow"/> does not wait.
    /// </summary>
    public void Dispose()
    {
        RefuseInACall("close the pool");
        _lock.Close(() => _lent.All().ForEach(client => client.Dispose()));
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsClosed)
        {
            return "Pool[closed]";
        }
        try
        {
            return $"Pool[size={Size}, idle={Idle}]";
        }
        catch (ObjectDisposedException)
        {
            return "Pool[closed]";
        }
        catch (InvalidOperationException)
        {
            return "Pool[in a call]";
        }
    }
}
