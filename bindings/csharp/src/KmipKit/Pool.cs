#nullable enable

using System;
using System.Collections.Generic;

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

    /// <summary>
    /// The clients lent, until each is given back, not only being closed: one may still be in a callback. Weakly, so
    /// that a lost one is collected, and until it really is.
    /// </summary>
    private readonly List<WeakReference<Client>> _lent = new();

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
        lock (_lent)
        {
            _lent.RemoveAll(one => !one.TryGetTarget(out var lent) || lent == client);
        }
        _lock.Release();
    }

    private Client Lend(nint handle)
    {
        _lock.Hold();
        var client = Client.Lent(handle, this);
        lock (_lent)
        {
            _lent.Add(new WeakReference<Client>(client, trackResurrection: true));
        }
        if (IsClosed)
        {
            // Had by a call that waited when the pool began to close: given back, for the next that waits.
            client.Dispose();
            throw new ObjectDisposedException("pool", "the pool is closed");
        }
        return client;
    }

    private List<Client> Lent()
    {
        var clients = new List<Client>();
        lock (_lent)
        {
            foreach (var one in _lent)
            {
                if (one.TryGetTarget(out var client))
                {
                    clients.Add(client);
                }
            }
        }
        return clients;
    }

    private void RefuseInACall(string what)
    {
        if (Lent().Exists(client => client.IsInCallHere))
        {
            throw new InvalidOperationException(
                $"a client of the pool is in a call on this thread: a callback cannot {what}");
        }
    }

    /// <summary>Whether the pool has been closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>Maximum number of connections this pool may open.</summary>
    public int Size => _lock.Use(h => checked((int)Native.kmip_pool_size(h)));

    /// <summary>Number of currently open idle connections.</summary>
    public int Idle => _lock.Use(h => checked((int)Native.kmip_pool_idle(h)));

    /// <summary>Number of connections lent and not given back yet. From 1.2.0 on.</summary>
    /// <exception cref="NotSupportedException">The kmipkit_c library is older than 1.2.0.</exception>
    public int InUse
    {
        get
        {
            Library.Require("kmip_pool_in_use", "kmipkit_c 1.2.0");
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
    /// <see cref="Client.ValidateRequest"/> for a request that would go through a client of the pool. It needs no
    /// connection: it neither opens one nor waits for one, and sends nothing. The request is checked for the version of
    /// KMIP the first connection agreed on; before the pool has opened one, for the newest the options allow. From 1.4.0 on.
    /// </summary>
    /// <exception cref="NotSupportedException">The kmipkit_c library is older than 1.4.0.</exception>
    public void ValidateRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        Library.Require("kmip_pool_request_validate", "kmipkit_c 1.4.0");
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
    /// <exception cref="NotSupportedException">The kmipkit_c library is older than 1.4.0.</exception>
    public unsafe string PreviewRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        Library.Require("kmip_pool_request_preview", "kmipkit_c 1.4.0");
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
    /// Closes the clients it lent, waiting for a call one of them is making, then the pool. A <see cref="Get"/> that
    /// waits in another thread throws <see cref="ObjectDisposedException"/>.
    /// Throws <see cref="InvalidOperationException"/> from a callback of a call on this thread
    /// with the pool or one of those clients.
    /// </summary>
    public void Dispose()
    {
        RefuseInACall("close the pool");
        _lock.Close(() => Lent().ForEach(client => client.Dispose()));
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
