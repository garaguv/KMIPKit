#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;

namespace KmipKit.Agility;

/// <summary>
/// An object of the C library: freed by <see cref="Dispose"/> or, if it is never disposed, when it is no longer
/// reachable. Its members may be called from any thread. Disposed while a call with it runs on another thread, it
/// takes no new one, and is freed when that one ends.
/// </summary>
public abstract class NativeObject : IDisposable
{
    private readonly OwnedHandle _handle;
    private int _closed;

    internal NativeObject(nint pointer, Action<nint> free)
    {
        _handle = new OwnedHandle(pointer, free);
    }

    /// <summary>For a call of the library, which keeps it while it runs.</summary>
    internal SafeHandle Handle
    {
        get
        {
            ThrowIfClosed(Volatile.Read(ref _closed));
            return _handle;
        }
    }

    /// <summary>The pointer, which the caller now owns: this is closed, and does not free it.</summary>
    internal nint GiveAway()
    {
        ThrowIfClosed(Interlocked.Exchange(ref _closed, 1));
        nint pointer = _handle.DangerousGetHandle();
        _handle.SetHandleAsInvalid();
        return pointer;
    }

    private void ThrowIfClosed(int closed)
    {
        if (closed != 0)
        {
            throw new ObjectDisposedException(null, $"the {GetType().Name} is closed");
        }
    }

    /// <summary>Frees it. Disposing it again does nothing.</summary>
    public virtual void Dispose()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            _handle.Dispose();
        }
    }

    private sealed class OwnedHandle : SafeHandle
    {
        private readonly Action<nint> _free;
        private bool _lost;

        internal OwnedHandle(nint pointer, Action<nint> free)
            : base(0, ownsHandle: true)
        {
            _free = free;
            SetHandle(pointer);
        }

        public override bool IsInvalid => handle == 0;

        protected override void Dispose(bool disposing)
        {
            _lost = !disposing;
            base.Dispose(disposing);
        }

        protected override bool ReleaseHandle()
        {
            nint freed = handle;
            if (_lost)
            {
                // It may wait for a listener, and every finalizer of the process waits for this one.
                ThreadPool.UnsafeQueueUserWorkItem(_ => _free(freed), null);
            }
            else
            {
                _free(freed);
            }
            return true;
        }
    }
}

/// <summary>Objects kept from being freed until it is disposed, for a structure that has their pointers.</summary>
internal sealed unsafe class Holds : IDisposable
{
    private readonly List<SafeHandle> _held = new();

    /// <summary>The pointer of <paramref name="one"/>; 0 for null.</summary>
    internal nint Pointer(NativeObject? one)
    {
        if (one is null)
        {
            return 0;
        }
        SafeHandle handle = one.Handle;
        bool added = false;
        handle.DangerousAddRef(ref added);
        _held.Add(handle);
        return handle.DangerousGetHandle();
    }

    /// <summary>An array of the pointers of <paramref name="keys"/>, 0 for none, and how many: read once.</summary>
    internal (nint Array, nuint Count) Pointers(MarshalArena arena, IReadOnlyList<TrustedKey>? keys)
    {
        int count = keys?.Count ?? 0;
        if (keys is null || count == 0)
        {
            return (0, 0);
        }
        var array = arena.AllocArray<nint>(count);
        for (int index = 0; index < count; index++)
        {
            array[index] = Pointer(keys[index] ?? throw new ArgumentNullException(nameof(keys), "a key is null"));
        }
        return ((nint)array, (nuint)count);
    }

    /// <summary>
    /// The same of the keys of the option <paramref name="name"/>: none for null, which asks for no signature. An empty list,
    /// which would too, is refused.
    /// </summary>
    internal (nint Array, nuint Count) Signers(MarshalArena arena, IReadOnlyList<TrustedKey>? keys, string name)
    {
        (nint Array, nuint Count) given = Pointers(arena, keys);
        if (keys is not null && given.Count == 0)
        {
            throw new ArgumentException(
                "the list of the keys that sign policies is empty: null, and not an empty list, asks for no signature", name);
        }
        return given;
    }

    public void Dispose() => _held.ForEach(handle => handle.DangerousRelease());
}

/// <summary>Whether this thread is in a listener, of whatever guard or store.</summary>
internal static class InListener
{
    [ThreadStatic]
    internal static int Depth;
}

/// <summary>The listener of a guard or of a store.</summary>
internal sealed class Listening<T>
{
    private readonly ThreadLocal<int> _inside = new();
    private Registration _registered = new(null);

    /// <summary>Puts <paramref name="listener"/> in place of the one there is; <paramref name="give"/> tells the library its number.</summary>
    internal void Set(Action<T>? listener, Action<nint> give)
    {
        // The library refuses it too, but the lock may be of a thread that waits for this listener to end, or for one that
        // waits for this thread's.
        if (InListener.Depth > 0)
        {
            throw new AgilityException(
                AgilityStatus.InvalidArgument, "kmipkit-agility: a listener cannot change a listener");
        }
        // One change at a time: the number the library has is the one kept.
        lock (_inside)
        {
            var given = new Registration(listener is null ? null : (Action<T>)(told => Tell(listener, told)));
            try
            {
                give(given.User);
            }
            catch
            {
                given.Release();
                throw;
            }
            _registered.Release();
            _registered = given;
        }
    }

    private void Tell(Action<T> listener, T told)
    {
        InListener.Depth++;
        _inside.Value++;
        try
        {
            listener(told);
        }
        finally
        {
            _inside.Value--;
            InListener.Depth--;
        }
    }

    /// <summary>The listener of a guard cannot dispose it.</summary>
    internal void ThrowIfInside()
    {
        if (_inside.Value > 0)
        {
            throw new InvalidOperationException("the guard cannot be closed by its own listener");
        }
    }

    /// <summary>The library no longer calls it.</summary>
    internal void Forget() => _registered.Release();
}

/// <summary>A function of the program that gives each connection of a source or of a check.</summary>
internal sealed unsafe class Asking
{
    [ThreadStatic]
    private static int _depth;

    private readonly Registration _registered;

    /// <summary>One more function of the store whose others mark their thread in <paramref name="inside"/>.</summary>
    internal Asking(Func<ServerConnection> connection, ThreadLocal<int> inside)
    {
        ArgumentNullException.ThrowIfNull(connection);
        Inside = inside;
        _registered = new Registration((Action<nint>)(connecting => Answer(connecting, connection, inside)));
    }

    /// <summary>How deep this thread is in the functions of its store.</summary>
    internal ThreadLocal<int> Inside { get; }

    /// <summary>
    /// Fails in one of these functions: what follows takes a lock, whose thread may be waiting for that function to end.
    /// </summary>
    internal static void ThrowIfInside()
    {
        if (_depth > 0)
        {
            throw new AgilityException(
                AgilityStatus.InvalidArgument, "kmipkit-agility: a function that gives a connection cannot register one");
        }
    }

    /// <summary>The kmip_agility_connection that asks it.</summary>
    internal nint Write(MarshalArena arena)
    {
        var made = (KmipAgilityConnection*)arena.Alloc((nuint)sizeof(KmipAgilityConnection));
        made->Size = (nuint)sizeof(KmipAgilityConnection);
        made->Connect = AgilityNative.ConnectPtr;
        made->ConnectUser = _registered.User;
        return (nint)made;
    }

    /// <summary>The library no longer calls it.</summary>
    internal void Forget() => _registered.Release();

    private static void Answer(nint connecting, Func<ServerConnection> connection, ThreadLocal<int> inside)
    {
        using var arena = new MarshalArena();
        try
        {
            ServerConnection given;
            _depth++;
            InListener.Depth++;
            inside.Value++;
            try
            {
                given = connection() ?? throw new InvalidOperationException("it returned null, not a ServerConnection");
            }
            finally
            {
                inside.Value--;
                InListener.Depth--;
                _depth--;
            }
            if (given.OfAClient() is { } client)
            {
                client.Relay(relay => AgilityException.Check(
                    AgilityNative.kmip_agility_connecting_relay(connecting, relay, out nint refused), refused));
                return;
            }
            AgilityException.Check(
                AgilityNative.kmip_agility_connecting_use(connecting, given.Write(arena), out nint error), error);
        }
        catch (Exception failure)
        {
            string why = string.IsNullOrEmpty(failure.Message) ? failure.ToString() : failure.Message;
            nint reason = arena.Required(
                $"the function that gives the connection failed: {why}".Replace('\0', ' '), nameof(failure));
            AgilityException.Check(
                AgilityNative.kmip_agility_connecting_fail(connecting, reason, out nint error), error);
        }
    }
}

/// <summary>What C is given.</summary>
internal static class Given
{
    /// <summary>A text that cannot be null.</summary>
    internal static nint Required(
        this MarshalArena arena,
        string text,
        [CallerArgumentExpression(nameof(text))] string name = "")
    {
        ArgumentNullException.ThrowIfNull(text, name);
        return arena.WriteText(text, name);
    }

    /// <summary>
    /// The milliseconds of <paramref name="time"/>: null and zero are 0, the library's default; less than a
    /// millisecond is one, not the default; a negative one is refused.
    /// </summary>
    internal static ulong Millis(TimeSpan? time, [CallerArgumentExpression(nameof(time))] string name = "")
    {
        TimeSpan given = time ?? TimeSpan.Zero;
        ArgumentOutOfRangeException.ThrowIfLessThan(given, TimeSpan.Zero, name);
        return given == TimeSpan.Zero ? 0 : (ulong)Math.Max(1, given.Ticks / TimeSpan.TicksPerMillisecond);
    }

    /// <summary>The same of one that may have no limit: any negative one is that.</summary>
    internal static long Limit(TimeSpan? time) => time < TimeSpan.Zero ? -1 : (long)Millis(time);
}
