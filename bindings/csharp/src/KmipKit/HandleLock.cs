#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;

namespace KmipKit;

/// <summary>
/// What a pool has lent and not had back, which it closes when it is closed. Weak, so that a lost one is collected, and
/// until it really is.
/// </summary>
internal sealed class Lent<T> where T : class
{
    private readonly List<WeakReference<T>> _all = new();

    internal void Add(T one)
    {
        lock (_all)
        {
            _all.Add(new WeakReference<T>(one, trackResurrection: true));
        }
    }

    internal void Remove(T one)
    {
        lock (_all)
        {
            _all.RemoveAll(each => !each.TryGetTarget(out var lent) || lent == one);
        }
    }

    internal List<T> All()
    {
        var alive = new List<T>();
        lock (_all)
        {
            foreach (var each in _all)
            {
                if (each.TryGetTarget(out var one))
                {
                    alive.Add(one);
                }
            }
        }
        return alive;
    }
}

/// <summary>
/// Thread-safe native handle lifecycle guard:
/// - Tracks active calls and the clients a pool has lent.
/// - Prevents freeing while any call is running or any client is lent.
/// - Detects and rejects re-entrant calls or Dispose() from inside a callback on the same thread.
/// - Frees once, whoever closes it at the same time or from a function that freeing it calls.
/// </summary>
internal sealed class HandleLock
{
    private readonly object _sync = new();
    private readonly Action<nint> _free;
    private readonly string _what;
    private readonly bool _oneAtATime;
    private readonly bool _nests;
    private readonly HashSet<int> _threads = new();
    private nint _handle;
    private int _calls;
    private int _held;
    /// <summary>That of what lent this handle, which closes this one too; else null.</summary>
    private readonly HandleLock? _from;
    /// <summary>What <see cref="_from"/> is read for without its lock.</summary>
    private volatile bool _closing;
    /// <summary>A callback closed it: it is freed when the call it is in ends.</summary>
    private bool _closeAfter;
    /// <summary>The thread that is freeing the handle; 0 for none.</summary>
    private int _freer;

    /// <summary><paramref name="nests"/>: a callback may use the handle of the call it is in.</summary>
    internal HandleLock(
        nint handle, Action<nint> free, string what, bool oneAtATime = false, bool nests = false, HandleLock? from = null)
    {
        _handle = handle;
        _free = free;
        _what = what;
        _oneAtATime = oneAtATime;
        _nests = nests;
        _from = from;
    }

    internal bool IsClosed
    {
        get
        {
            lock (_sync)
            {
                return _handle == 0 || _closing || _from?._closing == true;
            }
        }
    }

    /// <summary>Whether this thread is in a call with the handle, or frees it: it is then in a callback of that.</summary>
    internal bool IsInCallHere
    {
        get
        {
            lock (_sync)
            {
                int me = Environment.CurrentManagedThreadId;
                return _threads.Contains(me) || _freer == me;
            }
        }
    }

    internal T Use<T>(Func<nint, T> action)
    {
        int me = Environment.CurrentManagedThreadId;
        nint handle;
        bool outer;
        lock (_sync)
        {
            if (!_nests && _threads.Contains(me))
            {
                throw new InvalidOperationException(
                    $"the {_what} is already in a call on this thread: a callback cannot re-enter it");
            }
            while (_oneAtATime && _calls > 0 && !_closing)
            {
                Monitor.Wait(_sync);
            }
            if (_closing || _handle == 0 || _from?._closing == true)
            {
                throw new ObjectDisposedException(_what, $"the {_what} is closed");
            }
            _calls++;
            outer = _threads.Add(me);
            handle = _handle;
        }
        try
        {
            return action(handle);
        }
        finally
        {
            bool closed;
            lock (_sync)
            {
                _calls--;
                if (outer)
                {
                    _threads.Remove(me);
                }
                closed = outer && _closeAfter;
                Monitor.PulseAll(_sync);
            }
            if (closed)
            {
                Close();
            }
        }
    }

    /// <summary>
    /// In a callback of a call of this thread: runs <paramref name="end"/>, which makes that call end, refuses new
    /// calls, and has the handle freed when it has ended. False, and nothing done, outside of one.
    /// </summary>
    internal bool CloseFromInside(Action<nint> end)
    {
        lock (_sync)
        {
            if (!_threads.Contains(Environment.CurrentManagedThreadId))
            {
                return false;
            }
            end(_handle);
            _closing = true;
            _closeAfter = true;
            Monitor.PulseAll(_sync);
            return true;
        }
    }

    internal void Use(Action<nint> action)
    {
        Use(h =>
        {
            action(h);
            return 0;
        });
    }

    /// <summary>
    /// Runs <paramref name="action"/>, which must be quick, with the handle while other calls use it. Nothing if it is
    /// freed, or this thread is in one of those calls.
    /// </summary>
    internal void IfOpen(Action<nint> action)
    {
        lock (_sync)
        {
            if (_handle != 0 && _freer == 0 && !_threads.Contains(Environment.CurrentManagedThreadId))
            {
                action(_handle);
            }
        }
    }

    /// <summary>
    /// Runs <paramref name="action"/>, which must be quick and may be called during any call, with the handle. Nothing if it
    /// is freed.
    /// </summary>
    internal void AlsoInside(Action<nint> action)
    {
        lock (_sync)
        {
            if (_handle != 0 && _freer == 0)
            {
                action(_handle);
            }
        }
    }

    /// <summary>
    /// What <paramref name="read"/>, which must be quick, gives of the handle while other calls use it, this thread's
    /// too.
    /// </summary>
    internal T Peek<T>(Func<nint, T> read)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_handle == 0 || _freer != 0, _what);
            return read(_handle);
        }
    }

    /// <summary>
    /// What <paramref name="of"/>, which must be quick, counts of the handle while other calls use it, this thread's
    /// too; 0 once it is freed.
    /// </summary>
    internal int Count(Func<nint, nuint> of)
    {
        lock (_sync)
        {
            return _handle == 0 || _freer != 0 ? 0 : checked((int)of(_handle));
        }
    }

    internal void Hold()
    {
        lock (_sync)
        {
            _held++;
        }
    }

    internal void Release()
    {
        lock (_sync)
        {
            _held--;
            Monitor.PulseAll(_sync);
        }
    }

    /// <summary>
    /// Refuses new calls, and runs <paramref name="tell"/> with the handle if nobody has freed it. It does not wait for
    /// the calls under way.
    /// </summary>
    internal void Stop(Action<nint> tell)
    {
        nint handle;
        lock (_sync)
        {
            _closing = true;
            Monitor.PulseAll(_sync);
            if (_handle == 0 || _freer != 0)
            {
                return;
            }
            handle = _handle;
            _held++;
        }
        try
        {
            // Not under the lock: a log sink may use the pool.
            tell(handle);
        }
        finally
        {
            Release();
        }
    }

    /// <summary>
    /// Refuses new calls, waits for those under way and frees the handle. <paramref name="closeLent"/>
    /// closes what the handle has lent, which is waited for too. From a function that freeing it calls (the
    /// Dispose of a transport), it does nothing: it is being closed.
    /// </summary>
    internal bool Close(Action? closeLent = null)
    {
        int me = Environment.CurrentManagedThreadId;
        nint handle;
        lock (_sync)
        {
            if (_threads.Contains(me))
            {
                throw new InvalidOperationException(
                    $"the {_what} cannot be closed from inside a callback it invoked");
            }
            if (_freer == me)
            {
                return false;
            }
            _closing = true;
            Monitor.PulseAll(_sync);
        }
        if (closeLent is not null)
        {
            // First, so that a call that waits for one of them goes on; then, what such a call was lent.
            closeLent();
            lock (_sync)
            {
                while (_calls > 0)
                {
                    Monitor.Wait(_sync);
                }
            }
            closeLent();
        }
        lock (_sync)
        {
            // All in one wait: while it waits for a call, another thread may begin to free it.
            while (_freer != 0 || _calls > 0 || _held > 0)
            {
                Monitor.Wait(_sync);
            }
            if (_handle == 0)
            {
                return false;
            }
            handle = _handle;
            _freer = me;
        }
        try
        {
            _free(handle);
        }
        finally
        {
            lock (_sync)
            {
                _handle = 0;
                _freer = 0;
                Monitor.PulseAll(_sync);
            }
        }
        return true;
    }

    /// <summary>The handle, whoever asks for it being who frees it from now on: to the program it is closed.</summary>
    internal nint Take()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_handle == 0 || _closing, _what);
            if (_freer != 0 || _calls > 0 || _held > 0)
            {
                throw new InvalidOperationException($"the {_what} is in use");
            }
            nint taken = _handle;
            _handle = 0;
            Monitor.PulseAll(_sync);
            return taken;
        }
    }

    /// <summary>
    /// Called from the finalizer of <paramref name="owner"/>: frees the handle on the thread pool, since freeing it may
    /// wait, or call the program, and every finalizer of the process waits for this one.
    /// </summary>
    internal void FreeFromFinalizer(object owner)
    {
        nint handle = TryTakeForFinalizer(owner);
        if (handle != 0)
        {
            ThreadPool.UnsafeQueueUserWorkItem(_ => _free(handle), null);
        }
    }

    /// <summary>
    /// Takes ownership only if idle and uncontended. If not, the finalizer of <paramref name="owner"/> runs again at a
    /// later collection.
    /// </summary>
    private nint TryTakeForFinalizer(object owner)
    {
        if (!Monitor.TryEnter(_sync, 0))
        {
            GC.ReRegisterForFinalize(owner);
            return 0;
        }
        try
        {
            if (_handle == 0)
            {
                return 0;
            }
            if (_freer != 0 || _calls > 0 || _held > 0)
            {
                GC.ReRegisterForFinalize(owner);
                return 0;
            }
            nint h = _handle;
            _handle = 0;
            _closing = true;
            return h;
        }
        finally
        {
            Monitor.Exit(_sync);
        }
    }
}
