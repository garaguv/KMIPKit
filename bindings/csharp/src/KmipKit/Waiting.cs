#nullable enable

using System;
using System.Threading;

namespace KmipKit;

/// <summary>What a wait for a deferred answer is told, read once for the client and the two pools.</summary>
internal sealed class Waiting
{
    /// <summary>KMIP_NO_LIMIT.</summary>
    private const long NoLimit = long.MaxValue;

    private readonly byte[] _value;
    private readonly long _upTo;
    private readonly long _every;
    private readonly long _silence;
    private readonly Call? _call;

    internal Waiting(byte[] value, TimeSpan upTo, TimeSpan? every, TimeSpan? silence, Call? call)
    {
        ArgumentNullException.ThrowIfNull(value);
        _value = value;
        // KMIP_NO_WAIT is one Poll, and 0 is refused. A negative, a time that has ended, stays so.
        _upTo = upTo == TimeSpan.Zero ? long.MinValue
            : upTo == Timeout.InfiniteTimeSpan ? NoLimit : ClientOptions.ToMillis(upTo);
        _every = every is null ? 0 : ClientOptions.ToMillis(Above0(every.Value, nameof(every)));
        _silence = silence is null ? 0 : Limit(silence.Value, nameof(silence));
        _call = call;
    }

    private static TimeSpan Above0(TimeSpan time, string what)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(time, TimeSpan.Zero, what);
        return time;
    }

    private static long Limit(TimeSpan time, string what) =>
        time == Timeout.InfiniteTimeSpan ? NoLimit : ClientOptions.ToMillis(Above0(time, what));

    /// <summary>The call of C that <paramref name="wait"/> makes, given the value, its length, the wait and the call.</summary>
    internal unsafe uint Write(MarshalArena arena, nint stopUser, Func<nint, nuint, nint, nint, uint> wait)
    {
        var c = (KmipWait*)arena.Alloc((nuint)sizeof(KmipWait));
        c->Size = (nuint)sizeof(KmipWait);
        c->UpToMs = _upTo;
        c->EveryMs = _every;
        c->SilenceMs = _silence;
        c->Stop = stopUser == 0 ? 0 : Upcalls.StopPtr;
        c->StopUser = stopUser;
        KmipBytes value = arena.WriteBytes(_value);
        return wait(value.Data, value.Len, (nint)c, arena.WriteCall(_call));
    }

    /// <summary>Waits on this thread, until <paramref name="stop"/> says so.</summary>
    internal unsafe PollResponse Blocking(Func<bool> stop, Func<nint, nuint, nint, nint, nint, nint, uint> wait)
    {
        var poll = new PollRequest();
        nint user = Upcalls.Register(stop);
        using var arena = new MarshalArena();
        nint polled = arena.Alloc(poll.ResponseSize);
        *(nuint*)polled = poll.ResponseSize;
        nint error = arena.AllocPointer();
        try
        {
            uint status = Write(arena, user, (value, len, how, call) => wait(value, len, how, call, polled, error));
            KmipException.Check(status, error);
            return poll.ReadResponse(polled);
        }
        finally
        {
            Native.kmip_response_free(polled);
            Upcalls.Unregister(user);
        }
    }
}
