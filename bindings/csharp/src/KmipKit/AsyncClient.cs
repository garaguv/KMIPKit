#nullable enable

namespace KmipKit;

/// <summary>
/// One connection of an <see cref="AsyncPool"/>, kept for several requests (<c>kmip_async_client</c> in C): what
/// <see cref="AsyncPool.GetAsync(System.Threading.CancellationToken)"/> gives. It has every method of the pool, and is
/// used as a pool of one connection, until it is disposed of. From 1.5.0 on.
/// </summary>
/// <remarks>
/// Its requests go one after the other, however many are sent at once. What is changed on it (a credential, the
/// settings, the trace, the request hook) is its own and ends when it is given back. If its connection is lost, or a
/// request of it is cancelled half way, the next one opens another: what the server kept of the first, such as a session,
/// is gone. <see cref="AsyncPool.InFlight"/> counts the requests of the whole pool. Disposing of it does not wait: its
/// requests in flight end first. It is one connection less for the others until then; one that is lost is given back
/// when the garbage collector finds it, which may be never.
/// </remarks>
public sealed class AsyncClient : AsyncPool
{
    internal AsyncClient(AsyncPool pool, nint client, Registered trace, Registered hook)
        : base(pool, client, trace, hook)
    {
    }
}
