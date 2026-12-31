#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>What is lost is freed, and closing what others still use neither waits for ever nor breaks them.</summary>
public sealed class LifetimeTest
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    /// <summary>Runs <paramref name="work"/> in another thread, which a deadlock would leave waiting.</summary>
    private static async Task InTime(Action work) => await Task.Factory
        .StartNew(work, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)
        .WaitAsync(Limit);

    /// <summary>Its trace function is registered until the native handle that has it is freed.</summary>
    private sealed class Marker
    {
        private int _events;

        internal void On(Event e) => Interlocked.Increment(ref _events);
    }

    [Fact]
    public void WhatIsLostIsFreedWithItsChildren()
    {
        var server = TestServer.Get();
        WeakReference[] lost = [Client_(server), Pool_(server), AsyncPool_(server)];
        Listener_(server);
        for (int i = 0; i < 100 && Array.Exists(lost, one => one.IsAlive); i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            Thread.Sleep(20);
        }
        Assert.All(lost, one => Assert.False(one.IsAlive, "a native handle was not freed"));
        using var again = Client.Connect(server.Options());
        Assert.Equal(KmipVersion.V2_1, again.Version);
    }

    /// <summary>Its finalizer runs all the same, and an exception there ends the process.</summary>
    [Fact]
    public void AnEnvelopeThatCouldNotBeMadeIsCollected()
    {
        for (int i = 0; i < 10; i++)
        {
            Assert.Throws<ArgumentNullException>(() => new Envelope(null!));
        }
        GC.Collect();
        GC.WaitForPendingFinalizers();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Client_(TestServer server)
    {
        var marker = new Marker();
        var client = Client.Connect(server.Options().WithTrace(marker.On));
        client.Batch().Add(new GetRequest().WithUniqueIdentifier("x"));
        return new WeakReference(marker);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Pool_(TestServer server)
    {
        var marker = new Marker();
        var pool = Pool.Open(server.Options().WithTrace(marker.On), 1);
        Assert.Equal(KmipVersion.V2_1, pool.Acquire().Version);
        return new WeakReference(marker);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference AsyncPool_(TestServer server)
    {
        var marker = new Marker();
        var pool = AsyncPool.Open(server.Options().WithTrace(marker.On), 1);
        pool.Batch().Add(new GetRequest().WithUniqueIdentifier("x"));
        return new WeakReference(marker);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Listener_(TestServer server) => Assert.True(Listener.Bind(Listening(server)).Port > 0);

    private static ListenerOptions Listening(TestServer server) => new ListenerOptions("127.0.0.1:0")
        .WithCertificateFile(server.FilePath("server.pem"))
        .WithKeyFile(server.FilePath("server.key"))
        .WithInsecureAcceptAnyone();

    [Fact]
    public void WhatAPoolAndAListenerSaidIsKnownAfterClosing()
    {
        var server = TestServer.Get();
        var pool = AsyncPool.Open(server.Options(), 1);
        pool.Dispose();
        Assert.Equal(KmipVersion.V2_1, pool.Version);
        var listener = Listener.Bind(Listening(server));
        listener.Dispose();
        Assert.Equal($"127.0.0.1:{listener.Port}", listener.Address);
    }

    [Fact]
    public async Task APoolClosesTheClientsItLent()
    {
        var pool = Pool.Open(TestServer.Get().Options().WithPoolWait(Limit), 1);
        Client lent = pool.Acquire();
        // These wait for the client lent, which closing the pool gives back: each ends, though nobody disposes what the
        // one before was given.
        var waiting = Enumerable.Range(0, 3).Select(_ => Task.Factory.StartNew(
            pool.Acquire, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
        await Task.Delay(300);
        await InTime(pool.Dispose);
        Assert.True(pool.IsClosed);
        Assert.True(lent.IsClosed);
        foreach (Task<Client> one in waiting)
        {
            await Assert.ThrowsAsync<ObjectDisposedException>(() => one.WaitAsync(Limit));
        }
        Assert.Throws<ObjectDisposedException>(() => lent.Ping(new PingRequest()));
        Assert.Throws<ObjectDisposedException>(() => pool.Acquire());
        lent.Dispose();
    }

    [Fact]
    public void ACallbackCannotWaitForAConnectionOfThePoolOfItsCall()
    {
        Pool? pool = null;
        var refused = new List<Exception?>();
        using (pool = Pool.Open(TestServer.Get().Options().WithPoolWait(TimeSpan.FromMilliseconds(100)), 1))
        {
            using Client client = pool.Acquire();
            client.SetTrace(_ =>
            {
                refused.Add(Record.Exception(() => pool.Acquire()));
                Assert.Null(pool.TryAcquire());
            });
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
        Assert.NotEmpty(refused);
        Assert.All(refused, one => Assert.IsType<InvalidOperationException>(one));
    }

    [Fact]
    public void ACallbackCannotCloseThePoolOfItsCall()
    {
        Pool? pool = null;
        Exception? refused = null;
        string? shown = null;
        void Trace(Event e)
        {
            shown = pool?.ToString();
            refused = pool is null ? null : Record.Exception(pool.Dispose);
        }

        using (pool = Pool.Open(TestServer.Get().Options().WithTrace(Trace), 1))
        {
            using Client client = pool.Acquire();
            client.DiscoverVersions(new DiscoverVersionsRequest());
            Assert.IsType<InvalidOperationException>(refused);
            Assert.False(pool.IsClosed);
        }

        // While the pool connects, which nothing listens for, to lend a client.
        using (pool = Pool.Open(new ClientOptions("127.0.0.1").WithPort(1).WithTrace(Trace)
            .WithConnectRetry(Retry.Of(2, TimeSpan.FromMilliseconds(1))), 1))
        {
            Assert.Throws<KmipLibraryException>(() => pool.Acquire());
            Assert.Equal("Pool[size=1, idle=0]", shown);
            Assert.IsType<InvalidOperationException>(refused);
            Assert.False(pool.IsClosed);
        }
    }

    [Fact]
    public async Task ABatchDoesNotHoldItsClientNorItsPool()
    {
        var client = Client.Connect(TestServer.Get().Options());
        using var batch = client.Batch();
        batch.Add(new PingRequest());
        await InTime(client.Dispose);
        Assert.Throws<ObjectDisposedException>(() => batch.Send());

        var pool = AsyncPool.Open(TestServer.Get().Options(), 1);
        using var asynchronous = pool.Batch();
        asynchronous.Add(new PingRequest());
        await InTime(pool.Dispose);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => asynchronous.SendAsync());
    }

    /// <summary>A server that connects and says nothing holds no other: the handshakes are apart.</summary>
    [Fact]
    public async Task ASilentServerHoldsNoOther()
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(Listening(server));
        Assert.Equal($"127.0.0.1:{listener.Port}", listener.Address);
        using var silent = new System.Net.Sockets.TcpClient("127.0.0.1", listener.Port);
        var connecting = Task.Run(() => Client.Connect(
            server.Options().WithPort(listener.Port).WithVersion(KmipVersion.V2_1)));
        Incoming first = listener.Incoming();
        Assert.Equal($"127.0.0.1:{((System.Net.IPEndPoint)silent.Client.LocalEndPoint!).Port}", first.Peer);
        Incoming second = listener.Incoming();
        Assert.False(second.IsClosed);
        using Connection connection = second.Handshake();
        // Its handshake closed it.
        Assert.True(second.IsClosed);
        using Client client = await connecting.WaitAsync(Limit);
        Assert.Equal(second.Peer, connection.Peer);
        second.Dispose();
        Assert.Throws<ObjectDisposedException>(() => second.Handshake());
        Assert.False(first.IsClosed);
        first.Dispose();
        Assert.True(first.IsClosed);
        Assert.Throws<ObjectDisposedException>(() => first.Handshake());
    }

    [Fact]
    public async Task AListenerDoesNotHoldItsConnections()
    {
        var server = TestServer.Get();
        var listener = Listener.Bind(Listening(server));
        var connecting = Task.Run(() => Client.Connect(
            server.Options().WithPort(listener.Port).WithVersion(KmipVersion.V2_1)));
        using Connection connection = listener.Accept();
        using Client client = await connecting.WaitAsync(Limit);
        Assert.False(listener.IsClosed);
        await InTime(listener.Dispose);
        Assert.True(listener.IsClosed);
        Assert.False(connection.IsClosed);
        Assert.NotNull(connection.Peer);
    }

    /// <summary>An asynchronous pool is closed by any function but those an asynchronous pool calls.</summary>
    [Fact]
    public async Task OnlyWhatCouldWaitForItselfCannotCloseAnAsyncPool()
    {
        ClientOptions options = TestServer.Get().Options();
        AsyncPool unrelated = AsyncPool.Open(options, 1);
        var thrown = new System.Collections.Concurrent.ConcurrentQueue<Exception?>();
        using (Client client = Client.Connect(options))
        {
            client.SetTrace(_ => thrown.Enqueue(Record.Exception(unrelated.Dispose)));
            await InTime(() => client.Query(new QueryRequest()));
        }
        Assert.NotEmpty(thrown);
        Assert.All(thrown, Assert.Null);
        Assert.True(unrelated.IsClosed);

        // The hook of its own, given when it is opened or later: on this thread, then on the library's.
        thrown.Clear();
        AsyncPool? pool = null;
        Func<Item, Verdict> hook = _ =>
        {
            if (Volatile.Read(ref pool) is { } open)
            {
                thrown.Enqueue(Record.Exception(open.Dispose));
                thrown.Enqueue(Record.Exception(() => { open.DisposeAsync(); }));
            }
            return Verdict.Send();
        };
        pool = AsyncPool.Open(TestServer.Get().Options().WithRequestHook(hook), 1);
        for (int given = 0; given < 2; given++)
        {
            await InTime(() => pool.ValidateRequest(new QueryRequest()));
            await InTime(() => pool.PreviewRequest(new QueryRequest()));
            await pool.QueryAsync(new QueryRequest()).WaitAsync(Limit);
            pool.SetRequestHook(hook);
        }
        Assert.Equal(12, thrown.Count);
        Assert.All(thrown, refused => Assert.IsType<InvalidOperationException>(refused));

        // Nor a client taken from it, in the call that asks the hook.
        thrown.Clear();
        AsyncClient taken = await pool.AcquireAsync().WaitAsync(Limit);
        taken.SetRequestHook(_ =>
        {
            thrown.Enqueue(Record.Exception(() => taken.DisposeAsync().AsTask().GetAwaiter().GetResult()));
            return Verdict.Send();
        });
        await InTime(() => taken.ValidateRequest(new QueryRequest()));
        Assert.IsType<InvalidOperationException>(Assert.Single(thrown));
        await taken.DisposeAsync();
        await InTime(pool.Dispose);
    }

    [Fact]
    public async Task AnAsyncPoolIsNotClosedFromItsOwnThread()
    {
        AsyncPool? pool = null;
        var refused = new TaskCompletionSource<(Exception?, Exception?)>();
        pool = AsyncPool.Open(TestServer.Get().Options().WithTrace(_ =>
        {
            if (Volatile.Read(ref pool) is { } open)
            {
                refused.TrySetResult((Record.Exception(open.Dispose), Record.Exception(() => { open.DisposeAsync(); })));
            }
        }), 1);
        await Record.ExceptionAsync(() => pool.PingAsync(new PingRequest()).WaitAsync(Limit));
        var (now, later) = await refused.Task.WaitAsync(Limit);
        Assert.IsType<InvalidOperationException>(now);
        Assert.IsType<InvalidOperationException>(later);
        await InTime(pool.Dispose);
    }

    [Fact]
    public async Task AHandleClosedByTwoAtOnceIsFreedOnce()
    {
        using var inCall = new ManualResetEventSlim();
        using var endCall = new ManualResetEventSlim();
        using var freeing = new ManualResetEventSlim();
        using var endFree = new ManualResetEventSlim();
        int freed = 0;
        var handle = new HandleLock(
            1,
            _ =>
            {
                Interlocked.Increment(ref freed);
                freeing.Set();
                endFree.Wait(Limit);
            },
            "handle");
        Task call = InTime(() => handle.Use(_ =>
        {
            inCall.Set();
            endCall.Wait(Limit);
        }));
        Assert.True(inCall.Wait(Limit));
        Task[] closing = [InTime(() => handle.Close()), InTime(() => handle.Close())];
        await Task.Delay(200); // Both wait for the call.
        endCall.Set();
        Assert.True(freeing.Wait(Limit));
        await Task.Delay(200); // The other goes on, if it is going to.
        endFree.Set();
        await Task.WhenAll([call, .. closing]);
        Assert.Equal(1, freed);
    }

    /// <summary>A transport that refers to its client, or to its pool, and may close it.</summary>
    private sealed class Owning : ITransport, IAsyncTransport
    {
        internal IDisposable? Owner { get; set; }

        internal bool Closes { get; init; }

        internal required TaskCompletionSource<bool> Closed { get; init; }

        public byte[] Exchange(byte[] request) => throw new InvalidOperationException("no request is sent");

        public Task<byte[]> ExchangeAsync(byte[] request) => throw new InvalidOperationException("no request is sent");

        public void Dispose()
        {
            if (Closes)
            {
                Owner!.Dispose();
            }
            Closed.TrySetResult(Thread.CurrentThread.IsThreadPoolThread);
        }
    }

    [Fact]
    public async Task ATransportMayCloseItsClientWhenItIsClosed()
    {
        TestServer.EnsureLibraryLoaded();
        var closed = new TaskCompletionSource<bool>();
        var transport = new Owning { Closes = true, Closed = closed };
        Client client = Client.Over(transport, KmipVersion.V2_1);
        transport.Owner = client;
        await InTime(client.Dispose);
        await closed.Task.WaitAsync(Limit);
        Assert.True(client.IsClosed);
    }

    [Fact]
    public async Task ACallbackOfAClientBeingClosedCannotCloseItsPool()
    {
        using var inside = new ManualResetEventSlim();
        using var goOn = new ManualResetEventSlim();
        Exception? refused = null;
        var pool = Pool.Open(TestServer.Get().Options(), 2);
        Client closing = pool.Acquire();
        closing.SetTrace(_ =>
        {
            if (!inside.IsSet)
            {
                inside.Set();
                goOn.Wait(Limit);
                refused = Record.Exception(pool.Dispose);
            }
        });
        Task call = InTime(() => closing.DiscoverVersions(new DiscoverVersionsRequest()));
        Assert.True(inside.Wait(Limit));
        Task close = InTime(closing.Dispose);
        while (!closing.IsClosed)
        {
            await Task.Delay(5);
        }
        using (pool.Acquire())
        {
            goOn.Set();
            await Task.WhenAll(call, close);
        }
        Assert.IsType<InvalidOperationException>(refused);
        await InTime(pool.Dispose);
    }

    /// <summary>Collects until <paramref name="done"/>.</summary>
    private static async Task Collected(Task done)
    {
        for (int i = 0; i < 500 && !done.IsCompleted; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20);
        }
        Assert.True(done.IsCompleted, "what is lost was not freed");
    }

    /// <summary>
    /// What is lost is freed though its own functions refer to it, and its transport is closed out of the thread of the
    /// finalizers.
    /// </summary>
    [Fact]
    public async Task WhatItsOwnFunctionsReferToIsFreed()
    {
        using var pool = Pool.Open(TestServer.Get().Options().WithPoolWait(Limit), 1);
        LoseALentClient(pool);
        await Collected(Task.Factory.StartNew(
            () => pool.Acquire().Dispose(), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));

        var closed = new TaskCompletionSource<bool>();
        LoseAClient(closed);
        await Collected(closed.Task);
        Assert.True(await closed.Task, "closed on the thread of the finalizers");

        closed = new TaskCompletionSource<bool>();
        LoseAnAsyncPool(closed);
        await Collected(closed.Task);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LoseALentClient(Pool pool)
    {
        Client client = pool.Acquire();
        client.SetTrace(_ => Assert.False(client.IsClosed));
        client.SetRequestHook(_ => client.IsClosed ? Verdict.Refuse("closed") : Verdict.Send());
        client.DiscoverVersions(new DiscoverVersionsRequest());
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LoseAClient(TaskCompletionSource<bool> closed)
    {
        var transport = new Owning { Closed = closed };
        transport.Owner = Client.Over(transport, KmipVersion.V2_1);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LoseAnAsyncPool(TaskCompletionSource<bool> closed)
    {
        var transport = new Owning { Closed = closed };
        AsyncPool pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        transport.Owner = pool;
        pool.SetTrace(_ => Assert.False(pool.IsClosed));
        pool.SetRequestHook(_ => pool.IsClosed ? Verdict.Refuse("closed") : Verdict.Send());
    }

    /// <summary>A transport that closes its pool once it has waited, in an exchange the pool waits for.</summary>
    private sealed class Closing : IAsyncTransport
    {
        internal AsyncPool? Pool { get; set; }

        internal Exception? Refused { get; private set; }

        public async Task<byte[]> ExchangeAsync(byte[] request)
        {
            await Task.Delay(20);
            Refused = await Record.ExceptionAsync(() => Pool!.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
            throw new InvalidOperationException("no answer");
        }
    }

    [Fact]
    public async Task ATransportThatWaitedCannotCloseItsPoolEither()
    {
        TestServer.EnsureLibraryLoaded();
        var transport = new Closing();
        var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        transport.Pool = pool;
        await Assert.ThrowsAsync<KmipLibraryException>(() => pool.PingAsync(new PingRequest()).WaitAsync(Limit));
        Assert.IsType<InvalidOperationException>(transport.Refused);
        Assert.False(pool.IsClosed);
        await InTime(pool.Dispose);
    }

    /// <summary>The results of a batch are kept for long: not so what its requests had.</summary>
    [Fact]
    public void TheResultsOfABatchDoNotKeepItsRequests()
    {
        using Client client = Client.Connect(TestServer.Get().Options());
        (BatchResults results, Receipt receipt, WeakReference request, WeakReference batch) = SendABatch(client);
        for (int i = 0; i < 100 && (request.IsAlive || batch.IsAlive); i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        Assert.False(request.IsAlive);
        Assert.False(batch.IsAlive);
        Assert.True(results.Succeeded(receipt));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (BatchResults, Receipt, WeakReference, WeakReference) SendABatch(Client client)
    {
        using Batch batch = client.Batch();
        var request = new QueryRequest();
        Receipt receipt = batch.Add(request);
        return (batch.Send(), receipt, new WeakReference(request), new WeakReference(batch));
    }
}
