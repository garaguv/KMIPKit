#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using KmipKit.Vendors;
using Xunit;

namespace KmipKit.Tests;

/// <summary>What an <see cref="AsyncPool"/> lets a program change while it is used, and the pool over a transport.</summary>
public sealed class AsyncChangesTest
{
    private static readonly TimeSpan Long = TimeSpan.FromSeconds(30);

    // Before the first call of the library, which a pool over a transport makes without the server.
    static AsyncChangesTest() => TestServer.EnsureLibraryLoaded();

    private static Item User(string name) => Item.Structure(Tag.Credential,
        Item.Enumeration(Tag.CredentialType, CredentialType.UsernameAndPassword),
        Item.Structure(Tag.CredentialValue, Item.Text(Tag.Username, name)));

    private static Task<DiscoverVersionsResponse> Ask(AsyncPool pool) =>
        pool.DiscoverVersionsAsync(new DiscoverVersionsRequest()).WaitAsync(Long);

    private static Task<QueryResponse> Query(AsyncPool pool) => pool.QueryAsync(new QueryRequest()).WaitAsync(Long);

    private static Task<T> Fails<T>(Func<Task> call) where T : Exception => Assert.ThrowsAsync<T>(call);

    /// <summary>A request of the pool, as the echo server read it.</summary>
    private static async Task<string> Written(AsyncPool pool, Call? call = null)
    {
        CreateRequest request = new CreateRequest().WithObjectType(ObjectType.SymmetricKey)
            .WithAttributes(new Attributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Encrypt));
        return (await Fails<KmipServerException>(() => pool.SendAsync(request, call).WaitAsync(Long))).ResultMessage!;
    }

    private static async Task WaitFor(string what, Func<bool> done)
    {
        for (int i = 0; i < 3000 && !done(); i++)
        {
            await Task.Delay(10);
        }
        Assert.True(done(), what);
    }

    private static Task LetGo(IEnumerable<WeakReference> given) => WaitFor("the functions are let go", () =>
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        return given.All(one => !one.IsAlive);
    });

    [Fact]
    public async Task WhatIsChangedReachesTheServerInTheNextRequest()
    {
        AsyncPool closed;
        await using (var pool = AsyncPool.Open(TestServer.Get().EchoOptions(Encoding.Json), 2))
        {
            closed = pool;
            Assert.DoesNotContain("anastasia", await Written(pool));
            pool.AddCredential(User("anastasia"));
            Assert.Contains("anastasia", await Written(pool));
            Assert.True(pool.RemoveCredential(User("anastasia")));
            Assert.False(pool.RemoveCredential(User("anastasia")));
            Assert.DoesNotContain("anastasia", await Written(pool));
            Assert.Throws<KmipLibraryException>(() => pool.AddCredential(Item.Text(Tag.Username, "not a credential")));

            Assert.Contains("\"value\":\"Encrypt\"", await Written(pool));
            pool.SetSettings(new Settings().WithMaskNames(MaskNames.Number));
            Assert.DoesNotContain("\"value\":\"Encrypt\"", await Written(pool));
            pool.SetSettings(new Settings().WithUnreadableAttributes(UnreadableAttributes.Keep));
            // What is not said stays as it was.
            Assert.Equal(MaskNames.Number, pool.Settings().MaskNames);
            Assert.Equal(UnreadableAttributes.Keep, pool.Settings().UnreadableAttributes);

            // The names of a vendor are written once it is told.
            Call vendors = new Call().WithExtensionNames(ExtensionNames.ByName)
                .WithExtension(Item.Structure(Cosmian.Tag.CertificateAttributes));
            Assert.DoesNotContain("CertificateAttributes", await Written(pool, vendors));
            pool.AddVendor(Vendor.Of(Cosmian.Product));
            Assert.Contains("CertificateAttributes", await Written(pool, vendors));
            Assert.Throws<KmipLibraryException>(() => pool.AddVendor(Vendor.Of("nobody we know")));
        }
        Assert.Throws<ObjectDisposedException>(() => closed.AddCredential(User("ana")));
        Assert.Throws<ObjectDisposedException>(() => closed.SetTrace(null));
        Assert.Throws<ObjectDisposedException>(() => closed.SetRequestHook(null));
    }

    [Fact]
    public async Task AttributesThatCannotBeReadAreKeptOnceTold()
    {
        await using var pool = AsyncPool.Open(TestServer.Get().Options(), 1);
        Id id = (await pool.CreateAesKey(256, KeyPurpose.Encrypt).Send()).UniqueIdentifier!;
        try
        {
            GetAttributesRequest request = new GetAttributesRequest().WithUniqueIdentifier(id);
            await Fails<KmipLibraryException>(() => pool.GetAttributesAsync(request));
            pool.SetSettings(new Settings().WithUnreadableAttributes(UnreadableAttributes.Keep));
            Assert.Single((await pool.GetAttributesAsync(request)).UnreadAttributes);
        }
        finally
        {
            await pool.Destroy(id).Send();
        }
    }

    /// <summary>A trace that counts. Only the pool keeps it alive.</summary>
    private sealed class Counter
    {
        private int _events;

        internal int Events => Volatile.Read(ref _events);

        internal void Trace(Event e) => Interlocked.Increment(ref _events);
    }

    /// <summary>A hook that counts in <paramref name="asked"/>. Only the pool keeps it alive.</summary>
    private sealed class Judge(StrongBox<int> asked, Verdict verdict)
    {
        internal Verdict Check(Item message)
        {
            Interlocked.Increment(ref asked.Value);
            return verdict;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference NewTrace(AsyncPool pool)
    {
        var counter = new Counter();
        pool.SetTrace(counter.Trace);
        return new WeakReference(counter);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference NewHook(AsyncPool pool, StrongBox<int> asked)
    {
        var judge = new Judge(asked, Verdict.Send());
        pool.SetRequestHook(judge.Check);
        return new WeakReference(judge);
    }

    /// <summary>The traces replaced are let go while requests are always in flight.</summary>
    [Fact]
    public async Task TheTraceChangesWhileRequestsRun()
    {
        var first = new Counter();
        await using var pool = AsyncPool.Open(TestServer.Get().Options().WithTrace(first.Trace), 2);
        await Ask(pool);
        Assert.True(first.Events > 0);
        bool stop = false;
        async Task KeepAsking()
        {
            while (!Volatile.Read(ref stop))
            {
                await Ask(pool);
            }
        }
        Task[] asking = [KeepAsking(), KeepAsking(), KeepAsking()];
        var replaced = new List<WeakReference>();
        for (int i = 0; i < 40; i++)
        {
            replaced.Add(NewTrace(pool));
            await Task.Delay(1);
        }
        var last = new Counter();
        pool.SetTrace(last.Trace);
        await LetGo(replaced);
        await WaitFor("the last trace is called", () => last.Events > 0);
        Volatile.Write(ref stop, true);
        await Task.WhenAll(asking);
        pool.SetTrace(null);
        await WaitFor("nothing in flight", () => pool.InFlight == 0);
        int seen = last.Events;
        int before = first.Events;
        await Ask(pool);
        Assert.Equal(seen, last.Events);
        Assert.Equal(before, first.Events);
    }

    /// <summary>
    /// What the pool is given while a client waits is what the client has; what it is given later is not kept by the
    /// client.
    /// </summary>
    [Fact]
    public async Task AClientHasTheTraceOfWhenItWasLent()
    {
        await using var pool = AsyncPool.Open(TestServer.Get().Options(), 1);
        AsyncClient one = await pool.AcquireAsync();
        int seen = 0;
        Task<AsyncClient> waiting = pool.AcquireAsync();
        pool.SetTrace(_ => Interlocked.Increment(ref seen));
        one.Dispose();
        using AsyncClient client = await waiting;
        var replaced = Enumerable.Range(0, 20).Select(_ => NewTrace(pool)).ToList();
        pool.SetTrace(null);
        await LetGo(replaced);
        int before = seen;
        await client.QueryAsync(new QueryRequest());
        Assert.True(seen > before);
    }

    /// <summary>Each request is judged once, whichever hook the pool had, and the replaced ones are let go.</summary>
    [Fact]
    public async Task TheHookChangesWhileRequestsRun()
    {
        var asked = new StrongBox<int>();
        await using var pool = AsyncPool.Open(
            TestServer.Get().Options().WithRequestHook(new Judge(asked, Verdict.Send()).Check), 2);
        bool stop = false;
        // It asks the hook on its own thread, while this one replaces it.
        Task<int> checking = Task.Run(() =>
        {
            int checks = 0;
            while (!Volatile.Read(ref stop))
            {
                pool.ValidateRequest(new DiscoverVersionsRequest());
                pool.PreviewRequest(new DiscoverVersionsRequest());
                checks += 2;
            }
            return checks;
        });
        var replaced = new List<WeakReference>();
        var sent = new List<Task>();
        for (int i = 0; i < 40; i++)
        {
            for (int j = 0; j < 4; j++)
            {
                sent.Add(Ask(pool));
            }
            replaced.Add(NewHook(pool, asked));
            if (i % 10 == 0)
            {
                GC.Collect();
            }
        }
        await Task.WhenAll(sent);
        Volatile.Write(ref stop, true);
        int checks = await checking.WaitAsync(Long);
        Assert.Equal(sent.Count + checks, asked.Value);

        var refusals = new StrongBox<int>();
        pool.SetRequestHook(new Judge(refusals, Verdict.Refuse("not now")).Check);
        await LetGo(replaced);
        var refused = await Fails<KmipLibraryException>(() => Ask(pool));
        Assert.Equal(ErrorKind.Refused, refused.Kind);
        Assert.Contains("not now", refused.Message);
        pool.SetRequestHook(null);
        await Ask(pool);
        Assert.Equal(1, refusals.Value);
    }

    /// <summary>A pool over a transport has no options: it is given its hook later.</summary>
    [Fact]
    public async Task TheHookOfAPoolOverATransport()
    {
        using var transport = new Carried();
        await using var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        Exception? closing = null;
        pool.SetRequestHook(_ =>
        {
            closing = Record.Exception(pool.Dispose);
            throw new NotSupportedException("read only");
        });
        // It cannot close its pool, and a hook that throws refuses, also if it cannot say why.
        var refused = await Fails<KmipLibraryException>(() => Query(pool));
        Assert.Equal(ErrorKind.Refused, refused.Kind);
        Assert.Contains("read only", refused.Message);
        Assert.IsType<InvalidOperationException>(closing);
        pool.SetRequestHook(_ => throw new RequestHookTest.Mute());
        Assert.Equal(ErrorKind.Refused, (await Fails<KmipLibraryException>(() => Query(pool))).Kind);
        Assert.Empty(transport.Seen);
        pool.SetRequestHook(RequestHookTest.Grouped);
        // The handler makes no keys: what it was sent is what counts.
        await Fails<KmipServerException>(() => pool.CreateAsync(RequestHookTest.Aes()));
        Assert.Contains("by-policy", transport.Seen.Last());
        pool.SetRequestHook(null);
        await Fails<KmipServerException>(() => pool.CreateAsync(RequestHookTest.Aes()));
        Assert.DoesNotContain("by-policy", transport.Seen.Last());
    }

    /// <summary>The functions of a pool that cannot be made are let go at once.</summary>
    [Fact]
    public async Task TheFunctionsOfAPoolThatFailsAreLetGo()
    {
        await LetGo(GivenToAPoolThatFails());
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference[] GivenToAPoolThatFails()
    {
        var judge = new Judge(new StrongBox<int>(), Verdict.Send());
        var trace = new Counter();
        Assert.Throws<KmipLibraryException>(() => AsyncPool.Open(
            new ClientOptions("localhost").WithPort(1).WithRequestHook(judge.Check).WithTrace(trace.Trace), 1));
        return [new WeakReference(judge), new WeakReference(trace)];
    }

    /// <summary>Answers each request as told, and counts what it is asked.</summary>
    /// <summary>One that the library refuses to take is closed too.</summary>
    [Fact]
    public void ATransportThatIsRefusedIsClosed()
    {
        var refused = new Carried { Encoding = (Encoding)999 };
        Assert.Throws<KmipLibraryException>(() => AsyncPool.Over(refused, KmipVersion.V2_1));
        Assert.Equal(1, refused.Closed);
    }

    private class Carried(Func<byte[], Task<byte[]>>? answer = null) : IAsyncTransport
    {
        public Encoding Encoding { get; init; } = Encoding.Ttlv;

        private int _closed;

        internal int Closed => Volatile.Read(ref _closed);
        internal ConcurrentQueue<byte[]> Handed { get; } = new();
        internal ConcurrentQueue<string> Seen { get; } = new();

        internal static byte[] Respond(byte[] request) => Kmip.Respond(new Handler(), request).Bytes;

        public Task<byte[]> ExchangeAsync(byte[] request)
        {
            Handed.Enqueue(request);
            Seen.Enqueue(System.Text.Encoding.Latin1.GetString(request));
            return answer is null ? Task.FromResult(Respond(request)) : answer(request);
        }

        public void Dispose() => Interlocked.Increment(ref _closed);
    }

    /// <summary>Data in parts and a client outlive their pool; what the transport needs does not have to.</summary>
    [Fact]
    public async Task ATransportIsClosedWithItsPoolWhateverIsKept()
    {
        static HashRequest Hashing() => new()
        {
            CryptographicParameters = new CryptographicParameters { HashingAlgorithm = HashingAlgorithm.Sha256 },
        };
        foreach (string givenBack in new[] { "parts, client", "client, parts" })
        {
            var transport = new Carried();
            AsyncPool pool = AsyncPool.Over(transport, KmipVersion.V2_1);
            AsyncClient client = await pool.AcquireAsync();
            AsyncParts<HashResponse> parts = client.HashParts(Hashing());
            await parts.AddAsync([1]);
            await pool.DisposeAsync();
            Assert.Equal(1, transport.Closed);
            await Assert.ThrowsAnyAsync<Exception>(() => parts.FinishAsync());
            foreach (IDisposable each in givenBack == "parts, client" ? new IDisposable[] { parts, client } : [client, parts])
            {
                each.Dispose();
            }
            Assert.Equal(1, transport.Closed);
        }

        // Left to the collector, which chooses the order.
        var left = new Carried();
        await Lose(left);
        for (int i = 0; i < 500 && left.Closed == 0; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(10);
        }
        Assert.Equal(1, left.Closed);

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static async Task Lose(Carried transport)
        {
            AsyncPool pool = AsyncPool.Over(transport, KmipVersion.V2_1);
            AsyncClient client = await pool.AcquireAsync();
            await client.HashParts(Hashing()).AddAsync([1]);
        }
    }

    /// <summary>Answers when told, from the thread that tells it.</summary>
    private sealed class Held
    {
        private readonly TaskCompletionSource _told = new();

        internal SemaphoreSlim Asked { get; } = new(0);

        internal void Tell() => _told.SetResult();

        internal async Task<byte[]> Answer(byte[] request)
        {
            byte[] kept = (byte[])request.Clone();
            Asked.Release();
            await _told.Task;
            return Carried.Respond(kept);
        }
    }

    /// <summary>A token cancels a request the server does not answer, and one that waits for the connection.</summary>
    [Fact]
    public async Task ACancelledTokenAbandonsARequestInFlight()
    {
        var held = new Held();
        using var transport = new Carried(held.Answer);
        await using var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        using var underWay = new CancellationTokenSource();
        using var waiting = new CancellationTokenSource();
        Task sent = pool.DiscoverVersionsAsync(new DiscoverVersionsRequest(), underWay.Token);
        await held.Asked.WaitAsync();
        Task queued = pool.Locate().Send(waiting.Token);
        using var batch = pool.Batch();
        batch.Add(new DiscoverVersionsRequest());
        Task last = batch.SendAsync(waiting.Token);
        waiting.Cancel();
        // The error of the library inside says whether the request had left.
        async Task<bool> NothingWasSent(Task task, CancellationToken token)
        {
            var canceled = await Assert.ThrowsAsync<TaskCanceledException>(() => task);
            Assert.True(task.IsCanceled);
            Assert.Equal(token, canceled.CancellationToken);
            var inner = Assert.IsAssignableFrom<KmipException>(canceled.InnerException);
            Assert.Equal(ErrorKind.Cancelled, inner.Kind);
            return inner.NothingWasSent;
        }
        Assert.True(await NothingWasSent(queued, waiting.Token));
        Assert.True(await NothingWasSent(last, waiting.Token));
        Assert.Equal(0, transport.Closed);
        underWay.Cancel();
        Assert.False(await NothingWasSent(sent, underWay.Token));

        // Nothing told the answer, and none is waited for.
        await pool.DisposeAsync();
        Assert.Equal(1, transport.Closed);
        Assert.Single(transport.Handed);
        held.Tell();
    }

    [Fact]
    public async Task ARequestInFlightKeepsTheTraceItHad()
    {
        var held = new Held();
        using var transport = new Carried(held.Answer);
        var old = new Counter();
        var changed = new Counter();
        await using var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        pool.SetTrace(old.Trace);
        Task<QueryResponse> query = Query(pool);
        Assert.True(await held.Asked.WaitAsync(Long));
        int before = old.Events;
        pool.SetTrace(changed.Trace);
        held.Tell();
        await query;
        Assert.True(old.Events > before);
        Assert.Equal(0, changed.Events);
    }

    /// <summary>
    /// A request that waits for the connection gets the function given meanwhile, and keeps that one too when it is
    /// replaced in turn.
    /// </summary>
    [Fact]
    public async Task ARequestThatWaitedKeepsTheFunctionsGivenMeanwhile()
    {
        Held[] held = [new(), new()];
        int exchanges = 0;
        using var transport = new Carried(request => held[Interlocked.Increment(ref exchanges) - 1].Answer(request));
        Counter[] traces = [new(), new(), new()];
        Func<Item, Verdict>[] hooks = traces.Select(_ =>
            (Func<Item, Verdict>)new Judge(new StrongBox<int>(), Verdict.Send()).Check).ToArray();
        await using var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        void Give(int i)
        {
            pool.SetTrace(traces[i].Trace);
            pool.SetRequestHook(hooks[i]);
        }
        Give(0);
        Task<QueryResponse> first = Query(pool);
        Assert.True(await held[0].Asked.WaitAsync(Long));
        Task<QueryResponse> waited = Query(pool);
        Give(1);
        held[0].Tell();
        await first;
        Assert.True(await held[1].Asked.WaitAsync(Long));
        int before = traces[1].Events;
        Assert.True(before > 0);
        Give(2);
        Assert.True(Upcalls.IsRegistered(hooks[1]));
        held[1].Tell();
        await waited;
        Assert.True(traces[1].Events > before);
        Assert.Equal(0, traces[2].Events);
        await WaitFor("the old hooks are let go", () => !hooks.Take(2).Any(Upcalls.IsRegistered));
        Assert.True(Upcalls.IsRegistered(hooks[2]));
    }

    /// <summary>Nothing is sent: only the check can keep the hook it asks.</summary>
    [Fact]
    public async Task ACheckUnderWayKeepsItsHook()
    {
        await using var pool = AsyncPool.Over(new Carried(), KmipVersion.V2_1);
        foreach (Action check in new Action[]
            { () => pool.ValidateRequest(new QueryRequest()), () => pool.PreviewRequest(new QueryRequest()) })
        {
            using var entered = new SemaphoreSlim(0);
            using var go = new SemaphoreSlim(0);
            Func<Item, Verdict> hook = _ =>
            {
                entered.Release();
                return go.Wait(Long) ? Verdict.Refuse("it waited") : Verdict.Send();
            };
            pool.SetRequestHook(hook);
            Task checking = Task.Run(check);
            Assert.True(await entered.WaitAsync(Long));
            pool.SetRequestHook(null);
            Assert.True(Upcalls.IsRegistered(hook));
            go.Release();
            Assert.Contains("it waited", (await Fails<KmipLibraryException>(() => checking.WaitAsync(Long))).Message);
            Assert.False(Upcalls.IsRegistered(hook));
        }
    }

    /// <summary>The trace may change the pool, also while it closes, and may not close it.</summary>
    [Fact]
    public async Task TheTraceMayChangeThePool()
    {
        var said = new ConcurrentQueue<Exception?>();
        var pool = AsyncPool.Over(new Carried(), KmipVersion.V2_1);
        pool.SetTrace(_ =>
        {
            said.Enqueue(Record.Exception(pool.Dispose));
            pool.AddCredential(User("ana"));
            pool.SetTrace(null);
            said.Enqueue(null);
        });
        await Query(pool);
        await pool.DisposeAsync();
        Assert.IsType<InvalidOperationException>(said.First());
        Assert.Contains(null, said);
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(false, KmipVersion.V2_1)]
    [InlineData(true, null)]
    [InlineData(true, KmipVersion.V2_1)]
    public async Task APoolOverATransport(bool later, KmipVersion? version)
    {
        var transport = new Carried(!later ? null : async request =>
        {
            await Task.Delay(5);
            return Carried.Respond(request);
        });
        await using (var pool = AsyncPool.Over(transport, version))
        {
            Assert.Equal(version is null ? 1 : 0, transport.Handed.Count);
            Assert.Equal(1, pool.Size);
            Assert.Equal(1, pool.Idle);
            if (version is not null)
            {
                Assert.Equal(version, pool.Version);
            }
            await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => Query(pool)));
            pool.AddCredential(User("anastasia"));
            await Query(pool);
            Assert.Contains("anastasia", transport.Seen.Last());
            Assert.Equal(0, transport.Closed);
        }
        Assert.Equal(1, transport.Closed);
        // Key material included, each message is erased, just after its answer is given.
        await WaitFor("erased", () => transport.Handed.All(request => request.All(one => one == 0)));
    }

    public static TheoryData<string, Func<byte[], Task<byte[]>>> Broken() => new()
    {
        { "the wire broke", _ => throw new IOException("the wire broke") },
        { "no wire later", async _ =>
            {
                await Task.Yield();
                throw new IOException("no wire later");
            }
        },
        { "canceled", _ => Task.FromCanceled<byte[]>(new CancellationToken(true)) },
        { "returned null", _ => null! },
        { "gave null", _ => Task.FromResult<byte[]>(null!) },
        { "", _ => throw new RequestHookTest.Mute() },
        { "", _ => Task.FromException<byte[]>(new RequestHookTest.Mute()) },
    };

    [Theory]
    [MemberData(nameof(Broken), DisableDiscoveryEnumeration = true)]
    public async Task AFailedExchangeClosesTheTransport(string says, Func<byte[], Task<byte[]>> answer)
    {
        var transport = new Carried(answer);
        await using (var pool = AsyncPool.Over(transport, KmipVersion.V2_1))
        {
            var failed = await Fails<KmipLibraryException>(() => Query(pool));
            Assert.Equal(ErrorKind.Connection, failed.Kind);
            Assert.Contains(says, failed.Message);
            Assert.Equal(1, transport.Closed);
            Assert.Equal(ErrorKind.Connection, (await Fails<KmipLibraryException>(() => Query(pool))).Kind);
            Assert.Single(transport.Handed);
        }
        Assert.Equal(1, transport.Closed);
        await WaitFor("erased", () => transport.Handed.First().All(one => one == 0));
        // While the version is asked.
        Assert.Contains(says, Assert.Throws<KmipLibraryException>(() => AsyncPool.Over(transport)).Message);
        Assert.Equal(2, transport.Closed);
    }

    /// <summary>One that is never answered in time, and is answered after the pool was closed.</summary>
    [Fact]
    public async Task AnAnswerThatComesTooLateIsDropped()
    {
        var held = new Held();
        var transport = new Carried(held.Answer);
        await using (var pool = AsyncPool.Over(transport, KmipVersion.V2_1))
        {
            var late = await Fails<KmipLibraryException>(() => pool.SendAsync(
                new QueryRequest(), new Call().WithExchangeTimeout(TimeSpan.FromMilliseconds(50))).WaitAsync(Long));
            Assert.Equal(ErrorKind.Timeout, late.Kind);
            Assert.Equal(1, transport.Closed);
            // The reply was given, and the message erased, when it was closed.
            await WaitFor("erased", () => transport.Handed.First().All(one => one == 0));
        }
        Assert.Equal(1, transport.Closed);
        held.Tell();
    }

    /// <summary>The hook may change its pool where a check asks it too, but not ask for another check.</summary>
    [Fact]
    public void TheHookMayChangeThePoolInACheck()
    {
        using var pool = AsyncPool.Open(TestServer.Get().Options(), 1);
        var said = new List<Exception?>();
        Verdict Hook(Item message)
        {
            said.Add(Record.Exception(() =>
            {
                pool.SetSettings(pool.Settings().WithMaskNames(MaskNames.Number));
                pool.SetRequestHook(null);
            }));
            said.Add(Record.Exception(() => pool.ValidateRequest(new QueryRequest())));
            return Verdict.Send();
        }
        pool.SetRequestHook(Hook);
        pool.ValidateRequest(new QueryRequest());
        pool.SetRequestHook(Hook);
        pool.PreviewRequest(new QueryRequest());
        Assert.Equal([null, typeof(InvalidOperationException), null, typeof(InvalidOperationException)],
            said.Select(one => one?.GetType()));
        Assert.Equal(MaskNames.Number, pool.Settings().MaskNames);
        pool.ValidateRequest(new QueryRequest());
        Assert.Equal(4, said.Count);
    }
}
