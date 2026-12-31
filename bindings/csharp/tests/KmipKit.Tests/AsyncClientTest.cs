#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using KmipKit.Types;
using Xunit;

namespace KmipKit.Tests;

/// <summary>A client kept from an asynchronous pool (tests/c/abi.c, test_async_client).</summary>
public sealed class AsyncClientTest
{
    private static readonly QueryRequest _query =
        new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);

    static AsyncClientTest() => TestServer.EnsureLibraryLoaded();

    private static async Task AllBack(AsyncPool pool)
    {
        for (int i = 0; i < 3000 && pool.InUse != 0; i++)
        {
            await Task.Delay(10);
        }
        Assert.Equal(0, pool.InUse);
        // Every connection can be had again.
        AsyncClient[] all = await Task.WhenAll(Enumerable.Range(0, pool.Size).Select(_ => pool.AcquireAsync()));
        Assert.Equal(pool.Size, pool.InUse);
        Array.ForEach(all, client => client.Dispose());
    }

    [Fact]
    public async Task OneConnectionForSeveralRequests()
    {
        int traced = 0;
        using var pool = AsyncPool.Open(
            TestServer.Get().Options().WithPoolWait(TimeSpan.FromMilliseconds(50)), 1);
        AsyncClient kept = await pool.AcquireAsync();
        Assert.Equal(1, pool.InUse);
        Assert.Equal(1, kept.Size);
        Assert.Equal(pool.Version, kept.Version);
        Assert.StartsWith("AsyncClient[", kept.ToString());
        // What is changed on it is its own.
        kept.SetTrace(_ => Interlocked.Increment(ref traced));
        kept.AddCredential(new CredentialUsernameAndPassword { Username = "eva", Password = "hunter2" }.ToItem());
        QueryResponse[] answers = await Task.WhenAll(kept.QueryAsync(_query), kept.QueryAsync(_query));
        Assert.All(answers, answer => Assert.NotEmpty(answer.Operations!));
        using (Batch batch = kept.Batch())
        {
            var asked = batch.Add(_query);
            Assert.True((await batch.SendAsync()).Succeeded(asked));
        }
        Assert.Contains("Credential", kept.PreviewRequest(_query));
        Assert.DoesNotContain("Credential", pool.PreviewRequest(_query));
        Assert.True(traced > 0);

        // The only connection is taken, for the pool and for the client.
        Assert.Equal(
            ErrorKind.PoolTimeout, (await Assert.ThrowsAnyAsync<KmipException>(() => pool.AcquireAsync())).Kind);
        Assert.Equal(
            ErrorKind.InvalidArgument, (await Assert.ThrowsAnyAsync<KmipException>(() => kept.AcquireAsync())).Kind);

        await kept.DisposeAsync();
        kept.Dispose();
        Assert.True(kept.IsClosed);
        Assert.Equal("AsyncClient[closed]", kept.ToString());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => kept.QueryAsync(_query));
        int before = traced;
        await pool.QueryAsync(_query);
        Assert.Equal(before, traced);
        await AllBack(pool);
    }

    [Fact]
    public async Task AClientNobodyWaitsForGoesBack()
    {
        using var pool = AsyncPool.Open(TestServer.Get().Options(), 2);
        for (int turn = 0; turn < 200; turn++)
        {
            using var cancel = new CancellationTokenSource();
            Task<AsyncClient> asked = pool.AcquireAsync(cancel.Token);
            if (turn % 2 == 0)
            {
                Thread.SpinWait(turn * 50);
            }
            cancel.Cancel();
            try
            {
                (await asked).Dispose();
            }
            catch (OperationCanceledException)
            {
                // It was still waiting.
            }
        }
        await AllBack(pool);

        // One whose task nobody looks at, and one that is lost.
        Forget(pool);
        for (int i = 0; i < 500 && pool.InUse != 0; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20);
        }
        await AllBack(pool);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Forget(AsyncPool pool)
    {
        _ = pool.AcquireAsync();
        AsyncClient client = pool.AcquireAsync().GetAwaiter().GetResult();
        client.SetTrace(e => GC.KeepAlive(client));
        client.QueryAsync(_query).GetAwaiter().GetResult();
    }

    /// <summary>On the library's thread too; and closing the pool closes those it lent.</summary>
    [Fact]
    public async Task ItClosesOnTheLibrarysThreadAndWithItsPool()
    {
        var pool = AsyncPool.Open(TestServer.Get().Options(), 2);
        AsyncClient first = await pool.AcquireAsync();
        Exception? refused = null;
        first.SetTrace(_ => refused ??= Record.Exception(first.Dispose));
        await first.QueryAsync(_query);
        Assert.Null(refused);
        Assert.True(first.IsClosed);
        AsyncClient second = await pool.AcquireAsync();
        Task<QueryResponse> underWay = second.QueryAsync(_query);
        await pool.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(second.IsClosed);
        Assert.NotEmpty((await underWay).Operations!);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pool.AcquireAsync());
    }
}
