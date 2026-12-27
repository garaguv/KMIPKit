#nullable enable

using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// The same tasks over an asynchronous pool: what they give, that the caller has its thread back meanwhile, and that a
/// cancelled one does not lose the new key.
/// </summary>
public sealed class AsyncTest
{
    private static readonly TimeSpan Month = TimeSpan.FromDays(30);

    private static Task<AsyncPool> Pool(Connected on, int port, Action<uint>? during = null) => AsyncPool.OpenAsync(
        TestServer.Get().Options(port).WithRequestHook(message =>
        {
            during?.Invoke(message.Find(Tag.Operation)!.EnumerationValue!.Value);
            return on.Guard.Hook(message);
        }),
        2);

    private static async Task Fails(AgilityStatus status, Task task) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<AgilityException>(() => task)).Status);

    [Fact]
    public async Task KeysOverAPool()
    {
        int port = TestServer.Get().Port;
        using Connected on = RotationTest.On();
        AsyncPool pool = await Pool(on, port);
        await using (pool)
        {
            string old = (await on.Guard.CreateKeyAsync(pool, "dek", "csharp-async")).UniqueIdentifier;
            on.Client.Activate(old).Send();
            Assert.Equal(old, await on.Guard.KeyAsync(pool, "csharp-async"));
            Assert.Null(await on.Guard.RotateIfDueAsync(pool, "dek", "csharp-async"));

            Rotated rotated = await on.Guard.RotateAsync(pool, "dek", "csharp-async");
            Assert.Empty(rotated.Problems);
            Assert.Equal(old, rotated.Replaced.UniqueIdentifier);
            Assert.Equal(on.Guard.Key(on.Client, "csharp-async"), rotated.Created.UniqueIdentifier);

            string[] Ids(Inventory found) => found.Keys.Select(key => key.UniqueIdentifier).ToArray();
            Inventory inventory = await on.Guard.InventoryAsync(pool, 1);
            Assert.True(inventory.Complete);
            Assert.Equal(Ids(on.Guard.Inventory(on.Client)), Ids(inventory));
            Assert.Equal(Ids(Inventory.Read(on.Client)), Ids(await Inventory.ReadAsync(pool)));

            await Fails(AgilityStatus.NotFound, on.Guard.RotateAsync(pool, "dek", "csharp-async-nobody"));
            await Assert.ThrowsAsync<ArgumentNullException>(() => on.Guard.CreateKeyAsync(null!, "dek", "x"));
            // A recipe the policies do not have fails the task: nothing is thrown before it is awaited.
            Task<Created> unknown = on.Guard.CreateKeyAsync(pool, "no-such-recipe", "csharp-async-none");
            await Assert.ThrowsAsync<AgilityException>(() => unknown);
        }
        await Assert.ThrowsAsync<ObjectDisposedException>(() => on.Guard.KeyAsync(pool, "csharp-async"));
    }

    /// <summary>The hook holds the first request: the call has returned all the same.</summary>
    [Fact]
    public async Task TheCallerIsNotBlocked()
    {
        using Connected on = RotationTest.On();
        on.Make("dek", "csharp-async-held");
        using var held = new ManualResetEventSlim();
        await using AsyncPool pool = await Pool(on, TestServer.Get().Port, _ => held.Wait(TimeSpan.FromSeconds(20)));
        Task<Rotated> rotation = on.Guard.RotateAsync(pool, "dek", "csharp-async-held");
        Assert.False(rotation.IsCompleted);
        held.Set();
        Assert.Empty((await rotation).Problems);
    }

    [Fact]
    public async Task MigrationOverAPool()
    {
        using Connected on = MigrationTest.On();
        Encrypted kept = MigrationTest.Kept(on, "csharp-async-data");
        string old = MigrationTest.Old(on, "dek", "csharp-async-old");
        on.Make("signing", "csharp-async-one");
        on.Make("classic", "csharp-async-two");
        await using AsyncPool pool = await Pool(on, TestServer.Get().Pairs);

        Assert.NotNull((await on.Guard.CreateKeyAsync(pool, "signing", "csharp-async-pair")).PublicKey);
        Rotated migrated = (await on.Guard.MigrateAsync(pool, "dek", "csharp-async-old"))!;
        Assert.Empty(migrated.Problems);
        Assert.Equal(old, migrated.Replaced.UniqueIdentifier);
        Assert.Null(await on.Guard.MigrateAsync(pool, "dek", "csharp-async-old"));

        // Several requests in one message.
        Encrypted moved = (await on.Guard.ReencryptAsync(
            pool, "dek", "csharp-async-data", kept,
            new ReencryptOptions { CryptographicParameters = MigrationTest.Gcm() }))!;
        Assert.Equal(on.Guard.Key(on.Client, "csharp-async-data"), moved.UniqueIdentifier);
        MigrationTest.Reads(on, moved);

        SignWith[] keys = [new("signing", "csharp-async-one"), new("classic", "csharp-async-two")];
        byte[] text = "contract"u8.ToArray();
        var signed = await on.Guard.SignDualAsync(pool, keys, text);
        Assert.All(await on.Guard.VerifyDualAsync(pool, text, signed), check => Assert.Equal(SignatureState.Valid, check.State));
        await Fails(AgilityStatus.NotVerified, on.Guard.VerifyDualAsync(pool, "another"u8.ToArray(), signed));
    }

    [Fact]
    public async Task CertificatesOverAPool()
    {
        ClientOptions options = TestServer.Get().Options(TestServer.Get().Certificates());
        using Client client = Client.Connect(options);
        await using AsyncPool pool = await AsyncPool.OpenAsync(options, 1);
        CertificateInventory found = await Certificates.ListAsync(pool, Month);
        Assert.Equal(3, found.Certificates.Count);
        Assert.Equal(Certificates.List(client, Month).Json, found.Json);
        string old = found.Certificates.Single(one => one.Names.Contains("web")).UniqueIdentifier;
        Renewed renewed = await Certificates.RenewAsync(pool, old);
        Assert.Empty(renewed.Problems);
        Assert.Equal(old, renewed.Replaced.UniqueIdentifier);
        Assert.Contains("web", renewed.Created.Names);
    }

    [Fact]
    public async Task CommonAgilityCancelledRotationKeepsTheNewKey()
    {
        using Connected on = RotationTest.On();
        on.Make("dek", "csharp-async-cancelled");
        var cancelled = new CancellationTokenSource();
        uint at = Operation.ReKey;
        uint last = 0;
        await using AsyncPool pool = await Pool(on, TestServer.Get().Port, operation =>
        {
            last = operation;
            if (operation == at)
            {
                cancelled.Cancel();
            }
        });
        Rotated rotated = await on.Guard.RotateAsync(
            pool, "dek", "csharp-async-cancelled", cancellationToken: cancelled.Token);
        Assert.Equal(Operation.ReKey, last);
        Assert.NotEmpty(rotated.Problems);
        Assert.Equal(on.Guard.Key(on.Client, "csharp-async-cancelled"), rotated.Created.UniqueIdentifier);

        cancelled = new CancellationTokenSource();
        at = Operation.Create;
        Assert.NotEmpty((await on.Guard.CreateKeyAsync(
            pool, "dek", "csharp-async-cancelled-made", cancelled.Token)).UniqueIdentifier);

        // Before it is made, and with a task that makes none.
        CancellationToken done = cancelled.Token;
        Assert.True(done.IsCancellationRequested);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => on.Guard.RotateAsync(pool, "dek", "csharp-async-cancelled", cancellationToken: done));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => on.Guard.CreateKeyAsync(pool, "dek", "x", done));
        cancelled = new CancellationTokenSource();
        at = Operation.GetAttributes;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => on.Guard.InventoryAsync(pool, cancellationToken: cancelled.Token));
    }

    /// <summary>Not as a key that is not there: the second <i>Locate</i> only says more of it.</summary>
    [Fact]
    public async Task ACancelledRotationEndsAsCancelledWhateverItsRequestFailsWith()
    {
        using Connected on = RotationTest.On();
        var cancelled = new CancellationTokenSource();
        int asked = 0;
        await using AsyncPool pool = await Pool(on, TestServer.Get().Port, _ =>
        {
            if (++asked == 2)
            {
                cancelled.Cancel();
                throw new InvalidOperationException("the hook failed");
            }
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => on.Guard.RotateAsync(pool, "dek", "csharp-async-nobody", cancellationToken: cancelled.Token));
        Assert.Equal(2, asked);
    }

    /// <summary>It asks for nothing more: it has one problem, and not one for each thing not read.</summary>
    [Fact]
    public async Task ACancelledRenewalDoesNotLoseTheNewCertificate()
    {
        ClientOptions options = TestServer.Get().Options(TestServer.Get().Certificates());
        using Client client = Client.Connect(options);
        string old = Certificates.List(client, Month).Certificates.Single(one => one.Names.Contains("web")).UniqueIdentifier;
        var cancelled = new CancellationTokenSource();
        bool made = false;
        await using AsyncPool pool = await AsyncPool.OpenAsync(
            options.WithRequestHook(message =>
            {
                uint operation = message.Find(Tag.Operation)!.EnumerationValue!.Value;
                made |= operation == Operation.ReCertify;
                if (made && operation == Operation.GetAttributes)
                {
                    cancelled.Cancel();
                }
                return Verdict.Send();
            }),
            1);
        Renewed renewed = await Certificates.RenewAsync(pool, old, cancellationToken: cancelled.Token);
        Assert.Single(renewed.Problems);
        Assert.Equal(renewed.Created.UniqueIdentifier, Certificates.Renew(client, old).Created.UniqueIdentifier);
    }

    /// <summary>Every request of a task, those after the first too, is told as where the task was started.</summary>
    [Fact]
    public async Task EveryRequestOfATaskIsOfWhereItWasStarted()
    {
        using Connected on = RotationTest.On();
        on.Make("dek", "csharp-async-traced");
        await using AsyncPool pool = await Pool(on, TestServer.Get().Port);
        var now = new AsyncLocal<string>();
        var calls = new ConcurrentQueue<string?>();
        pool.SetTrace(e =>
        {
            if (e.Kind == EventKind.Call)
            {
                calls.Enqueue(now.Value);
            }
        });
        now.Value = "task";
        Task<Rotated> rotation = on.Guard.RotateAsync(pool, "dek", "csharp-async-traced");
        now.Value = "after";
        Assert.Empty((await rotation).Problems);
        Assert.True(calls.Count > 1);
        Assert.All(calls, value => Assert.Equal("task", value));
    }
}
