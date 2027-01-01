#nullable enable

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class AsyncPoolTest
{
    [Fact]
    public async Task SendsConcurrentOperationsAndShortcuts()
    {
        var server = TestServer.Get();
        Assert.True(Kmip.HasAsync);

        await using var pool = await AsyncPool.OpenAsync(server.Options(), 4);
        Assert.Equal(KmipVersion.V2_1, pool.Version);
        Assert.Equal(4, pool.Size);

        var tasks = Enumerable.Range(0, 20)
            .Select(i => pool.CreateAesKey(256, KeyPurpose.Encrypt).WithName($"csharp-async-{i}").Send())
            .ToArray();
        var created = await Task.WhenAll(tasks);
        Assert.Equal(20, created.Length);
        Assert.All(created, c => Assert.NotNull(c.UniqueIdentifier));

        var reason = Structures.RevocationReason(RevocationReasonCode.CessationOfOperation);
        await Task.WhenAll(created.Select(c => pool.Retire(c.UniqueIdentifier!, reason).Send()));
    }

    [Fact]
    public async Task SupportsSendRawValidatePreviewDetectProfileAndAsyncBatch()
    {
        var server = TestServer.Get();
        await using var pool = AsyncPool.Open(server.Options(), 2);

        var req = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);
        pool.ValidateRequest(req);
        Assert.Contains("Query", pool.PreviewRequest(req));

        Item raw = await pool.SendRawAsync(req);
        Assert.Equal(Tag.ResponsePayload, raw.Tag);

        using var batch = pool.Batch().WithUnreadableAttributes(UnreadableAttributes.Keep);
        var rCreate = batch.Add(pool.CreateAesKey(128, KeyPurpose.Encrypt).WithName("csharp-async-batch").Request);
        var rGet = batch.Add(new GetAttributesRequest()
            .WithUniqueIdentifier(Id.Placeholder())
            .WithAttributeReferences([Structures.AttributeReference(Tag.State), Structures.AttributeReference(Tag.Name)]));
        BatchResults results = await batch.SendAsync();

        Id id = results.Get(rCreate).UniqueIdentifier!;
        Assert.Equal(State.PreActive, results.Get(rGet).Attributes?.First(Tag.State)?.EnumerationValue);
        await pool.Destroy(id).Send();

        await using var idPool = AsyncPool.Open(server.IdentityOptions(TestServer.Identities[0]), 1);
        DetectedProfile detected = await idPool.DetectProfileAsync();
        Assert.Equal("Cosmian KMS", detected.Product);
        Assert.NotNull(detected.Profile);
    }

    [Fact]
    public async Task RejectsCancelledTokenAndClosedPool()
    {
        var server = TestServer.Get();
        var pool = AsyncPool.Open(server.Options(), 1);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pool.SendAsync(new PingRequest(), cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pool.CreateAesKey(256, KeyPurpose.Encrypt).Send(cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pool.Retire(
            "k", Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send(cts.Token));

        // A batch that was not sent has its requests yet.
        using var batch = pool.Batch();
        var kept = batch.Add(pool.CreateAesKey(256, KeyPurpose.Encrypt).Request);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => batch.SendAsync(cts.Token));
        using var live = new CancellationTokenSource();
        Id created = (await batch.SendAsync(live.Token)).Get(kept).UniqueIdentifier!;
        await pool.Destroy(created).Send(live.Token);
        Id retired = (await pool.CreateAesKey(256, KeyPurpose.Encrypt).Send(live.Token)).UniqueIdentifier!;
        await pool.Retire(retired, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation))
            .Send(live.Token);

        pool.Dispose();
        Assert.True(pool.IsClosed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pool.SendAsync(new PingRequest()));
    }
}
