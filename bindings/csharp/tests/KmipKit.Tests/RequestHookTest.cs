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

/// <summary>The request hook (<see cref="ClientOptions.RequestHook"/>) against the fake server.</summary>
public sealed class RequestHookTest
{
    private static List<uint?> OperationsOf(Item message) =>
        message.ChildrenWith(Tag.BatchItem).Select(item => item.Child(Tag.Operation)?.EnumerationValue).ToList();

    internal static Verdict NoDestroy(Item message) => OperationsOf(message).Contains(Operation.Destroy)
        ? Verdict.Refuse("this program never destroys keys")
        : Verdict.Send();

    /// <summary>A copy of <paramref name="item"/> with <paramref name="change"/> made to every item in it.</summary>
    private static Item Changed(Item item, Func<Item, Item> change) => change(item.Type == ItemType.Structure
        ? Item.Structure(item.Tag, item.Children.Select(child => Changed(child, change)).ToList())
        : item);

    internal static Verdict Grouped(Item message) => Verdict.Fill(Changed(message, item =>
        item.Tag == Tag.Attributes ? item.With(Item.Text(Tag.ObjectGroup, "by-policy")) : item));

    internal static CreateRequest Aes() => new CreateRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256));

    [Fact]
    public void TheHookSeesEachRequestWithoutCredentials()
    {
        var seen = new List<Item>();
        using (var client = Client.Connect(TestServer.Get().Options().WithCredential("ana", "secret").WithRequestHook(
            message =>
            {
                seen.Add(message);
                return Verdict.Send();
            })))
        {
            client.Destroy(client.Create(Aes()).UniqueIdentifier!).Send();
        }
        Assert.Equal([Operation.Create, Operation.Destroy], seen.SelectMany(OperationsOf));
        Assert.All(seen, message => Assert.Null(message.Child(Tag.RequestHeader)!.Find(Tag.Credential)));
    }

    [Fact]
    public void ARefusedRequestThrowsAndIsNotSent()
    {
        using var client = Client.Connect(TestServer.Get().Options().WithRequestHook(NoDestroy));
        Id id = client.Create(Aes()).UniqueIdentifier!;
        var refused = Assert.Throws<KmipLibraryException>(() => client.Destroy(id).Send());
        Assert.Equal(ErrorKind.Refused, refused.Kind);
        Assert.True(refused.NothingWasSent);
        Assert.StartsWith("KMIPKit: ", refused.Message);
        Assert.Contains("never destroys keys", refused.Message);
        Assert.Contains("`ClientOptions.RequestHook`", refused.Hint);
        // Not sent: the key is still there.
        client.Get(id).Send();
        client.SetRequestHook(null);
        client.Destroy(id).Send();
    }

    [Fact]
    public void AFilledRequestIsSentAndPreviewedWithWhatWasAdded()
    {
        using var client = Client.Connect(TestServer.Get().Options().WithRequestHook(Grouped));
        Assert.Contains("by-policy", client.PreviewRequest(Aes()));
        Id id = client.Create(Aes()).UniqueIdentifier!;
        client.SetRequestHook(null);
        Assert.DoesNotContain("by-policy", client.PreviewRequest(Aes()));
        client.Destroy(id).Send();
    }

    /// <summary>An exception that cannot even say what it is.</summary>
    internal sealed class Mute : Exception
    {
        public override string Message => throw new InvalidOperationException("no message");
    }

    [Fact]
    public void AHookThatChangesWhatWasWrittenOrFailsRefuses()
    {
        using var client = Client.Connect(TestServer.Get().Options());
        (Func<Item, Verdict> Hook, string Reason)[] wrong =
        [
            (message => Verdict.Fill(Changed(message, item =>
                item.Tag == Tag.CryptographicLength ? Item.Integer(item.Tag, 128) : item)), "changes what the program wrote"),
            (message => Verdict.Fill(Item.Structure(message.Tag, message.Children[0])), "not a KMIP request message"),
            (_ => throw new InvalidOperationException("the policy is not loaded"), "the policy is not loaded"),
            (_ => null!, "not a Verdict"),
            (_ => Verdict.Refuse("a NUL \0 in it"), "in it"),
            (_ => throw new Mute(), "refused"),
            // A callback cannot use the client it runs under.
            (_ => { client.Create(Aes()); return Verdict.Send(); }, "already in a call"),
        ];
        foreach (var (hook, reason) in wrong)
        {
            client.SetRequestHook(hook);
            var refused = Assert.Throws<KmipLibraryException>(() => client.Create(Aes()));
            Assert.Equal(ErrorKind.Refused, refused.Kind);
            Assert.Contains(reason, refused.Message);
        }
    }

    [Fact]
    public async Task EveryClientOfAPoolAsksTheHook()
    {
        using var pool = Pool.Open(TestServer.Get().Options().WithRequestHook(NoDestroy), 2);
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            using Client client = pool.Acquire();
            Id id = client.Create(Aes()).UniqueIdentifier!;
            Assert.Equal(ErrorKind.Refused, Assert.Throws<KmipLibraryException>(() => client.Destroy(id).Send()).Kind);
            // Until the client is given back to the pool.
            client.SetRequestHook(null);
            client.Destroy(id).Send();
        })));
    }

    [Fact]
    public async Task TheAsynchronousPoolAsksItToo()
    {
        Id id;
        await using (var pool = AsyncPool.Open(TestServer.Get().Options().WithRequestHook(NoDestroy), 1))
        {
            id = (await pool.CreateAesKey(256, KeyPurpose.Encrypt).Send()).UniqueIdentifier!;
            var refused = await Assert.ThrowsAsync<KmipLibraryException>(() => pool.Destroy(id).Send());
            Assert.Equal(ErrorKind.Refused, refused.Kind);
            using var batch = pool.Batch();
            batch.Add(pool.Destroy(id).Request);
            refused = await Assert.ThrowsAsync<KmipLibraryException>(() => batch.SendAsync());
            Assert.Equal(ErrorKind.Refused, refused.Kind);
        }
        using var client = Client.Connect(TestServer.Get().Options());
        client.Destroy(id).Send();
    }

    /// <summary>What only its hook keeps alive: it is collected when the hook is let go.</summary>
    private sealed class Marker
    {
        internal Verdict Check(Item message) => message.Tag == Tag.RequestMessage ? Verdict.Send() : Verdict.Refuse("?");
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference With(Action<Func<Item, Verdict>> use)
    {
        var marker = new Marker();
        use(marker.Check);
        return new WeakReference(marker);
    }

    [Fact]
    public void AHookIsLetGoWhenItIsReplacedClosedOrNotTaken()
    {
        ClientOptions Good() => TestServer.Get().Options();
        ClientOptions Bad() => Good().WithGroups("NO-SUCH-GROUP");
        using var kept = Client.Connect(Good());
        WeakReference[] gone =
        [
            With(kept.SetRequestHook),
            With(hook => Client.Connect(Good().WithRequestHook(hook)).Dispose()),
            With(hook => Pool.Open(Good().WithRequestHook(hook), 1).Dispose()),
            With(hook => AsyncPool.Open(Good().WithRequestHook(hook), 1).Dispose()),
            With(hook => Assert.Throws<KmipLibraryException>(() => Client.Connect(Bad().WithRequestHook(hook)))),
            With(hook => Assert.Throws<KmipLibraryException>(() => AsyncPool.Open(Bad().WithRequestHook(hook), 1))),
            // Lost, not closed: the finalizer lets it go.
            With(hook => Client.Connect(Good().WithRequestHook(hook))),
            With(hook => Pool.Open(Good().WithRequestHook(hook), 1)),
            With(hook => AsyncPool.Open(Good().WithRequestHook(hook), 1)),
        ];
        kept.SetRequestHook(null);
        for (int i = 0; i < 250 && gone.Any(one => one.IsAlive); i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            Thread.Sleep(20);
        }
        Assert.All(gone, one => Assert.False(one.IsAlive));
        kept.DiscoverVersions(new DiscoverVersionsRequest());
    }
}
