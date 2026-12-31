#nullable enable

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>What every language does the same: the same failures, and nothing lost.</summary>
public class SameEverywhereTest
{
    private static Policy Only(string recipe) => Policy.FromYaml(
        $"format: 1\nname: payments\nrecipes:\n  {recipe}:\n    object_type: Key Pair\n");

    /// <summary>
    /// Each version of the policies has one of the two recipes, and none of them says to sign with both: a change between
    /// the two keys does not mix them.
    /// </summary>
    [Fact]
    public void CommonAgilityTwoPoliciesDoNotSignTogether()
    {
        using Connected on = MigrationTest.On();
        on.Make("signing", "csharp-versions-one");
        on.Make("classic", "csharp-versions-two");
        on.Put(Only("signing"));
        on.Before = _ =>
        {
            on.Put(Only("classic"));
            return null;
        };
        Connected.Fails(AgilityStatus.Refused, () => on.Guard.SignDual(
            on.Client,
            [new SignWith("signing", "csharp-versions-one"), new SignWith("classic", "csharp-versions-two")],
            [1]));
        Assert.DoesNotContain(Operation.Sign, on.Sent);
    }

    /// <summary>A server of KMIP 3.0 that names what it finds by reference wants it back so.</summary>
    [Fact]
    public void CommonAgilityReferenceStaysOne()
    {
        TestServer server = TestServer.Get();
        using Policy policy = Policy.FromYaml("""
            format: 1
            name: orders
            recipes:
              dek:
                object_type: Symmetric Key
                attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
              signing:
                object_type: Key Pair
                attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}

            """);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(
            server.Options(server.Another("references")).WithVersion(KmipVersion.V3_0));
        Id key = guard.CreateKey(client, "dek", "orders").UniqueIdentifier;
        Assert.Equal(IdKind.Reference, key.Kind);
        client.Activate(key).Send();
        Assert.Equal(key, guard.Key(client, "orders"));
        Assert.Equal(key, Encrypted.Of(client.Send(
            new EncryptRequest { UniqueIdentifier = key, Data = new byte[] { 1 }, CryptographicParameters = MigrationTest.Gcm() })).Id);
        Rotated rotated = guard.Rotate(client, "dek", "orders");
        Assert.Equal(key, rotated.Replaced.UniqueIdentifier);
        Assert.Equal(guard.Key(client, "orders"), rotated.Created.UniqueIdentifier);
        // The public key of a pair is found by a link, and named as the pair is.
        Created pair = guard.CreateKey(client, "signing", "contracts");
        client.Activate(pair.UniqueIdentifier).Send();
        client.Activate(pair.PublicKey!).Send();
        rotated = guard.Rotate(client, "signing", "contracts");
        Assert.Equal(pair.PublicKey, rotated.Replaced.PublicKey);
        Assert.Equal(IdKind.Reference, rotated.Created.PublicKey!.Kind);
        Assert.Empty(rotated.Problems);
        Assert.All(guard.Inventory(client).Keys, one => Assert.Equal(IdKind.Reference, one.UniqueIdentifier.Kind));
        Id web = Certificates.List(client, TimeSpan.Zero).Certificates.First(one => one.Names.Contains("web")).UniqueIdentifier;
        Renewed renewed = Certificates.Renew(client, web);
        Assert.Equal(web, renewed.Replaced.UniqueIdentifier);
        Assert.Equal(IdKind.Reference, renewed.Created.UniqueIdentifier.Kind);
        // A key the program names so arrives so: the server wants no other.
        string made = key.Text!;
        string other = guard.CreateKey(client, "dek", "others").UniqueIdentifier.Text!;
        string Refused(Func<string, Id> name) => Connected.Fails(
            AgilityStatus.NotVerified,
            () => guard.VerifyDual(
                client, [1], [new KeySignature(name(made), [1]), new KeySignature(name(other), [2])])).Message;
        Assert.Contains("given as a reference", Refused(Id.Of));
        Assert.Contains("of one kind", Refused(Id.Reference));
        // The text may be of a server: the message says only its kind.
        Assert.StartsWith(
            "it is an identifier or a reference, not a Name (",
            Assert.Throws<ArgumentException>(() => new KeySignature(Id.Name("orders"), [1])).Message);
    }

    /// <summary>The links of a server of KMIP 3.0 may say the name of the object they lead to.</summary>
    [Fact]
    public void CommonAgilityLinkByName()
    {
        TestServer server = TestServer.Get();
        using Client client = Client.Connect(
            server.Options(server.Another("links-by-name")).WithVersion(KmipVersion.V3_0));
        Id web = Certificates.List(client, TimeSpan.Zero).Certificates.First(one => one.Names.Contains("web")).UniqueIdentifier;
        Id made = Certificates.Renew(client, web).Created.UniqueIdentifier;
        Renewed again = Certificates.Renew(client, web);
        Assert.Empty(again.Problems);
        Assert.Equal(made, again.Created.UniqueIdentifier);
        Assert.Equal(made, again.Replaced.ReplacedBy);
        Assert.Equal(again.Replaced.PublicKey, again.Created.PublicKey);
    }

    /// <summary>Two recipes whose names C would cut into one.</summary>
    [Fact]
    public void CommonAgilityNameWithAZero() => Assert.Contains(
        "zero character",
        Connected.Fails(AgilityStatus.InvalidPolicy, () => Policy.FromYaml("format: 1\nname: \"a\\0b\"\n")).Message);

    /// <summary>Each listener asks for a change of the other's, while both run: none waits for the other.</summary>
    [Fact]
    public async Task TwoListenersDoNotWaitForEachOther()
    {
        using Policy policy = Policy.FromYaml("""
            format: 1
            name: orders
            rules:
              - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}

            """);
        using var both = new Barrier(2);
        Guard[] guards = [new(policy, Mode.Warn), new(policy, Mode.Warn)];
        // Not from the listener's thread: this test would go on inside the listener, which cannot dispose its guard.
        TaskCompletionSource<AgilityStatus?>[] said =
            [new(TaskCreationOptions.RunContinuationsAsynchronously), new(TaskCreationOptions.RunContinuationsAsynchronously)];
        for (int index = 0; index < 2; index++)
        {
            Guard own = guards[index];
            Guard other = guards[1 - index];
            TaskCompletionSource<AgilityStatus?> answer = said[index];
            own.OnFinding(_ =>
            {
                // It waits for this listener to end, to change it.
                new Thread(() => own.OnFinding(null)) { IsBackground = true }.Start();
                Thread.Sleep(200);
                both.SignalAndWait(TimeSpan.FromSeconds(10));
                try
                {
                    other.OnFinding(null);
                    answer.SetResult(null);
                }
                catch (AgilityException refused)
                {
                    answer.SetResult(refused.Status);
                }
            });
            Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(own.Hook));
            new Thread(() =>
            {
                using (client)
                {
                    client.CreateSymmetricKey(CryptographicAlgorithm.Aes, 128, KeyPurpose.Encrypt).Send();
                }
            })
            { IsBackground = true }.Start();
        }
        foreach (TaskCompletionSource<AgilityStatus?> answer in said)
        {
            Assert.Equal(AgilityStatus.InvalidArgument, await answer.Task.WaitAsync(TimeSpan.FromSeconds(10)));
        }
        Array.ForEach(guards, guard => guard.Dispose());
    }
}
