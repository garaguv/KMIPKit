#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Agility.Tests.Connected;

namespace KmipKit.Agility.Tests;

/// <summary>Keys by name, their rotation and the inventory.</summary>
public sealed class RotationTest
{
    private const string Yaml = """
        format: 1
        name: orders
        serial: 1
        recipes:
          dek:
            object_type: Symmetric Key
            rotate_every: 90 days
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
          short:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
          signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}

        """;

    internal static Connected On(int? port = null) => new(port ?? TestServer.Get().Port, Policy.FromYaml(Yaml));

    private static void Date(Connected on, Id id, uint tag, TimeSpan ago) =>
        on.Client.SetAttribute(id, Item.DateTime(tag, DateTimeOffset.UtcNow - ago)).Send();

    [Fact]
    public void AKeyIsRotatedAndFoundByItsName()
    {
        using Connected on = On();
        Id old = on.Make("dek", "csharp-orders");
        Assert.Equal(old, on.Guard.Key(on.Client, "csharp-orders"));
        Assert.Null(on.Guard.RotateIfDue(on.Client, "dek", "csharp-orders"));

        on.Sent.Clear();
        Rotated rotated = on.Guard.Rotate(on.Client, "dek", "csharp-orders");
        Id id = rotated.Created.UniqueIdentifier;
        Assert.NotEqual(old, id);
        Assert.Equal(old, rotated.Replaced.UniqueIdentifier);
        Assert.Equal((State.Active, State.Active), (rotated.State, rotated.ReplacedState));
        Assert.Null(rotated.PublicState);
        Assert.Null(rotated.Created.PublicKey);
        Assert.Empty(rotated.Problems);
        Assert.Single(on.Sent, Operation.ReKey);
        Assert.Equal(id, on.Guard.Key(on.Client, "csharp-orders"));

        // Old enough, it is due.
        Date(on, id, Tag.InitialDate, TimeSpan.FromDays(100));
        Assert.Equal(id, on.Guard.RotateIfDue(on.Client, "dek", "csharp-orders")!.Replaced.UniqueIdentifier);

        // With an Offset the name leads to no Active key until it passes.
        Rotated later = on.Guard.Rotate(on.Client, "dek", "csharp-orders", TimeSpan.FromHours(1));
        Assert.Equal(State.PreActive, later.State);
        Assert.Empty(later.Problems);
        AgilityException waits = Fails(AgilityStatus.NotFound, () => on.Guard.Key(on.Client, "csharp-orders"));
        Assert.Contains(later.Created.UniqueIdentifier.Text!, waits.Message);
        foreach (long wrong in new[] { -1, 1L << 32 })
        {
            Assert.Throws<ArgumentOutOfRangeException>(
                () => on.Guard.Rotate(on.Client, "dek", "csharp-orders", TimeSpan.FromSeconds(wrong)));
        }
    }

    [Fact]
    public void APairIsRotatedWholeAndMarkedAgain()
    {
        using Connected on = On(TestServer.Get().Pairs);
        on.Make("signing", "csharp-signer");
        // Another version in force: the mark of both new keys is modified.
        on.Put(Policy.FromYaml(Yaml.Replace("serial: 1", "serial: 2")));
        Rotated rotated = on.Guard.Rotate(on.Client, "signing", "csharp-signer");
        Assert.Empty(rotated.Problems);
        Assert.Single(on.Sent, Operation.ReKeyKeyPair);
        Assert.Equal(2, on.Sent.Count(sent => sent == Operation.ModifyAttribute));
        Assert.Equal(
            [State.Active, State.Active, State.Active, State.Active],
            [rotated.State, rotated.PublicState, rotated.ReplacedState, rotated.ReplacedPublicState]);
        Id publicKey = rotated.Created.PublicKey!;
        Assert.NotEqual(rotated.Replaced.PublicKey, publicKey);
        Assert.Equal(publicKey, on.Guard.Key(on.Client, "csharp-signer" + Guard.PublicSuffix));
        Inventory inventory = on.Guard.Inventory(on.Client);
        Assert.Equal(MadeUnder.InForce, One(inventory, publicKey).MadeUnder);
        Assert.Equal(MadeUnder.Other, One(inventory, rotated.Replaced.UniqueIdentifier).MadeUnder);
    }

    private static InventoryKey One(Inventory inventory, Id id) =>
        Assert.Single(inventory.Keys, key => key.UniqueIdentifier == id);

    [Fact]
    public void EachKindOfError()
    {
        using Connected on = On(TestServer.Get().Forgets); // which takes a name twice
        Fails(AgilityStatus.NotFound, () => on.Guard.Key(on.Client, "csharp-nobody"));
        on.Make("dek", "csharp-twice");
        on.Make("dek", "csharp-twice");
        Fails(AgilityStatus.Several, () => on.Guard.Key(on.Client, "csharp-twice"));
        Id id = on.Make("short", "csharp-errors");
        Fails(AgilityStatus.NotAsRecipe, () => on.Guard.Rotate(on.Client, "dek", "csharp-errors"));
        Fails(AgilityStatus.Refused, () => on.Guard.Rotate(on.Client, "nothing", "csharp-errors"));
        Date(on, id, Tag.ProtectStopDate, TimeSpan.FromMinutes(1));
        Fails(AgilityStatus.Expired, () => on.Guard.Rotate(on.Client, "short", "csharp-errors"));
        Assert.DoesNotContain(Operation.ReKey, on.Sent);
        // In the future by more than a clock may be wrong.
        Id early = on.Make("dek", "csharp-early");
        Date(on, early, Tag.InitialDate, TimeSpan.FromDays(-1));
        Fails(AgilityStatus.NotKnown, () => on.Guard.RotateIfDue(on.Client, "dek", "csharp-early"));
        Assert.ThrowsAny<KmipException>(() => on.Guard.Key(on.Client, "a\0b"));
    }

    [Fact]
    public void NoFailureAfterTheReKeyLosesTheNewKey()
    {
        using Connected on = On();
        int before = 0;
        int after = 0;
        bool ended = false;
        for (int number = 0; number < 100 && !ended; number++)
        {
            string name = $"csharp-stopped-{number}";
            on.Make("dek", name);
            int from = number;
            on.Before = _ => on.Sent.Count >= from ? Verdict.Refuse("the program stopped") : null;
            try
            {
                Rotated rotated = on.Guard.Rotate(on.Client, "dek", name);
                ended = rotated.Problems.Count == 0;
                if (!ended)
                {
                    after++;
                    Assert.Equal(RotationProblemKind.Unread, rotated.Problems[0].Kind);
                    Assert.Contains("the program stopped", rotated.Problems[0].Message);
                }
            }
            catch (KmipException refused)
            {
                before++;
                Assert.Equal(ErrorKind.Refused, refused.Kind);
                Assert.DoesNotContain(Operation.ReKey, on.Sent);
            }
            on.Before = null;
        }
        Assert.True(ended && before >= 2 && after >= 2, $"{ended}, {before}, {after}");
    }

    /// <summary>A rotation in which <paramref name="act"/> runs before the request that follows the Re-key.</summary>
    private static Rotated During(Connected on, string name, Action act)
    {
        on.Make("dek", name);
        on.Before = _ =>
        {
            if (on.Sent.Contains(Operation.ReKey))
            {
                act();
            }
            return null;
        };
        return on.Guard.Rotate(on.Client, "dek", name);
    }

    [Fact]
    public void WhatTheProgramClosesOrThrowsUnderWay()
    {
        using (Connected on = On())
        {
            // Closed, the guard refuses the rest; the rotation has its own.
            Rotated rotated = During(on, "csharp-guard", on.Guard.Dispose);
            Assert.Contains("closed", rotated.Problems[0].Message);
        }
        using (Connected on = On())
        {
            Assert.NotEmpty(During(on, "csharp-hook", () => throw new InvalidOperationException("of the program")).Problems);
        }
        using (Connected on = On())
        {
            // Another thread closes the client, which waits for this request and may let another one by.
            var closes = new Thread(on.Client.Dispose);
            Rotated rotated = During(on, "csharp-client", () =>
            {
                if (closes.ThreadState == ThreadState.Unstarted)
                {
                    closes.Start();
                    closes.Join(100);
                }
            });
            Assert.NotNull(rotated.Created.UniqueIdentifier);
            Assert.True(closes.Join(10_000));
            Assert.True(on.Client.IsClosed);
        }
        Connected closed = On();
        closed.Dispose();
        // Before anything is sent, what is closed says so.
        Assert.Throws<ObjectDisposedException>(() => closed.Guard.Key(closed.Client, "csharp-closed"));
    }

    /// <summary>
    /// Not what the library makes of it: no key with the name, or an inventory whose keys could not be read.
    /// </summary>
    [Fact]
    public void WhatIsNotOfTheClientIsNotTakenForAnotherFailure()
    {
        using Connected on = On();
        on.Make("dek", "csharp-error-one");
        on.Make("dek", "csharp-error-two");
        var error = new OutOfMemoryException("of the machine");
        KmipVersion version = on.Client.Version;
        foreach (uint kind in new[] { Steps.Key, Steps.Rotate, Steps.Inventory })
        {
            var sent = new List<uint>();
            uint during = kind == Steps.Inventory ? Operation.GetAttributes : Operation.Locate;
            // The second request of that operation throws it.
            Item Second(Request request)
            {
                sent.Add(request.Operation);
                return sent.Count(one => one == during) == 2 ? throw error : on.Client.SendRaw(request);
            }
            Assert.Same(error, Assert.Throws<OutOfMemoryException>(
                () => Steps.Run(on.Guard, version, Second, on.Client.Batch, kind, "dek", "csharp-error-nobody")));
            Assert.Equal(during, sent[^1]);
        }
        // After the Re-key, the new key is told.
        on.Sent.Clear();
        Rotated rotated = Steps.Run(
            on.Guard,
            version,
            request => on.Sent.Contains(Operation.ReKey) ? throw error : on.Client.SendRaw(request),
            on.Client.Batch,
            Steps.Rotate,
            "dek",
            "csharp-error-one").Rotated!;
        Assert.Contains("of the machine", rotated.Problems[0].Message);
    }

    /// <summary>What the library writes of its own JSON.</summary>
    private static string Exported(string json, uint format)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_inventory_export(arena.Required(json), format, out nint written, out nint error),
            error);
        return AgilityNative.Owned(written);
    }

    [Fact]
    public void TheInventory()
    {
        using Connected on = On();
        Id mine = on.Make("dek", "csharp-inventory");
        Inventory whole = on.Guard.Inventory(on.Client);
        Assert.True(whole.Complete);
        InventoryKey key = One(whole, mine);
        Assert.Equal(
            (ObjectType.SymmetricKey, State.Active, CryptographicAlgorithm.Aes, 256, "dek", false, null, MadeUnder.InForce),
            (key.ObjectType, key.State, key.Algorithm, key.Length, key.Recipe, key.Due, key.Error, key.MadeUnder));
        Assert.Equal(["csharp-inventory"], key.Names);
        Assert.Equal(new RulesToday(RulesAnswer.Allowed, null, null, null), key.Today);
        MarkedPolicy mark = Assert.Single(key.Policies);
        Assert.Equal(("orders", 1ul), (mark.Name, mark.Serial));
        on.Sent.Clear();
        Inventory paged = on.Guard.Inventory(on.Client, 1);
        Assert.Equal(whole.Keys.Select(one => one.UniqueIdentifier), paged.Keys.Select(one => one.UniqueIdentifier));
        Assert.True(on.Sent.Count(sent => sent == Operation.Locate) > whole.Keys.Count);
        Assert.Throws<ArgumentOutOfRangeException>(() => on.Guard.Inventory(on.Client, -1));
        Assert.True(key.QuantumSafe);
        Assert.StartsWith("unique_identifier,object_type,names,", whole.Csv());
        Assert.Contains(",csharp-inventory,Active,AES,256,yes,", whole.Csv());
        Assert.Contains("\"specVersion\": \"1.6\"", whole.Cbom());
        Assert.Contains($"\"bom-ref\": \"key:{mine}\"", whole.Cbom());
        // What is written is the keys there are now: those of a server as it said them, and what a program left out or
        // changed.
        Assert.Equal(Exported(whole.Json!, 1), whole.Csv());
        Assert.Equal(Exported(whole.Json!, 2), whole.Cbom());
        InventoryKey changed = key with { Names = ["an \"other\" \u00e9"], State = State.Compromised };
        string[] lines = (whole with { Keys = [changed] }).Csv().Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);
        Assert.Contains(",\"an \"\"other\"\" \u00e9\",Compromised,AES,256,yes,", lines[1]);

        on.Put(Policy.FromYaml("""
            format: 1
            name: orders
            rules:
              - rule: no-aes
                operations: [Create]
                field: Cryptographic Algorithm
                deny: AES

            """));
        key = One(on.Guard.Inventory(on.Client), mine);
        Assert.Equal(MadeUnder.Other, key.MadeUnder);
        Assert.Equal((RulesAnswer.Refused, "orders", "no-aes"), (key.Today.Answer, key.Today.Policy, key.Today.Rule));
        Assert.NotNull(key.Today.Why);

        // Without a list there is no inventory: the client's own error.
        on.Before = _ => Verdict.Refuse("no more");
        Assert.Contains("no more", Assert.ThrowsAny<KmipException>(() => on.Guard.Inventory(on.Client)).Message);
    }

    /// <summary>Words and numbers this package does not know, and a key added.</summary>
    [Fact]
    public void ANewerLibraryIsRead()
    {
        const string Half = """{"unique_identifier":"a","public_key":null,"state":99,"public_state":null}""";
        Rotated rotated = Json.Read(
            $$"""{"created":{{Half}},"replaced":{{Half}},"problems":[{"kind":"new","message":"m"}],"x":1}""", Rotated.Of);
        Assert.Equal(99u, rotated.State);
        Assert.Equal(new RotationProblem(RotationProblemKind.Other, "m"), Assert.Single(rotated.Problems));
        InventoryKey key = Assert.Single(Json.Read("""
            {"complete":false,"keys":[{"unique_identifier":"a","object_type":77,"names":[],"state":null,
            "algorithm":2147483649,"length":null,"made_under":"new",
            "policies":[{"name":"n","version":"v","serial":18446744073709551615}],
            "recipe":null,"today":{"rules":"new"},"due":null,"error":"why"}]}
            """, Inventory.Of).Keys);
        Assert.Equal(0x80000001, key.Algorithm);
        Assert.Null(key.QuantumSafe);
        Assert.Equal(MadeUnder.Unknown, key.MadeUnder);
        Assert.Equal(RulesAnswer.Unknown, key.Today.Answer);
        Assert.Null(key.Due);
        Assert.Equal(ulong.MaxValue, key.Policies[0].Serial);
    }

    /// <summary>The words are those of <c>crates/kmipkit-agility/src/steps.rs</c>.</summary>
    [Theory]
    [InlineData("name not moved", RotationProblemKind.NameNotMoved)]
    [InlineData("not active", RotationProblemKind.NotActive)]
    [InlineData("dates", RotationProblemKind.Dates)]
    [InlineData("replaced not active", RotationProblemKind.ReplacedNotActive)]
    [InlineData("not marked", RotationProblemKind.NotMarked)]
    [InlineData("unread", RotationProblemKind.Unread)]
    [InlineData("not as recipe", RotationProblemKind.NotAsRecipe)]
    [InlineData("not linked", RotationProblemKind.NotLinked)]
    [InlineData("other names", RotationProblemKind.OtherNames)]
    [InlineData("not as replaced", RotationProblemKind.NotAsReplaced)]
    [InlineData("not tried", RotationProblemKind.NotTried)]
    [InlineData("wrong answer", RotationProblemKind.WrongAnswer)]
    public void EveryProblemOfTheLibraryIsKnown(string word, RotationProblemKind kind) =>
        Assert.Equal(
            new RotationProblem(kind, "m"),
            Json.Read($$"""{"kind":"{{word}}","message":"m"}""", RotationProblem.Of));

    [Theory]
    [InlineData("in force", MadeUnder.InForce, "allowed", RulesAnswer.Allowed)]
    [InlineData("other", MadeUnder.Other, "refused", RulesAnswer.Refused)]
    [InlineData("unmarked", MadeUnder.Unmarked, "unknown", RulesAnswer.Unknown)]
    [InlineData("unknown", MadeUnder.Unknown, "unknown", RulesAnswer.Unknown)]
    public void EveryAnswerOfAnInventoryIsKnown(string mark, MadeUnder under, string rules, RulesAnswer answer)
    {
        Inventory inventory = Json.Read(
            $$"""
            {"complete":true,"keys":[{"unique_identifier":"a","object_type":2,"names":["n"],"state":2,"algorithm":3,
            "length":256,"made_under":"{{mark}}","policies":[{"name":"p","version":"v","serial":4}],"recipe":"r",
            "today":{"rules":"{{rules}}","policy":"p","rule":"r","why":"w"},"due":true,"error":null}]}
            """, Inventory.Of);
        Assert.True(inventory.Complete);
        InventoryKey key = Assert.Single(inventory.Keys);
        Assert.Equal((under, new RulesToday(answer, "p", "r", "w")), (key.MadeUnder, key.Today));
        Assert.Equal([new MarkedPolicy("p", "v", 4)], key.Policies);
        Assert.Equal((true, 256, "r"), (key.Due, key.Length, key.Recipe));
    }

    [Fact]
    public unsafe void ARequestThisPackageDoesNotKnow()
    {
        using var arena = new MarshalArena();
        KmipBytes items = arena.WriteBytes(Item.Structure(Tag.Attributes).Encode(Encoding.Ttlv));
        KmipBytes more = arena.WriteBytes(Item.Structure(
            Tag.RequestPayload,
            Item.Bytes(Tag.Data, new byte[1]),
            Item.Enumeration(Tag.ObjectType, 2),
            Item.Text(Tag.Comment, "new")).Encode(Encoding.Ttlv));
        void Refused(uint operation, KmipBytes fields) => Fails(AgilityStatus.Internal, () => Steps.Request(new KmipAgilityStep
        {
            Operation = operation,
            Items = items.Data,
            ItemsLen = items.Len,
            Fields = fields.Data,
            FieldsLen = fields.Len,
        }));
        Refused(0x7f, items);
        // A request it knows, with a field it does not.
        foreach (uint operation in new[]
        {
            Operation.Create, Operation.CreateKeyPair, Operation.Encrypt, Operation.Decrypt, Operation.Sign,
            Operation.SignatureVerify,
        })
        {
            Refused(operation, more);
        }
        // One it knows, of a type it does not.
        foreach (uint tag in new[] { Tag.Data, Tag.IvCounterNonce })
        {
            Refused(Operation.Encrypt, arena.WriteBytes(
                Item.Structure(Tag.RequestPayload, Item.Integer(tag, 1)).Encode(Encoding.Ttlv)));
        }
        // No Maximum Items is not a limit of 0.
        var locate = (LocateRequest)Steps.Request(new KmipAgilityStep
        {
            Operation = Operation.Locate,
            Items = items.Data,
            ItemsLen = items.Len,
            Fields = items.Data,
            FieldsLen = items.Len,
        });
        Assert.Null(locate.MaximumItems);
    }
}
