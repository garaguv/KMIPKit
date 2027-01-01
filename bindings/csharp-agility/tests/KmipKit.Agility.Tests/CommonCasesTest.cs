#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same name in every language
/// (docs/testing.md#the-common-tests). Those that were here before are in the other files.
/// </summary>
public class CommonCasesTest
{
    /// <summary>The fields of each <c>data</c> line of the case <paramref name="name"/>.</summary>
    internal static string[][] Rows(string name)
    {
        string[][] rows = [.. File.ReadAllLines(
                Path.Combine(TestServer.Repository, "tests", "common", "cases.txt"))
            .SkipWhile(line => line != "case " + name).Skip(1)
            .TakeWhile(line => !line.StartsWith("case ", StringComparison.Ordinal))
            .Where(line => line.StartsWith("data ", StringComparison.Ordinal))
            .Select(line => line["data ".Length..].Split(' '))];
        Assert.NotEmpty(rows);
        return rows;
    }

    private static string Utf8(string digits) => System.Text.Encoding.UTF8.GetString(Convert.FromHexString(digits));

    [Fact]
    public void CommonAgilityInventoryAsItIsNow()
    {
        using Connected on = RotationTest.On();
        on.Make("dek", "csharp-common-inventory");
        InventoryKey key = on.Guard.Inventory(on.Client).Keys[0];
        foreach (string[] row in Rows("agility_inventory_as_it_is_now"))
        {
            string csv = new Inventory([key with { Names = [Utf8(row[0])] }], true).Csv();
            string[] lines = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(2, lines.Length);
            Assert.Contains(Utf8(row[1]), lines[1]);
        }
    }

    [Fact]
    public void CommonAgilityReportsAsJson()
    {
        foreach (string[] row in Rows("agility_reports_as_json"))
        {
            using Policy policy = Policy.FromYaml(Utf8(row[1]));
            KmsReport report = policy.CheckAnswer(
                Item.Decode(Encoding.Ttlv, Convert.FromHexString(row[2])),
                row[0] == "2.1" ? KmipVersion.V2_1 : KmipVersion.V3_0);
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(Utf8(row[3])), JsonNode.Parse(report.Json!)), report.Json);
        }
    }

    [Fact]
    public void CommonAgilityStatusThatNeedsAPerson()
    {
        foreach (string[] row in Rows("agility_status_that_needs_a_person"))
        {
            string status = Utf8(row[1]);
            if (row[0] == "refused")
            {
                Assert.Throws<AgilityException>(() => CentralStatus.Of(status));
            }
            else
            {
                Assert.Equal(row[0] == "true", CentralStatus.Of(status).HasTrouble);
            }
        }
    }

    [Fact]
    public void CommonAgilityEmptyListOfSigners()
    {
        using var folder = new Folder();
        File.WriteAllText(folder.At("orders.yaml"), "format: 1\nname: orders\n");
        Assert.Throws<ArgumentException>(() => new Store(Source.Folder(folder.Path), new StoreOptions { SignedBy = [] }));
        Assert.Throws<ArgumentException>(() => CentralServer.Start(
            new CentralOptions(folder.Path, "server.pem", "server.key", "ca.pem") { SignedBy = [] }));
        Assert.Throws<ArgumentException>(() => Admin.Validate(folder.Path, keys: []));

        using var store = new Store(Source.Folder(folder.Path));
        using Guard guard = store.Guard(Mode.Enforce);
        using Policy policy = Assert.Single(guard.Policies());
        Assert.Equal("orders", policy.Name);
    }

    [Fact]
    public void CommonAgilityValuesOfARule()
    {
        foreach (string[] row in Rows("agility_values_of_a_rule"))
        {
            void Read() => Policy.FromYaml(Utf8(row[1])).Dispose();
            if (row[0] == "taken")
            {
                Read();
            }
            else
            {
                Assert.Equal(AgilityStatus.InvalidPolicy, Assert.Throws<AgilityException>(Read).Status);
            }
        }
    }

    [Fact]
    public void CommonAgilityIntervalOfARecipe()
    {
        foreach (string[] row in Rows("agility_interval_of_a_recipe"))
        {
            using Policy policy = Policy.FromYaml("format: 1\nname: orders\nrecipes:\n  dek:\n"
                + $"    object_type: Symmetric Key\n    rotate_every: {row[0]} days\n");
            Assert.Equal(
                TimeSpan.FromSeconds(long.Parse(row[1], CultureInfo.InvariantCulture)),
                policy.Recipe("dek")!.RotateEvery);
        }
    }

    [Fact]
    public void CommonAgilityPageOfSizeZero()
    {
        using Connected on = RotationTest.On();
        Id made = on.Make("dek", "csharp-common-page");
        Assert.Contains(on.Guard.Inventory(on.Client, pageSize: 0).Keys, key => key.UniqueIdentifier == made);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CommonAgilityLaterRequestRefused(bool every)
    {
        using Connected on = RotationTest.On();
        string name = "csharp-common-refused-" + every;
        Id made = on.Make("dek", name);
        on.Before = message => every || message.Find(Spec.Tag.Operation)!.EnumerationValue == Spec.Operation.ReKey
            ? Verdict.Refuse("not now") : null;
        var refused = Assert.ThrowsAny<KmipException>(() => on.Guard.Rotate(on.Client, "dek", name));
        Assert.Equal((ErrorKind.Refused, every), (refused.Kind, refused.NothingWasSent));
        Assert.Contains("not now", refused.Message, StringComparison.Ordinal);
        on.Before = null;
        Assert.Equal(made, on.Guard.Key(on.Client, name));
    }

    [Fact]
    public void CommonAgilityListenerWithTimesOfZero()
    {
        using var folder = new Folder();
        File.WriteAllText(folder.At("orders.yaml"), "format: 1\nname: orders\nrules:\n"
            + "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n");
        File.WriteAllText(folder.At("clients.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n");
        TestServer server = TestServer.Get();
        using CentralServer central = CentralServer.Start(new CentralOptions(
            folder.Path, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
        {
            Address = "127.0.0.1:0",
            Timeout = TimeSpan.Zero,
            MessageTimeout = TimeSpan.Zero,
            AcceptTimeout = TimeSpan.Zero,
        });
        using var store = new Store(Source.Central(server.Connection(central.Port)));
        using Guard guard = store.Guard(Mode.Enforce);
        Assert.Single(guard.Policies());
    }

    [Fact]
    public void CommonAgilityInventoryEndsInTime()
    {
        TimeSpan limit = TimeSpan.FromMilliseconds(100);
        using (Connected on = RotationTest.On(TestServer.Get().Another("endless")))
        {
            foreach (Action read in new Action[]
            {
                () => Inventory.Read(on.Client, 0, limit),
                () => on.Guard.Inventory(on.Client, 0, limit),
                () => Certificates.List(on.Client, TimeSpan.Zero, 0, limit),
            })
            {
                AgilityException over = Assert.Throws<AgilityException>(read);
                Assert.Equal((uint)ErrorKind.InvalidResponse, (uint)over.Status);
                Assert.Contains("the time limit of 100ms", over.Message);
            }
        }
        using Connected other = RotationTest.On();
        foreach (TimeSpan each in new[] { TimeSpan.Zero, TimeSpan.FromSeconds(-1) })
        {
            Assert.True(Inventory.Read(other.Client, 0, each).Complete);
            Assert.True(other.Guard.Inventory(other.Client, 0, each).Complete);
        }
    }

    [Fact]
    public void CommonAgilityPolicySignedByAnOlderVersion() => Assert.All(Rows("agility_policy_signed_by_an_older_version"), row =>
    {
        using TrustedKey trusted = TrustedKey.FromPem(Convert.FromHexString(row[0]));
        string signed = System.Text.Encoding.UTF8.GetString(Convert.FromHexString(row[1]));
        using Policy policy = Policy.FromSignedYaml(signed, [trusted]);
        Assert.Equal("payments", policy.Name);
    });

    [Fact]
    public void CommonAgilitySerialsOfEachKey()
    {
        using var folder = new Folder();
        string policies = Directory.CreateDirectory(folder.At("policies")).FullName;
        using var one = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var two = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using TrustedKey first = TrustedKey.FromPem(Pem(one.ExportSubjectPublicKeyInfoPem()));
        using TrustedKey second = TrustedKey.FromPem(Pem(two.ExportSubjectPublicKeyInfoPem()));

        static byte[] Pem(string text) => System.Text.Encoding.ASCII.GetBytes(text);
        bool Taken(string trusted, string signer, string serial)
        {
            using SigningKey signing = SigningKey.FromPem(Pem((signer == "one" ? one : two).ExportPkcs8PrivateKeyPem()));
            File.WriteAllText(
                Path.Combine(policies, "orders.yaml"), signing.Sign($"format: 1\nname: orders\nserial: {serial}\n"));
            using var store = new Store(Source.Folder(policies), new StoreOptions
            {
                SignedBy = trusted == "both" ? [first, second] : [second],
                RememberSerials = folder.At("serials.json"),
            });
            try
            {
                using Guard guard = store.Guard(Mode.Enforce);
                return true;
            }
            catch (AgilityException refused)
            {
                Assert.Contains("older than the version", refused.Message);
                return false;
            }
        }

        Assert.True(Taken("both", "two", "2"));
        Assert.True(Taken("both", "one", "9"));
        Assert.All(
            Rows("agility_serials_of_each_key"),
            row => Assert.Equal(row[3] == "taken", Taken(row[0], row[1], row[2])));
    }

    /// <summary>Does the task to its end with <paramref name="client"/>.</summary>
    internal static T ByHand<T>(Steps<T> steps, Client client)
    {
        for (IReadOnlyList<Step> asked = steps.Next(); asked.Count > 0; asked = steps.Next())
        {
            if (asked.Count == 1)
            {
                try
                {
                    steps.Answer(client.SendRaw(asked[0].Request));
                }
                catch (KmipException why)
                {
                    steps.Fail(why); // The server may have to refuse it.
                }
                continue;
            }
            using Batch batch = client.Batch();
            var answers = new List<Action<BatchResults>>();
            foreach (Step step in asked)
            {
                Receipt added;
                if (step.Request is DecryptRequest decrypt)
                {
                    Receipt<DecryptResponse> receipt = batch.Add(decrypt);
                    answers.Add(results => steps.Answer(results.Get(receipt)));
                    added = receipt;
                }
                else
                {
                    Receipt<EncryptResponse> receipt = batch.Add((EncryptRequest)step.Request);
                    answers.Add(results => steps.Answer(results.Get(receipt)));
                    added = receipt;
                }
                if (step.Ephemeral)
                {
                    batch.Ephemeral(added);
                }
            }
            BatchResults sent = batch.Send();
            answers.ForEach(answer => answer(sent));
        }
        return steps.Result();
    }

    [Fact]
    public void CommonAgilityTaskARequestAtATime()
    {
        const string Name = "csharp-common-steps";
        using Connected on = MigrationTest.On();
        KmipVersion version = on.Client.Version;
        Encrypted kept = MigrationTest.Kept(on, Name);
        using Steps<Rotated> steps = on.Guard.RotateSteps(version, "dek", Name);
        Assert.Throws<InvalidOperationException>(() => steps.Answer(MigrationTest.Gcm()));
        Step first = Assert.Single(steps.Next());
        Assert.Throws<InvalidOperationException>(steps.Next);
        Assert.Throws<InvalidOperationException>(() => steps.Result());
        steps.Answer(on.Client.SendRaw(first.Request));
        Rotated rotated = ByHand(steps, on.Client);
        Id newer = on.Guard.Key(on.Client, Name);
        Assert.Empty(rotated.Problems);
        Assert.Equal(newer, rotated.Created.UniqueIdentifier);
        Assert.NotEqual(newer, kept.Id);

        using Steps<Encrypted?> moving = on.Guard.ReencryptSteps(
            version, "dek", Name, kept, new ReencryptOptions { CryptographicParameters = MigrationTest.Gcm() });
        Encrypted again = ByHand(moving, on.Client)!;
        Assert.Equal((newer, kept.Data.Length), (again.Id, again.Data.Length));

        using Steps<Inventory> listing = Inventory.ReadSteps(version);
        IReadOnlyList<Step> asked = listing.Next();
        for (; asked[0].Request is not GetAttributesRequest; asked = listing.Next())
        {
            listing.Answer(on.Client.SendRaw(asked[0].Request));
        }
        listing.Fail(new InvalidOperationException("not today"));
        Inventory listed = ByHand(listing, on.Client);
        Assert.True(listed.Complete);
        Assert.Equal(["not today"], listed.Keys.Select(key => key.Error).OfType<string>());

        using Steps<Rotated> failed = on.Guard.RotateSteps(version, "dek", Name);
        Assert.Single(failed.Next());
        var why = new InvalidOperationException("not today");
        failed.Fail(why);
        Assert.Empty(failed.Next());
        Assert.Same(why, Assert.Throws<InvalidOperationException>(() => failed.Result()));

        Steps<Rotated> closed = on.Guard.RotateSteps(version, "dek", Name);
        closed.Next();
        closed.Dispose();
        Assert.Empty(closed.Next());
        Assert.ThrowsAny<OperationCanceledException>(() => closed.Result());
        Assert.Equal(newer, on.Guard.Key(on.Client, Name));

        // What needs no guard, and what a task gives when there is nothing to do.
        Assert.True(ByHand(Inventory.ReadSteps(version), on.Client).Complete);
        Assert.True(ByHand(Certificates.ListSteps(version, TimeSpan.Zero), on.Client).Complete);
        Assert.Null(ByHand(on.Guard.MigrateSteps(version, "dek", Name), on.Client));
        Assert.Null(ByHand(on.Guard.RotateIfDueSteps(version, "dek", Name), on.Client));
        Inventory judged = ByHand(on.Guard.InventorySteps(version), on.Client);
        Assert.Equal("dek", Assert.Single(judged.Keys, key => key.UniqueIdentifier == newer).Recipe);

        using Policy policy = Policy.FromYaml("format: 1\nname: orders\n");
        var closing = new Guard(policy, Mode.Enforce);
        using Steps<Id> begun = closing.KeySteps(version, Name);
        closing.Dispose();
        Assert.Equal(newer, ByHand(begun, on.Client));
    }

    private static void IsKey(KeyInUse found, Id key, bool created) =>
        Assert.Equal((key, created, 0), (found.Key, found.Created, found.Left.Count));

    [Fact]
    public async Task CommonAgilityKeyOrCreateFinds()
    {
        const string Name = "csharp-common-finds";
        int port = TestServer.Get().Port;
        using Connected on = MigrationTest.On(port);
        Id key = on.Make("dek", Name);
        IsKey(on.Guard.KeyOrCreate(on.Client, "dek", Name), key, false);
        await using AsyncPool pool = await AsyncPool.OpenAsync(TestServer.Get().Options(port), 1);
        IsKey(await on.Guard.KeyOrCreateAsync(pool, "dek", Name), key, false);
        IsKey(ByHand(on.Guard.KeyOrCreateSteps(on.Client.Version, "dek", Name), on.Client), key, false);
    }

    [Fact]
    public void CommonAgilityKeyOrCreateMakes()
    {
        const string Name = "csharp-common-makes";
        using Connected on = MigrationTest.On(TestServer.Get().Port);
        KeyInUse made = on.Guard.KeyOrCreate(on.Client, "dek", Name);
        IsKey(made, made.Key, true);
        // By its name an Active one is found.
        Assert.Equal(made.Key, on.Guard.Key(on.Client, Name));
        IsKey(on.Guard.KeyOrCreate(on.Client, "dek", Name), made.Key, false);
    }

    [Fact]
    public void CommonAgilityKeyOrCreateSeveral()
    {
        const string Name = "csharp-common-several";
        using Connected on = MigrationTest.On(TestServer.Get().Forgets);
        Id[] both = [on.Make("dek", Name), on.Make("dek", Name)];
        var why = Assert.Throws<AgilityException>(() => on.Guard.KeyOrCreate(on.Client, "dek", Name));
        Assert.Equal(AgilityStatus.Several, why.Status);
        Assert.Equal(both.Select(key => key.Text).Order(), why.Several.Select(key => key.Text).Order());
        Assert.Empty(why.Left);
    }

    [Fact]
    public void CommonAgilityKeyOrCreateDuringAMigration()
    {
        const string Name = "csharp-common-half";
        using Connected on = MigrationTest.On(TestServer.Get().Port);
        Id waits = on.Make("dek", Name + Guard.MigratingSuffix);
        var why = Assert.Throws<AgilityException>(() => on.Guard.KeyOrCreate(on.Client, "dek", Name));
        Assert.Equal(AgilityStatus.Unfinished, why.Status);
        Assert.Null(why.Unfinished!.Named);
        Assert.Equal([waits], why.Unfinished.Waiting);
        Assert.Equal(
            AgilityStatus.NotFound, Assert.Throws<AgilityException>(() => on.Guard.Key(on.Client, Name)).Status);
    }

    [Fact]
    public void CommonAgilityKeyOrCreateStopped()
    {
        const string Name = "csharp-common-stopped";
        using Connected on = MigrationTest.On(TestServer.Get().Port);
        using Steps<KeyInUse> steps = on.Guard.KeyOrCreateSteps(on.Client.Version, "dek", Name);
        for (bool made = false; !made;)
        {
            Step asked = Assert.Single(steps.Next());
            made = asked.Request is CreateRequest;
            Assert.Equal(made, asked.SendOnce);
            steps.Answer(on.Client.SendRaw(asked.Request));
        }
        Assert.Single(steps.Next());
        steps.Dispose();
        var why = Assert.Throws<AgilityException>(() => steps.Result());
        Assert.Equal((AgilityStatus.Interrupted, true), (why.Status, why.MayRepeat));
        Left left = Assert.Single(why.Left);
        Assert.Equal((true, Name), (left.Sure, left.Name));
        IsKey(on.Guard.KeyOrCreate(on.Client, "dek", Name), left.Object!, false);
    }

    [Fact]
    public void CommonAgilityKeyOrCreateAtOnce()
    {
        const string Name = "csharp-common-at-once";
        foreach (string[] row in Rows("agility_key_or_create_at_once"))
        {
            using Connected on = MigrationTest.On(row[0] == "once" ? TestServer.Get().Port : TestServer.Get().Forgets);
            using Steps<KeyInUse> first = on.Guard.KeyOrCreateSteps(on.Client.Version, "dek", Name);
            using Steps<KeyInUse> second = on.Guard.KeyOrCreateSteps(on.Client.Version, "dek", Name);
            var going = new List<Steps<KeyInUse>> { first, second };
            while (going.Count > 0)
            {
                going.RemoveAll(steps =>
                {
                    IReadOnlyList<Step> asked = steps.Next();
                    if (asked.Count == 0)
                    {
                        return true;
                    }
                    try
                    {
                        steps.Answer(on.Client.SendRaw(asked[0].Request));
                    }
                    catch (KmipException why)
                    {
                        steps.Fail(why); // The name that the other gave first.
                    }
                    return false;
                });
            }
            if (row[0] == "once")
            {
                KeyInUse one = first.Result();
                IsKey(second.Result(), one.Key, !one.Created);
                Assert.Empty(one.Left);
                continue;
            }
            AgilityException[] failures =
            [
                Assert.Throws<AgilityException>(() => first.Result()),
                Assert.Throws<AgilityException>(() => second.Result()),
            ];
            string?[] made = [.. failures.Select(why => Assert.Single(why.Left).Object!.Text).Order()];
            Assert.NotEqual(made[0], made[1]);
            foreach (AgilityException why in failures)
            {
                Assert.Equal(AgilityStatus.Several, why.Status);
                Assert.Equal(made, why.Several.Select(key => key.Text).Order());
                Assert.True(why.Left[0].Sure);
            }
        }
    }

    [Fact]
    public async Task CommonAgilityKeyOrCreateAfterALostAnswer()
    {
        const string Name = "csharp-common-lost";
        foreach (string[] row in Rows("agility_key_or_create_after_a_lost_answer"))
        {
            int port = int.Parse(TestServer.Get().Say("script " + row[0], "script"), CultureInfo.InvariantCulture);
            using Connected on = MigrationTest.On(port);
            await using AsyncPool pool = await AsyncPool.OpenAsync(
                TestServer.Get().Options(port).WithRetry(Retry.Times(2).WithAlso(Operation.Create)), 1);
            Task<KeyInUse> task = on.Guard.KeyOrCreateAsync(pool, "dek", Name);
            if (row[1] == "found")
            {
                KeyInUse found = await task;
                Left left = Assert.Single(found.Left);
                Assert.Equal((false, false, null, Name), (found.Created, left.Sure, left.Object, left.Name));
            }
            else if (row[1] == "refused")
            {
                Assert.Equal(ErrorKind.Server, (await Assert.ThrowsAnyAsync<KmipException>(() => task)).Kind);
            }
            else
            {
                AgilityException why = await Assert.ThrowsAsync<AgilityException>(() => task);
                Assert.Equal(AgilityStatus.Interrupted, why.Status);
                Assert.Equal(row[2], $"{why.During}");
                Assert.Equal(row[4] == "yes", why.MayRepeat);
                Left left = Assert.Single(why.Left);
                Assert.Equal((row[3] == "yes", row[3] == "yes"), (left.Sure, left.Object is not null));
                Assert.Equal((Name, ObjectType.SymmetricKey), (left.Name, left.ObjectType));
                Assert.True(Assert.IsAssignableFrom<KmipException>(why.InnerException).IsConnectionFailure);
            }

            Assert.Equal("1", TestServer.Get().Say($"sent {port} Create", "sent"));
        }
    }

    [Fact]
    public async Task CommonAgilityNewKeyIsAskedForOnce()
    {
        const string Name = "csharp-common-once";
        Item ctr = new CryptographicParameters { BlockCipherMode = Spec.BlockCipherMode.Ctr, RandomIv = true }.ToItem();
        Retry retry = Retry.Times(2).WithAlso(Operation.ReKey, Operation.Decrypt, Operation.Encrypt);
        foreach (string[] row in Rows("agility_new_key_is_asked_for_once"))
        {
            int port = int.Parse(TestServer.Get().Say("script " + row[0], "script"), CultureInfo.InvariantCulture);
            using Connected on = MigrationTest.On(port);
            Id old = on.Make("dek", Name);
            await using AsyncPool pool = await AsyncPool.OpenAsync(TestServer.Get().Options(port).WithRetry(retry), 1);
            Task<Rotated> rotated = on.Guard.RotateAsync(pool, "dek", Name);
            if (row[1] == "ReKey")
            {
                await Assert.ThrowsAnyAsync<KmipException>(() => rotated);
            }
            else
            {
                await rotated;
                await Assert.ThrowsAnyAsync<KmipException>(() => on.Guard.ReencryptAsync(
                    pool,
                    "dek",
                    Name,
                    new Encrypted(old, new byte[6], new byte[16], cryptographicParameters: ctr),
                    new ReencryptOptions { CryptographicParameters = ctr, OldKeys = [new OldKey(old, ctr)] }));
            }

            Assert.Equal("1", TestServer.Get().Say($"sent {port} {row[1]}", "sent"));
        }
    }

    [Fact]
    public void CommonAgilityMigrationPlanChangesNothing()
    {
        const string Name = "csharp-common-plan";
        using Connected on = MigrationTest.On();
        Id old = MigrationTest.Old(on, "signing", Name);
        int requests = 0;
        MigrationPlan ByHand(int fails)
        {
            using Steps<MigrationPlan?> steps = on.Guard.PlanMigrationSteps(on.Client.Version, "signing", Name);
            requests = 0;
            for (IReadOnlyList<Step> asked = steps.Next(); asked.Count > 0; asked = steps.Next())
            {
                Assert.True(asked[0].Request is LocateRequest or GetAttributesRequest);
                try
                {
                    steps.Answer(on.Client.SendRaw(
                        ++requests == fails ? new GetAttributesRequest { UniqueIdentifier = "nobody" } : asked[0].Request));
                }
                catch (KmipException why)
                {
                    steps.Fail(why);
                }
            }

            return steps.Result()!;
        }

        MigrationPlan plan = ByHand(0);
        MigrationPlan without = ByHand(requests);
        Assert.Null(without.Certificates);
        Assert.Equal((plan.Replaced, plan.Replacement, plan.Trial), (without.Replaced, without.Replacement, without.Trial));
        Assert.Equal(
            new PlannedKey(old, CryptographicAlgorithm.Ecdsa, 256, CryptographicUsageMask.Sign, State.Active), plan.Replaced);
        Assert.Equal(
            new PlannedKey(null, CryptographicAlgorithm.Ed25519, 256, CryptographicUsageMask.Sign, null), plan.Replacement);
        Assert.Equal(State.Active, plan.ReplacedPublic!.State);
        Assert.Equal(CryptographicUsageMask.Verify, plan.ReplacementPublic!.Usage);
        Assert.Equal(("signing", Name, false, 0u, true), (plan.Recipe, plan.Name, plan.GoesOn, plan.OtherOperation, plan.Trial));
        Assert.Empty(plan.Certificates!);
        Assert.Contains(Name, plan.ToString(), StringComparison.Ordinal);
        Assert.Equal(old, on.Guard.Key(on.Client, Name));
        Assert.NotNull(on.Guard.Migrate(on.Client, "signing", Name));
        Assert.Null(on.Guard.PlanMigration(on.Client, "signing", Name));
    }

    [Fact]
    public void CommonAgilityMigrationTriesTheNewPair()
    {
        using Connected on = MigrationTest.On();
        foreach (string[] row in Rows("agility_migration_tries_the_new_pair"))
        {
            string name = "csharp-common-trial-" + row[0];
            Id old = MigrationTest.Old(on, "signing", name);
            using Steps<Rotated?> steps = on.Guard.MigrateSteps(
                on.Client.Version, "signing", name, new MigrateOptions { Trial = row[0] != "off" });
            int tried = 0;
            Item? first = null;
            for (IReadOnlyList<Step> asked = steps.Next(); asked.Count > 0; asked = steps.Next())
            {
                Request request = asked[0].Request;
                bool verifies = request is SignatureVerifyRequest;
                tried += verifies || request is SignRequest ? 1 : 0;
                if (row[0] == "fails" && request is SignRequest)
                {
                    steps.Fail(new InvalidOperationException("not today"));
                    continue;
                }

                Item answer = verifies && first is not null && row[0] == "same" ? first : on.Client.SendRaw(request);
                first = verifies ? answer : first;
                steps.Answer(answer);
            }

            bool well = row[1] == "none";
            RotationProblemKind trial = row[1] == "not-tried" ? RotationProblemKind.NotTried : RotationProblemKind.WrongAnswer;
            Assert.Equal(
                well ? [] : [trial, RotationProblemKind.NameNotMoved], steps.Result()!.Problems.Select(problem => problem.Kind));
            Assert.Equal(row[2], tried.ToString(CultureInfo.InvariantCulture));
            Assert.Equal(!well, old == on.Guard.Key(on.Client, name));
        }
    }

    [Fact]
    public void CommonAgilityStepThatIsSentOnce()
    {
        const string Name = "csharp-common-sent-once";
        using Connected on = MigrationTest.On(TestServer.Get().Port);
        on.Make("dek", Name);
        using Steps<Rotated> steps = on.Guard.RotateSteps(on.Client.Version, "dek", Name);
        int rekeys = 0;
        for (IReadOnlyList<Step> asked = steps.Next(); asked.Count > 0; asked = steps.Next())
        {
            Request request = asked[0].Request;
            Assert.Equal(request is not (LocateRequest or GetAttributesRequest), asked[0].SendOnce);
            rekeys += request is ReKeyRequest ? 1 : 0;
            steps.Answer(on.Client.SendRaw(request));
        }
        Assert.Equal(1, rekeys);
    }

    [Fact]
    public void CommonAgilityOldKeysOfAReencryption()
    {
        const string Name = "csharp-common-old-keys";
        Item gcm = MigrationTest.Gcm();
        Item ctr = new CryptographicParameters { BlockCipherMode = Spec.BlockCipherMode.Ctr, RandomIv = true }.ToItem();
        using Connected on = MigrationTest.On();
        Encrypted kept = MigrationTest.Kept(on, Name);
        Id other = on.Make("dek", "csharp-common-another");
        var lists = new Dictionary<string, IReadOnlyList<OldKey>>
        {
            ["none"] = [],
            ["its"] = [new OldKey(kept.Id, gcm)],
            ["other"] = [new OldKey(other, gcm)],
        };
        foreach (string[] row in Rows("agility_old_keys_of_a_reencryption"))
        {
            Encrypted data = row[0] == "other" ? kept with { UniqueIdentifier = other.Text! } : kept;
            if (row[1] == "ctr")
            {
                data = data with { CryptographicParameters = ctr, AuthenticatedEncryptionTag = null };
            }
            else if (row[1] == "cut")
            {
                data = data with { AuthenticatedEncryptionTag = kept.AuthenticatedEncryptionTag![..12] };
            }

            var options = new ReencryptOptions { CryptographicParameters = gcm, OldKeys = lists[row[2]] };
            Encrypted? Again() => on.Guard.Reencrypt(on.Client, "dek", Name, data, options);
            if (row[3] == "done")
            {
                Assert.NotNull(Again());
            }
            else
            {
                Assert.Equal(AgilityStatus.Refused, Assert.Throws<AgilityException>(Again).Status);
            }
        }
    }

    [Fact]
    public void CommonAgilityListenerThatThrows()
    {
        using Policy policy = Policy.FromYaml("format: 1\nname: orders\nrules:\n"
            + "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n");
        using var guard = new Guard(policy, Mode.Warn);
        var told = new List<Finding>();
        guard.OnFinding(finding =>
        {
            told.Add(finding);
            throw new InvalidOperationException("the listener fails");
        });
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(guard.Hook));
        Assert.NotNull(client.CreateSymmetricKey(Spec.CryptographicAlgorithm.Aes, 128, KeyPurpose.Encrypt).Send().UniqueIdentifier);
        Assert.Single(told);
    }

    /// <summary>A central server that gives the policy payments, of its folder, to the program "client".</summary>
    private static CentralServer Start(
        Folder folder,
        string? crlFile = null,
        byte[]? crlPem = null,
        string[]? names = null,
        bool allowed = false,
        int items = 0,
        TimeSpan? every = null,
        string[]? crlFiles = null)
    {
        Put(folder, 1);
        File.WriteAllText(folder.At("clients.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        TestServer server = TestServer.Get();
        return CentralServer.Start(new CentralOptions(folder.Path)
        {
            CertificateFile = server.File("server.pem"),
            KeyFile = server.File("server.key"),
            CaFile = crlFiles is null ? server.File("ca.pem") : null,
            CaFiles = crlFiles is null ? null : [server.File("ca.pem")],
            CrlFiles = crlFiles,
            Address = "127.0.0.1:0",
            CrlFile = crlFile,
            CrlPem = crlPem,
            ServerNames = names,
            AllowCommonName = allowed,
            MaxMessageItems = items,
            Every = every,
        });
    }

    /// <summary>Whole, then in its place: the server may be reading it.</summary>
    private static void Put(Folder folder, int serial) => AgilityTest.Write(
        folder.Path,
        $"format: 1\nname: payments\nserial: {serial}\nrules:\n"
            + "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n");

    private static ulong Serial(Guard guard)
    {
        IReadOnlyList<Policy> policies = guard.Policies();
        ulong serial = policies.Count == 0 ? 0 : policies[0].Serial;
        foreach (Policy policy in policies)
        {
            policy.Dispose();
        }
        return serial;
    }

    private static void Until(Func<bool> happened) =>
        Assert.True(SpinWait.SpinUntil(happened, TimeSpan.FromSeconds(10)), "it did not happen in 10 seconds");

    [Fact]
    public void CommonAgilityCentralThatLooksAtWhoComes()
    {
        using var folder = new Folder();
        TestServer server = TestServer.Get();
        string none = server.File("ca.crl");
        string withClient = server.File("revoked.crl");
        const string elsewhere = "kms.example.com";
        foreach ((Func<CentralServer> start, bool letIn) in new (Func<CentralServer>, bool)[]
        {
            (() => Start(folder, crlFile: none, names: [elsewhere, "client"], allowed: true), true),
            (() => Start(folder, names: ["client"]), false),
            (() => Start(folder, names: [elsewhere]), false),
            (() => Start(folder, crlFile: withClient), false),
            (() => Start(folder, crlPem: File.ReadAllBytes(none)), true),
            (() => Start(folder, crlPem: File.ReadAllBytes(withClient)), false),
            (() => Start(folder, crlFiles: [none]), true),
            (() => Start(folder, crlFiles: [withClient]), false),
            (() => Start(folder, items: 2), false),
        })
        {
            using CentralServer central = start();
            using var store = new Store(Source.Central(server.Connection(central.Port)));
            if (letIn)
            {
                using Guard guard = store.Guard(Mode.Enforce);
                Assert.Equal(1UL, Serial(guard));
            }
            else
            {
                Assert.Equal(
                    AgilityStatus.Unavailable, Assert.Throws<AgilityException>(() => store.Guard(Mode.Enforce)).Status);
            }
        }
    }

    [Fact]
    public void CommonAgilityVendorOfTheProgram()
    {
        var vendor = new ServerConnection(new ClientOptions("kms.example.com").WithVendor(new Vendor("Acme KMS")));
        var profile = new ServerConnection("kms.example.com")
        {
            CertificateFile = "client.pem",
            KeyFile = "client.key",
            ProfileProduct = "Common KMS",
            ProfileVersion = "1.0.0",
        };
        Assert.Contains("Acme KMS", Assert.Throws<AgilityException>(() => Source.Central(vendor)).Message, StringComparison.Ordinal);
        Assert.Contains("Common KMS", Assert.Throws<AgilityException>(() => Source.Central(profile)).Message, StringComparison.Ordinal);
        Kmip.LoadVendor(Path.Combine(TestServer.Repository, "vendors", "example.yaml"));
        Profile.LoadText("format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n");
        Source.Central(vendor).Dispose();
        Source.Central(profile).Dispose();
        Assert.Equal("Cosmian KMS", ChildProgram.Run());
    }

    [Fact]
    public void CommonAgilityLogOfTheProgram()
    {
        using var folder = new Folder();
        File.WriteAllText(folder.At("broken.yaml"), "format: 1\nname: broken\nrules: 7\n");
        var told = new ConcurrentQueue<(LogLevel Level, string Target)>();
        Kmip.EnableLogging(LogLevel.Warn, (level, target, text) =>
        {
            if (text.Contains("broken.yaml", StringComparison.Ordinal))
            {
                told.Enqueue((level, target));
            }
        });
        try
        {
            Start(folder).Dispose();
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.Contains((LogLevel.Warn, "KmipKit.agility"), told);
        told.Clear();
        Start(folder).Dispose();
        Assert.Empty(told);
    }

    /// <summary>A transport of the program: another client carries its messages.</summary>
    private sealed class Through(Client client) : ITransport
    {
        public byte[] Exchange(byte[] request) => client.Exchange(request);

        public void Dispose() => client.Dispose();
    }

    [Fact]
    public void CommonAgilityStoreWithAClientOfTheProgram()
    {
        using var folder = new Folder();
        int gets = 0;
        int asked = 0;
        using CentralServer central = Start(folder, every: TimeSpan.FromMilliseconds(50));
        ClientOptions both = TestServer.Get().Options(central.Port);
        both.Trace = told => Interlocked.Add(ref gets, told.Operation == "Get" ? 1 : 0);
        both.RequestHook = _ =>
        {
            Interlocked.Increment(ref asked);
            return Verdict.Send();
        };
        ulong serial = 1;
        // A function that gives a client, and the options themselves.
        foreach (Source source in new[]
        {
            Source.Central(() => new ServerConnection(Client.Connect(both))),
            Source.Central(new ServerConnection(both)),
        })
        {
            (gets, asked) = (0, 0);
            using var store = new Store(source);
            using Guard guard = store.Guard(Mode.Enforce);
            Assert.Equal(serial, Serial(guard));
            Assert.Equal(1, gets);
            Assert.True(asked > 1);
            Until(() => central.Clients().Any(each => each.Listening));
            Put(folder, (int)++serial);
            Until(() => Serial(guard) == serial);
        }
        foreach (bool refuses in new[] { false, true })
        {
            Client Over()
            {
                Client under = Client.Connect(TestServer.Get().Options(central.Port));
                Client over = Client.Over(new Through(under), under.Version);
                over.SetRequestHook(message =>
                    refuses && message.Child(Tag.BatchItem)?.Child(Tag.Operation)?.EnumerationValue == Operation.Get
                        ? Verdict.Refuse("no Get today")
                        : Verdict.Send());
                return over;
            }
            using var store = new Store(Source.Kmip(() => new ServerConnection(Over()), ["payments"]));
            if (refuses)
            {
                Assert.Contains(
                    "no Get today", Assert.Throws<AgilityException>(() => store.Guard(Mode.Enforce)).Message);
            }
            else
            {
                using Guard guard = store.Guard(Mode.Enforce);
                Assert.Equal(3UL, Serial(guard));
            }
        }
        // To the program it is closed; and one that is closed is not taken.
        Client kept = Client.Connect(TestServer.Get().Options(central.Port));
        using (var store = new Store(Source.Kmip(() => new ServerConnection(kept), ["payments"])))
        using (Guard guard = store.Guard(Mode.Enforce))
        {
            Assert.True(kept.IsClosed);
            kept.Dispose();
            store.Refresh();
            Assert.Equal(3UL, Serial(guard));
        }
        using (var store = new Store(Source.Kmip(() => new ServerConnection(kept), ["payments"])))
        {
            Assert.Throws<AgilityException>(() => store.Guard(Mode.Enforce));
        }
        Assert.Throws<InvalidOperationException>(() => Source.Central(new ServerConnection(kept)));
    }

    [Fact]
    public void CommonAgilityDefaultsByName()
    {
        static string Ms(TimeSpan time) => time.TotalMilliseconds.ToString(CultureInfo.InvariantCulture);
        static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
        var values = new Dictionary<string, string>
        {
            ["every"] = Ms(CentralOptions.DefaultEvery),
            ["ping"] = Ms(CentralOptions.DefaultPing),
            ["handshakes"] = Number(CentralOptions.DefaultHandshakes),
            ["handshakes_per_address"] = Number(CentralOptions.DefaultHandshakesPerAddress),
            ["handshake_timeout"] = Ms(CentralOptions.DefaultHandshakeTimeout),
            ["max_connections"] = Number(CentralOptions.DefaultMaxConnections),
            ["max_connections_per_client"] = Number(CentralOptions.DefaultMaxConnectionsPerClient),
            ["max_message_size"] = Number(CentralOptions.DefaultMaxMessageSize),
            ["reconnect_shortest"] = Ms(StoreOptions.DefaultReconnectShortest),
            ["reconnect_longest"] = Ms(StoreOptions.DefaultReconnectLongest),
            ["shortest_interval"] = Ms(StoreOptions.ShortestInterval),
            ["clients_file"] = CentralOptions.ClientsFile,
            ["state_folder"] = CentralOptions.StateFolder,
            ["status_file"] = CentralOptions.StatusFile,
        };
        Assert.Equal(values, Rows("agility_defaults_by_name").ToDictionary(row => row[0], row => row[1]));
    }
}
