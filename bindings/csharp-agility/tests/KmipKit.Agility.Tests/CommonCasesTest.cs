#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same name in every language
/// (docs/testing.md#the-common-tests). Those that were here before are in the other files.
/// </summary>
public class CommonCasesTest
{
    /// <summary>The fields of each <c>data</c> line of the case <paramref name="name"/>.</summary>
    private static string[][] Rows(string name)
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
    private static T ByHand<T>(Steps<T> steps, Client client)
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
        Assert.NotNull(client.CreateSymmetricKey(Spec.CryptographicAlgorithm.Aes, 128).Send().UniqueIdentifier);
        Assert.Single(told);
    }
}
