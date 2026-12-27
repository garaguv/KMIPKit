#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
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
