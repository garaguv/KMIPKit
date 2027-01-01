#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>The common tests (<see cref="CommonCasesTest"/>) of rotating a key or a pair in one call.</summary>
public sealed class CommonRotateTest
{
    static CommonRotateTest() => TestServer.EnsureLibraryLoaded();

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;

    /// <summary>A server of its own, and what rotates its keys: the client, or a pool.</summary>
    private sealed record Way(Client Client, AsyncPool? Pool, int Port)
    {
        internal async Task<RotatedKey> Rotate(Id key) =>
            Pool is null ? Client.RotateKey(key) : await Pool.RotateKeyAsync(key);

        internal Id Key(bool active = true)
        {
            var call = Client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("rotated");
            return (active ? call.WithActive() : call).Send().UniqueIdentifier!;
        }

        internal CreateKeyPairResponse Pair() => Client.CreateEcKeyPair(RecommendedCurve.P256, KeyPurpose.Sign)
            .WithName("rotated", "rotated-public").WithActive().Send();

        /// <summary>How many <em>Re-key</em> the server was sent.</summary>
        internal string Sent(string operation = "ReKey") =>
            TestServer.Get().Ask($"sent {Port.ToString(Plain)} {operation}")["sent ".Length..];

        /// <summary>The key that a line rotates, or the private one of its pair, and how.</summary>
        internal (Id Old, string Operation) OldOf(string script) =>
            script.Contains("ReKeyKeyPair", StringComparison.Ordinal)
                ? (Pair().PrivateKeyUniqueIdentifier!, "ReKeyKeyPair")
                : (Key(), "ReKey");
    }

    private static async Task Ways(string script, Func<Way, Task> test)
    {
        foreach (bool asynchronous in new[] { false, true })
        {
            int port = int.Parse(TestServer.Get().Ask("script " + script)["script ".Length..], Plain);
            bool newer = script.StartsWith("rotates-3.0", StringComparison.Ordinal);
            ClientOptions options = TestServer.Get().Options().WithPort(port)
                .WithVersion(newer ? KmipVersion.V3_0 : KmipVersion.V2_1);
            using Client client = Client.Connect(options);
            using AsyncPool? pool = asynchronous ? AsyncPool.Open(options, 1) : null;
            await test(new Way(client, pool, port));
        }
    }

    private static string Sure(bool sure) => sure ? "yes" : "no";

    /// <summary>What is left is the new key, or both of a pair, with the names of the old ones.</summary>
    private static void AreLeft(ErrorValues values, string operation)
    {
        (uint, string?)[] pair = [(ObjectType.PrivateKey, "rotated"), (ObjectType.PublicKey, "rotated-public")];
        (uint, string?)[] key = [(ObjectType.SymmetricKey, "rotated")];
        Assert.Equal(operation == "ReKey" ? key : pair, values.Left.Select(left => (left.ObjectType, left.Name)));
    }

    private static string Said(ErrorValues values) =>
        string.Join(',', values.Done.Select(one => $"{one.Operation.ToString(Plain)}:{Sure(one.Sure)}"));

    [Fact]
    public async Task CommonRotateKeyTakesThePlaceOfTheOld()
    {
        foreach (string[] row in Rows("rotate_key_takes_the_place_of_the_old"))
        {
            await Ways(row[0], async way =>
            {
                Id old = way.Key();
                RotatedKey first = await way.Rotate(old);
                Assert.Equal(old.Text, first.Replaced.Text);
                Assert.NotEqual(old.Text, first.UniqueIdentifier.Text);
                RotatedKey second = await way.Rotate(Id.Name("rotated"));
                Assert.Equal(first.UniqueIdentifier.Text, second.Replaced.Text);
                foreach (RotatedKey rotated in new[] { first, second })
                {
                    Assert.Empty(rotated.Problems);
                    Assert.Equal((State.Active, State.Active), (rotated.State, rotated.ReplacedState));
                    Assert.Null(rotated.PublicKey);
                    Assert.Null(rotated.ReplacedPublicKey);
                }
            });
        }
    }

    [Fact]
    public async Task CommonRotateKeyOfAPair()
    {
        foreach (string[] row in Rows("rotate_key_of_a_pair"))
        {
            await Ways(row[0], async way =>
            {
                CreateKeyPairResponse pair = way.Pair();
                RotatedKey rotated = await way.Rotate(pair.PrivateKeyUniqueIdentifier!);
                Assert.Empty(rotated.Problems);
                Assert.Equal(pair.PrivateKeyUniqueIdentifier!.Text, rotated.Replaced.Text);
                Assert.Equal(pair.PublicKeyUniqueIdentifier!.Text, rotated.ReplacedPublicKey!.Text);
                var all = new HashSet<string?>
                {
                    rotated.Replaced.Text, rotated.ReplacedPublicKey.Text,
                    rotated.UniqueIdentifier.Text, rotated.PublicKey!.Text,
                };
                Assert.Equal(4, all.Count);
                Assert.Equal((State.Active, State.Active), (rotated.State, rotated.PublicState));
                Assert.Equal((State.Active, State.Active), (rotated.ReplacedState, rotated.ReplacedPublicState));
            });
        }
    }

    [Fact]
    public async Task CommonRotateKeySaysTheProblems()
    {
        foreach (string[] row in Rows("rotate_key_says_the_problems"))
        {
            await Ways(row[0], async way =>
            {
                Id old = way.Key();
                RotatedKey rotated = await way.Rotate(old);
                string kinds = string.Join(',', rotated.Problems.Select(one => ((uint)one.Kind).ToString(Plain)));
                Assert.Equal(row[1], kinds.Length == 0 ? "-" : kinds);
                Assert.Equal(row[2], rotated.State?.ToString(Plain) ?? "-");
                Assert.All(rotated.Problems, problem => Assert.True(
                    problem.Message.Contains(old.Text!, StringComparison.Ordinal)
                    || problem.Message.Contains(rotated.UniqueIdentifier.Text!, StringComparison.Ordinal),
                    problem.Message));
            });
        }
    }

    [Fact]
    public async Task CommonRotateKeyRefusedBefore()
    {
        foreach (string[] row in Rows("rotate_key_refused_before"))
        {
            await Ways("rotates", async way =>
            {
                Id key = Id.Name("nothing");
                switch (row[0])
                {
                    case "pre-active":
                        key = way.Key(active: false);
                        break;
                    case "stopped":
                        key = way.Key();
                        way.Client.AddAttribute(
                            key, Item.DateTime(Tag.ProtectStopDate, DateTimeOffset.FromUnixTimeSeconds(1))).Send();
                        break;
                    case "public":
                        key = way.Pair().PublicKeyUniqueIdentifier!;
                        break;
                    case "several":
                        way.Key();
                        way.Key();
                        key = Id.Name("rotated");
                        break;
                }
                (string words, string before) = (row[1].Replace('_', ' '), "0");
                if (row[0] == "replaced")
                {
                    key = way.Key();
                    (words, before) = ($"{words} {(await way.Rotate(key)).UniqueIdentifier.Text}", "1");
                }
                KmipException error = await Assert.ThrowsAnyAsync<KmipException>(() => way.Rotate(key));
                Assert.Equal(ErrorKind.Refused, error.Kind);
                Assert.Contains(words, error.Message, StringComparison.Ordinal);
                Assert.False(error.Values?.Interrupted ?? false);
                Assert.Equal(before, way.Sent());
            });
        }
    }

    [Fact]
    public async Task CommonRotateKeyWithoutAnAnswer()
    {
        foreach (string[] row in Rows("rotate_key_without_an_answer"))
        {
            await Ways(row[0], async way =>
            {
                (Id old, string operation) = way.OldOf(row[0]);
                ErrorValues values = (await Assert.ThrowsAnyAsync<KmipException>(() => way.Rotate(old))).Values!;
                Assert.True(values.Interrupted && !values.MayRepeat);
                Assert.Equal(uint.Parse(row[1], Plain), values.During);
                Assert.Equal(row[2], Said(values));
                Assert.Equal(old.Text, values.Done[0].Object!.Text);
                AreLeft(values, operation);
                Assert.All(values.Left, left =>
                    Assert.Equal((row[3], row[4]), (Sure(left.Sure), Sure(left.Object is not null))));
                Assert.Equal("1", way.Sent(operation));
            });
        }
    }

    [Fact]
    public async Task CommonRotateKeyCancelledSaysWhatWasDone()
    {
        foreach (string[] row in Rows("rotate_key_cancelled_says_what_was_done"))
        {
            await Ways(row[0], async way =>
            {
                if (way.Pool is null)
                {
                    return;
                }
                (Id old, string operation) = way.OldOf(row[0]);
                using var stop = new CancellationTokenSource();
                Task<RotatedKey> ended = way.Pool.RotateKeyAsync(old, cancellationToken: stop.Token);
                for (int left = 1000; way.Sent(operation) != "1" && left > 0; left--)
                {
                    await Task.Delay(5);
                }
                stop.Cancel();
                var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ended);
                var error = Assert.IsAssignableFrom<KmipException>(cancelled.InnerException);
                Assert.Equal(row[1], Said(error.Values!));
                AreLeft(error.Values!, operation);
                Assert.All(error.Values!.Left, left => Assert.False(left.Sure));
                Assert.DoesNotContain("before it was sent", error.Message, StringComparison.Ordinal);
            });
        }
    }
}
