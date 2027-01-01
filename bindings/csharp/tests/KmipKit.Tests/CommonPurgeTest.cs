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

/// <summary>
/// The common tests (<see cref="CommonCasesTest"/>) of destroying an object and all trace of it: a plan, and a purge that
/// does what it says.
/// </summary>
public sealed class CommonPurgeTest
{
    static CommonPurgeTest() => TestServer.EnsureLibraryLoaded();

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;

    /// <summary>
    /// A key named <c>purged</c>, Active, on a server of its own, and what purges it: the client, or a pool.
    /// </summary>
    private sealed record Way(Client Client, AsyncPool? Pool, Id Key)
    {
        internal async Task<PurgePlan> Plan() =>
            Pool is null ? Client.PlanPurge(Key) : await Pool.PlanPurgeAsync(Key);

        internal async Task<Purged> Purge(PurgePlan plan) =>
            Pool is null ? Client.Purge(plan) : await Pool.PurgeAsync(plan);

        /// <summary>Looked at with a plan, which changes nothing.</summary>
        internal uint State() => Client.PlanPurge(Key).State;
    }

    private static async Task Ways(string script, Func<Way, Task> test)
    {
        foreach (bool asynchronous in new[] { false, true })
        {
            int port = int.Parse(TestServer.Get().Ask("script " + script)["script ".Length..], Plain);
            ClientOptions options = TestServer.Get().Options().WithPort(port).WithVersion(KmipVersion.V3_0);
            using Client client = Client.Connect(options);
            using AsyncPool? pool = asynchronous ? AsyncPool.Open(options, 1) : null;
            Id key = client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("purged").Send().UniqueIdentifier!;
            client.Activate(key).Send();
            await test(new Way(client, pool, key));
        }
    }

    private static string Numbers(IEnumerable<uint> steps) => string.Join(',', steps.Select(s => s.ToString(Plain)));

    private static string Said(ErrorValues values) =>
        string.Join(',', values.Done.Select(one => $"{one.Operation}:{(one.Sure ? "yes" : "no")}"));

    private static async Task Changed(Way way, PurgePlan plan, string said)
    {
        KmipException error = await Assert.ThrowsAnyAsync<KmipException>(() => way.Purge(plan));
        Assert.Equal(ErrorKind.PlanChanged, error.Kind);
        Assert.Contains(said, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CommonPurgeDoesWhatThePlanSays()
    {
        foreach (string[] row in Rows("purge_does_what_the_plan_says"))
        {
            await Ways(row[0], async way =>
            {
                PurgePlan plan = await way.Plan();
                Assert.Equal(("3.0", (uint)State.Active), (plan.KmipVersion, plan.State));
                Assert.Equal(["purged"], plan.Names);
                Assert.Contains(way.Key.Text!, plan.ToString(), StringComparison.Ordinal);
                Assert.Equal(row[1], Numbers(plan.Steps));
                Assert.Equal(State.Active, way.State());
                Purged purged = await way.Purge(plan);
                Assert.True(purged.Confirmed);
                Assert.Equal(way.Key, purged.UniqueIdentifier);
                Assert.Equal(row[1], Numbers(purged.Done.Select(done => done.Operation)));
                Assert.All(purged.Done, done => Assert.Equal((true, way.Key), (done.Sure, done.Object)));
                Assert.Equal(ErrorKind.Server, Assert.ThrowsAny<KmipException>(() => way.State()).Kind);
            });
        }
    }

    [Fact]
    public async Task CommonPurgeRefusesAChangedObject()
    {
        foreach (string[] row in Rows("purge_refuses_a_changed_object"))
        {
            await Ways(row[0], async way =>
            {
                PurgePlan plan = await way.Plan();
                way.Client.Deactivate(way.Key).Send();
                await Changed(way, plan, "Deactivated");
                Assert.Equal(State.Deactivated, way.State());
                plan = await way.Plan();
                Assert.Equal(row[1], Numbers(plan.Steps));
                Assert.True((await way.Purge(plan)).Confirmed);
                await Changed(way, plan, "not found");
            });
        }
    }

    [Fact]
    public async Task CommonPurgeOfAKeyWithANewNameRefused()
    {
        foreach (string[] row in Rows("purge_of_a_key_with_a_new_name_refused"))
        {
            await Ways(row[0], async way =>
            {
                PurgePlan plan = await way.Plan();
                way.Client.AddAttribute(way.Key, Structures.Name("in-use-again")).Send();
                await Changed(way, plan, "in-use-again");
                Assert.Equal(State.Active, way.State());
            });
        }
    }

    [Fact]
    public async Task CommonPurgeSaysWhatWasDone()
    {
        foreach (string[] row in Rows("purge_says_what_was_done"))
        {
            await Ways(row[0], async way =>
            {
                PurgePlan plan = await way.Plan();
                ErrorValues values = (await Assert.ThrowsAnyAsync<KmipException>(() => way.Purge(plan))).Values!;
                Assert.True(values.Interrupted && !values.MayRepeat);
                Assert.Empty(values.Left);
                Assert.Equal(uint.Parse(row[1], Plain), values.During);
                string done = Said(values);
                Assert.Equal(row[2], done.Length == 0 ? "-" : done);
                Assert.Equal(
                    row[0].Contains("Obliterate:Refuses", StringComparison.Ordinal),
                    values.Step!.StartsWith("the object is destroyed; its record stays", StringComparison.Ordinal));
            });
        }
    }

    [Fact]
    public async Task CommonPurgeRefusedByAnOlderVersion()
    {
        ClientOptions options = TestServer.Get().Options().WithVersion(KmipVersion.V2_1);
        using Client client = Client.Connect(options);
        using AsyncPool pool = AsyncPool.Open(options, 1);
        foreach (KmipException error in new[]
        {
            Assert.ThrowsAny<KmipException>(() => client.PlanPurge("none")),
            await Assert.ThrowsAnyAsync<KmipException>(() => pool.PlanPurgeAsync("none")),
        })
        {
            Assert.Equal(ErrorKind.InvalidRequest, error.Kind);
            Assert.True(error.NothingWasSent);
            Assert.Contains("Obliterate", error.Message, StringComparison.Ordinal);
            Assert.Contains("Client.Retire", error.Hint, StringComparison.Ordinal);
        }
    }

    [Fact]
    public Task AReasonThatIsACompromiseIsRevoked() => Ways("3.0", async way =>
    {
        Item reason = Structures.RevocationReason(RevocationReasonCode.KeyCompromise);
        PurgePlan plan = way.Client.PlanPurge(way.Key, reason, new Call());
        Assert.Equal((uint)Operation.Revoke, plan.Steps[0]);
        Assert.Equal((uint)RevocationReasonCode.KeyCompromise, plan.ReasonCode);
        using var ended = new CancellationTokenSource();
        ended.Cancel();
        if (way.Pool is not null)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => way.Pool.PurgeAsync(plan, cancellationToken: ended.Token));
        }
        Assert.True((await way.Purge(plan)).Confirmed);
        Assert.Throws<ArgumentNullException>(() => way.Client.Purge(null!));
    });

    [Fact]
    public async Task CommonPurgeCancelledSaysWhatWasDone()
    {
        foreach (string[] row in Rows("purge_cancelled_says_what_was_done"))
        {
            await Ways(row[0], async way =>
            {
                if (way.Pool is null)
                {
                    return;
                }
                PurgePlan plan = await way.Plan();
                using var stop = new CancellationTokenSource();
                Task<Purged> ended = way.Pool.PurgeAsync(plan, cancellationToken: stop.Token);
                for (int left = 1000; way.State() != State.Destroyed && left > 0; left--)
                {
                    await Task.Delay(5);
                }
                stop.Cancel();
                var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ended);
                var error = Assert.IsAssignableFrom<KmipException>(cancelled.InnerException);
                Assert.Equal(row[1], Said(error.Values!));
                Assert.DoesNotContain("before it was sent", error.Message, StringComparison.Ordinal);
                PurgePlan after = await way.Plan();
                Assert.Equal((State.Destroyed, row[2]), (after.State, Numbers(after.Steps)));
            });
        }
    }
}
