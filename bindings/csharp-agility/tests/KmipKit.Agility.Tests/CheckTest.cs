#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Agility.Tests.Connected;

namespace KmipKit.Agility.Tests;

/// <summary>Whether a KMS can make the keys of a policy, asked by the program and by a central server.</summary>
public sealed class CheckTest
{
    private const string Asked = """
        format: 1
        name: asked
        recipes:
          dek:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
          signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ML-DSA-65}

        """;

    private static readonly TimeSpan Long = TimeSpan.FromSeconds(10);

    /// <summary>The fake server does not say what it is: AES is not known, and KMIP 2.1 does not have ML-DSA-65.</summary>
    private static void Check(KmsReport report)
    {
        Assert.Equal(KmipVersion.V2_1, report.Version);
        Assert.Null(report.Measured);
        Assert.Equal(["dek", "signing"], report.Recipes.Select(recipe => recipe.Recipe));
        Assert.Equal([Capability.Unknown, Capability.No], report.Recipes.Select(recipe => recipe.Can));
        Assert.DoesNotContain(report.Recipes, recipe => recipe.Why.Length == 0);
    }

    [Fact]
    public void WhetherAKmsCanMakeTheKeys()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        ServerConnection kms = server.Connection(server.Port);
        ServerConnection gone = server.Connection(1); // nothing listens there
        using (Policy policy = Policy.FromYaml(Asked))
        using (Client client = Client.Connect(server.Options()))
        {
            Check(policy.Check(client));
            // The request passes the hook of the client, and its error is the client's.
            client.SetRequestHook(_ => Verdict.Refuse("not now"));
            Assert.Equal(ErrorKind.Refused, Assert.Throws<KmipLibraryException>(() => policy.Check(client)).Kind);
        }
        // A policy closed meanwhile is checked to the end; a closed one sends nothing.
        Policy closed = Policy.FromYaml(Asked);
        int sent = 0;
        using (Client client = Client.Connect(server.Options()))
        {
            client.SetRequestHook(_ =>
            {
                sent++;
                closed.Dispose();
                return Verdict.Send();
            });
            Check(closed.Check(client));
            Assert.Throws<ObjectDisposedException>(() => closed.Check(client));
            Assert.Equal(1, sent);
        }
        using CentralServer central = server.Central(folder.Path);
        using var store = new Store(Source.Central(server.Connection(central.Port)));
        using Guard guard = store.Guard(Mode.Enforce);
        // The program listens a moment after its first guard is made.
        IReadOnlyList<CheckAnswer> answers = central.Check(Asked, "client", Long);
        for (int tries = 0; tries < 100 && answers[0].Outcome.State == CheckState.NotConnected; tries++)
        {
            Thread.Sleep(100);
            answers = central.Check(Asked, "client", Long);
        }
        Assert.Equal(CheckState.NoConnections, answers[0].Outcome.State);
        Assert.False(answers[0].HasTrouble);

        store.CheckWith("main", kms);
        store.CheckWith("gone", gone);
        string state = folder.At(".state");
        foreach (var asked in new[] { central.Check(Asked, "cli*", Long), Admin.CheckWithServer(state, Asked, "*", Long) })
        {
            CheckAnswer answer = Assert.Single(asked);
            Assert.Equal("client", answer.Cn);
            Assert.True(answer.Connection > 0 && answer.HasTrouble);
            Assert.Equal(CheckState.Checked, answer.Outcome.State);
            IReadOnlyList<KmsCheck> found = answer.Outcome.Connections;
            Assert.Equal(["main", "gone"], found.Select(one => one.Name));
            Check(found[0].Report!);
            Assert.Null(found[0].Error);
            Assert.Null(found[1].Report);
            Assert.Equal("could not connect, or the connection was lost", found[1].Error);
        }
        // A function gives the connection of each check: the host, and whether there is one.
        const string Secret = "hunter2";
        Func<ServerConnection>[] turns = [() => gone, () => kms, () => throw new InvalidOperationException(Secret)];
        using var slow = new ManualResetEventSlim();
        int calls = 0;
        int ended = 0;
        store.CheckWith("gone", () =>
        {
            int turn = calls++;
            if (turn < turns.Length)
            {
                return turns[turn]();
            }
            slow.Set();
            Thread.Sleep(500);
            Interlocked.Increment(ref ended);
            return kms;
        });
        // Not what the program says of it: that is its own.
        foreach (string? error in new[]
            { "could not connect, or the connection was lost", null, "the connection's settings are not valid" })
        {
            KmsCheck asked = Assert.Single(central.Check(Asked, "client", Long)).Outcome.Connections[1];
            Assert.Equal(error, asked.Error);
            Assert.DoesNotContain(Secret, asked.ToString());
        }
        // Replaced while it runs: that waits, and it is called no more.
        central.Check(Asked, "client", TimeSpan.FromMilliseconds(100));
        Assert.True(slow.Wait(Long));
        Assert.Equal(0, Volatile.Read(ref ended));
        store.CheckWith("gone", gone);
        Assert.Equal(1, Volatile.Read(ref ended));

        Assert.Empty(central.Check(Asked, "nobody", TimeSpan.Zero));

        Assert.Equal(1, Fails(AgilityStatus.InvalidPolicy, () => central.Check("format: 2\n", "*", Long)).Line);
        Fails(AgilityStatus.Failed, () => Admin.CheckWithServer(state, "format: 2\n", "*", TimeSpan.FromSeconds(2)));

        // What cannot cross is refused before C is called.
        TimeSpan negative = TimeSpan.FromSeconds(-1);
        Assert.Throws<ArgumentOutOfRangeException>(() => central.Check(Asked, "*", negative));
        Assert.Throws<ArgumentOutOfRangeException>(() => Admin.CheckWithServer(state, Asked, "*", negative));
        Assert.ThrowsAny<KmipException>(() => central.Check(Asked, "*\0", Long));
        Assert.ThrowsAny<KmipException>(() => store.CheckWith("main\0", kms));
    }

    /// <summary>The answer of a Query the program sent itself says the same.</summary>
    [Fact]
    public async Task AnAnswerTheProgramHas()
    {
        TestServer server = TestServer.Get();
        using Policy policy = Policy.FromYaml(Asked);
        using Client client = Client.Connect(server.Options());
        await using AsyncPool pool = await AsyncPool.OpenAsync(server.Options(), 1);
        Item answer = await pool.SendRawAsync(new QueryRequest { QueryFunctions = Policy.CheckAsks });
        KmsReport report = policy.CheckAnswer(answer, pool.Version);
        Check(report);
        KmsReport asked = policy.Check(client);
        Assert.Equal(asked.Recipes, report.Recipes);
        Assert.Equal(asked with { Recipes = report.Recipes }, report);
        Assert.Equal(report.Recipes, (await policy.CheckAsync(pool)).Recipes);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => policy.CheckAsync(pool, new CancellationToken(true)));
        // The version is that of the call.
        Assert.Equal(KmipVersion.V3_0, policy.CheckAnswer(answer, KmipVersion.V3_0).Version);
        Assert.Throws<AgilityException>(() => policy.CheckAnswer(Item.Text(Tag.NameValue, "x"), KmipVersion.V2_1));
        policy.Dispose();
        Assert.Throws<ObjectDisposedException>(() => policy.CheckAnswer(answer, KmipVersion.V2_1));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => policy.CheckAsync(pool));
    }

    /// <summary>A transport that never answers, and says that it was asked.</summary>
    private sealed class Silent : IAsyncTransport
    {
        internal int Requests;

        internal SemaphoreSlim Asked { get; } = new(0);

        public Task<byte[]> ExchangeAsync(byte[] request)
        {
            Interlocked.Increment(ref Requests);
            Asked.Release();
            return new TaskCompletionSource<byte[]>().Task;
        }

        public void Dispose()
        {
        }
    }

    [Fact]
    public async Task CommonAgilityCancelledCheckEndsItsRequest()
    {
        var silent = new Silent();
        using var cancelled = new CancellationTokenSource();
        using Policy policy = Policy.FromYaml(Asked);
        await using AsyncPool pool = AsyncPool.Over(silent, KmipVersion.V2_1);
        Task<KmsReport> check = policy.CheckAsync(pool, cancelled.Token);
        Assert.True(await silent.Asked.WaitAsync(TimeSpan.FromSeconds(20)));
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => check.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal(1, silent.Requests);
    }

    [Fact]
    public void WhatANewerLibraryAnswersIsNotLost()
    {
        IReadOnlyList<CheckAnswer> answers = Json.Read("""
            [{"cn": "a", "connection": null, "trouble": true, "outcome": {"state": "asleep", "since": [-3, {}, []]}},
             {"cn": "b", "connection": 7, "trouble": false, "outcome": {"state": "checked", "connections": [
               {"name": "main", "vendor": "á\n\"\\/", "server": null, "product": null, "server_version": null,
                "kmip": "4.1", "measured": {"product": "P", "version": "1"},
                "recipes": [{"recipe": "dek", "can": "maybe", "why": "who knows"}]}]}}]
            """, CheckAnswer.All);
        Assert.Equal(("a", null, true), (answers[0].Cn, answers[0].Connection, answers[0].HasTrouble));
        Assert.Equal((CheckState.Other, 0, null), (answers[0].Outcome.State, answers[0].Outcome.Connections.Count, answers[0].Outcome.Why));
        Assert.Equal(7ul, answers[1].Connection);
        KmsReport report = answers[1].Outcome.Connections[0].Report!;
        Assert.Equal(("á\n\"\\/", null, new MeasuredOn("P", "1")), (report.VendorIdentification, report.Version, report.Measured));
        Assert.Equal([new RecipeCheck("dek", Capability.Unknown, "who knows")], report.Recipes);
        foreach (string broken in new[] { "", "{", "[1,", "{}", "[{}]", "[] []", "[{\"cn\": null}]", "nothing" })
        {
            Fails(AgilityStatus.Internal, () => Json.Read(broken, CheckAnswer.All));
        }
    }

    /// <summary>The words are those of <c>crates/kmipkit-agility/src/check.rs</c>.</summary>
    [Theory]
    [InlineData("checked", CheckState.Checked)]
    [InlineData("no connections", CheckState.NoConnections)]
    [InlineData("invalid", CheckState.Invalid)]
    [InlineData("unsupported", CheckState.Unsupported)]
    [InlineData("not connected", CheckState.NotConnected)]
    [InlineData("no answer", CheckState.NoAnswer)]
    [InlineData("failed", CheckState.Failed)]
    public void EveryStateOfTheLibraryIsKnown(string word, CheckState state)
    {
        CheckOutcome outcome = Assert.Single(Json.Read(
            $$$"""[{"cn":"a","connection":null,"trouble":true,"outcome":{"state":"{{{word}}}","why":"w"}}]""",
            CheckAnswer.All)).Outcome;
        Assert.Equal((state, 0, "w"), (outcome.State, outcome.Connections.Count, outcome.Why));
    }

    [Fact]
    public void EachReportHasItsJson()
    {
        const string Report = "{\"kmip\":\"2.1\",\"measured\":null,\"recipes\":[]}";
        string named = Report.Replace(",\"recipes\"", ",\"name\":\"main\",\"recipes\"");
        string text = "{\"cn\":\"a\",\"connection\":1,\"trouble\":false,\"outcome\":{\"state\":\"checked\",\"connections\":["
            + named + "]}}";
        CheckAnswer answer = Assert.Single(Json.Read($"[{text}]", CheckAnswer.All));
        Assert.Equal((text, Report), (answer.Json, answer.Outcome.Connections[0].Report!.Json));
        Assert.Equal(answer, answer with { Json = null });
        Assert.Equal(answer.GetHashCode(), (answer with { Json = null }).GetHashCode());
        Assert.NotEqual(answer, answer with { Cn = "b" });
        text = "{\"number\":1,\"identity\":\"CN=a\",\"address\":null,\"connected\":true,\"listening\":false,"
            + "\"policies\":null,\"deliveries\":[]}";
        ClientReport client = Assert.Single(Json.Read($"[{text}]", ClientReport.All));
        Assert.Equal(text, client.Json);
        Assert.Equal(client, client with { Json = null });
        Assert.NotEqual(client, client with { Number = 2 });
    }

    [Fact]
    public void AWholeReportIsRead()
    {
        KmsReport report = Json.Read("""
            {"vendor": "v", "server": "s", "product": "p", "server_version": "1", "kmip": "3.0",
             "measured": {"product": "m", "version": "2"}, "recipes": [
               {"recipe": "a", "can": "yes", "why": "w"}, {"recipe": "b", "can": "no", "why": "w"},
               {"recipe": "c", "can": "unknown", "why": "w"}]}
            """, KmsReport.Of);
        Assert.Equal(
            new KmsReport("v", "s", "p", "1", KmipVersion.V3_0, new MeasuredOn("m", "2"), report.Recipes), report);
        Assert.Equal(
            [
                new RecipeCheck("a", Capability.Yes, "w"),
                new RecipeCheck("b", Capability.No, "w"),
                new RecipeCheck("c", Capability.Unknown, "w"),
            ],
            report.Recipes);
    }
}
