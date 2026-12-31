#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>
/// The common tests (<see cref="CommonCasesTest"/>) of the calls of several requests: waiting for a deferred answer, and
/// what is left when one stops half way.
/// </summary>
public sealed class CommonWaitingTest
{
    static CommonWaitingTest() => TestServer.EnsureLibraryLoaded();

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;

    /// <summary>The port of a new server that fails as <paramref name="script"/> says.</summary>
    private static int Script(string script) =>
        int.Parse(TestServer.Get().Ask("script " + script)["script ".Length..], Plain);

    private static ClientOptions To(int port) =>
        TestServer.Get().Options().WithPort(port).WithVersion(KmipVersion.V2_1);

    /// <summary>The value of a key asked for that the server answers later.</summary>
    private static byte[] Asked(Client client) => Assert.ThrowsAny<KmipException>(() =>
        client.CreateAesKey(256, KeyPurpose.Encrypt).WithCall(new Call().WithAsynchronous(AsynchronousIndicator.Optional)).Send())
        .CorrelationValue!;

    /// <summary>
    /// What waiting ends in with a client, a pool and an asynchronous pool, each with a server of its own, and how many
    /// Polls that server was sent.
    /// </summary>
    private static async Task<List<(PollResponse? Polled, KmipException? Error, int Polls)>> Waited(
        string script, TimeSpan upTo)
    {
        TimeSpan often = TimeSpan.FromMilliseconds(5);
        var ends = new List<(PollResponse?, KmipException?, int)>();
        for (int way = 0; way < 3; way++)
        {
            int port = Script(script);
            ClientOptions options = To(port).WithRetry(Retry.Of(2, TimeSpan.Zero).WithAlso(Operation.Poll));
            using Client client = Client.Connect(options);
            using Pool pool = Pool.Open(options, 1);
            using AsyncPool later = AsyncPool.Open(options, 1);
            byte[] value = Asked(client);
            PollResponse? polled = null;
            KmipException? error = null;
            try
            {
                polled = way switch
                {
                    0 => client.WaitFor(value, upTo, every: often),
                    1 => pool.WaitFor(value, upTo, every: often),
                    _ => await later.WaitForAsync(value, upTo, every: often),
                };
            }
            catch (KmipException failed)
            {
                error = failed;
            }
            ends.Add((polled, error, Sent(port, "Poll")));
        }
        return ends;
    }

    [Fact]
    public async Task CommonWaitGivesTheAnswer()
    {
        foreach (string[] row in Rows("wait_gives_the_answer"))
        {
            foreach (var (polled, _, polls) in await Waited(row[0], TimeSpan.FromSeconds(5)))
            {
                Assert.NotNull(CreateResponse.FromPoll(polled!, KmipVersion.V2_1).UniqueIdentifier);
                Assert.Equal(int.Parse(row[1], Plain), polls);
            }
        }
    }

    [Fact]
    public async Task CommonWaitEndsWithTheValue()
    {
        foreach (string[] row in Rows("wait_ends_with_the_value"))
        {
            var ends = await Waited(row[0], TimeSpan.FromMilliseconds(500));
            // A machine that stops while the last Poll is under way makes it one whose answer may be lost.
            for (int tries = 0; tries < 4 && !ends.TrueForAll(end => end.Error?.Kind == ErrorKind.Pending); tries++)
            {
                ends = await Waited(row[0], TimeSpan.FromMilliseconds(500));
            }
            foreach (var (_, error, _) in ends)
            {
                Assert.Equal(ErrorKind.Pending, error!.Kind);
                Assert.Equal(Unhex(row[1]), error.CorrelationValue);
            }
        }
    }

    [Fact]
    public async Task CommonWaitSaysALostAnswer()
    {
        foreach (string[] row in Rows("wait_says_a_lost_answer"))
        {
            foreach (var (_, error, polls) in await Waited(row[0], TimeSpan.FromSeconds(5)))
            {
                Assert.Equal(Unhex(row[1]), error!.CorrelationValue);
                Assert.Equal(int.Parse(row[2], Plain), polls);
                ErrorValues values = error.Values!;
                Assert.True(values.Interrupted && !values.MayRepeat);
                Assert.Equal(Operation.Poll, values.During);
                Assert.Equal([new Done(Operation.Poll, null, false)], values.Done);
                Assert.Empty(values.Left);
            }
        }
    }

    [Fact]
    public async Task CommonWaitOfZero()
    {
        foreach (string[] row in Rows("wait_of_zero"))
        {
            foreach (var (polled, error, polls) in await Waited(row[0], TimeSpan.Zero))
            {
                Assert.Equal(row[1] == "answer", polled is not null);
                Assert.True(polled is not null || error!.Kind == ErrorKind.Pending);
                Assert.Equal(1, polls);
            }
        }
        int port = Script("Create:Defers:0");
        using Client client = Client.Connect(To(port));
        foreach (Action wrong in new Action[]
        {
            () => client.WaitFor([1], Timeout.InfiniteTimeSpan, every: TimeSpan.Zero),
            () => client.WaitFor([1], Timeout.InfiniteTimeSpan, silence: TimeSpan.Zero),
        })
        {
            Assert.Throws<ArgumentOutOfRangeException>(wrong);
        }
        KmipException ended = Assert.ThrowsAny<KmipException>(() => client.WaitFor([1], TimeSpan.FromSeconds(-2)));
        Assert.Equal(ErrorKind.Pending, ended.Kind);
        Assert.Equal([1], ended.CorrelationValue);
        Assert.Equal(0, Sent(port, "Poll"));
    }

    [Fact]
    public async Task CommonWaitStoppedKeepsTheValue()
    {
        foreach (string[] row in Rows("wait_stopped_keeps_the_value"))
        {
            ClientOptions options = To(Script(row[0]));
            TimeSpan often = TimeSpan.FromMilliseconds(10), soon = TimeSpan.FromMilliseconds(30);
            using Client client = Client.Connect(options);
            using Pool pool = Pool.Open(options, 1);
            using AsyncPool later = AsyncPool.Open(options, 1);
            byte[] value = Asked(client);
            foreach (Action<CancellationToken> wait in new Action<CancellationToken>[]
            {
                token => client.WaitFor(value, Timeout.InfiniteTimeSpan, token, often),
                token => pool.WaitFor(value, Timeout.InfiniteTimeSpan, token, often),
            })
            {
                using var stop = new CancellationTokenSource(soon);
                KmipException error = await Task.Run(() => Assert.ThrowsAny<KmipException>(() => wait(stop.Token)))
                    .WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal(ErrorKind.Cancelled, error.Kind);
                Assert.Equal(Unhex(row[1]), error.CorrelationValue);
                Assert.True(error.Values!.Interrupted);
            }
            using var cancel = new CancellationTokenSource(soon);
            var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => later.WaitForAsync(value, Timeout.InfiniteTimeSpan, cancel.Token, often));
            var inside = Assert.IsAssignableFrom<KmipException>(cancelled.InnerException);
            Assert.Equal(Unhex(row[1]), inside.CorrelationValue);
            Assert.True(inside.Values!.Interrupted);
            Assert.Equal(ErrorKind.Pending,
                Assert.ThrowsAny<KmipException>(() => pool.WaitFor(value, TimeSpan.Zero)).Kind);
        }
    }

    [Fact]
    public void CommonInterruptedSaysWhatIsLeft()
    {
        foreach (string[] row in Rows("interrupted_says_what_is_left"))
        {
            using Client client = Client.Connect(To(Script(row[0])));
            byte[] wrappingKey = File.ReadAllBytes(TestServer.Get().FilePath("wrapping-key.pem"));
            Id key = client.CreateAesKey(256, KeyPurpose.Encrypt).Send().UniqueIdentifier!;
            ErrorValues values =
                Assert.ThrowsAny<KmipException>(() => Byok.Wrap(client, key, Cloud.Aws, wrappingKey)).Values!;
            Assert.True(values.Interrupted && !values.MayRepeat);
            Assert.Equal(uint.Parse(row[1], Plain), values.During);
            Assert.Empty(values.Done);
            Left left = Assert.Single(values.Left);
            bool sure = row[2] == "yes";
            Assert.Equal((sure, sure), (left.Sure, left.Object is not null));
            Assert.Equal((uint)ObjectType.PublicKey, left.ObjectType);
            Assert.StartsWith("kmipkit-byok-", left.Name, StringComparison.Ordinal);
            Assert.NotEmpty(left.Why);
        }
    }

    private static int Sent(int port, string operation) =>
        int.Parse(TestServer.Get().Ask($"sent {port} {operation}")["sent ".Length..], Plain);

    [Fact]
    public async Task WhatIsMarkedAsOnceIsNotSentAgain()
    {
        int port = Script("Locate:LostAfter,Locate:LostAfter,Locate:LostAfter");
        using AsyncPool pool = AsyncPool.Open(To(port).WithRetry(Retry.Of(2, TimeSpan.Zero)), 1);
        var locate = new LocateRequest();
        await Assert.ThrowsAnyAsync<KmipException>(() => pool.SendAsync(locate, new Call { SendOnce = true }));
        using (Batch batch = pool.Batch().SendOnce())
        {
            batch.Add(locate);
            await Assert.ThrowsAnyAsync<KmipException>(batch.SendAsync);
        }
        Assert.Equal(2, Sent(port, "Locate"));
        await pool.SendAsync(locate);
        Assert.Equal(4, Sent(port, "Locate"));
    }
}
