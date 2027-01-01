#nullable enable

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The objects of a server moved to another (docs/transfer.md), between two of the test server.</summary>
public class TransferTest
{
    /// <summary>The ports of a source and a target that have <paramref name="how"/> (docs/testing.md).</summary>
    internal static string[] Servers(string how) => TestServer.Get().Ask($"transfer {how}").Split(' ')[1..];

    internal static int Holds(string port) =>
        int.Parse(TestServer.Get().Ask($"holds {port}").Split(' ')[1], CultureInfo.InvariantCulture);

    private static Client Connect(string port) =>
        Client.Connect(TestServer.Get().Options().WithPort(int.Parse(port, CultureInfo.InvariantCulture)));

    private static TransferredObject Of(TransferReport report, string id) =>
        report.Objects.Single(it => it.SourceId == id);

    [Theory]
    [InlineData("import", TransferWay.Import)]
    [InlineData("register", TransferWay.Register)]
    public void TheObjectsAreMoved(string how, TransferWay way)
    {
        string[] ports = Servers(how);
        string journal = Path.Combine(Path.GetTempPath(), $"kmipkit-{Guid.NewGuid()}.journal");
        using Client source = Connect(ports[0]);
        using Client target = Connect(ports[1]);
        try
        {
            TransferOptions options = new TransferOptions().WithEverything().WithWrappingKey("kek-source", "kek-target");
            TransferReport rehearsal = Transfer.Run(source, target, "old", journal, options.WithDryRun());
            Assert.True(rehearsal.DryRun);
            Assert.Equal(TransferOutcome.WouldMove, Of(rehearsal, "aes").Outcome);
            Assert.Equal(1, Holds(ports[1]));
            Assert.False(File.Exists(journal));

            TransferReport report = Transfer.Run(source, target, "old", journal, options.WithDryRun(false));
            Assert.Equal("old", report.Source);
            Assert.Null(report.Stopped);
            Assert.False(report.Complete);
            TransferredObject aes = Of(report, "aes");
            Assert.Equal((TransferOutcome.Moved, way, TransferMaterial.Wrapped),
                (aes.Outcome, aes.Way!.Value, aes.Material!.Value));
            Assert.Equal("Symmetric Key", aes.ObjectType);
            Assert.Contains("State", aes.Compared);
            Assert.Equal(TransferMaterial.Public, Of(report, "rsa-public").Material);
            TransferredObject hsm = Of(report, "hsm-only");
            Assert.Equal(TransferOutcome.NotMoved, hsm.Outcome);
            Assert.Null(hsm.TargetId);
            Assert.Contains(hsm.Reason!, report.Text, StringComparison.Ordinal);
            Assert.Contains($"\r\naes,{aes.TargetId},Symmetric Key,", report.Csv, StringComparison.Ordinal);
            Assert.Contains("\"outcome\": \"moved\"", report.Json, StringComparison.Ordinal);

            int held = Holds(ports[1]);
            options.Everything = false;
            TransferReport again = Transfer.Run(source, target, "old", journal, options.WithOnly(["aes"]));
            Assert.True(again.Complete);
            Assert.Equal(TransferOutcome.AlreadyThere, Of(again, "aes").Outcome);
            Assert.Equal(held, Holds(ports[1]));
            Assert.Empty(Transfer.Run(source, target, "old", journal, options.WithOnly([])).Objects);
        }
        finally
        {
            File.Delete(journal);
        }
    }

    /// <summary>Two at once, each in one direction, do not wait for each other.</summary>
    [Fact]
    public async Task TransfersInOppositeDirections()
    {
        string[] ports = Servers("import");
        Client a = Connect(ports[0]), b = Connect(ports[1]);
        void Often(Client source, Client target)
        {
            for (int time = 0; time < 5000; time++)
            {
                // A name that is refused, before anything is asked.
                Assert.ThrowsAny<KmipException>(() => Transfer.Run(source, target, "a b", "old.journal", new TransferOptions { Everything = true }));
            }
        }
        Task both = Task.WhenAll(
            Task.Factory.StartNew(() => Often(a, b), TaskCreationOptions.LongRunning),
            Task.Factory.StartNew(() => Often(b, a), TaskCreationOptions.LongRunning));
        // Before they are closed, which would wait too.
        Assert.True(both == await Task.WhenAny(both, Task.Delay(TimeSpan.FromMinutes(1))), "the transfers wait for each other");
        await both;
        a.Dispose();
        b.Dispose();
    }

    private sealed class Calling : ITransport
    {
        internal Action? Call { get; set; }

        public byte[] Exchange(byte[] request)
        {
            Call!();
            return Kmip.Respond(new Handler(), request).Bytes;
        }
    }

    /// <summary>It is refused at once, and does not wait for the other client, whichever is the first.</summary>
    [Fact]
    public async Task ATransferInACallbackOfAClientDoesNotWaitForTheOther()
    {
        TestServer.EnsureLibraryLoaded();
        Calling[] transports = [new(), new()];
        using Client a = Client.Over(transports[0], KmipVersion.V2_1), b = Client.Over(transports[1], KmipVersion.V2_1);
        Client[] clients = [a, b];
        foreach (int inside in new[] { 0, 1 })
        {
            using var held = new ManualResetEventSlim();
            using var done = new ManualResetEventSlim();
            bool inTime = false;
            transports[1 - inside].Call = () =>
            {
                held.Set();
                inTime = done.Wait(TimeSpan.FromSeconds(10));
            };
            Exception?[] refused = [null, null];
            transports[inside].Call = () =>
            {
                refused[0] = Record.Exception(() => Transfer.Run(a, b, "old", "old.journal", new TransferOptions { Everything = true }));
                refused[1] = Record.Exception(() => Transfer.Run(b, a, "old", "old.journal", new TransferOptions { Everything = true }));
                done.Set();
            };
            Task other = Task.Run(() =>
            {
                try
                {
                    clients[1 - inside].Send(new QueryRequest());
                }
                finally
                {
                    held.Set();
                }
            });
            held.Wait();
            clients[inside].Send(new QueryRequest());
            await other;
            Assert.True(inTime);
            Assert.All(refused, one => Assert.IsType<InvalidOperationException>(one));
        }
    }

    [Fact]
    public void WhatNoObjectCanGoWithoutIsAnError()
    {
        string[] ports = Servers("import");
        string journal = Path.Combine(Path.GetTempPath(), $"kmipkit-{Guid.NewGuid()}.journal");
        using Client source = Connect(ports[0]);
        using Client target = Connect(ports[1]);
        ErrorKind Kind(Client to, string name, TransferOptions options) => Assert.ThrowsAny<KmipException>(
            () => Transfer.Run(source, to, name, journal, options)).Kind;
        try
        {
            Assert.Equal(ErrorKind.Configuration, Kind(target, "a b", new TransferOptions { Everything = true }));
            Assert.Equal(ErrorKind.InvalidArgument, Kind(source, "old", new TransferOptions { Everything = true }));
            Assert.Equal(ErrorKind.InvalidArgument,
                Kind(target, "old", new TransferOptions { Everything = true, WrappingKeyInSource = "kek-source" }));
            Assert.Equal(ErrorKind.Configuration,
                Kind(target, "old", new TransferOptions().WithEverything().WithWrappingKey("aes", "kek-target")));
            Assert.Throws<ArgumentNullException>(() => Transfer.Run(
                source, target, "old", journal, new TransferOptions { Only = ["aes", null!] }));
        }
        finally
        {
            File.Delete(journal);
        }
    }
}
