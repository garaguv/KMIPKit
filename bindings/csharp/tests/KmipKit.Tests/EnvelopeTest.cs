#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>
/// Envelope encryption through the C library, against the server of the test server that authenticates its Encrypt
/// and Decrypt (it says it is Acme KMS).
/// </summary>
public sealed class EnvelopeTest
{
    private static readonly byte[] Context = System.Text.Encoding.UTF8.GetBytes("table=users;column=iban");

    internal static ClientOptions Options()
    {
        var server = TestServer.Get();
        return server.Options().WithPort(server.IdentityPorts[TestServer.Identities.ToList().IndexOf("acme|Acme KMS|1.0.0")]);
    }

    internal static string KmsKey(Client client)
    {
        Id id = client.CreateAesKey(256).WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Send().UniqueIdentifier!;
        client.Activate(id).Send();
        return id.Text!;
    }

    private static byte[] Bytes(int size) => Enumerable.Range(0, size).Select(i => (byte)i).ToArray();

    [Fact]
    public void ItSaysWhetherItIsClosed()
    {
        var envelope = new Envelope("a-key");
        Assert.False(envelope.IsClosed);
        envelope.Dispose();
        Assert.True(envelope.IsClosed);
    }

    /// <summary>Whoever wrote the data chose the key it names.</summary>
    [Fact]
    public void TheInfoOfSealedDataIsOneLine()
    {
        Assert.Equal(
            @"SealedInfo { Key = k\nkey: \u{2028}x, SegmentSize = 1, HeaderSize = 2, SealedSize = 3, PlaintextSize = 4 }",
            new SealedInfo("k\nkey: \u2028x", 1, 2, 3, 4).ToString());
        Assert.StartsWith("SealedInfo { Key = , ", new SealedInfo(null!, 1, 2, 3, 4).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void TheSettingsTheLimitsAndTheKey()
    {
        using var envelope = new Envelope("a-key");
        Assert.Equal("a-key", envelope.Key);
        Assert.Throws<ArgumentOutOfRangeException>(() => envelope.WithReuseDataKey(1, TimeSpan.FromTicks(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => envelope.WithCacheDataKeys(1, TimeSpan.FromTicks(-1)));
        Assert.Equal(new ulong[] { 0, 1, 1, 1500 }, new[] { 0, 1, 10_000, 15_000_000 }
            .Select(ticks => Envelope.Milliseconds(TimeSpan.FromTicks(ticks))).ToArray());
        Assert.Equal((65536u, 16u, 16u << 20),
            (Envelope.DefaultSegmentSize, Envelope.MinSegmentSize, Envelope.MaxSegmentSize));
        Assert.Equal((1ul << 30, 1ul << 32, 1ul << 40),
            (Envelope.DefaultReuseBytes, Envelope.MaxReuseMessages, Envelope.MaxReuseBytes));
    }

    /// <summary>A read that failed is not an empty document.</summary>
    [Fact]
    public void ANullArrayIsNotEmptyData()
    {
        using var client = Client.Connect(Options());
        using var envelope = new Envelope(KmsKey(client));
        byte[] none = null!;
        Assert.Throws<ArgumentNullException>("data", () => envelope.Seal(client, none, Context));
        Assert.Throws<ArgumentNullException>("sealedData", () => envelope.Open(client, none, Context));
        Assert.Throws<ArgumentNullException>("sealedData", () => envelope.Rewrap(client, none, "another"));
        Assert.Throws<ArgumentNullException>("sealedData", () => Envelope.Info(none));
        Assert.Throws<ArgumentNullException>("sealedKey", () => new BlindIndex(envelope, client, none, Context));
        // An empty one is, and no context is one too, however it is written.
        byte[] empty = envelope.Seal(client, Array.Empty<byte>(), default);
        Assert.Empty(envelope.Open(client, empty, null));
        Assert.Empty(envelope.Open(client, empty.AsSpan(), ReadOnlySpan<byte>.Empty));
    }

    /// <summary>As soon as it is being closed, and it is not closed by what it waits for.</summary>
    [Fact]
    public async Task ItSaysThatItIsBeingClosed()
    {
        using var client = Client.Connect(Options());
        var envelope = new Envelope(KmsKey(client));
        Task closing = Task.CompletedTask;
        Exception? refused = null;
        bool closed = false;
        client.SetTrace(_ =>
        {
            if (refused is null)
            {
                refused = Record.Exception(envelope.Dispose);
                closing = Task.Run(envelope.Dispose);
                closed = SpinWait.SpinUntil(() => envelope.IsClosed, TimeSpan.FromSeconds(10));
            }
        });
        envelope.Seal(client, Bytes(1), Context);
        await closing;
        Assert.IsType<InvalidOperationException>(refused);
        Assert.True(closed);
    }

    [Fact]
    public void EverySizeOpensAndEveryChangeIsRefused()
    {
        using var client = Client.Connect(Options());
        using var envelope = new Envelope(KmsKey(client)).WithSegmentSize(16);
        foreach (int size in new[] { 0, 1, 15, 16, 17, 33, 100 })
        {
            byte[] one = envelope.Seal(client, Bytes(size), Context);
            Assert.Equal(Bytes(size), envelope.Open(client, one, Context));
            SealedInfo info = Envelope.Info(one);
            Assert.Equal((ulong)size, info.PlaintextSize);
            Assert.Equal(16u, info.SegmentSize);
            Assert.Equal((ulong)one.Length, info.SealedSize);
        }
        byte[] sealedData = envelope.Seal(client, Bytes(17), Context);
        for (int bit = 0; bit < sealedData.Length * 8; bit++)
        {
            sealedData[bit / 8] ^= (byte)(1 << (bit % 8));
            var refused = Assert.ThrowsAny<KmipException>(() => envelope.Open(client, sealedData, Context));
            Assert.True(refused.Kind is ErrorKind.Integrity or ErrorKind.Configuration, refused.ToString());
            sealedData[bit / 8] ^= (byte)(1 << (bit % 8));
        }
        var other = Assert.ThrowsAny<KmipException>(() => envelope.Open(client, sealedData, "elsewhere"u8));
        Assert.Equal(ErrorKind.Integrity, other.Kind);
        Assert.Contains("it was changed, or the context or the key", other.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnotherKeyIsAcceptedOnlyWhenSaidAndRewrapMovesTheData()
    {
        using var client = Client.Connect(Options());
        string old = KmsKey(client), rotated = KmsKey(client);
        byte[] sealedData;
        using (var first = new Envelope(old))
        {
            sealedData = first.Seal(client, Bytes(40), Context);
        }
        using var strict = new Envelope(rotated);
        using var accepting = new Envelope(rotated).Accept(old);
        using var any = new Envelope(rotated).AcceptAnyKey();
        Assert.Equal(ErrorKind.Configuration,
            Assert.ThrowsAny<KmipException>(() => strict.Open(client, sealedData, Context)).Kind);
        Assert.Equal(Bytes(40), accepting.Open(client, sealedData, Context));
        Assert.Equal(Bytes(40), any.Open(client, sealedData, Context));
        byte[] rewrapped = accepting.Rewrap(client, sealedData, rotated);
        Assert.Equal(rotated, Envelope.Info(rewrapped).Key);
        Assert.Equal(Bytes(40), strict.Open(client, rewrapped, Context));
    }

    /// <summary>Data that comes when the data keys are cleared, or after 10 seconds.</summary>
    private sealed class Late : MemoryStream
    {
        internal readonly ManualResetEventSlim Reading = new(), Cleared = new();
        internal bool InTime;

        public override int Read(Span<byte> buffer)
        {
            Reading.Set();
            InTime = Cleared.Wait(TimeSpan.FromSeconds(10));
            return 0;
        }
    }

    /// <summary>Data whose reading uses the envelope it is sealed with.</summary>
    private sealed class Inside(Envelope envelope) : MemoryStream
    {
        internal Exception? Setting;
        internal bool Cleared;

        public override int Read(Span<byte> buffer)
        {
            Setting ??= Record.Exception(() => envelope.Accept("another-key"));
            envelope.ClearDataKeys();
            Cleared = true;
            return 0;
        }
    }

    [Fact]
    public void ACallbackUsesTheEnvelopeItIsInAndCannotChangeIt()
    {
        using var client = Client.Connect(Options());
        using var envelope = new Envelope(KmsKey(client));
        using var inside = new Inside(envelope);
        envelope.SealStream(client, inside, System.IO.Stream.Null, Context);
        Assert.True(inside.Cleared);
        Assert.IsType<InvalidOperationException>(inside.Setting);
        // And it is as it was.
        envelope.WithSegmentSize(64);
    }

    [Fact]
    public async Task CommonEnvelopeClearedWhileCallsRun()
    {
        using Pool pool = Pool.Open(Options(), 5);
        using Client client = pool.Acquire();
        using var envelope = new Envelope(KmsKey(client)).WithReuseDataKey(100, TimeSpan.FromHours(1));
        using var late = new Late();
        Task stream = Task.Factory.StartNew(
            () => envelope.SealStream(client, late, System.IO.Stream.Null, Context), TaskCreationOptions.LongRunning);
        Task[] others = Enumerable.Range(0, 4).Select(_ => Task.Factory.StartNew(
            () =>
            {
                using Client own = pool.Acquire();
                while (!stream.IsCompleted)
                {
                    envelope.Seal(own, Bytes(10), Context);
                }
            }, TaskCreationOptions.LongRunning)).ToArray();
        Assert.True(late.Reading.Wait(TimeSpan.FromSeconds(30)));
        // It waits for the calls running.
        Task setting = Task.Factory.StartNew(() => envelope.WithSegmentSize(1024), TaskCreationOptions.LongRunning);
        await Task.Delay(200);
        envelope.ClearDataKeys();
        late.Cleared.Set();
        await Task.WhenAll([stream, setting, .. others]);
        Assert.True(late.InTime, "ClearDataKeys waited for the calls running or for the setting");
    }

    private sealed class Broken : MemoryStream
    {
        public override void Write(ReadOnlySpan<byte> buffer) => throw new IOException("disk full");
    }

    [Fact]
    public void FilesMoveToTheNewKeyAndAStoppedRunGoesOn()
    {
        using var client = Client.Connect(Options());
        string old = KmsKey(client), rotated = KmsKey(client);
        string directory = Directory.CreateTempSubdirectory("kmipkit-rewrap-").FullName;
        try
        {
            var files = new List<string>();
            using (var first = new Envelope(old))
            {
                for (int n = 0; n < 3; n++)
                {
                    string file = Path.Combine(directory, "file" + n);
                    File.WriteAllBytes(file, first.Seal(client, Bytes(40), Context));
                    files.Add(file);
                }
            }
            string broken = Path.Combine(directory, "broken");
            File.WriteAllText(broken, "not sealed data");
            using var envelope = new Envelope(rotated).Accept(old);
            Assert.Equal(1ul, envelope.RewrapFiles(client, files.Take(1).ToList()).Rewrapped);
            var all = new List<string>(files);
            all.Insert(1, broken);
            // One given twice is done, and reported, once.
            all.AddRange([broken, files[0]]);
            RewrapReport report = envelope.RewrapFiles(client, all);
            Assert.Equal(2ul, report.Rewrapped);
            Assert.Equal(1ul, report.Already);
            Assert.Equal(new[] { broken }, report.Failed.Keys.ToArray());
            Assert.Equal(ErrorKind.Integrity, report.Failed[broken].Kind);
            foreach (string file in files)
            {
                Assert.Equal(rotated, Envelope.InfoFile(file).Key);
                Assert.Equal(Bytes(40), envelope.Open(client, File.ReadAllBytes(file), Context));
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private sealed class Fails(Exception failure) : MemoryStream
    {
        public override void Write(ReadOnlySpan<byte> buffer) => throw failure;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CommonEnvelopeStreamFailsWithAnotherCall(bool keeps)
    {
        using var client = Client.Connect(Options());
        using var envelope = new Envelope(KmsKey(client));
        if (keeps)
        {
            envelope.WithReuseDataKey(100, TimeSpan.FromHours(1)).Seal(client, Bytes(5), Context);
        }
        var failure = new KmipException(ErrorKind.InvalidArgument, "of another call");
        KmipException whole = Assert.ThrowsAny<KmipException>(
            () => envelope.SealStream(client, new MemoryStream(Bytes(10)), new Fails(failure), Context));
        Assert.Same(failure, whole.InnerException);
        Assert.Equal(keeps, whole.NothingWasSent);
        Assert.True(failure.NothingWasSent);
    }

    [Fact]
    public void StreamsAndFiles()
    {
        using var client = Client.Connect(Options());
        using var envelope = new Envelope(KmsKey(client)).WithSegmentSize(64);
        byte[] data = Bytes(1000);
        var sealedStream = new MemoryStream();
        envelope.SealStream(client, new MemoryStream(data), sealedStream, Context);
        var opened = new MemoryStream();
        envelope.OpenStream(client, new MemoryStream(sealedStream.ToArray()), opened, Context);
        Assert.Equal(data, opened.ToArray());
        var failed = Assert.Throws<IOException>(() =>
            envelope.OpenStream(client, new MemoryStream(sealedStream.ToArray()), new Broken(), Context));
        Assert.Equal("disk full", failed.Message);

        string directory = Directory.CreateTempSubdirectory("kmipkit-envelope-").FullName;
        try
        {
            string plain = Path.Combine(directory, "plain"), file = Path.Combine(directory, "sealed"),
                target = Path.Combine(directory, "opened");
            File.WriteAllBytes(plain, data);
            envelope.SealFile(client, plain, file, Context);
            envelope.OpenFile(client, file, target, Context);
            Assert.Equal(data, File.ReadAllBytes(target));
            Assert.Equal(1000ul, Envelope.InfoFile(file).PlaintextSize);
            File.WriteAllText(target, "before");
            Assert.Equal(ErrorKind.Integrity,
                Assert.ThrowsAny<KmipException>(() => envelope.OpenFile(client, file, target, "x"u8)).Kind);
            Assert.Equal("before", File.ReadAllText(target));
            Assert.Equal(3, Directory.GetFiles(directory).Length);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void CommonEnvelopeVectors()
    {
        string vectors = Path.Combine(TestServer.RepositoryRoot(), "docs", "envelope", "vectors");
        int checkedLines = 0;
        foreach (string line in File.ReadAllLines(Path.Combine(vectors, "vectors.txt")))
        {
            if (line.StartsWith('#') || line.Trim().Length == 0)
            {
                continue;
            }
            string[] fields = line.Split(' ');
            string file = Path.Combine(vectors, fields[1]);
            if (fields[0] == "invalid")
            {
                Assert.Equal(ErrorKind.Integrity,
                    Assert.ThrowsAny<KmipException>(() => Envelope.Info(File.ReadAllBytes(file))).Kind);
            }
            else
            {
                SealedInfo info = Envelope.InfoFile(file);
                Assert.Equal("vector-kms-key", info.Key);
                Assert.Equal(uint.Parse(fields[2], System.Globalization.CultureInfo.InvariantCulture), info.SegmentSize);
                Assert.Equal((ulong)(fields[6] == "-" ? 0 : fields[6].Length / 2), info.PlaintextSize);
            }
            checkedLines++;
        }
        Assert.True(checkedLines >= 17);
    }

    [Fact]
    public void ASuiteIsWrittenWhenSetAndReadWithoutSaying()
    {
        using var client = Client.Connect(Options());
        string key = KmsKey(client), other = KmsKey(client);
        using var plain = new Envelope(key);
        using var second = new Envelope(key).WithSuite(2).WithSegmentSize(16);
        using var ofOther = new Envelope(other);
        Assert.Equal(1, plain.Seal(client, Bytes(40), Context)[5]);
        byte[] sealedData = second.Seal(client, Bytes(40), Context);
        Assert.Equal(2, sealedData[5]);
        SealedInfo info = Envelope.Info(sealedData);
        Assert.Equal(40ul, info.PlaintextSize);
        Assert.Equal(40ul + 3 * 28, info.SealedSize - info.HeaderSize);
        Assert.Equal(Bytes(40), plain.Open(client, sealedData, Context));
        byte[] moved = plain.Rewrap(client, sealedData, other);
        Assert.Equal(2, moved[5]);
        Assert.Equal(Bytes(40), ofOther.Open(client, moved, Context));
        second.WithSuite(3);
        Assert.Equal(ErrorKind.Configuration,
            Assert.ThrowsAny<KmipException>(() => second.Seal(client, Bytes(1), Context)).Kind);
    }

    [Fact]
    public void TheVectorsOfSuite2OpenThroughAKms()
    {
        static byte[] FromHex(string digits) => digits == "-" ? [] : Convert.FromHexString(digits);
        var server = TestServer.Get();
        ushort port = ushort.Parse(server.Ask("envelope").Split(' ')[1], System.Globalization.CultureInfo.InvariantCulture);
        string vectors = Path.Combine(TestServer.RepositoryRoot(), "docs", "envelope", "vectors", "suite-2");
        using var client = Client.Connect(server.Options().WithPort(port));
        using var envelope = new Envelope("vector-kms-key");
        int opened = 0, refused = 0;
        foreach (string line in File.ReadAllLines(Path.Combine(vectors, "vectors.txt")))
        {
            string[] fields = line.Split(' ');
            if (fields[0] is "#" or "kms-key" or "")
            {
                continue;
            }
            byte[] sealedData = File.ReadAllBytes(Path.Combine(vectors, fields[1]));
            if (fields[0] == "valid")
            {
                Assert.Equal(FromHex(fields[6]), envelope.Open(client, sealedData, FromHex(fields[5])));
                opened++;
            }
            else
            {
                byte[] context = FromHex(fields[2]);
                Assert.Equal(ErrorKind.Integrity,
                    Assert.ThrowsAny<KmipException>(() => envelope.Open(client, sealedData, context)).Kind);
                refused++;
            }
        }
        Assert.Equal((11, 19), (opened, refused));
    }

    /// <summary>The same bytes in two sealed values when they share a data key.</summary>
    private static byte[] KeyPart(byte[] sealedData) => sealedData[76..(int)Envelope.Info(sealedData).HeaderSize];

    [Fact]
    public void DataKeysAreKeptUpToTheirBytesAndUntilCleared()
    {
        using var client = Client.Connect(Options());
        string key = KmsKey(client);
        using var envelope = new Envelope(key).WithReuseDataKey(100, TimeSpan.FromHours(1)).WithReuseDataKeyBytes(20)
            .WithCacheDataKeys(100, TimeSpan.FromHours(1));
        byte[] first = envelope.Seal(client, Bytes(10), Context), second = envelope.Seal(client, Bytes(10), Context);
        byte[] third = envelope.Seal(client, Bytes(10), Context);
        Assert.Equal(KeyPart(first), KeyPart(second));
        Assert.NotEqual(KeyPart(first), KeyPart(third));
        envelope.Open(client, first, Context);
        client.Retire(key, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        // The window docs/envelope.md warns of: until it is cleared.
        Assert.Equal(Bytes(10), envelope.Open(client, second, Context));
        envelope.ClearDataKeys();
        var refused = Assert.ThrowsAny<KmipException>(() => envelope.Open(client, second, Context));
        Assert.Equal(ErrorKind.Server, refused.Kind);
    }

    [Fact]
    public void CommonEnvelopeTimeUnderAMillisecond()
    {
        using var client = Client.Connect(Options());
        using var envelope = new Envelope(KmsKey(client)).WithReuseDataKey(200, TimeSpan.FromMilliseconds(0.9));
        var keys = new HashSet<string>();
        var time = Stopwatch.StartNew();
        while (keys.Add(Convert.ToHexString(KeyPart(envelope.Seal(client, [], [])))))
        {
            Assert.True(time.Elapsed < TimeSpan.FromSeconds(10), "no data key was used twice");
        }
    }

    [Fact]
    public void ThreadsShareAnEnvelopeAndAPool()
    {
        string key;
        using (var client = Client.Connect(Options()))
        {
            key = KmsKey(client);
        }
        using var pool = Pool.Open(Options(), 3);
        using var envelope = new Envelope(key).WithReuseDataKey(5, TimeSpan.FromMinutes(1))
            .WithCacheDataKeys(5, TimeSpan.FromMinutes(1));
        Parallel.For(0, 6, new ParallelOptions { MaxDegreeOfParallelism = 6 }, _ =>
        {
            for (int i = 0; i < 10; i++)
            {
                using var client = pool.Acquire();
                byte[] sealedData = envelope.Seal(client, Bytes(i), Context);
                Assert.Equal(Bytes(i), envelope.Open(client, sealedData, Context));
            }
        });
    }
}
