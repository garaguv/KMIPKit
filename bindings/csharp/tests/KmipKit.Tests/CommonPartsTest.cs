#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>The common tests (<see cref="CommonCasesTest"/>) of data in parts.</summary>
public sealed class CommonPartsTest
{
    static CommonPartsTest() => TestServer.EnsureLibraryLoaded();

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;
    private static readonly byte[] Iv = Enumerable.Repeat((byte)7, 12).ToArray();

    private static CryptographicParameters Gcm() => new() { BlockCipherMode = BlockCipherMode.Gcm, TagLength = 16 };

    private static CryptographicParameters Sha256() => new() { HashingAlgorithm = HashingAlgorithm.Sha256 };

    private static CryptographicParameters Rsa() => new()
    {
        PaddingMethod = PaddingMethod.Pkcs1V1_5,
        HashingAlgorithm = HashingAlgorithm.Sha256,
        DigitalSignatureAlgorithm = DigitalSignatureAlgorithm.Sha256WithRsaEncryption,
    };

    private static int Script(string script) =>
        int.Parse(TestServer.Get().Ask("script " + script)["script ".Length..], Plain);

    private static ClientOptions To(int port) =>
        TestServer.Get().Options().WithPort(port).WithVersion(KmipVersion.V2_1);

    private static int Hashes(int port) =>
        int.Parse(TestServer.Get().Ask($"sent {port} Hash")["sent ".Length..], Plain);

    private static List<byte[]> Cut(byte[] data, int pieces) =>
        data.Chunk((data.Length + pieces - 1) / pieces).ToList();

    private static EncryptRequest Encrypting(Id key) =>
        new() { UniqueIdentifier = key, CryptographicParameters = Gcm(), IvCounterNonce = Iv };

    private static DecryptRequest Decrypting(Id key, byte[] tag) => new()
    {
        UniqueIdentifier = key,
        CryptographicParameters = Gcm(),
        IvCounterNonce = Iv,
        AuthenticatedEncryptionTag = tag,
    };

    private static HashRequest Hashing() => new() { CryptographicParameters = Sha256() };

    private static T All<T>(Parts<T> begun, List<byte[]> pieces) where T : Response
    {
        using Parts<T> parts = begun;
        pieces.ForEach(parts.Add);
        return parts.Finish();
    }

    private static async Task<T> All<T>(AsyncParts<T> begun, List<byte[]> pieces) where T : Response
    {
        using AsyncParts<T> parts = begun;
        foreach (byte[] piece in pieces)
        {
            await parts.AddAsync(piece);
        }
        return await parts.FinishAsync();
    }

    private static Id Active(Client client, Id? id)
    {
        client.Activate(id!).Send();
        return id!;
    }

    private static async Task GivesWhatOneRequestGives(AsyncClient? later, Client client, byte[] data, int count)
    {
        List<byte[]> pieces = Cut(data, count);
        Id key = Active(client, client.CreateAesKey(256, KeyPurpose.Encrypt).Send().UniqueIdentifier);
        Id macKey = Active(client, client.CreateHmacKey(HashingAlgorithm.Sha256, 256).Send().UniqueIdentifier);
        CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048, KeyPurpose.Sign).Send();
        Id secret = Active(client, pair.PrivateKeyUniqueIdentifier);
        Id shared = Active(client, pair.PublicKeyUniqueIdentifier);
        EncryptRequest whole = Encrypting(key);
        whole.Data = data;
        EncryptResponse once = client.Send(whole);
        byte[] tag = once.AuthenticatedEncryptionTag!;

        var ciphertext = new List<byte>();
        EncryptResponse sealedEnd;
        var plaintext = new List<byte>();
        DecryptResponse opened;
        if (later is null)
        {
            using EncryptParts parts = client.EncryptParts(Encrypting(key));
            pieces.ForEach(piece => ciphertext.AddRange(parts.Add(piece)));
            sealedEnd = parts.Finish();
            parts.Dispose();
            using DecryptParts opening = client.DecryptParts(Decrypting(key, tag));
            Cut(once.Data!, count).ForEach(piece => plaintext.AddRange(opening.Add(piece).UnverifiedBytes()));
            opened = opening.Finish();
        }
        else
        {
            using AsyncEncryptParts parts = later.EncryptParts(Encrypting(key));
            foreach (byte[] piece in pieces)
            {
                ciphertext.AddRange(await parts.AddAsync(piece));
            }
            sealedEnd = await parts.FinishAsync();
            using AsyncDecryptParts opening = later.DecryptParts(Decrypting(key, tag));
            foreach (byte[] piece in Cut(once.Data!, count))
            {
                plaintext.AddRange((await opening.AddAsync(piece)).UnverifiedBytes());
            }
            opened = await opening.FinishAsync();
        }
        ciphertext.AddRange(sealedEnd.Data ?? []);
        plaintext.AddRange(opened.Data ?? []);
        Assert.Equal(once.Data, ciphertext.ToArray());
        Assert.Equal(tag, sealedEnd.AuthenticatedEncryptionTag);
        Assert.Equal(data, plaintext.ToArray());

        HashRequest hash = Hashing();
        hash.Data = data;
        byte[] digest = client.Send(hash).Data!;
        byte[] mac = client.Send(new MacRequest { UniqueIdentifier = macKey, Data = data }).MacData!;
        var maced = new MacRequest { UniqueIdentifier = macKey };
        var verified = new MacVerifyRequest { UniqueIdentifier = macKey, MacData = mac };
        var sign = new SignRequest { UniqueIdentifier = secret, CryptographicParameters = Rsa() };
        var verify = new SignatureVerifyRequest { UniqueIdentifier = shared, CryptographicParameters = Rsa() };
        Assert.Equal(digest, (later is null
            ? All(client.HashParts(Hashing()), pieces) : await All(later.HashParts(Hashing()), pieces)).Data);
        Assert.Equal(mac, (later is null
            ? All(client.MacParts(maced), pieces) : await All(later.MacParts(maced), pieces)).MacData);
        Assert.Equal(ValidityIndicator.Valid, (later is null
            ? All(client.MacVerifyParts(verified), pieces)
            : await All(later.MacVerifyParts(verified), pieces)).ValidityIndicator);
        verify.SignatureData = (later is null
            ? All(client.SignParts(sign), pieces) : await All(later.SignParts(sign), pieces)).SignatureData;
        Assert.Equal(ValidityIndicator.Valid, (later is null
            ? All(client.SignatureVerifyParts(verify), pieces)
            : await All(later.SignatureVerifyParts(verify), pieces)).ValidityIndicator);
    }

    [Fact]
    public async Task CommonPartsGiveWhatOneRequestGives()
    {
        foreach (string[] row in Rows("parts_give_what_one_request_gives"))
        {
            ClientOptions options = To(Script(row[0]));
            using Client client = Client.Connect(options);
            using AsyncPool pool = AsyncPool.Open(options, 1);
            using AsyncClient later = await pool.AcquireAsync();
            foreach (AsyncClient? way in new[] { null, later })
            {
                await GivesWhatOneRequestGives(way, client, Unhex(row[2]), int.Parse(row[1], Plain));
            }
        }
    }

    [Fact]
    public void CommonPartsOfNothing()
    {
        foreach (string[] row in Rows("parts_of_nothing"))
        {
            foreach (List<byte[]> pieces in new List<byte[]>[] { [], [[]] })
            {
                int port = Script(row[0]);
                using Client client = Client.Connect(To(port));
                Assert.Equal(Unhex(row[1]), All(client.HashParts(Hashing()), pieces).Data);
                Assert.Equal(1, Hashes(port));
            }
        }
    }

    [Fact]
    public void CommonPartsClosedByAnError()
    {
        foreach (string[] row in Rows("parts_closed_by_an_error"))
        {
            int port = Script(row[0]);
            using Client client = Client.Connect(
                To(port).WithRetry(Retry.Of(2, TimeSpan.Zero).WithAlso(Operation.Hash)));
            using Parts<HashResponse> parts = client.HashParts(Hashing());
            parts.Add([1]);
            ErrorValues of = Assert.ThrowsAny<KmipException>(() => parts.Add([2])).Values!;
            Assert.True(of.Interrupted && of.MayRepeat);
            Assert.Empty(of.Left);
            Assert.Equal(Operation.Hash, of.During);
            Assert.True(Assert.ThrowsAny<KmipException>(() => parts.Add([3])).NothingWasSent);
            Assert.True(Assert.ThrowsAny<KmipException>(() => parts.Finish()).NothingWasSent);
            Assert.Equal(int.Parse(row[1], Plain), Hashes(port));
        }
    }

    [Fact]
    public void CommonPartsDecryptedAreUnverified()
    {
        foreach (string[] row in Rows("parts_decrypted_are_unverified"))
        {
            using Client client = Client.Connect(To(Script(row[0])));
            Id key = Active(client, client.CreateAesKey(256, KeyPurpose.Encrypt).Send().UniqueIdentifier);
            EncryptRequest whole = Encrypting(key);
            whole.Data = Unhex(row[1]);
            byte[] ciphertext = client.Send(whole).Data!;
            using DecryptParts parts = client.DecryptParts(Decrypting(key, new byte[16]));
            foreach (byte[] piece in Cut(ciphertext, 2))
            {
                Unverified given = parts.Add(piece);
                Assert.Equal("<unverified>", given.ToString());
            }
            Assert.ThrowsAny<KmipException>(() => parts.Finish());
        }
    }

    [Fact]
    public void CommonPartsSayAMissingResult()
    {
        foreach (string[] row in Rows("parts_say_a_missing_result"))
        {
            using Client client = Client.Connect(To(Script(row[0])));
            Id key = Active(client, client.CreateHmacKey(HashingAlgorithm.Sha256, 256).Send().UniqueIdentifier);
            using Parts<MacResponse> parts = client.MacParts(new MacRequest { UniqueIdentifier = key });
            parts.Add([1]);
            KmipException missing = Assert.ThrowsAny<KmipException>(() => parts.Finish());
            Assert.True(missing.Values!.Interrupted);
            Assert.Contains(System.Text.Encoding.UTF8.GetString(Unhex(row[1])), missing.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void CommonPartsRefuseTheClientMeanwhile()
    {
        foreach (string[] row in Rows("parts_refuse_the_client_meanwhile"))
        {
            Client client = Client.Connect(To(Script(row[0])));
            Parts<HashResponse> parts = client.HashParts(Hashing());
            parts.Add([1]);
            KmipException refused = Assert.ThrowsAny<KmipException>(() => client.Send(new QueryRequest()));
            Assert.Equal(ErrorKind.InvalidArgument, refused.Kind);
            Assert.True(refused.NothingWasSent);
            parts.Dispose();
            client.Send(new QueryRequest());
            parts = client.HashParts(Hashing());
            client.Dispose();
            Assert.ThrowsAny<Exception>(() => parts.Add([1]));
            parts.Dispose();
            parts.Dispose();
        }
    }

    /// <summary>They are closed: nothing is sent.</summary>
    private static void AreClosed(Parts<HashResponse> parts)
    {
        Assert.True(Assert.ThrowsAny<KmipException>(() => parts.Add([9])).NothingWasSent);
        Assert.True(Assert.ThrowsAny<KmipException>(() => parts.Finish()).NothingWasSent);
        parts.Dispose();
    }

    private static async Task AreClosed(AsyncParts<HashResponse> parts)
    {
        Assert.True((await Assert.ThrowsAnyAsync<KmipException>(() => parts.AddAsync([9]))).NothingWasSent);
        Assert.True((await Assert.ThrowsAnyAsync<KmipException>(() => parts.FinishAsync())).NothingWasSent);
        parts.Dispose();
    }

    [Fact]
    public async Task CommonPartsClosedByACancellation()
    {
        foreach (string[] row in Rows("parts_closed_by_a_cancellation"))
        {
            int port = Script(row[0]);
            using AsyncPool pool = AsyncPool.Open(To(port), 1);
            using AsyncClient client = await pool.AcquireAsync();
            AsyncParts<HashResponse> parts = client.HashParts(Hashing());
            await parts.AddAsync([1]);
            await parts.AddAsync([2]);
            Task<QueryResponse> asked = client.SendAsync(new QueryRequest());
            using var stop = new CancellationTokenSource();
            Task lost = parts.AddAsync([3], stop.Token);
            await Task.Delay(50);
            await stop.CancelAsync();
            var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lost);
            Assert.True(Assert.IsAssignableFrom<KmipException>(cancelled.InnerException).Values!.Interrupted);
            await asked;
            await AreClosed(parts);
            // One that is cancelled before it begins.
            AsyncParts<HashResponse> others = client.HashParts(Hashing());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => others.AddAsync([1], stop.Token));
            await AreClosed(others);
            Assert.Equal(int.Parse(row[1], Plain), Hashes(port));
        }
    }

    [Fact]
    public async Task CommonAsyncPoolClosedWithPartsKept()
    {
        foreach (string[] row in Rows("async_pool_closed_with_parts_kept"))
        {
            AsyncPool pool = AsyncPool.Open(To(Script(row[0])), 1);
            AsyncParts<HashResponse> parts = (await pool.AcquireAsync()).HashParts(Hashing());
            await parts.AddAsync([1]);
            Task<QueryResponse> waiting = pool.SendAsync(new QueryRequest());
            await pool.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(20));
            KmipException refused = await Assert.ThrowsAnyAsync<KmipException>(() => waiting);
            Assert.True(refused.Kind == ErrorKind.Configuration && refused.NothingWasSent);
            parts.Dispose();
        }
    }

    [Fact]
    public async Task CommonPartsClosedByWhatWasNotAdded()
    {
        foreach (string[] row in Rows("parts_closed_by_what_was_not_added"))
        {
            int port = Script(row[0]);
            using Client client = Client.Connect(To(port));
            using AsyncPool pool = AsyncPool.Open(To(port), 1);
            using AsyncClient later = await pool.AcquireAsync();
            foreach (Action<Parts<HashResponse>> what in new Action<Parts<HashResponse>>[]
            {
                parts => parts.File("there-is-none"), parts => parts.File("there-is-none", -1),
                parts => parts.File(null!), parts => parts.Add(null!),
            })
            {
                Parts<HashResponse> parts = client.HashParts(Hashing());
                parts.Add([1]);
                Assert.ThrowsAny<Exception>(() => what(parts));
                AreClosed(parts);
            }
            foreach (Func<AsyncParts<HashResponse>, Task> what in new Func<AsyncParts<HashResponse>, Task>[]
            {
                parts => parts.FileAsync("there-is-none"), parts => parts.FileAsync("there-is-none", -1),
                parts => parts.FileAsync(null!), parts => parts.AddAsync(null!),
            })
            {
                AsyncParts<HashResponse> parts = later.HashParts(Hashing());
                await parts.AddAsync([1]);
                await Assert.ThrowsAnyAsync<Exception>(() => what(parts));
                await AreClosed(parts);
            }
            Assert.Equal(int.Parse(row[1], Plain), Hashes(port));
        }
    }

    /// <summary>Whichever goes first, the connection is back, and the next one can use it.</summary>
    [Fact]
    public void PartsAndClientBothLeftToTheCollector()
    {
        ClientOptions options = To(Script("Streams"));
        using Pool pool = Pool.Open(options, 1);
        using AsyncPool later = AsyncPool.Open(options, 1);
        for (int turn = 0; turn < 5; turn++)
        {
            Lose(pool);
            Lose(later);
            for (int i = 0; i < 500 && (pool.Idle < 1 || later.Idle < 1); i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                Thread.Sleep(10);
            }
            Assert.Equal((1, 1), ((int)pool.Idle, (int)later.Idle));
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Lose(Pool pool)
    {
        Parts<HashResponse> parts = pool.Acquire().HashParts(Hashing());
        parts.Add([1]);
        parts.Add([2]);
    }

    /// <summary>On a thread of its own, whose stack keeps nothing.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Lose(AsyncPool pool)
    {
        var alone = new Thread(() =>
        {
            AsyncParts<HashResponse> parts = pool.AcquireAsync().GetAwaiter().GetResult().HashParts(Hashing());
            parts.AddAsync([1]).GetAwaiter().GetResult();
            parts.AddAsync([2]).GetAwaiter().GetResult();
        });
        alone.Start();
        alone.Join();
    }
}
