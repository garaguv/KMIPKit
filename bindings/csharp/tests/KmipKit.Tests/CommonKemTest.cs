#nullable enable

using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>The common tests (<see cref="CommonCasesTest"/>) of an AES key that two sides have from a KEM.</summary>
public sealed class CommonKemTest
{
    static CommonKemTest() => TestServer.EnsureLibraryLoaded();

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;
    private static readonly byte[] Iv = Enumerable.Repeat((byte)7, 12).ToArray();

    private static CryptographicParameters Gcm() => new()
    {
        CryptographicAlgorithm = CryptographicAlgorithm.Aes,
        BlockCipherMode = BlockCipherMode.Gcm,
        TagLength = 16,
    };

    private static int Script(string script) =>
        int.Parse(TestServer.Get().Ask("script " + script)["script ".Length..], Plain);

    private static ClientOptions To(int port, string script) =>
        TestServer.Get().Options().WithPort(port)
            .WithVersion(script.StartsWith("KEM", System.StringComparison.Ordinal) ? KmipVersion.V3_0 : KmipVersion.V2_1);

    private static int Sent(int port, string operation) =>
        int.Parse(TestServer.Get().Ask($"sent {port} {operation}")["sent ".Length..], Plain);

    /// <summary>An ML-KEM pair, active: the public key and the private one.</summary>
    private static (Id Public, Id Private) Pair(Client client)
    {
        CreateKeyPairResponse pair = client.Send(new CreateKeyPairRequest
        {
            CommonAttributes = new Attributes().AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.MlKem768),
            PrivateKeyAttributes = new Attributes().AddUsage(CryptographicUsageMask.KeyAgreement),
            PublicKeyAttributes = new Attributes().AddUsage(CryptographicUsageMask.KeyAgreement),
        });
        client.Activate(pair.PublicKeyUniqueIdentifier!).Send();
        client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
        return (pair.PublicKeyUniqueIdentifier!, pair.PrivateKeyUniqueIdentifier!);
    }

    private static void Talk(Client client, SharedKey sent, SharedKey got)
    {
        Assert.Empty(sent.Left);
        Assert.Empty(got.Left);
        Assert.Empty(got.Encapsulated);
        Assert.NotEqual(sent.Key, got.Key);
        EncryptResponse said = client.Send(new EncryptRequest
        {
            UniqueIdentifier = sent.Key, CryptographicParameters = Gcm(), IvCounterNonce = Iv, Data = "an order"u8.ToArray(),
        });
        DecryptResponse heard = client.Send(new DecryptRequest
        {
            UniqueIdentifier = got.Key,
            CryptographicParameters = Gcm(),
            IvCounterNonce = Iv,
            Data = said.Data!,
            AuthenticatedEncryptionTag = said.AuthenticatedEncryptionTag,
        });
        Assert.Equal("an order"u8.ToArray(), heard.Data);
    }

    [Fact]
    public async Task CommonKemKeyTheSameOnBothSides()
    {
        foreach (string[] row in Rows("kem_key_the_same_on_both_sides"))
        {
            int port = Script(row[0]);
            int bits = int.Parse(row[1], Plain);
            byte[] information = Unhex(row[2]);
            using Client client = Client.Connect(To(port, row[0]));
            using AsyncPool pool = AsyncPool.Open(To(port, row[0]), 1);
            (Id open, Id secret) = Pair(client);
            SharedKey sent = client.EncapsulateAesKey(open, bits, information);
            Assert.Equal(open, sent.KemKey);
            Talk(client, sent, client.DecapsulateAesKey(secret, sent.Encapsulated, bits, information));
            Assert.Equal(2, Sent(port, "Destroy"));
            sent = await pool.EncapsulateAesKeyAsync(open, bits, information);
            Talk(client, sent, await pool.DecapsulateAesKeyAsync(secret, sent.Encapsulated, bits, information));
            Assert.Equal(4, Sent(port, "Destroy"));
        }
    }

    [Fact]
    public void CommonKemKeyOfFixedBytes()
    {
        foreach (string[] row in Rows("kem_key_of_fixed_bytes"))
        {
            using Client client = Client.Connect(To(Script(row[0]), row[0]));
            byte[] given = Enumerable.Repeat((byte)7, 1088).ToArray();
            SharedKey got = client.DecapsulateAesKey(
                Pair(client).Private, given, int.Parse(row[1], Plain), Unhex(row[2]));
            EncryptResponse said = client.Send(new EncryptRequest
            {
                UniqueIdentifier = got.Key, CryptographicParameters = Gcm(), IvCounterNonce = Iv, Data = "an order"u8.ToArray(),
            });
            Assert.Equal(Unhex(row[3]), said.Data!.Concat(said.AuthenticatedEncryptionTag!));
        }
    }

    [Fact]
    public void CommonKemKeySaysWhatIsLeft()
    {
        foreach (string[] row in Rows("kem_key_says_what_is_left"))
        {
            using Client client = Client.Connect(To(Script(row[0]), row[0]));
            Id open = Pair(client).Public;
            IReadOnlyList<Left> left;
            if (row[1] == "key")
            {
                left = client.EncapsulateAesKey(open, 256, [1]).Left;
            }
            else
            {
                ErrorValues values =
                    Assert.ThrowsAny<KmipException>(() => client.EncapsulateAesKey(open, 256, [1])).Values!;
                Assert.True(values.Interrupted);
                left = values.Left;
                Assert.Equal(left.Count == 0, values.MayRepeat);
            }
            Assert.All(left, each =>
            {
                Assert.True(each.Object is not null && each.Sure && each.Why.Length != 0);
                Assert.StartsWith("kmipkit-kem-", each.Name);
            });
            Assert.Equal(row[2] == "-" ? [] : [ObjectType.SecretData], left.Select(each => each.ObjectType));
        }
    }

    [Fact]
    public void CommonKemKeyRefusedBeforeSending()
    {
        foreach (string[] row in Rows("kem_key_refused_before_sending"))
        {
            int port = Script(row[0]);
            int bits = int.Parse(row[1], Plain);
            byte[] information = Unhex(row[2]);
            using Client client = Client.Connect(To(port, row[0]));
            var given = new byte[int.Parse(row[3], Plain)];
            Assert.True(Assert.ThrowsAny<KmipException>(
                () => client.DecapsulateAesKey("key", given, bits, information)).NothingWasSent);
            if (row[4] == "both")
            {
                Assert.True(Assert.ThrowsAny<KmipException>(
                    () => client.EncapsulateAesKey("key", bits, information)).NothingWasSent);
            }
            Assert.Throws<System.ArgumentOutOfRangeException>(
                () => client.EncapsulateAesKey("key", 256, "orders"u8.ToArray(), usage: 0));
            Assert.Equal(0, Sent(port, "Encapsulate") + Sent(port, "Decapsulate"));
        }
    }
}
