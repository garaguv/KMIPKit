#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>
/// The common tests (<see cref="CommonCasesTest"/>) of the calls that programs use most: those of the cases
/// <c>shortcut_...</c>.
/// </summary>
public sealed class CommonShortcutsTest
{
    static CommonShortcutsTest() => TestServer.EnsureLibraryLoaded();

    private const uint Uses = CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt;

    internal static int Number(string text) => int.Parse(text, CultureInfo.InvariantCulture);

    internal static byte[] Text(string text) => System.Text.Encoding.UTF8.GetBytes(text);

    /// <summary>A client and an asynchronous pool of a new server, which does what the words say.</summary>
    internal sealed class On : IDisposable
    {
        internal On(string words, string? groups = null)
        {
            int port = Number(TestServer.Get().Ask("shortcuts " + words)["shortcuts ".Length..]);
            ClientOptions options = TestServer.Get().Options().WithPort(port).WithVersion(
                words == "post-quantum" || words.Contains("3.0", StringComparison.Ordinal) ? KmipVersion.V3_0 : KmipVersion.V2_1);
            if (groups is not null)
            {
                options = options.WithGroups(groups);
            }
            Client = Client.Connect(options);
            Pool = AsyncPool.Open(options, 1);
        }

        /// <summary>That of the post-quantum keys: null without an OpenSSL that has them.</summary>
        internal static On? PostQuantum() =>
            TestServer.Get().Ask("shortcuts post-quantum") == "shortcuts 0" ? null : new On("post-quantum");

        internal Client Client { get; }

        internal AsyncPool Pool { get; }

        public void Dispose()
        {
            Client.Dispose();
            Pool.Dispose();
        }
    }

    internal static async Task<KmipException> Refused(ErrorKind kind, string words, Func<Task> call)
    {
        KmipException error = await Assert.ThrowsAnyAsync<KmipException>(call);
        Assert.Equal(kind, error.Kind);
        Assert.Contains(words.Replace('_', ' '), error.Message, StringComparison.Ordinal);
        return error;
    }

    /// <summary>ChaCha20-Poly1305 is not of FIPS.</summary>
    private static bool NotHere(string name) => name != "AES" && Kmip.FipsState().InUse;

    private static uint AlgorithmOf(string name) =>
        name == "AES" ? CryptographicAlgorithm.Aes : CryptographicAlgorithm.ChaCha20Poly1305;

    private static async Task<EncryptedData> Encrypt(On on, bool later, string name, Id key, byte[] data)
    {
        byte[] with = Text("for 42");
        if (later)
        {
            var call = name == "AES" ? on.Pool.EncryptAesGcm(key, data) : on.Pool.EncryptChaCha20Poly1305(key, data);
            return await call.WithAdditionalData(with).Send();
        }
        var now = name == "AES" ? on.Client.EncryptAesGcm(key, data) : on.Client.EncryptChaCha20Poly1305(key, data);
        return now.WithAdditionalData(with).Send();
    }

    private static async Task<byte[]> Decrypt(On on, bool later, string name, EncryptedData made, string? with)
    {
        if (later)
        {
            var call = name == "AES" ? on.Pool.DecryptAesGcm(made) : on.Pool.DecryptChaCha20Poly1305(made);
            return await call.WithAdditionalData(Text(with!)).Send();
        }
        var now = name == "AES" ? on.Client.DecryptAesGcm(made) : on.Client.DecryptChaCha20Poly1305(made);
        return (with is null ? now : now.WithAdditionalData(Text(with))).Send();
    }

    internal static byte[] Changed(byte[] bytes)
    {
        byte[] other = (byte[])bytes.Clone();
        other[0] ^= 1;
        return other;
    }

    [Fact]
    public async Task CommonShortcutDataInOneCall()
    {
        foreach (string[] row in Rows("shortcut_data_in_one_call"))
        {
            if (NotHere(row[0]))
            {
                continue;
            }
            using var on = new On("plain");
            Id Make() => on.Client.CreateSymmetricKey(AlgorithmOf(row[0]), 256, KeyPurpose.Encrypt).WithUsage(Uses).WithActive().Send()
                .UniqueIdentifier!;
            Id key = Make(), other = Make();
            foreach (string text in new[] { "a text", "" })
            {
                foreach (bool later in new[] { false, true })
                {
                    EncryptedData made = await Encrypt(on, later, row[0], key, Text(text));
                    Assert.Equal(key, made.Key);
                    Assert.Equal((12, text.Length, 16), (made.Iv.Length, made.Data.Length, made.Tag.Length));
                    var kept = new EncryptedData(made.Key, made.Iv, made.Data, made.Tag);
                    Assert.Equal(Text(text), await Decrypt(on, later, row[0], kept, "for 42"));
                }
            }
            EncryptedData good = await Encrypt(on, false, row[0], key, Text("a text"));
            var wrong = new (EncryptedData Made, string? With)[]
            {
                (good, null),
                (good, "for 43"),
                (new EncryptedData(key, good.Iv, Changed(good.Data), good.Tag), "for 42"),
                (new EncryptedData(key, Changed(good.Iv), good.Data, good.Tag), "for 42"),
                (new EncryptedData(key, good.Iv, good.Data, Changed(good.Tag)), "for 42"),
                (new EncryptedData(other, good.Iv, good.Data, good.Tag), "for 42"),
            };
            foreach (var (made, with) in wrong)
            {
                KmipException error =
                    await Refused(ErrorKind.Server, "", () => Decrypt(on, false, row[0], made, with));
                Assert.Equal(ResultReason.CryptographicFailure, error.ResultReason);
                Assert.Contains("have to be the same", error.Hint, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void CommonShortcutDataOfAVector()
    {
        foreach (string[] row in Rows("shortcut_data_of_a_vector"))
        {
            if (NotHere(row[0]))
            {
                continue;
            }
            using var on = new On("plain");
            Id key = on.Client.RegisterSymmetricKey(AlgorithmOf(row[0]), Unhex(row[1]), CryptographicUsageMask.Decrypt)
                .WithActive().Send().UniqueIdentifier!;
            var given = new EncryptedData(key, Unhex(row[2]), Unhex(row[4]), Unhex(row[5]));
            var call = row[0] == "AES" ? on.Client.DecryptAesGcm(given) : on.Client.DecryptChaCha20Poly1305(given);
            Assert.Equal(Unhex(row[6]), call.WithAdditionalData(Unhex(row[3])).Send());
        }
    }

    [Fact]
    public async Task CommonShortcutDataThatIsNotWhole()
    {
        foreach (string[] row in Rows("shortcut_data_that_is_not_whole"))
        {
            using var on = new On(row[0] == "before" ? "plain" : row[1]);
            if (row[0] == "before")
            {
                var given = new EncryptedData("a-key", new byte[Number(row[1])], Text("abc"), new byte[Number(row[2])]);
                await Refused(ErrorKind.InvalidRequest, row[3], () => Task.FromResult(on.Client.DecryptAesGcm(given)));
                continue;
            }
            Id key = on.Client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Uses).WithActive().Send().UniqueIdentifier!;
            var encrypt = on.Client.EncryptAesGcm(key, Text("a text"));
            if (row[0] == "encrypt")
            {
                await Refused(ErrorKind.InvalidResponse, row[2], () => Task.FromResult(encrypt.Send()));
                continue;
            }
            EncryptedData made = encrypt.Send();
            await Refused(
                ErrorKind.InvalidResponse, row[2], () => Task.FromResult(on.Client.DecryptAesGcm(made).Send()));
        }
    }

    [Fact]
    public async Task CommonShortcutDataWithSomethingElseSaid()
    {
        using var on = new On("plain");
        var given = new EncryptedData("a-key", new byte[12], Text("abc"), new byte[16]);
        foreach (string[] row in Rows("shortcut_data_with_something_else_said"))
        {
            Func<Task>[] ways;
            if (row[0] == "decrypt")
            {
                var call = SomethingElse(on.Client.DecryptAesGcm(given), row[1]);
                ways =
                [
                    () => Task.Run(call.Validate), () => Task.FromResult(call.Send()),
                    () => SomethingElse(on.Pool.DecryptAesGcm(given), row[1]).Send(),
                ];
            }
            else
            {
                var call = SomethingElse(on.Client.EncryptAesGcm("a-key", Text("a text")), row[1]);
                ways =
                [
                    () => Task.Run(call.Validate), () => Task.FromResult(call.Send()),
                    () => SomethingElse(on.Pool.EncryptAesGcm("a-key", Text("a text")), row[1]).Send(),
                ];
            }
            foreach (Func<Task> way in ways)
            {
                await Refused(ErrorKind.InvalidRequest, row[2], way);
            }
        }
    }

    private static DecryptCall<T> SomethingElse<T>(DecryptCall<T> call, string what) => what switch
    {
        "tag" => call.WithTag(new byte[1]),
        "nonce" => call.WithIv(new byte[11]),
        "parameters" => call.WithParameters(Parameters.AesCbcPkcs5(false)),
        _ => call.FirstPart(),
    };

    private static EncryptCall<T> SomethingElse<T>(EncryptCall<T> call, string what) => what switch
    {
        "nonce" => call.WithIv(new byte[12]),
        "parameters" => call.WithParameters(Parameters.AesCbcPkcs5(false)),
        _ => call.FirstPart(),
    };

    [Fact]
    public async Task CommonShortcutObjectByItsName()
    {
        foreach (string[] row in Rows("shortcut_object_by_its_name"))
        {
            using var on = new On(row[0]);
            var made = new List<Id>();
            for (int n = 0; n < Number(row[1]); n++)
            {
                made.Add(on.Client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("the name").Send().UniqueIdentifier!);
            }
            var ways = new Func<Task<Found>>[]
            {
                () => Task.FromResult(on.Client.FindByName("the name").Send()),
                () => on.Pool.FindByName("the name").Send(),
            };
            foreach (var way in ways)
            {
                if (row[2] == "refused")
                {
                    await Refused(ErrorKind.InvalidResponse, "", way);
                    continue;
                }
                Found found = await way();
                Assert.Equal(row[2] == "yes" ? made[0] : null, found.One);
                Assert.Equal(Number(row[3]), found.All.Count);
            }
        }
    }

    private static uint? HashOf(string name) => name switch
    {
        "-" => null,
        "SHA_1" => HashingAlgorithm.Sha1,
        "SHA_512" => HashingAlgorithm.Sha512,
        _ => throw new ArgumentException(name),
    };

    /// <summary>The bytes in the server, to derive from.</summary>
    private static Id Secret(Client client, uint kind, byte[] data)
    {
        Item stored = Structures.SecretData(kind, Structures.KeyBlock(KeyFormatType.Opaque, data));
        return client.Register(stored).WithUsage(CryptographicUsageMask.DeriveKey).WithActive().Send()
            .UniqueIdentifier!;
    }

    [Fact]
    public void CommonShortcutKeyDerived()
    {
        foreach (string[] row in Rows("shortcut_key_derived"))
        {
            using var on = new On("plain");
            byte[] salt = Unhex(row[2]);
            DeriveKeyCall<DeriveKeyResponse> call;
            if (row[0] == "hkdf")
            {
                Id key = Secret(on.Client, SecretDataType.Seed, Unhex(row[1]));
                call = on.Client.DeriveAesKeyHkdf(
                    key, Number(row[4]), KeyPurpose.Encrypt, salt, Unhex(row[3]), HashOf(row[5]));
            }
            else
            {
                Id key = Secret(on.Client, SecretDataType.Password, Unhex(row[1]));
                int? rounds = row[3] == "-" ? null : Number(row[3]);
                call = on.Client.DeriveAesKeyPbkdf2(
                    key, Number(row[4]), KeyPurpose.Encrypt, salt, rounds, HashOf(row[5]));
            }
            Id made = call.WithActive().Send().UniqueIdentifier!;
            Assert.Equal(Unhex(row[6]), Kmip.ObjectKeyBytes(on.Client.Get(made).Send().Object, KmipVersion.V2_1));
            EncryptedData encrypted = on.Client.EncryptAesGcm(made, Text("a text")).Send();
            Assert.Equal(Text("a text"), on.Client.DecryptAesGcm(encrypted).Send());
        }
    }

    [Fact]
    public void CommonShortcutAttributesSaidTwice()
    {
        using var on = new On("plain");
        var (wrapping, key) = TwoKeys(on.Client);
        byte[] wrapped = on.Client.GetWrappedKey(key, wrapping).Send();
        Id from = on.Client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(CryptographicUsageMask.DeriveKey).WithActive()
            .Send().UniqueIdentifier!;
        Item mask = Item.Mask(Tag.CryptographicUsageMask, CryptographicUsageMask.Decrypt);
        Id derived = on.Client.DeriveAesKeyHkdf(from, 256, KeyPurpose.Encrypt, info: Text("a")).WithAttribute(mask)
            .WithActive().Send().UniqueIdentifier!;
        Id imported = on.Client.ImportWrappedKey("an", CryptographicAlgorithm.Aes, 128, wrapped, wrapping, Uses)
            .WithAttribute(mask).WithActive().Send().UniqueIdentifier!;
        CreateKeyPairResponse pair = on.Client.CreateEcKeyPair(RecommendedCurve.P256, KeyPurpose.Sign)
            .WithAttribute(Item.DateTime(Tag.ActivationDate, 1)).WithActive().Send();
        Id[] all = [derived, imported, pair.PrivateKeyUniqueIdentifier!, pair.PublicKeyUniqueIdentifier!];
        foreach (Id id in all)
        {
            Item[] says = on.Client.GetAttributes(id).WithAttribute(Tag.CryptographicUsageMask)
                .WithAttribute(Tag.ActivationDate).Send().Attributes!.ToArray();
            Item said = Assert.Single(says, item => item.Tag == Tag.CryptographicUsageMask);
            Assert.Single(says, item => item.Tag == Tag.ActivationDate);
            if (Array.IndexOf(all, id) < 2)
            {
                Assert.Equal(mask, said);
            }
        }
    }

    [Fact]
    public async Task CommonShortcutKeyDerivedRefused()
    {
        using var on = new On("plain");
        foreach (string[] row in Rows("shortcut_key_derived_refused"))
        {
            byte[] salt = new byte[Number(row[1])];
            KeyPurpose purpose = Enum.Parse<KeyPurpose>(row[4], ignoreCase: true);
            int length = Number(row[3]);
            int? rounds = row[2] == "-" ? null : Number(row[2]);
            await Refused(ErrorKind.InvalidRequest, row[6], () => Task.FromResult(row[0] == "hkdf"
                ? on.Client.DeriveAesKeyHkdf("a", length, purpose, salt, hash: HashOf(row[5]))
                : on.Client.DeriveAesKeyPbkdf2("a", length, purpose, salt, rounds, HashOf(row[5]))));
        }
    }

    private static readonly byte[] Sixteen = [.. Enumerable.Range(0, 16).Select(n => (byte)n)];

    /// <summary>
    /// A key to wrap, without padding too if it is said, and one of the bytes 0 to 15 to encrypt and decrypt.
    /// </summary>
    private static (Id Wrapping, Id Key) TwoKeys(Client client, WrapMode how = WrapMode.Padded)
    {
        var call = client.CreateAesKey(256, KeyPurpose.Wrap);
        if (how == WrapMode.Unpadded)
        {
            call.WithAttribute(Parameters.AesKeyWrap(false));
        }
        Id wrapping = call.WithActive().Send().UniqueIdentifier!;
        Id key = client.RegisterSymmetricKey(CryptographicAlgorithm.Aes, Sixteen, Uses).WithActive().Send()
            .UniqueIdentifier!;
        return (wrapping, key);
    }

    [Fact]
    public async Task CommonShortcutKeyWrappedWithAnother()
    {
        foreach (string[] row in Rows("shortcut_key_wrapped_with_another"))
        {
            using var on = new On("plain");
            var how = (WrapMode)Number(row[0]);
            bool said = how != WrapMode.Padded;
            var (wrapping, key) = TwoKeys(on.Client, how);
            var get = said ? on.Client.GetWrappedKey(key, wrapping, how) : on.Client.GetWrappedKey(key, wrapping);
            byte[] wrapped = get.Send();
            Assert.Equal(wrapped, await on.Pool.GetWrappedKey(key, wrapping, how).Send());
            Assert.Equal(24, wrapped.Length);
            Assert.NotEqual(Sixteen, wrapped[..16]);
            uint aes = CryptographicAlgorithm.Aes;
            var register = said
                ? on.Client.RegisterWrappedKey(aes, 128, wrapped, wrapping, Uses, how)
                : on.Client.RegisterWrappedKey(aes, 128, wrapped, wrapping, Uses);
            Id registered = register.WithActive().Send().UniqueIdentifier!;
            Id imported = on.Client.ImportWrappedKey("imported", aes, 128, wrapped, wrapping, Uses, how).WithActive()
                .Send().UniqueIdentifier!;
            Assert.Equal(Id.Of("imported"), imported);
            foreach (Id id in new[] { registered, imported })
            {
                Item stored = on.Client.Get(id).Send().Object;
                Assert.Equal(Sixteen, Kmip.ObjectKeyBytes(stored, KmipVersion.V2_1));
                Item block = stored.Child(Tag.KeyBlock)!;
                Assert.Equal(
                    Item.Enumeration(Tag.CryptographicAlgorithm, aes), block.Child(Tag.CryptographicAlgorithm));
                Assert.Equal(Item.Integer(Tag.CryptographicLength, 128), block.Child(Tag.CryptographicLength));
            }
            EncryptedData made = on.Client.EncryptAesGcm(registered, Text("a text")).Send();
            var same = new EncryptedData(key, made.Iv, made.Data, made.Tag);
            Assert.Equal(Text("a text"), on.Client.DecryptAesGcm(same).Send());
        }
    }

    [Fact]
    public async Task CommonShortcutKeyThatIsNotWrapped()
    {
        foreach (var (words, why) in new[]
        {
            ("in-clear", "without wrapping it"),
            ("another-key", "and not with"),
            ("another-way", "and not with AESKeyWrapPadding"),
            ("another-algorithm", "and not with AES"),
        })
        {
            using var other = new On(words);
            var (wrapping, key) = TwoKeys(other.Client);
            await Refused(ErrorKind.InvalidResponse, why,
                () => Task.FromResult(other.Client.GetWrappedKey(key, wrapping).Send()));
            await Refused(ErrorKind.InvalidResponse, why, () => other.Pool.GetWrappedKey(key, wrapping).Send());
        }
        using var on = new On("plain");
        foreach (string[] row in Rows("shortcut_key_that_is_not_wrapped"))
        {
            byte[] wrapped = new byte[Number(row[1])];
            uint aes = CryptographicAlgorithm.Aes, usage = (uint)Number(row[2]);
            ErrorKind kind = row[4] == "Configuration" ? ErrorKind.Configuration : ErrorKind.InvalidRequest;
            await Refused(kind, row[5], () => Task.FromResult(
                on.Client.RegisterWrappedKey(aes, Number(row[3]), wrapped, "a", usage)));
            await Refused(kind, row[5], () => Task.FromResult(
                on.Client.ImportWrappedKey("an", aes, Number(row[3]), wrapped, "a", usage)));
        }
    }

    [Fact]
    public async Task CommonShortcutCertificateOfARequest()
    {
        var given = Rows("shortcut_certificate_of_a_request");
        string body = given.First(row => row[0] == "csr")[1];
        byte[] der = Convert.FromBase64String(body);
        string lines = string.Join('\n', body.Chunk(64).Select(line => new string(line)));
        byte[] Pem(string name)
        {
            string label = name.Replace('_', ' ');
            return Text($"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n");
        }
        byte[][] pems = [.. given.Where(row => row[0] == "label").Select(row => Pem(row[1]))];
        using var on = new On("plain");
        foreach (byte[] csr in pems.Append(der))
        {
            Id made = on.Client.CertifyCsr(csr).Send().UniqueIdentifier!;
            GetResponse got = on.Client.Get(made).Send();
            Assert.Equal(ObjectType.Certificate, got.ObjectType);
            Assert.Equal(0x30, got.Object.ToDer()[0]);
        }
        var bad = given.Where(row => row[0] == "not").Select(row => Unhex(row[1]));
        foreach (byte[] csr in bad.Append([.. pems[0], .. pems[0]]).Append([.. der, 0]))
        {
            await Refused(ErrorKind.Configuration, "", () => Task.FromResult(on.Client.CertifyCsr(csr)));
        }
    }

    [Fact]
    public async Task CommonShortcutReadyForPostQuantum()
    {
        static string Known(bool? said) => said switch { null => "-", true => "yes", false => "no" };
        foreach (string[] row in Rows("shortcut_ready_for_post_quantum"))
        {
            using var on = new On(row[0], "secp256r1");
            foreach (PostQuantumReadiness ready in new[]
                { on.Client.PostQuantumReadiness(), await on.Pool.PostQuantumReadinessAsync() })
            {
                Assert.Equal(("no", "no"), (Known(ready.Ready), Known(ready.Connection)));
                Assert.Equal((row[1], row[2]), (Known(ready.Server), Known(ready.Encapsulation)));
                Assert.StartsWith("Not ready for post-quantum", ready.ToString(), StringComparison.Ordinal);
                Assert.Contains(row[3].Replace('_', ' '), ready.Explanation, StringComparison.Ordinal);
            }
        }
    }
}
