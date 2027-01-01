#nullable enable

using System;
using System.Linq;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Tests.Cases;
using static KmipKit.Tests.CommonShortcutsTest;

namespace KmipKit.Tests;

/// <summary>
/// The common tests (<see cref="CommonCasesTest"/>) of post-quantum keys: those of the cases <c>post_quantum_...</c> and
/// <c>protected_...</c>. Without an OpenSSL that has these keys, those of a server that makes them check nothing.
/// </summary>
public sealed class CommonPostQuantumTest
{
    static CommonPostQuantumTest() => TestServer.EnsureLibraryLoaded();

    private static uint Value(string text) => (uint)Number(text);

    private static CryptographicParameters ToSign(uint algorithm, byte[] context) => algorithm switch
    {
        88 => Parameters.HashMlDsa(algorithm, context),
        < 63 => Parameters.MlDsa(algorithm, context),
        _ => Parameters.SlhDsa(algorithm, context),
    };

    [Fact]
    public void CommonPostQuantumSignatures()
    {
        foreach (string[] row in Rows("post_quantum_signatures"))
        {
            using On? on = On.PostQuantum();
            if (on is null)
            {
                return;
            }
            CreateKeyPairResponse pair = on.Client.CreateKeyPairOf(Value(row[0])).WithActive().Send();
            uint own = Value(row[1]);
            byte[] with = Unhex(row[2]);
            byte[] signature = on.Client.Sign(pair.PrivateKeyUniqueIdentifier!, Text("a text"))
                .WithParameters(ToSign(own, with)).Send().SignatureData!;
            foreach (var (text, signed, context, says) in new[]
            {
                ("a text", signature, with, ValidityIndicator.Valid),
                ("a test", signature, with, ValidityIndicator.Invalid),
                ("a text", Changed(signature), with, ValidityIndicator.Invalid),
                ("a text", signature, Text("other"), ValidityIndicator.Invalid),
            })
            {
                Assert.Equal(says, on.Client.SignatureVerify(pair.PublicKeyUniqueIdentifier!, Text(text), signed)
                    .WithParameters(ToSign(own, context)).Send().ValidityIndicator);
            }
        }
    }

    private static Attributes ToDerive() => new Attributes().AddUsage(CryptographicUsageMask.DeriveKey).AddActive();

    private static byte[] Derived(On on, Id secret)
    {
        Id key = on.Client.DeriveAesKeyHkdf(secret, 256, KeyPurpose.Encrypt, info: Text("for two")).WithActive().Send()
            .UniqueIdentifier!;
        return KeyIn(on, key);
    }

    private static byte[] KeyIn(On on, Id id, uint? format = null)
    {
        GetCall<GetResponse> call = on.Client.Get(id);
        return Kmip.ObjectKeyBytes((format is null ? call : call.WithKeyFormat(format.Value)).Send().Object, on.Client.Version);
    }

    private static Id Opened(On on, Id key, byte[] data) => on.Client.Send(
        new DecapsulateRequest { UniqueIdentifier = key, Data = data, Attributes = ToDerive() }).UniqueIdentifier!;

    [Fact]
    public void CommonPostQuantumSecretForTwo()
    {
        foreach (string[] row in Rows("post_quantum_secret_for_two"))
        {
            using On? on = On.PostQuantum();
            if (on is null)
            {
                return;
            }
            CreateKeyPairResponse pair = on.Client.CreateKeyPairOf(Value(row[0])).WithActive().Send();
            EncapsulateResponse made = on.Client.Send(new EncapsulateRequest
            {
                UniqueIdentifier = pair.PublicKeyUniqueIdentifier,
                Attributes = ToDerive(),
            });
            Assert.Equal(Number(row[1]), made.Data!.Length);
            byte[] ours = Derived(on, made.UniqueIdentifier!);
            Id key = pair.PrivateKeyUniqueIdentifier!;
            Assert.Equal(ours, Derived(on, Opened(on, key, made.Data)));
            try
            {
                Assert.NotEqual(ours, Derived(on, Opened(on, key, Changed(made.Data))));
            }
            catch (KmipException error)
            {
                Assert.Equal(ErrorKind.Server, error.Kind);
            }
        }
    }

    [Fact]
    public async Task CommonPostQuantumKeyByItsSeed()
    {
        foreach (string[] row in Rows("post_quantum_key_by_its_seed"))
        {
            using On? on = On.PostQuantum();
            if (on is null)
            {
                return;
            }
            uint algorithm = Value(row[0]), usage = Value(row[2]);
            byte[] seed = Unhex(row[1]);
            CreateKeyPairResponse pair =
                on.Client.CreateKeyPairOf(algorithm).WithSeed(seed).WithActive().Send();
            byte[] file = KeyIn(on, pair.PublicKeyUniqueIdentifier!, KeyFormatType.X509);
            Assert.Equal(Unhex(row[3]), file[^64..]);
            Id registered = on.Client.RegisterPrivateKeySeed(algorithm, seed, usage).WithActive().Send()
                .UniqueIdentifier!;
            Id imported = on.Client.ImportPrivateKeySeed(Id.Of("seeded"), algorithm, seed, usage).WithActive().Send()
                .UniqueIdentifier!;
            foreach (Id key in new[] { pair.PrivateKeyUniqueIdentifier!, registered, imported })
            {
                Assert.Equal(seed, on.Client.GetPrivateKeySeed(key).Send());
                Assert.Equal(seed, await on.Pool.GetPrivateKeySeed(key).Send());
            }
        }
        using On? server = On.PostQuantum();
        if (server is null)
        {
            return;
        }
        byte[] slh = Enumerable.Range(0, 48).Select(at => (byte)at).ToArray();
        CreateKeyPairResponse[] both =
        [
            server.Client.CreateKeyPairOf(64).WithSeed(slh).Send(), server.Client.CreateKeyPairOf(64).WithSeed(slh).Send(),
        ];
        Assert.Equal(KeyIn(server, both[0].PublicKeyUniqueIdentifier!), KeyIn(server, both[1].PublicKeyUniqueIdentifier!));
        Assert.Null(server.Client.GetPrivateKeySeed(both[0].PrivateKeyUniqueIdentifier!).Send());
    }

    /// <summary>What is refused before it is sent, without the seed in what it says.</summary>
    private static async Task Said(string words, Action call)
    {
        string said = (await Refused(ErrorKind.InvalidRequest, words, () =>
        {
            call();
            return Task.CompletedTask;
        })).ToString();
        Assert.DoesNotContain("abab", said, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("171, 171", said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CommonPostQuantumSeedRefused()
    {
        using var on = new On("3.0");
        using var before = new On("plain");
        foreach (string[] row in Rows("post_quantum_seed_refused"))
        {
            uint algorithm = Value(row[1]), usage = Value(row[3]);
            byte[] seed = Enumerable.Repeat((byte)171, Number(row[2])).ToArray();
            if (row[0] != "key")
            {
                await Said(row[4], () => on.Client.CreateKeyPairOf(algorithm).WithSeed(seed).Send());
            }
            if (row[0] != "pair")
            {
                await Said(row[4], () => on.Client.RegisterPrivateKeySeed(algorithm, seed, usage).Send());
                await Said(row[4], () => on.Client.ImportPrivateKeySeed(Id.Of("a"), algorithm, seed, usage).Send());
            }
        }
        byte[] right = Enumerable.Repeat((byte)171, 32).ToArray();
        uint sign = CryptographicUsageMask.Sign;
        await Said("KMIP 2.1", () => before.Client.CreateKeyPairOf(61).WithSeed(right).Send());
        await Said("KMIP 2.1", () => before.Client.RegisterPrivateKeySeed(61, right, sign).Send());
        await Said("KMIP 2.1", () => before.Client.ImportPrivateKeySeed(Id.Of("a"), 61, right, sign).Send());
        await Said("KMIP 2.1", () => before.Client.GetPrivateKeySeed("a").Send());
        using var brief = new On("3.0,short-seed");
        Id key = brief.Client.RegisterPrivateKeySeed(61, right, sign).Send().UniqueIdentifier!;
        await Refused(
            ErrorKind.InvalidResponse, "has 32 bytes", () => Task.FromResult(brief.Client.GetPrivateKeySeed(key).Send()));
    }

    [Fact]
    public void CommonPostQuantumKeyInAFile()
    {
        foreach (string[] row in Rows("post_quantum_key_in_a_file"))
        {
            using On? on = On.PostQuantum();
            if (on is null)
            {
                return;
            }
            uint algorithm = Value(row[0]);
            CreateKeyPairResponse pair = on.Client.CreateKeyPairOf(algorithm).Send();
            byte[] whole = KeyIn(on, pair.PublicKeyUniqueIdentifier!, KeyFormatType.X509);
            string file = on.Client.Get(pair.PublicKeyUniqueIdentifier!).WithKeyFormat(KeyFormatType.Raw).Send().Object!.ToPem();
            Assert.StartsWith("-----BEGIN PUBLIC KEY-----\n", file, StringComparison.Ordinal);
            byte[] secret = KeyIn(on, pair.PrivateKeyUniqueIdentifier!, KeyFormatType.Pkcs8);
            Id key = on.Client.RegisterPublicKey(Text(file), Value(row[1])).Send().UniqueIdentifier!;
            Id other = on.Client.RegisterPrivateKey(secret, Value(row[2])).Send().UniqueIdentifier!;
            foreach (Id each in new[] { key, other })
            {
                Assert.Equal(algorithm, on.Client.GetAttributes(each).WithAttribute(Tag.CryptographicAlgorithm).Send()
                    .Attributes!.First(Tag.CryptographicAlgorithm)!.EnumerationValue);
            }
            Assert.Equal(whole, KeyIn(on, key, KeyFormatType.X509));
        }
    }

    [Fact]
    public async Task CommonProtectedForYears()
    {
        using var on = new On("plain");
        using var drops = new On("drops-protection");
        using var refuses = new On("refuses-protection");
        foreach (string[] row in Rows("protected_for_years"))
        {
            CreateCall<CreateResponse> call = on.Client.CreateAesKey(256, KeyPurpose.Encrypt).WithActive();
            if (row[0] == "not")
            {
                await Said("1 to 136 years, and not for " + row[1], () => call.WithProtection(Number(row[1]), ProtectionLevel.High));
                continue;
            }
            Id key = call.WithProtection(Number(row[1]), Value(row[2])).Send().UniqueIdentifier!;
            var kept = new Protection(uint.Parse(row[3], System.Globalization.CultureInfo.InvariantCulture), Value(row[2]), true, []);
            Assert.Equal(kept, on.Client.GetProtection(key).Send());
            Assert.Equal(kept, await on.Pool.GetProtection(key).Send());
        }
        Id dropped = drops.Client.CreateAesKey(256, KeyPurpose.Encrypt).WithProtection(13, ProtectionLevel.High).Send()
            .UniqueIdentifier!;
        Assert.Equal(new Protection(null, null, null, []), drops.Client.GetProtection(dropped).Send());
        using var other = new On("another-type");
        Id said = other.Client.CreateAesKey(256, KeyPurpose.Encrypt).WithProtection(13, ProtectionLevel.High).Send()
            .UniqueIdentifier!;
        foreach (Protection told in new[]
        {
            other.Client.GetProtection(said).WithCall(new Call()).Send(), await other.Pool.GetProtection(said).Send(),
        })
        {
            Assert.Equal((null, ProtectionLevel.High, true), (told.Period, told.Level!.Value, told.QuantumSafe));
            Assert.Equal([Tag.ProtectionPeriod], told.Unread);
        }
        await Refused(ErrorKind.Server, "not so safe", () => Task.FromResult(refuses.Client
            .CreateAesKey(256, KeyPurpose.Encrypt).WithProtection(13, ProtectionLevel.High).Send()));
        await Said("KMIP 2.1", () => on.Client.CreateAesKey(256, KeyPurpose.Encrypt)
            .WithAttribute(Item.Integer(Tag.NistSecurityCategory, 5)).Send());
    }
}
