#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved to a
/// second server (docs/transfer.md). What moves is only what the check made, and its
/// copies are destroyed in both servers.
///
/// The counterpart of verifications/runners/rust/src/checks/transfer.rs.
/// </summary>
public static class Transfers
{
    /// <summary>A key identifier as those of Azure. It is only written in the file.</summary>
    private const string KekId = "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef";

    private static readonly string[] ToAnother = ["--to-host", "Get", "Register"];

    /// <summary>The pair of a cloud, made here once for the whole run.</summary>
    private static readonly Lazy<RSA> OfTheCloud = new(() => RSA.Create(3072));

    public static void Run(Session s)
    {
        Clouds(s);
        Within(s);
        ToAnotherServer(s);
    }

    // ---- The clouds

    private static void Clouds(Session s)
    {
        foreach ((string row, Cloud cloud) in new[]
        {
            ("Cloud: an AES key for AWS", Cloud.Aws),
            ("Cloud: an AES key for Google", Cloud.Google),
        })
        {
            // [transfer-cloud/aes]
            // The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the
            // cloud, and has the same bytes. No cloud is called.
            // It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
            // It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <PaddingMethod type="Enumeration" value="OAEP"/>
            //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //           <MaskGenerator type="Enumeration" value="MGF1"/>
            //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.CheckIf(Area.Cloud, row, "AES-256, RSA-OAEP with SHA-256",
                "Register; Activate; Register the key of the cloud; Get (wrapped with it)", ["Get", "Register"], s1 =>
                {
                    byte[] bytes = RandomNumberGenerator.GetBytes(32);
                    string id = Kit.RegisterSymmetric(s1, CryptographicAlgorithm.Aes, bytes, Kit.CipherUsage);
                    if (ForCloud(s1, id, cloud, direct: true) is byte[] opened)
                    {
                        Same(opened, bytes);
                    }
                });
        }
        foreach ((string row, Cloud cloud, string how) in new[]
        {
            ("Cloud: a private key for AWS", Cloud.Aws, "RSA AES key wrap with SHA-256"),
            ("Cloud: a private key for Azure", Cloud.Azure, "RSA AES key wrap with SHA-1"),
            ("Cloud: a private key for Google", Cloud.Google, "RSA AES key wrap with SHA-256"),
        })
        {
            foreach (bool rsa in new[] { true, false })
            {
                // [transfer-cloud/private]
                // The private key goes wrapped by an AES key, and that one by the key of the cloud:
                // OpenSSL opens both, and has the key. No cloud is called.
                // It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
                // SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
                // Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
                // private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
                // It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key
                // wrap with SHA-256 (in the others change HashingAlgorithm,
                // MaskGeneratorHashingAlgorithm):
                //   <Operation type="Enumeration" value="Get"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //     <KeyWrappingSpecification>
                //       <WrappingMethod type="Enumeration" value="Encrypt"/>
                //       <EncryptionKeyInformation>
                //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
                //         <CryptographicParameters>
                //           <PaddingMethod type="Enumeration" value="OAEP"/>
                //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
                //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
                //           <MaskGenerator type="Enumeration" value="MGF1"/>
                //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
                //         </CryptographicParameters>
                //       </EncryptionKeyInformation>
                //       <EncodingOption type="Enumeration" value="NoEncoding"/>
                //     </KeyWrappingSpecification>
                //   </RequestPayload>
                s.CheckIf(Area.Cloud, row, $"{(rsa ? "RSA-2048" : "EC P-256")}, {how}",
                    "Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get "
                        + "(the pair's private key wrapped with the AES key, and that one with the cloud's)",
                    ["Create Key Pair", "Get", "Register"], s1 => PrivateKeyForCloud(s1, cloud, rsa));
            }
        }
    }

    private static void PrivateKeyForCloud(Session s, Cloud cloud, bool rsa)
    {
        Kit.Pair pair = SigningPair(s, rsa);
        byte[] publicKey;
        using (Pool pool = ClientChecks.Named("connect", () => Pool.Open(s.ConnectOptions(), 1)))
        using (AsymmetricAlgorithm key = ClientChecks.Named<AsymmetricAlgorithm>("Read the public key", () => rsa
            ? KmipRsa.Read(pool, pair.PrivateId, pair.PublicId)
            : KmipECDsa.Read(pool, pair.PrivateId, pair.PublicId)))
        {
            publicKey = key.ExportSubjectPublicKeyInfo();
        }
        if (ForCloud(s, pair.PrivateId, cloud, direct: false) is not byte[] opened)
        {
            return;
        }
        using AsymmetricAlgorithm wrapped = rsa ? RSA.Create() : ECDsa.Create();
        try
        {
            wrapped.ImportPkcs8PrivateKey(opened, out _);
        }
        catch (CryptographicException)
        {
            throw Fail.Wrong("what was wrapped is not a key in PKCS#8");
        }
        Session.Ensure(wrapped.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey),
            "what was wrapped is not the private key of the pair");
    }

    /// <summary>
    /// Has the server wrap a key for a cloud, and opens it as that cloud does; null with the
    /// key of a real one (--cloud-key), that nobody here opens.
    /// </summary>
    private static byte[]? ForCloud(Session s, string id, Cloud cloud, bool direct)
    {
        string? theirs = Options.Option("cloud-key");
        using RSA? given = theirs is null ? null : ReadPublic(theirs);
        RSA key = given ?? OfTheCloud.Value;
        if (theirs is not null && cloud == Cloud.Google && key.KeySize < 3072)
        {
            throw Fail.NotRun("Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key has fewer");
        }
        byte[] wrapped = Envelopes.Step(s, "Wrap the key for the cloud", c => Byok.Wrap(c, id, cloud,
            key.ExportSubjectPublicKeyInfo(), cloud == Cloud.Azure ? KekId : null));
        if (cloud == Cloud.Azure)
        {
            wrapped = Ciphertext(wrapped);
        }
        int first = (key.KeySize + 7) / 8;
        Session.Ensure(direct ? wrapped.Length == first : wrapped.Length > first,
            () => $"{wrapped.Length} bytes, with a wrapping key of {first}: not that form");
        if (theirs is not null)
        {
            s.Note("wrapped with the key of --cloud-key: only its form was looked at");
            return null;
        }
        byte[] opened;
        try
        {
            opened = key.Decrypt(wrapped[..first],
                cloud == Cloud.Azure ? RSAEncryptionPadding.OaepSHA1 : RSAEncryptionPadding.OaepSHA256);
        }
        catch (CryptographicException)
        {
            throw Fail.Wrong("the private key of the cloud does not open it");
        }
        if (direct)
        {
            return opened;
        }
        Session.Ensure(opened.Length == 32, () => $"the key in the middle has {opened.Length} bytes, not 32");
        try
        {
            return Local.AesUnwrap(opened, wrapped[first..], true);
        }
        catch (Fail)
        {
            throw Fail.Wrong("the key in the middle does not open the private key");
        }
    }

    /// <summary>The RSA public key of a file, in PEM or DER.</summary>
    private static RSA ReadPublic(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        RSA key = RSA.Create();
        try
        {
            if (bytes.AsSpan().StartsWith("-----"u8))
            {
                key.ImportFromPem(System.Text.Encoding.ASCII.GetString(bytes));
            }
            else
            {
                key.ImportSubjectPublicKeyInfo(bytes, out _);
            }
            return key;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            key.Dispose();
            throw Fail.Wrong($"the key of --cloud-key is not an RSA public key: {e.Message}");
        }
    }

    /// <summary>What the file of Azure has wrapped.</summary>
    private static byte[] Ciphertext(byte[] blob)
    {
        try
        {
            using JsonDocument file = JsonDocument.Parse(blob);
            string text = file.RootElement.GetProperty("ciphertext").GetString()!;
            return Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/')
                + new string('=', (4 - text.Length % 4) % 4));
        }
        catch (FormatException)
        {
            throw Fail.Wrong("the ciphertext of the file for Azure is not base64url");
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException
            or NullReferenceException)
        {
            throw Fail.Wrong("the file for Azure has no ciphertext");
        }
    }

    private static void Same(byte[] got, byte[] expected) =>
        Session.Ensure(got.AsSpan().SequenceEqual(expected), "it is not the same key");

    /// <summary>A pair of the server that signs.</summary>
    private static Kit.Pair SigningPair(Session s, bool rsa) =>
        Kit.KeyPair(s, rsa ? CryptographicAlgorithm.Rsa : CryptographicAlgorithm.Ec, rsa ? 2048 : 256,
            rsa ? 0 : RecommendedCurve.P256, CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);

    // ---- Moving

    /// <summary>The name of an outcome or of a material, as the reports of the library have it.</summary>
    private static string NameOf(Enum value) =>
        string.Concat(value.ToString().Select((c, i) => char.IsUpper(c) && i > 0 ? $"_{c}" : $"{c}")).ToLowerInvariant();

    /// <summary>
    /// Moves <paramref name="ids"/> from the server of the run to the one of
    /// <paramref name="target"/>, and gives to <paramref name="made"/> what that one has of
    /// them, whatever happens after.
    /// </summary>
    private static TransferReport Moved(Session s, Client target, Action<string> made, Folder folder, string[] ids,
        TransferOptions options)
    {
        // As docs/transfer.md says: with a Digest that is not of the key, only its use says that it is the same.
        options.WithCheckUse(Encrypts(s.Client()) && Encrypts(target)).WithOnly(ids);
        // A target may remember what other runs had, by the name of the source.
        TransferReport report = Envelopes.Step(s, "Move the objects",
            c => Transfer.Run(c, target, folder.Name, folder.File("journal"), options));
        foreach (TransferredObject one in report.Objects)
        {
            if (one.Outcome != TransferOutcome.AlreadyThere && one.TargetId is not null)
            {
                made(one.TargetId);
            }
        }
        foreach (string digest in report.Objects.SelectMany(one => one.NotCompared)
            .Where(what => what.StartsWith("Digest: it is another", StringComparison.Ordinal)))
        {
            s.Note(digest);
        }
        if (report.Stopped is not null)
        {
            throw Fail.Wrong($"the transfer stopped: {report.Stopped}");
        }
        TransferredObject? bad = report.Objects.FirstOrDefault(
            one => one.Outcome is TransferOutcome.NotMoved or TransferOutcome.Differs);
        if (bad is not null)
        {
            throw Fail.Wrong($"the {bad.ObjectType ?? "object"} is {NameOf(bad.Outcome)}: "
                + (bad.Reason ?? "it does not say why"));
        }
        Session.Ensure(report.Objects.Count == ids.Length, () => $"{report.Objects.Count} objects, of {ids.Length}");
        return report;
    }

    /// <summary>
    /// Whether the server encrypts and decrypts, for its keys to be used; if it does not say
    /// what it does, it is tried.
    /// </summary>
    private static bool Encrypts(Client client)
    {
        try
        {
            IReadOnlyList<uint>? does = client.Send(
                new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations])).Operations;
            return does is not null && does.Contains(Operation.Encrypt) && does.Contains(Operation.Decrypt);
        }
        catch (KmipException)
        {
            return true;
        }
    }

    /// <summary>The identifier in the target of what was moved, by that of the source.</summary>
    private static string InTarget(TransferReport report, string id) =>
        report.Objects.FirstOrDefault(one => one.SourceId == id)?.TargetId
            ?? throw Fail.Wrong("the report does not say where the key is");

    // ---- Within the server

    private static void Within(Session s)
    {
        // [transfer-servers/a-key-within-the-server]
        // A key is copied in the same server, and the copy has the same bytes.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Servers, "Transfer: a key, within the server", "AES-256, in clear, with Register",
            "Create; Activate; Get; Register; Get of the copy", ["Get", "Register"], s1 =>
            {
                // Without a name: the copy would have it too, and in a server no two objects have the same one.
                string key = Operations.CreateAes(s1, 256, null, null);
                Kit.Activate(s1, key);
                using var folder = new Folder(s1);
                using Client target = Another(s1);
                TransferReport report = Moved(s1, target, s1.Track, folder, [key],
                    new TransferOptions().WithAllowClearMaterial().WithRegisterOnly());
                byte[] bytes = Kit.GetBytes(s1, key);
                Same(Kit.GetBytes(s1, InTarget(report, key)), bytes);
            });
        // [transfer-servers/a-rehearsal-writes-nothing]
        // A rehearsal says that the key would be moved, and writes nothing in the server or on the
        // disk.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.CheckIf(Area.Servers, "Transfer: a rehearsal writes nothing", "AES-256, within the server",
            "Create; Activate; Locate by its name; the rehearsal; Locate again", ["Get", "Locate", "Register"],
            Rehearsal);
    }

    private static void Rehearsal(Session s)
    {
        string name = s.Name();
        string key = Operations.CreateAes(s, 256, name, null);
        Kit.Activate(s, key);
        using var folder = new Folder(s);
        List<string?> Named() => s.Go("Locate", new LocateRequest().WithAttributes(new KmipAttributes().AddName(name)))
            .UniqueIdentifiers?.Select(Kit.TextOf).ToList() ?? [];
        List<string?> before = Named();
        using Client target = Another(s);
        var made = new List<string>();
        TransferReport report = Moved(s, target, id =>
        {
            made.Add(id);
            s.Track(id);
        }, folder, [key], new TransferOptions().WithAllowClearMaterial().WithDryRun());
        Session.Ensure(report.Objects[0].Outcome == TransferOutcome.WouldMove && made.Count == 0,
            () => $"the key is {NameOf(report.Objects[0].Outcome)}");
        Session.Ensure(!File.Exists(folder.File("journal")), "the rehearsal wrote the journal");
        List<string?> after = Named();
        Session.Ensure(before.SequenceEqual([key]) && after.SequenceEqual(before),
            () => $"{before.Count} objects with that name before the rehearsal, and {after.Count} after it");
    }

    /// <summary>Another connection to the server of the run.</summary>
    private static Client Another(Session s) => ClientChecks.Named("Connect again", () => s.AnotherClient(s.Way));

    // ---- To the server of --to-host

    /// <summary>
    /// Does <paramref name="body"/> with the server of --to-host, and destroys there what was
    /// made, also after a failure.
    /// </summary>
    private static void WithSecond(Session s, Action<Client, List<string>> body)
    {
        bool flexible = s.Way == Way.Flexible;
        using Client client = ClientChecks.Named("Connect to --to-host", () => Second(flexible));
        var made = new List<string>();
        try
        {
            body(client, made);
        }
        finally
        {
            var left = new List<string>();
            if (!Session.DestroyAll(client, made, left))
            {
                // Its connection was lost: once more, on a new one.
                try
                {
                    using Client again = Second(flexible);
                    left.Clear();
                    Session.DestroyAll(again, made, left);
                }
                catch (KmipException)
                {
                    // What is left is said below.
                }
            }
            left.ForEach(id => s.Leave($"{id} (in the server of --to-host)"));
        }
    }

    /// <summary>Connects to the second server, in the newest version it speaks.</summary>
    private static Client Second(bool flexible)
    {
        var options = new ClientOptions(Options.Option("to-host")!);
        if (Options.Option("to-ca") is string ca)
        {
            options.WithCaFile(ca);
        }
        if (Options.Option("to-cert") is string certificate && Options.Option("to-key") is string key)
        {
            options.WithCertificateFile(certificate).WithKeyFile(key);
        }
        if (Options.Option("to-port") is string port)
        {
            options.WithPort(ushort.Parse(port, System.Globalization.CultureInfo.InvariantCulture));
        }
        if (flexible && Options.LoadProfile("to-profile") is Profile profile)
        {
            options.WithProfile(profile);
        }
        return Client.Connect(options);
    }

    /// <summary>In clear; the flexible way with Register, for an Import that is not that of KMIP.</summary>
    private static TransferOptions InClear(Session s) =>
        new TransferOptions().WithAllowClearMaterial().WithRegisterOnly(s.Way == Way.Flexible);

    private static void ToAnotherServer(Session s)
    {
        // [transfer-servers/a-key-a-pair-and-a-secret]
        // In the other server the key decrypts what it encrypted here, the pair signs what is
        // verified here, and the secret is the same.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Servers, "Transfer: a key, a pair and a secret to another server",
            "AES-256, a pair of P-256 and a password, in clear, and used in both",
            "Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; "
                + "here: Decrypt, Signature Verify",
            ["--to-host", "Create Key Pair", "Get", "Register"], s1 => WithSecond(s1, (client, made) =>
            {
                string key = Kit.ActiveAes(s1, 256, Kit.CipherUsage);
                Kit.Pair pair = SigningPair(s1, rsa: false);
                string secret = Kit.Register(s1,
                    Objects.PasswordObject(KeyFormatType.Raw, Kit.Text("a secret that is not a key")),
                    new KmipAttributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey));
                using var folder = new Folder(s1);
                TransferReport report = Moved(s1, client, made.Add, folder,
                    [key, pair.PrivateId, pair.PublicId, secret], InClear(s1));
                foreach ((string id, uint type) in new[]
                {
                    (key, ObjectType.SymmetricKey),
                    (secret, ObjectType.SecretData),
                })
                {
                    byte[] bytes = Kit.BytesOf(s1, id, type);
                    Same(BytesThere(client, InTarget(report, id)), bytes);
                }
            }));
        // [transfer-servers/a-second-run-makes-nothing-again]
        // A second run, with the journal of the first, makes no object again.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Servers, "Transfer: a second run makes nothing again",
            "AES-256, in clear, with the same journal",
            "Create; Activate; Get; in the other: Import or Register; and all of it again", ToAnother,
            s1 => WithSecond(s1, (client, made) =>
            {
                string key = Kit.ActiveAes(s1, 256, Kit.CipherUsage);
                using var folder = new Folder(s1);
                TransferReport first = Moved(s1, client, made.Add, folder, [key], InClear(s1));
                TransferReport again = Moved(s1, client, made.Add, folder, [key], InClear(s1));
                Session.Ensure(again.Objects[0].Outcome == TransferOutcome.AlreadyThere
                        && InTarget(again, key) == InTarget(first, key),
                    () => $"the second time the key is {NameOf(again.Objects[0].Outcome)}");
            }));
        // [transfer-servers/a-key-that-goes-wrapped]
        // The key leaves this server wrapped with a key that both have, and never in clear.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.CheckIf(Area.Servers, "Transfer: a key that goes wrapped",
            "AES-256, with an AES-256 key that both servers have",
            "Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import "
                + "or Register (wrapped)",
            ToAnother, s1 => WithSecond(s1, (client, made) => Wrapped(s1, client, made)));
    }

    private static void Wrapped(Session s, Client client, List<string> made)
    {
        Item wrapping = Kit.SymmetricKey(RandomNumberGenerator.GetBytes(32), CryptographicAlgorithm.Aes, 256);
        KmipAttributes Said() => Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.WrapUsage)
            .AddItem(Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.AESKeyWrapPadding, 0));
        string here = Kit.Register(s, wrapping, Said());
        Kit.Activate(s, here);
        string there = Kit.TextOf(ClientChecks.Named("Register in --to-host", () => client.Send(
            new RegisterRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(Said().AddName(s.Name()))
                .WithObject(wrapping))).UniqueIdentifier)!;
        made.Add(there);
        ClientChecks.Named("Activate in --to-host",
            () => client.Send(new ActivateRequest().WithUniqueIdentifier(there)));

        string key = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        using var folder = new Folder(s);
        TransferReport report = Moved(s, client, made.Add, folder, [key],
            new TransferOptions().WithWrappingKey(here, there).WithRegisterOnly(s.Way == Way.Flexible));
        TransferredObject one = report.Objects[0];
        Session.Ensure(one.Material == TransferMaterial.Wrapped,
            () => $"the key went {(one.Material is TransferMaterial how ? NameOf(how) : "not told")}, not wrapped");
        // Not with Get: a server may keep it wrapped, and give it so.
        Session.Ensure(one.Compared.Any(what => what is "Digest" or "Use"),
            "nothing says that it is the same key");
    }

    /// <summary>The bytes of a key of the second server.</summary>
    private static byte[] BytesThere(Client client, string id)
    {
        Item? got = ClientChecks.Named("Get in --to-host",
            () => client.Send(new GetRequest().WithUniqueIdentifier(id))).Object;
        return Kit.KeyBlock(got) is Item block && block.Child(Tag.KeyWrappingData) is null
            ? Kit.BlockBytes(block)
            : throw Fail.Wrong($"Get in --to-host returned {Kit.Describe(got)}");
    }
}
