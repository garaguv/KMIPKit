#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Agility.Tests.Connected;

namespace KmipKit.Agility.Tests;

/// <summary>Policies, signatures, the guard, the store and the central server.</summary>
public sealed class AgilityTest
{
    private const string Yaml = """
        format: 1
        name: payments
        serial: 7
        recipes:
          payments-dek:
            object_type: Symmetric Key
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 256
              Cryptographic Usage Mask: [Encrypt, Decrypt]
          payments-signing:
            object_type: Key Pair
            attributes:
              Cryptographic Algorithm: RSA
              Cryptographic Length: 3072
        rules:
          - rule: no-short-aes
            field: Cryptographic Length
            deny: [128]

        """;

    internal static string Version(int serial, string denied) =>
        $"format: 1\nname: payments\nserial: {serial}\n"
        + $"rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [{denied}]\n";

    internal static void Write(string folder, string text)
    {
        string temporary = Path.Combine(folder, ".payments.yaml.new");
        File.WriteAllText(temporary, text);
        // Windows refuses to replace a file while the store reads it.
        for (int tries = 0; ; tries++)
        {
            try
            {
                File.Move(temporary, Path.Combine(folder, "payments.yaml"), overwrite: true);
                return;
            }
            catch (Exception e) when ((e is IOException or UnauthorizedAccessException) && tries < 100)
            {
                Thread.Sleep(10);
            }
        }
    }

    private static CreateRequest Aes(int length) => new()
    {
        ObjectType = ObjectType.SymmetricKey,
        Attributes = new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, length),
    };

    private static byte[] Ascii(string text) => System.Text.Encoding.ASCII.GetBytes(text);

    [Fact]
    public void Policies()
    {
        using (Policy policy = Policy.FromYaml(Yaml))
        {
            Assert.Equal("payments", policy.Name);
            Assert.Equal(7ul, policy.Serial);
            Assert.Equal(16, policy.Version.Length);
            Assert.False(policy.Deprecated);
            Assert.Equal(["payments-dek", "payments-signing"], policy.Recipes);
        }
        AgilityException invalid = Fails(AgilityStatus.InvalidPolicy, () => Policy.FromYaml(
            "format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n"));
        Assert.True(invalid.Line > 0, invalid.Message);
        Assert.Contains("rules", invalid.Key);
        Fails(AgilityStatus.Io, () => Policy.FromFile("/nonexistent/kmipkit.yaml"));
        Policy closed = Policy.FromYaml(Yaml);
        closed.Dispose();
        closed.Dispose();
        Assert.Throws<ObjectDisposedException>(() => new Guard(closed, Mode.Enforce));
    }

    /// <summary>What is inside a recipe.</summary>
    [Fact]
    public void Recipes()
    {
        using Policy policy = Policy.FromYaml("""
            format: 1
            name: payments
            recipes:
              dek:
                object_type: Symmetric Key
                attributes:
                  Cryptographic Algorithm: AES
                  Cryptographic Length: 256
                rotate_every: 90 days
              signing:
                object_type: Key Pair
                attributes:
                  Cryptographic Algorithm: RSA
                private_key_attributes:
                  Cryptographic Usage Mask: Sign
                public_key_attributes:
                  Cryptographic Usage Mask: Verify

            """);
        Recipe key = policy.Recipe("dek")!;
        Assert.Equal("dek", key.Name);
        Assert.Equal(TimeSpan.FromDays(90), key.RotateEvery);
        CreateRequest create = Assert.IsType<KeyRequest.Key>(key.Makes).Create;
        Assert.Equal(ObjectType.SymmetricKey, create.ObjectType);
        Assert.Equal(256, create.Attributes!.First(Tag.CryptographicLength)!.IntegerValue);

        Recipe pair = policy.Recipe("signing")!;
        Assert.Null(pair.RotateEvery);
        CreateKeyPairRequest made = Assert.IsType<KeyRequest.Pair>(pair.Makes).CreateKeyPair;
        Assert.Equal(
            (int)CryptographicUsageMask.Sign,
            made.PrivateKeyAttributes!.First(Tag.CryptographicUsageMask)!.IntegerValue);
        Assert.Equal(
            (int)CryptographicUsageMask.Verify,
            made.PublicKeyAttributes!.First(Tag.CryptographicUsageMask)!.IntegerValue);
        Assert.Null(policy.Recipe("other"));
        Assert.Throws<ArgumentNullException>(() => policy.Recipe(null!));

        // More time than a TimeSpan holds is not said as another.
        using Policy slow = Policy.FromYaml("""
            format: 1
            name: slow
            recipes:
              dek:
                object_type: Symmetric Key
                attributes:
                  Cryptographic Algorithm: AES
                  Cryptographic Length: 256
                rotate_every: 4000000000 days

            """);
        Connected.Fails(AgilityStatus.InvalidPolicy, () => slow.Recipe("dek"));
        slow.Dispose();
        Assert.Throws<ObjectDisposedException>(() => slow.Recipe("other"));
    }

    /// <summary>A policy under another: its rules are applied to what is sent.</summary>
    [Fact]
    public void Under()
    {
        using Policy policy = Policy.FromYaml("format: 1\nname: open\n");
        using Policy floor = Policy.FromYaml(
            "format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n    field: Cryptographic Algorithm\n    allow: RSA\n");
        Policy limited = policy.Under(floor);
        Assert.Equal("open", limited.Name);
        using var connected = new Connected(TestServer.Get().Port, limited);
        var rules = new List<string>();
        connected.Guard.OnFinding(finding => rules.Add(finding.Rule));
        Assert.ThrowsAny<KmipException>(() => connected.Client.Send(Aes(256)));
        Assert.Equal(["floor/rsa"], rules);
        using Policy low = Policy.FromYaml(Yaml);
        Fails(AgilityStatus.InvalidPolicy, () => low.Under(floor));
    }

    [Fact]
    public void Signatures()
    {
        using var pair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using SigningKey signing = SigningKey.FromPem(Ascii(pair.ExportPkcs8PrivateKeyPem()));
        using TrustedKey trusted = TrustedKey.FromPem(Ascii(pair.ExportSubjectPublicKeyInfoPem()));
        using TrustedKey stranger = TrustedKey.FromPem(Ascii(other.ExportSubjectPublicKeyInfoPem()));
        string signed = signing.Sign(Yaml);
        using (Policy policy = Policy.FromSignedYaml(signed, [trusted]))
        {
            Assert.Equal("payments", policy.Name);
        }
        string otherDigest = signing.SignWith(Yaml, "sha384");
        Assert.Contains("# kmipkit-signature: sha384:", otherDigest, StringComparison.Ordinal);
        Policy.FromSignedYaml(otherDigest, [trusted]).Dispose();
        Fails(AgilityStatus.Signature, () => signing.SignWith(Yaml, "sha1"));
        Fails(AgilityStatus.InvalidPolicy, () => Policy.FromSignedYaml(signed, [stranger]));
        Fails(AgilityStatus.InvalidPolicy, () => Policy.FromSignedYaml(Yaml, [trusted]));
        Fails(AgilityStatus.Signature, () => SigningKey.FromPem(Ascii("not a key")));
        Fails(AgilityStatus.Signature, () => TrustedKey.FromPem([]));
    }

    [Fact]
    public void TheGuard()
    {
        var findings = new ConcurrentQueue<Finding>();
        using Policy policy = Policy.FromYaml(Yaml);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(guard.Hook));
        guard.OnFinding(findings.Enqueue);
        Assert.Equal(Mode.Enforce, guard.Mode);
        Assert.Equal(PolicyTag.ApplicationSpecificInformation, guard.Tag);

        // Allowed, and marked.
        Assert.True(Marked(client, client.Send(Aes(256)).UniqueIdentifier!.Text!));

        // Refused by the rule: nothing is sent.
        KmipException refused = Assert.ThrowsAny<KmipException>(() => client.Send(Aes(128)));
        Assert.Equal(ErrorKind.Refused, refused.Kind);
        Assert.Contains("no-short-aes", refused.Message);
        Finding finding = Assert.Single(findings);
        Assert.Equal(
            new Finding("payments", "no-short-aes", FindingKind.Refused, Operation.Create, finding.Message, true), finding);

        // Warn mode: sent as written, and reported.
        guard.Mode = Mode.Warn;
        client.Send(Aes(128));
        Assert.Equal([true, false], findings.Select(one => one.Enforced));

        // Without a listener, nothing is told.
        guard.OnFinding(null);
        client.Send(Aes(128));
        Assert.Equal(2, findings.Count);
        guard.Mode = Mode.Enforce;

        // A key by recipe, with the recipe in its mark.
        Created created = guard.CreateKey(client, "payments-dek", "orders");
        Assert.Null(created.PublicKey);
        Assert.True(Marked(client, created.UniqueIdentifier));

        // A recipe no policy has: refused before anything is sent.
        Fails(AgilityStatus.Refused, () => guard.CreateKey(client, "nothing", "x"));

        // A pair, to send another way.
        var asked = Assert.IsType<KeyRequest.Pair>(guard.KeyRequest("payments-signing", "signer", KmipVersion.V2_1));
        Assert.NotNull(asked.CreateKeyPair.CommonAttributes);

        // The policy in force, and another one.
        foreach (Policy inForce in guard.Policies())
        {
            Assert.Equal("payments", inForce.Name);
            inForce.Dispose();
        }
        using (Policy other = Policy.FromYaml(Version(1, "DES")))
        {
            guard.SetPolicy(other);
        }
        client.Send(Aes(128));

        // The mark elsewhere, or nowhere.
        guard.Tag = PolicyTag.Off;
        Assert.False(Marked(client, client.Send(Aes(256)).UniqueIdentifier!.Text!));
        Assert.Equal(PolicyTag.Off, guard.Tag);
    }

    /// <summary>The hook of an asynchronous pool is the same.</summary>
    [Fact]
    public async System.Threading.Tasks.Task TheGuardOfAnAsyncPool()
    {
        using Policy policy = Policy.FromYaml(Yaml);
        using var guard = new Guard(policy, Mode.Enforce);
        await using AsyncPool pool = await AsyncPool.OpenAsync(TestServer.Get().Options().WithRequestHook(guard.Hook), 2);
        Assert.NotNull((await pool.SendAsync(Aes(256))).UniqueIdentifier);
        KmipException refused = await Assert.ThrowsAnyAsync<KmipException>(() => pool.SendAsync(Aes(128)));
        Assert.Contains("no-short-aes", refused.Message);
    }

    /// <summary>Whether the object <paramref name="id"/> has the mark of the policies.</summary>
    private static bool Marked(Client client, Id id)
    {
        // The fake server writes one attribute against KMIP: kept apart.
        Attributes? attributes = client.Send(
            new GetAttributesRequest
            {
                UniqueIdentifier = id,
                AttributeReferences = [Item.Enumeration(Tag.AttributeReference, Tag.ApplicationSpecificInformation)],
            },
            new Call().WithUnreadableAttributes(UnreadableAttributes.Keep)).Attributes;
        return attributes is not null && attributes.ToString().Contains(Guard.TagNamespace);
    }

    private static ulong Serial(Guard guard)
    {
        IReadOnlyList<Policy> policies = guard.Policies();
        ulong serial = policies.Count == 0 ? 0 : policies[0].Serial;
        foreach (Policy policy in policies)
        {
            policy.Dispose();
        }
        return serial;
    }

    [Fact]
    public void TheStore()
    {
        using var folder = new Folder();
        Write(folder.Path, Version(1, "DES"));
        var told = new ConcurrentQueue<Change>();
        using (var store = new Store(Source.Folder(folder.Path)))
        {
            store.OnChange(told.Enqueue);
            using Guard guard = store.Guard(Mode.Enforce);
            Assert.Equal(ChangeKind.Applied, Assert.Single(told).Kind);
            Stored stored = Assert.Single(store.Policies());
            Assert.Equal("payments", stored.Policy.Name);
            Assert.Equal(64, stored.Fingerprint.Length);
            stored.Policy.Dispose();

            Assert.Empty(store.Refresh());
            Write(folder.Path, Version(2, "DES, 3DES"));
            Assert.Equal(ChangeKind.Applied, Assert.Single(store.Refresh()).Kind);
            Assert.Equal(2ul, Serial(guard));

            Write(folder.Path, "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n");
            Assert.Equal(ChangeKind.Invalid, Assert.Single(store.Refresh()).Kind);
            Assert.Equal(2ul, Serial(guard));
            store.OnChange(null);
            Write(folder.Path, Version(4, "DES"));
            store.Refresh();
            Assert.Equal(3, told.Count);
        }

        // A folder that does not exist: the first guard says so.
        using (var store = new Store(
            Source.Folder(folder.At("nothing")), new StoreOptions { WhenUnavailable = WhenUnavailable.Refuse }))
        {
            Fails(AgilityStatus.Unavailable, () => store.Guard(Mode.Enforce));
        }
        // A source given to a store cannot be used again.
        Source source = Source.Folder(folder.Path);
        new Store(source).Dispose();
        Assert.Throws<ObjectDisposedException>(() => new Store(source));
        // A profile that does not exist.
        Fails(AgilityStatus.Configuration, () => Source.Central(Example("Nothing", "1")));
    }

    private static ServerConnection Example(string product, string version) => new("localhost")
    {
        ProfileProduct = product,
        ProfileVersion = version,
        CertificateFile = TestServer.Get().File("client.pem"),
        KeyFile = TestServer.Get().File("client.key"),
    };

    /// <summary>The connection asked for, once there is one: a store listens on a thread of its own.</summary>
    private static ClientReport ClientOf(CentralServer central, Func<ClientReport, bool> which)
    {
        ClientReport? found = null;
        Assert.True(
            SpinWait.SpinUntil(() => (found = central.Clients().FirstOrDefault(which)) is not null, 10_000),
            central.Status());
        return found!;
    }

    [Fact]
    public void TheCentralServer()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        using CentralServer central = server.Central(folder.Path);
        using var store = new Store(Source.Central(server.Connection(central.Port)));
        using Guard guard = store.Guard(Mode.Enforce);
        Assert.Empty(Admin.Validate(folder.Path));
        Assert.NotEmpty(Admin.Validate(folder.At("nothing")));
        Assert.Equal($"127.0.0.1:{central.Port}", central.Address);
        Assert.Equal(1ul, Serial(guard));
        ClientReport listening = ClientOf(central, client => client.Listening);
        Assert.Contains("client", listening.Identity);
        Assert.StartsWith("127.0.0.1:", listening.Address);
        Assert.True(listening.Connected && listening.Number > 0);
        Assert.Equal(["payments"], listening.Policies);

        // Deprecated: no longer applied.
        Assert.Equal("payments.yaml", Path.GetFileName(Admin.Deprecate(folder.Path, "payments")));
        Assert.Equal(["payments"], central.Refresh());
        store.Refresh();
        Assert.Equal(0ul, Serial(guard));

        // Restored: applied again, a later serial.
        Admin.Restore(folder.Path, "payments");
        Assert.Equal(["payments"], central.Refresh());
        store.Refresh();
        Assert.Equal(3ul, Serial(guard));
        // The answer to the version in force, which may come after the store has it.
        Delivery delivery = ClientOf(
            central,
            client => client.Deliveries.Count > 0 && central.Status().Contains(client.Deliveries[0].Object)).Deliveries[0];
        Assert.Equal(("payments", DeliveryAnswer.Applied, null), (delivery.Policy, delivery.Answer, delivery.Why));
        Assert.Equal([new PublishedPolicy("payments", delivery.Object)], central.Policies());

        Fails(AgilityStatus.Failed, () => Admin.Deprecate(folder.Path, "nothing"));
        string status = central.Status();
        Assert.Contains("\"payments\"", status);
        Assert.Contains("client", status);
    }

    [Fact]
    public void ListenersAreReplacedAndAClosedGuardRefuses()
    {
        var first = new ConcurrentQueue<Finding>();
        var second = new ConcurrentQueue<Finding>();
        using Policy policy = Policy.FromYaml(Yaml);
        var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(guard.Hook));
        guard.OnFinding(first.Enqueue);
        guard.OnFinding(second.Enqueue);
        Assert.ThrowsAny<KmipException>(() => client.Send(Aes(128)));
        Assert.Equal([0, 1], [first.Count, second.Count]);

        // Closed, it refuses everything: the policies are always followed.
        guard.Dispose();
        KmipException refused = Assert.ThrowsAny<KmipException>(() => client.Send(Aes(256)));
        Assert.Equal(ErrorKind.Refused, refused.Kind);
        Assert.Contains("closed", refused.Message);
    }

    /// <summary>A guard of a store that nothing else holds.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Guard OfAStore(string policies, StoreOptions options) =>
        new Store(Source.Folder(policies), options).Guard(Mode.Enforce);

    [Fact]
    public void AStoreReadsOnItsOwnAndItsGuardsKeepIt()
    {
        using var pair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var folder = new Folder();
        string policies = Directory.CreateDirectory(folder.At("policies")).FullName;
        using SigningKey signing = SigningKey.FromPem(Ascii(pair.ExportPkcs8PrivateKeyPem()));
        using TrustedKey trusted = TrustedKey.FromPem(Ascii(pair.ExportSubjectPublicKeyInfoPem()));
        using Policy floor = Policy.FromYaml(Version(1, "DES"));
        Write(policies, signing.Sign(Version(1, "DES")));
        // It still reads every 20 ms.
        using (Guard guard = OfAStore(policies, new StoreOptions
        {
            Every = TimeSpan.FromMilliseconds(20),
            Floor = floor,
            SignedBy = [trusted],
            ReconnectShortest = TimeSpan.FromSeconds(1),
            ReconnectLongest = TimeSpan.FromSeconds(2),
            RememberSerials = folder.At("serials.json"),
        }))
        {
            Collect();
            Write(policies, signing.Sign(Version(2, "DES")));
            for (int tries = 0; tries < 500 && Serial(guard) != 2; tries++)
            {
                Thread.Sleep(20);
                Collect();
            }
            Assert.Equal(2ul, Serial(guard));
            Assert.Contains("payments", File.ReadAllText(folder.At("serials.json")));
        }
        // The store is freed with its thread, before the folder is deleted.
        Collect();
    }

    private static void Collect()
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
    }

    [Fact]
    public void TheOptionsOfACentralServerArrive()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        string policies = Directory.CreateDirectory(folder.At("policies")).FullName;
        Write(policies, Version(1, "DES"));
        File.WriteAllText(folder.At("who.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        CentralServer closed;
        using (CentralServer central = CentralServer.Start(
            new CentralOptions(policies, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
            {
                Address = "127.0.0.1:0",
                Every = TimeSpan.FromSeconds(30),
                PingEvery = TimeSpan.FromSeconds(30),
                Clients = folder.At("who.yaml"),
                State = folder.At("state"),
                Handshakes = 4,
                HandshakesPerAddress = 2,
                HandshakeTimeout = TimeSpan.FromSeconds(2),
                MaxConnections = 8,
                MessageTimeout = TimeSpan.FromSeconds(-1),
                Timeout = TimeSpan.FromSeconds(-1),
                AcceptTimeout = TimeSpan.FromSeconds(-1),
                MaxMessageSize = 1 << 20,
                MaxDepth = 32,
            }))
        {
            using Client client = Client.Connect(server.Options().WithPort(central.Port));
            CentralStatus status = CentralStatus.Of(central.Status());
            Assert.False(status.HasTrouble);
            Assert.Empty(status.Problems);
            PolicyStatus policy = Assert.Single(status.Policies);
            Assert.Equal(("payments", 1ul, false), (policy.Name, policy.Serial, policy.Deprecated));
            closed = central;
        }
        // Of a server that is closed, those it had.
        Assert.Equal($"127.0.0.1:{closed.Port}", closed.Address);
        Assert.False(CentralStatus.Of(File.ReadAllText(Path.Combine(folder.At("state"), "status.json"))).HasTrouble);
        CentralStatus refused = CentralStatus.Of("""
            {"policies": [], "problems": [], "clients": [{"number": 1, "identity": "CN=a", "cn": "a", "line": 3,
             "connected": true, "since": 10, "policies": [{"policy": "p", "state": "refused", "why": "old"}]}]}
            """);
        Assert.True(refused.HasTrouble);
        ClientStatus program = Assert.Single(refused.Clients);
        Assert.Equal(
            (1ul, "CN=a", "a", 3, true, DateTimeOffset.FromUnixTimeSeconds(10)),
            (program.Number, program.Identity, program.Cn, program.Line, program.Connected, program.Since));
        Assert.Equal([new PolicyStanding("p", PolicyStandingState.Refused, "old")], program.Policies);
        Assert.Equal(
            AgilityStatus.InvalidArgument, Assert.Throws<AgilityException>(() => CentralStatus.Of("{}")).Status);
        // A message too large for it: the limits are the listener's.
        using CentralServer small = CentralServer.Start(
            new CentralOptions(policies, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
            {
                Address = "127.0.0.1:0",
                Clients = folder.At("who.yaml"),
                MaxMessageSize = 32,
            });
        Assert.ThrowsAny<KmipException>(() => Client.Connect(server.Options().WithPort(small.Port)));
    }

    /// <summary>
    /// Whether a client with <paramref name="client"/> and a central server with <paramref name="options"/> agree on TLS.
    /// The client agrees on a version of KMIP too, which the server answers once it has accepted the connection.
    /// </summary>
    private static bool Agrees(CentralOptions options, ClientOptions client)
    {
        using CentralServer central = CentralServer.Start(options);
        try
        {
            using Client connected = Client.Connect(client.WithPort(central.Port));
            return true;
        }
        catch (KmipException refused)
        {
            Assert.Equal(ErrorKind.Tls, refused.Kind);
            return false;
        }
    }

    [Fact]
    public void ACentralServerTakesItsCertificateFromMemory()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        Write(folder.Path, Version(1, "DES"));
        File.WriteAllText(folder.At("clients.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        const string Passphrase = "kmipkit test passphrase";
        byte[] archive = File.ReadAllBytes(server.File("server.p12"));
        byte[] encrypted = File.ReadAllBytes(server.File("server-encrypted.key"));
        byte[] certificate = File.ReadAllBytes(server.File("server.pem"));
        byte[] authority = File.ReadAllBytes(server.File("ca.pem"));
        CentralOptions Archive(string password, byte[]? authorities) => new(folder.Path)
        {
            Address = "127.0.0.1:0",
            CaPem = authorities,
            Pkcs12 = archive,
            Pkcs12Password = password,
        };
        CentralOptions Pem(byte[]? key, string? passphrase) => new(folder.Path)
        {
            Address = "127.0.0.1:0",
            CaPem = authority,
            CertificatePem = certificate,
            KeyPem = key,
            KeyPassphrase = passphrase,
        };

        Assert.True(Agrees(Archive(Passphrase, authority), server.Options()));
        Assert.True(Agrees(Pem(encrypted, Passphrase), server.Options()));
        var files = new CentralOptions(
            folder.Path, server.File("server.pem"), server.File("server-encrypted.key"), server.File("ca.pem"))
        {
            Address = "127.0.0.1:0",
            KeyPassphrase = Passphrase,
        };
        Assert.True(Agrees(files, server.Options()));

        Assert.Throws<AgilityException>(() => CentralServer.Start(Archive("wrong", authority)));
        Assert.Throws<AgilityException>(() => CentralServer.Start(Pem(encrypted, null)));
        // No certificate; half of one; nobody to accept.
        Assert.Throws<AgilityException>(() => CentralServer.Start(new CentralOptions(folder.Path) { CaPem = authority }));
        Assert.Throws<AgilityException>(() => CentralServer.Start(Pem(null, null)));
        Assert.Throws<AgilityException>(() => CentralServer.Start(Archive(Passphrase, null)));
    }

    /// <summary>The certificates of the tests have elliptic curve keys.</summary>
    [Fact]
    public void ACentralServerChoosesItsMinimumTlsVersionAndItsCiphers()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        Write(folder.Path, Version(1, "DES"));
        File.WriteAllText(folder.At("clients.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        CentralOptions Central(TlsVersion? minimum = null, string? ciphers = null, string? suites = null) =>
            new(folder.Path, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
            {
                Address = "127.0.0.1:0",
                MinimumTlsVersion = minimum,
                CipherList = ciphers,
                CipherSuites = suites,
            };
        ClientOptions AtMost12() => server.Options().WithMaximumTlsVersion(TlsVersion.Tls1_2);
        ClientOptions Only13() => server.Options().WithMinimumTlsVersion(TlsVersion.Tls1_3);

        Assert.True(Agrees(Central(), AtMost12()));
        CentralOptions minimum = Central(minimum: TlsVersion.Tls1_3);
        Assert.False(Agrees(minimum, AtMost12()));
        Assert.True(Agrees(minimum, server.Options()));

        CentralOptions oneCipher = Central(ciphers: "ECDHE-ECDSA-AES256-GCM-SHA384");
        Assert.False(Agrees(oneCipher, AtMost12().WithCipherList("ECDHE-ECDSA-AES128-GCM-SHA256")));
        Assert.True(Agrees(oneCipher, AtMost12().WithCipherList("ECDHE-ECDSA-AES256-GCM-SHA384")));

        CentralOptions oneSuite = Central(suites: "TLS_AES_256_GCM_SHA384");
        Assert.False(Agrees(oneSuite, Only13().WithCipherSuites("TLS_AES_128_GCM_SHA256")));
        Assert.True(Agrees(oneSuite, Only13().WithCipherSuites("TLS_AES_256_GCM_SHA384")));

        // A list OpenSSL does not have is said when the server starts.
        Fails(AgilityStatus.Configuration, () => CentralServer.Start(Central(ciphers: "NO-SUCH-CIPHER")));
    }

    /// <summary>
    /// A client whose bytes trickle is cut at the message timeout, however soon after each other they come; one that
    /// is only slow is answered.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACentralServerGivesAWholeMessageADeadline(bool honest)
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        Write(folder.Path, Version(1, "DES"));
        File.WriteAllText(folder.At("clients.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        using CentralServer central = CentralServer.Start(
            new(folder.Path, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
            {
                Address = "127.0.0.1:0",
                MessageTimeout = honest ? null : TimeSpan.FromSeconds(1),
            });
        using var relay = new TricklingRelay(central.Port);
        using Client client = Client.Connect(server.Options().WithPort(relay.Port)
            .WithRetry(Retry.Of(0, TimeSpan.FromMilliseconds(1))));
        relay.Trickle(honest ? 1 : 200);
        if (honest)
        {
            Assert.NotNull(client.DiscoverVersions(new DiscoverVersionsRequest()));
            return;
        }
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var cut = Assert.ThrowsAny<KmipException>(() => client.DiscoverVersions(new DiscoverVersionsRequest()));
        Assert.Equal(ErrorKind.Connection, cut.Kind);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15));
    }

    [Fact]
    public void WhatCannotCrossIsRefused()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        // A zero byte, which C would cut the text short at.
        static void Zero(Action call) => Assert.Equal(ErrorKind.InvalidArgument, Assert.ThrowsAny<KmipException>(call).Kind);
        Zero(() => Policy.FromYaml(Yaml + "\0# more"));
        Zero(() => Admin.Deprecate(folder.Path, "payments\0-staging"));
        Assert.Throws<ArgumentNullException>(() => Policy.FromYaml(null!));
        // Every connection is mutual TLS.
        var alone = new ServerConnection("localhost") { CaFile = server.File("ca.pem") };
        Assert.Contains("CertificateFile", Assert.Throws<InvalidOperationException>(() => Source.Central(alone)).Message);
        var keyless = new ServerConnection("localhost") { CertificateFile = server.File("client.pem") };
        Assert.Throws<InvalidOperationException>(() => Source.Kmip(keyless, ["payments"]));
        // A duration is not negative, and under a millisecond is one, not the default.
        Assert.Equal(1ul, Given.Millis(TimeSpan.FromMicroseconds(500)));
        Assert.Equal(0ul, Given.Millis(TimeSpan.Zero));
        Assert.Equal(0ul, Given.Millis(null));
        Assert.Throws<ArgumentOutOfRangeException>(() => Source.Central(new ServerConnection("localhost")
        {
            CertificateFile = server.File("client.pem"),
            KeyFile = server.File("client.key"),
            Timeout = TimeSpan.FromSeconds(-1),
        }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Store(
            Source.Folder(folder.Path), new StoreOptions { Every = TimeSpan.FromMilliseconds(-20) }));
        // A negative cap is not a huge one.
        CentralOptions[] wrong =
        [
            Central(server, folder, max: -1), Central(server, folder, handshakes: -1), Central(server, folder, seconds: -5),
        ];
        foreach (CentralOptions options in wrong)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => CentralServer.Start(options));
        }
    }

    /// <summary>A server that names the key it made with no identifier.</summary>
    [Fact]
    public void AKeyWithoutAnIdentifierIsAnError()
    {
        byte[] answer = Item.Structure(Tag.ResponseMessage,
            Item.Structure(Tag.ResponseHeader,
                Item.Structure(Tag.ProtocolVersion,
                    Item.Integer(Tag.ProtocolVersionMajor, 2), Item.Integer(Tag.ProtocolVersionMinor, 1)),
                Item.DateTime(Tag.TimeStamp, 1_700_000_000),
                Item.Integer(Tag.BatchCount, 1)),
            Item.Structure(Tag.BatchItem,
                Item.Enumeration(Tag.Operation, Operation.Create),
                Item.Enumeration(Tag.ResultStatus, 0),
                Item.Structure(Tag.ResponsePayload,
                    Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey),
                    Item.Enumeration(Tag.UniqueIdentifier, UniqueIdentifier.IdPlaceholder)))).Encode(Encoding.Ttlv);
        using Policy policy = Policy.FromYaml(Yaml);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Over(new Answering(answer), KmipVersion.V2_1);
        var refused = Assert.Throws<AgilityException>(() => guard.CreateKey(client, "payments-dek", "csharp-unnamed"));
        Assert.Equal(AgilityStatus.Internal, refused.Status);
    }

    private sealed class Answering(byte[] answer) : ITransport
    {
        public byte[] Exchange(byte[] request) => answer;
    }

    private static CentralOptions Central(TestServer server, Folder folder, int max = 0, int handshakes = 0, int seconds = 0) =>
        new(folder.Path, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
        {
            MaxConnections = max,
            Handshakes = handshakes,
            HandshakeTimeout = TimeSpan.FromSeconds(seconds),
        };

    [Fact]
    public unsafe void WhatANewerLibrarySaysIsNotLost()
    {
        // A verdict this package does not know refuses.
        Assert.Contains("(3)", Guard.Say(new KmipAgilityDecision { Verdict = 3 }).Reason);
        Assert.Same(Verdict.Send(), Guard.Say(default));
        // The message filled in is read.
        byte[] filled = Item.Text(Tag.ApplicationData, "a secret").Encode(Encoding.Ttlv);
        fixed (byte* message = filled)
        {
            Verdict fill = Guard.Say(
                new KmipAgilityDecision { Verdict = 2, Message = (nint)message, MessageLen = (nuint)filled.Length });
            Assert.Equal(filled, fill.Message!.Encode(Encoding.Ttlv));
        }
        // Neither a key nor a pair is not made as a pair.
        Assert.IsType<KeyRequest.Key>(Guard.Read(new KmipAgilityKeyRequest { Kind = 1 }));
        Assert.IsType<KeyRequest.Pair>(Guard.Read(new KmipAgilityKeyRequest { Kind = 2 }));
        Fails(AgilityStatus.Internal, () => Guard.Read(new KmipAgilityKeyRequest { Kind = 3 }));
        // Only the fields within the size the library gave are read.
        var older = new KmipAgilityFinding { Operation = 5, Enforced = 1 };
        older.Size = (nuint)((byte*)&older.Kind - (byte*)&older);
        Finding read = Finding.Read((nint)(&older));
        Assert.Equal(new Finding("", "", FindingKind.Other, 0, "", false), read);
        // A kind it does not know is Other, not an exception.
        Assert.Equal(FindingKind.NotMarked, Finding.Known((FindingKind)5));
        Assert.Equal(FindingKind.Other, Finding.Known((FindingKind)6));
        Assert.Equal(ChangeKind.Kept, Change.Known((ChangeKind)7));
        Assert.Equal(ChangeKind.Other, Change.Known((ChangeKind)8));
        Assert.Equal(Mode.Other, Guard.Known((Mode)3));
        Assert.Equal(PolicyTag.Other, Guard.Known((PolicyTag)9));
        using Policy policy = Policy.FromYaml(Yaml);
        using var guard = new Guard(policy, Mode.Enforce);
        Fails(AgilityStatus.InvalidArgument, () => guard.Mode = Mode.Other);
    }

    [Fact]
    public void AnObjectTheProgramMarkedItselfIsFoundNotMarked()
    {
        var findings = new ConcurrentQueue<Finding>();
        using Policy policy = Policy.FromYaml(Yaml);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(guard.Hook));
        guard.OnFinding(findings.Enqueue);
        CreateRequest request = Aes(256);
        request.Attributes!.AddItem(Item.Structure(
            Tag.ApplicationSpecificInformation,
            Item.Text(Tag.ApplicationNamespace, "billing"),
            Item.Text(Tag.ApplicationData, "acct-42")));
        client.Send(request);
        Assert.Equal(FindingKind.NotMarked, Assert.Single(findings).Kind);
    }

    /// <summary>The message of a request the policy of these tests finds something in.</summary>
    private static Item Message()
    {
        Item? sent = null;
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(message =>
        {
            sent = message;
            return Verdict.Send();
        }));
        client.Send(Aes(128));
        return sent!;
    }

    [Fact]
    public void ListenersChangedAtOnceLeaveTheLastOneTheLibraryHas()
    {
        const int Threads = 4;
        const int Rounds = 3000;
        Item sent = Message();
        int called = 0;
        var calls = new List<int>();
        using Policy policy = Policy.FromYaml(Yaml);
        using var guard = new Guard(policy, Mode.Warn);
        // Once every thread has set its own, exactly one is told.
        using var start = new Barrier(Threads);
        using var set = new Barrier(Threads, _ =>
        {
            guard.Decide(sent);
            calls.Add(Interlocked.Exchange(ref called, 0));
        });
        Thread[] running = Enumerable.Range(0, Threads).Select(_ => new Thread(() =>
        {
            for (int round = 0; round < Rounds; round++)
            {
                start.SignalAndWait();
                guard.OnFinding(finding => Interlocked.Increment(ref called));
                set.SignalAndWait();
            }
        })).ToArray();
        Array.ForEach(running, thread => thread.Start());
        Array.ForEach(running, thread => thread.Join());
        Assert.Equal(Enumerable.Repeat(1, Rounds), calls);
    }

    [Fact]
    public void AListenerUsesItsOwnGuardOrStoreButDoesNotChangeNorCloseItself()
    {
        var said = new ConcurrentQueue<object>();
        using Policy policy = Policy.FromYaml(Yaml);
        using (var guard = new Guard(policy, Mode.Warn))
        {
            using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(guard.Hook));
            guard.OnFinding(finding =>
            {
                said.Enqueue(guard.Policies().Count);
                said.Enqueue(Assert.Throws<AgilityException>(() => guard.OnFinding(null)).Status);
                said.Enqueue(Assert.Throws<InvalidOperationException>(guard.Dispose).Message);
                throw new InvalidOperationException("of the listener");
            });
            // What it throws is traced, and the request goes on.
            using var traced = new StringWriter();
            using var listener = new System.Diagnostics.TextWriterTraceListener(TextWriter.Synchronized(traced));
            System.Diagnostics.Trace.Listeners.Add(listener);
            try
            {
                client.Send(Aes(128));
                client.Send(Aes(128));
            }
            finally
            {
                System.Diagnostics.Trace.Listeners.Remove(listener);
            }
            Assert.Contains("a listener of findings failed; the request goes on: "
                + "System.InvalidOperationException: of the listener", traced.ToString());
        }
        object[] once = [1, AgilityStatus.InvalidArgument, "the guard cannot be closed by its own listener"];
        Assert.Equal([.. once, .. once], said);

        said.Clear();
        using var folder = new Folder();
        File.WriteAllText(folder.At("payments.yaml"), Yaml);
        using (var store = new Store(Source.Folder(folder.Path)))
        {
            store.OnChange(change =>
            {
                said.Enqueue(store.Refresh().Count);
                said.Enqueue(Assert.Throws<AgilityException>(() => store.OnChange(null)).Status);
                store.Dispose();
                said.Enqueue(Assert.Throws<ObjectDisposedException>(() => store.Refresh()).Message);
            });
            store.Guard(Mode.Enforce).Dispose();
        }
        Assert.Equal([0, AgilityStatus.InvalidArgument, "the Store is closed"], said);
    }

    /// <summary>On the thread of the store too, where no call of the program is under way.</summary>
    [Fact]
    public void AStoreIsClosedByItsOwnListener()
    {
        using var folder = new Folder();
        File.WriteAllText(folder.At("payments.yaml"), Yaml);
        using var closed = new ManualResetEventSlim();
        var store = new Store(Source.Folder(folder.Path), new StoreOptions { Every = TimeSpan.FromMilliseconds(20) });
        using Guard guard = store.Guard(Mode.Enforce);
        store.OnChange(change =>
        {
            store.Dispose();
            closed.Set();
        });
        File.WriteAllText(folder.At("payments.yaml"), Yaml + "# changed\n");
        Assert.True(closed.Wait(10_000));
        Assert.Single(guard.Policies());
    }

    /// <summary>Another thread that changes the listener, or disposes the guard, while it runs: neither waits for ever.</summary>
    [Fact]
    public void AGuardIsChangedAndClosedWhileItsListenerRuns()
    {
        Item sent = Message();
        using Policy policy = Policy.FromYaml(Yaml);
        foreach (bool closes in new[] { false, true })
        {
            var guard = new Guard(policy, Mode.Warn);
            Thread? other = null;
            Exception? refused = null;
            guard.OnFinding(finding =>
            {
                other = new Thread(closes ? guard.Dispose : () => guard.OnFinding(null));
                other.Start();
                // Time for it to wait for this listener; whatever it does, the end is the same.
                other.Join(200);
                refused = Record.Exception(() => guard.OnFinding(null));
            });
            Assert.Same(Verdict.Send(), guard.Decide(sent));
            Assert.IsType(closes ? typeof(ObjectDisposedException) : typeof(AgilityException), refused);
            Assert.True(other!.Join(10_000), "it waits for ever");
            guard.Dispose();
            Assert.Throws<ObjectDisposedException>(() => guard.Decide(sent));
        }
    }

    [Fact]
    public void AProfileIsLoadedIntoTheAgilityLibrary()
    {
        string file = Path.Combine(TestServer.Repository, "crates/kmipkit/tests/profile-files/example-kms.yaml");
        ServerConnection connection = Example("Example KMS", "1.2.0");
        Fails(AgilityStatus.Configuration, () => Source.Central(connection));
        Profiles.Load(file);
        Source.Central(connection).Dispose();
        Profiles.LoadText(File.ReadAllText(file));
        Fails(AgilityStatus.InvalidArgument, () => Profiles.LoadText("format: 1\nnothing: here\n"));
    }

    /// <summary>A store that is lost is freed though its listener refers to it, or runs: no finalizer waits for it.</summary>
    [Fact]
    public void ALostStoreIsFreedAndHoldsNoFinalizer()
    {
        using var folder = new Folder();
        File.WriteAllText(folder.At("payments.yaml"), Yaml);
        WeakReference lost = Lose(folder);
        for (int i = 0; i < 100 && lost.IsAlive; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        Assert.False(lost.IsAlive, "its own listener keeps it");

        using var inside = new ManualResetEventSlim();
        using var goOn = new ManualResetEventSlim();
        LoseRunning(folder, inside, goOn);
        Assert.True(inside.Wait(10_000));
        var collecting = new Thread(() =>
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        });
        collecting.Start();
        bool ended = collecting.Join(10_000);
        goOn.Set();
        Assert.True(ended, "the finalizers wait for the listener");
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Lose(Folder folder)
    {
        var store = new Store(Source.Folder(folder.Path));
        store.OnChange(_ => store.Policies());
        store.Guard(Mode.Enforce).Dispose();
        return new WeakReference(store);
    }

    /// <summary>Its thread reads the policy, and its listener does not end until <paramref name="goOn"/>.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LoseRunning(Folder folder, ManualResetEventSlim inside, ManualResetEventSlim goOn)
    {
        var store = new Store(Source.Folder(folder.Path), new StoreOptions { Every = TimeSpan.FromMilliseconds(20) });
        store.Guard(Mode.Enforce).Dispose();
        store.OnChange(_ =>
        {
            inside.Set();
            goOn.Wait(30_000);
        });
        Write(folder.Path, Version(8, "DES"));
        inside.Wait(10_000);
    }

    /// <summary>A name, as KMIP 3.0 has, will lead to another key: data is not kept with it.</summary>
    [Fact]
    public void DataIsKeptWithAnIdentifierOrAReference()
    {
        static Encrypted Kept(Id? id) => Encrypted.Of(new EncryptResponse(id, new byte[1], null, null, null));
        Assert.All([Id.Of("k"), Id.Reference("k")], id => Assert.Equal(id, Kept(id).Id));
        foreach (Id? id in new[] { null, Id.Of(""), Id.Reference(""), Id.Name("k"), Id.Placeholder(), Id.Index(0) })
        {
            Assert.Throws<ArgumentException>(() => Kept(id));
        }
    }

    [Fact]
    public void AMistakeSaysItsWholePlace()
    {
        AgilityException invalid = Fails(AgilityStatus.InvalidPolicy, () => Policy.FromYaml(
            "format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n"));
        Assert.Equal((6L, 12L, "rules[0].field"), (invalid.Line, invalid.Column, invalid.Key));
        Assert.Contains("Nothing", invalid.Message);
        AgilityException missing = Fails(AgilityStatus.Io, () => Policy.FromFile("/nonexistent/kmipkit.yaml"));
        Assert.Equal((0L, 0L, ""), (missing.Line, missing.Column, missing.Key));
    }

    [Fact]
    public void EachPlaceOfTheMarkAndEachFinding()
    {
        var findings = new ConcurrentQueue<Finding>();
        string written = "";
        using Policy policy = Policy.FromYaml("""
            format: 1
            name: each
            rules:
              - {rule: warns, field: Cryptographic Length, warn: 256}
              - {rule: fills, field: Object Group, fill: payments}
            """);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(message =>
        {
            Verdict verdict = guard.Decide(message);
            written = verdict.Message?.ToString() ?? "";
            return verdict;
        }));
        guard.OnFinding(findings.Enqueue);
        foreach (PolicyTag tag in new[]
        {
            PolicyTag.ApplicationSpecificInformation, PolicyTag.VendorAttribute, PolicyTag.Description,
        })
        {
            guard.Tag = tag;
            Assert.Equal(tag, guard.Tag);
            client.Send(Aes(256));
            Assert.Contains("payments", written);
            Assert.Contains("each", written);
            Assert.Equal(tag == PolicyTag.ApplicationSpecificInformation, written.Contains(Guard.TagNamespace));
            Assert.Equal(tag == PolicyTag.VendorAttribute, written.Contains(Guard.TagAttribute));
        }
        Finding[] told = [.. findings];
        Assert.Equal(6, told.Length);
        for (int index = 0; index < told.Length; index += 2)
        {
            Assert.Equal(("fills", FindingKind.Filled), (told[index].Rule, told[index].Kind));
            Finding warned = told[index + 1];
            Assert.Equal(
                new Finding(
                    "each", "warns", FindingKind.Warned, Operation.Create, "Cryptographic Length 256 is discouraged",
                    warned.Enforced),
                warned);
        }

        // Off: sent as written, and nothing is told.
        guard.Mode = Mode.Off;
        Assert.Equal(Mode.Off, guard.Mode);
        client.Send(Aes(256));
        Assert.Equal(("", 6), (written, findings.Count));
    }

    [Fact]
    public void TheRequestOfEachKindOfKey()
    {
        using Policy policy = Policy.FromYaml("""
            format: 1
            name: kinds
            recipes:
              pair:
                object_type: Key Pair
                attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
                private_key_attributes: {Cryptographic Usage Mask: Sign}
                public_key_attributes: {Cryptographic Usage Mask: Verify}
              secret:
                object_type: Secret Data
                attributes: {Cryptographic Length: 256}
              rotates:
                object_type: Symmetric Key
                attributes: {Cryptographic Algorithm: AES, Rotate Automatic: true}
            """);
        using var guard = new Guard(policy, Mode.Enforce);
        CreateKeyPairRequest pair =
            Assert.IsType<KeyRequest.Pair>(guard.KeyRequest("pair", "signer", KmipVersion.V2_1)).CreateKeyPair;
        Assert.Equal("signer", pair.PrivateKeyAttributes!.Name());
        Assert.Equal("signer" + Guard.PublicSuffix, pair.PublicKeyAttributes!.Name());
        Assert.Equal(1, pair.PrivateKeyAttributes.All(Tag.CryptographicUsageMask).Single().IntegerValue);
        Assert.Equal(2, pair.PublicKeyAttributes.All(Tag.CryptographicUsageMask).Single().IntegerValue);
        Assert.Equal(
            ObjectType.SecretData,
            Assert.IsType<KeyRequest.Key>(guard.KeyRequest("secret", "token", KmipVersion.V2_1)).Create.ObjectType);
        // Rotate Automatic is not in KMIP 2.0.
        AgilityException notThere =
            Fails(AgilityStatus.InvalidRequest, () => guard.KeyRequest("rotates", "k", KmipVersion.V2_0));
        Assert.Contains("Rotate Automatic", notThere.Message);
    }

    [Fact]
    public void APolicyKeptInAKms()
    {
        TestServer server = TestServer.Get();
        var kms = new ServerConnection("localhost")
        {
            Port = (ushort)server.Port,
            CaFile = server.File("ca.pem"),
            CertificateFile = server.File("client.pem"),
            KeyFile = server.File("client.key"),
            Version = KmipVersion.V2_1,
            Timeout = TimeSpan.FromSeconds(10),
        };
        Assert.Equal("localhost", kms.Host);
        KeptIn(server.Options(), kms);

        // Any other connection: here JSON over HTTPS, with the certificate from memory.
        ClientOptions Https(Item? credential = null) => new ClientOptions
        {
            Host = "localhost",
            Port = (ushort)server.Https,
            Https = true,
            Encoding = Encoding.Json,
            CaFile = server.File("ca.pem"),
            CertificatePem = File.ReadAllBytes(server.File("client.pem")),
            KeyPem = File.ReadAllBytes(server.File("client.key")),
            Username = "alice",
            Password = "secret",
        }.WithVersions(KmipVersion.V2_1).WithCredential(credential ?? Item.Structure(
            Tag.Credential,
            Item.Enumeration(Tag.CredentialType, (uint)CredentialType.Device),
            Item.Structure(Tag.CredentialValue, Item.Text(Tag.DeviceSerialNumber, "SN-0042"))));
        KeptIn(Https(), new ServerConnection(Https()));
        Assert.Throws<InvalidOperationException>(() => Source.Central(new ServerConnection(Https()) { Port = 1 }));
        ClientOptions traced = Https();
        traced.Trace = _ => { };
        Assert.Throws<InvalidOperationException>(() => Source.Central(new ServerConnection(traced)));
        ClientOptions wrong = Https(Item.Text(Tag.Username, "not a credential"));
        Assert.Contains(
            "connection.credentials",
            Assert.Throws<AgilityException>(() => Source.Central(new ServerConnection(wrong))).Message);
    }

    [Fact]
    public void AFunctionGivesEachConnection()
    {
        const string Name = "asked-each-time";
        TestServer server = TestServer.Get();
        using (Client client = Client.Connect(server.Options()))
        {
            client.Send(new RegisterRequest
            {
                ObjectType = ObjectType.OpaqueObject,
                Attributes = new Attributes().AddName(Name),
                Object = Item.Structure(
                    Tag.OpaqueObject,
                    Item.Enumeration(Tag.OpaqueDataType, 0x80000001),
                    Item.Bytes(
                        Tag.OpaqueDataValue,
                        System.Text.Encoding.UTF8.GetBytes(Version(5, "DES").Replace("name: payments", $"name: {Name}")))),
            });
        }
        ServerConnection Of(string passphrase, string? crl = null) => new(new ClientOptions
        {
            Host = "localhost",
            Port = (ushort)server.Port,
            CaFile = server.File("ca.pem"),
            CertificatePem = File.ReadAllBytes(server.File("client.pem")),
            KeyPem = File.ReadAllBytes(server.File("client-encrypted.key")),
            KeyPassphrase = passphrase,
            CrlFile = crl,
        });
        Store? itself = null;
        // What the program has each time: the password, the host and the certificate change.
        (Func<ServerConnection> Turn, string? Why)[] turns =
        [
            (() => throw new IOException("the vault\0is closed"),
                "the function that gives the connection failed: the vault is closed"),
            (() => null!, "it returned null, not a ServerConnection"),
            (() => Of("of yesterday"), "cannot connect"),
            (() => Of("kmipkit test passphrase", "no-such.crl"), "no-such.crl"),
            (() => server.Connection(1), "cannot connect"),
            (() => new ServerConnection("localhost"), "every connection is mutual TLS"),
            (() =>
            {
                // It would wait for itself.
                Store store = itself!;
                Fails(AgilityStatus.InvalidArgument, () => store.Refresh());
                Fails(AgilityStatus.InvalidArgument, () => store.Guard(Mode.Enforce));
                Fails(AgilityStatus.InvalidArgument, () => store.CheckWith("x", server.Connection(1)));
                Fails(AgilityStatus.InvalidArgument, () => store.OnChange(null));
                Assert.Throws<InvalidOperationException>(store.Dispose);
                return Of("kmipkit test passphrase");
            }, null),
        ];
        int calls = 0;
        ServerConnection OfNow() => turns[calls++].Turn();
        using (var store = new Store(Source.Kmip(OfNow, [Name])))
        {
            itself = store;
            Assert.Equal(0, calls);
            for (int turn = 0; turn < turns.Length; turn++)
            {
                if (turns[turn].Why is string why)
                {
                    Assert.Contains(why, Fails(AgilityStatus.Unavailable, () => store.Guard(Mode.Enforce)).Message);
                }
                else
                {
                    using Guard guard = store.Guard(Mode.Enforce);
                    Assert.Equal(5ul, Serial(guard));
                }
                Assert.Equal(turn + 1, calls);
            }
        }
        // A source no store took asks nothing.
        Source.Central(OfNow).Dispose();
        Assert.Equal(turns.Length, calls);
        // A library that does not ask says so: here, one that is not the library.
        Assert.Throws<NotSupportedException>(
            () => AgilityNative.RequireConnecting(System.Runtime.InteropServices.NativeLibrary.GetMainProgramHandle()));
    }

    [Fact]
    public void AStoreClosedWhileItAsksForAConnection()
    {
        TestServer server = TestServer.Get();
        using var folder = new Folder();
        using CentralServer central = server.Central(folder.Path);
        using var second = new ManualResetEventSlim();
        int began = 0;
        int ended = 0;
        var store = new Store(Source.Central(() =>
        {
            if (Interlocked.Increment(ref began) == 2)
            {
                // The one on which it listens, on a thread of the library.
                second.Set();
                Thread.Sleep(300);
            }
            Interlocked.Increment(ref ended);
            return server.Connection(central.Port);
        }));
        store.Guard(Mode.Enforce).Dispose();
        Assert.True(second.Wait(TimeSpan.FromSeconds(10)));
        Assert.Equal(1, Volatile.Read(ref ended));
        store.Dispose();
        Assert.Equal(2, Volatile.Read(ref ended));
        Thread.Sleep(100);
        Assert.Equal(2, Volatile.Read(ref began));
    }

    private static void KeptIn(ClientOptions admin, ServerConnection kms)
    {
        const string Name = "kept-in-the-kms";
        using (Client client = Client.Connect(admin))
        {
            client.Send(new RegisterRequest
            {
                ObjectType = ObjectType.OpaqueObject,
                Attributes = new Attributes().AddName(Name),
                Object = Item.Structure(
                    Tag.OpaqueObject,
                    Item.Enumeration(Tag.OpaqueDataType, 0x80000001),
                    Item.Bytes(Tag.OpaqueDataValue, Ascii(Version(5, "DES").Replace("payments", Name)))),
            });
        }
        using var store = new Store(Source.Kmip(kms, [Name]));
        using Guard guard = store.Guard(Mode.Enforce);
        using Policy held = Assert.Single(guard.Policies());
        Assert.Equal((Name, 5ul), (held.Name, held.Serial));
    }

    [Fact]
    public void EachChangeOfAFolderAndWhatAFloorRefuses()
    {
        using var folder = new Folder();
        Write(folder.Path, Version(1, "DES"));
        using Policy floor = Policy.FromYaml(
            "format: 1\nname: floor\nrules:\n  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n");
        using var store = new Store(
            Source.Folder(folder.Path), new StoreOptions { Floor = floor, WhenUnavailable = WhenUnavailable.Refuse });
        using Guard guard = store.Guard(Mode.Enforce);
        var found = new ConcurrentQueue<FindingKind>();
        guard.OnFinding(finding => found.Enqueue(finding.Kind));
        using Client client = Client.Connect(TestServer.Get().Options().WithRequestHook(guard.Hook));
        void Refreshed(ChangeKind kind, string says)
        {
            Change change = Assert.Single(store.Refresh());
            Assert.Equal(kind, change.Kind);
            Assert.Contains(says, change.Message);
        }

        Write(folder.Path, "format: 1\nname: payments\nserial: 2\nrecipes:\n  old:\n    object_type: Symmetric Key\n"
            + "    attributes: {Cryptographic Algorithm: RC4}\n");
        Refreshed(ChangeKind.Invalid, "floor/no-rc4");
        Write(folder.Path, "format: 1\nname: payments\nserial: 3\ndeprecated: true\n");
        Refreshed(ChangeKind.Deprecated, "");
        using (Policy deprecated = Assert.Single(store.Policies()).Policy)
        {
            Assert.True(deprecated.Deprecated);
        }
        Write(folder.Path, Version(4, "DES"));
        Refreshed(ChangeKind.Applied, "");

        // Without its policy, the guard refuses every request.
        File.Delete(folder.At("payments.yaml"));
        Refreshed(ChangeKind.Unavailable, "refuse every request");
        Assert.Contains(
            "the policies cannot be had", Assert.ThrowsAny<KmipException>(() => client.Send(Aes(256))).Message);
        Assert.Equal([FindingKind.Unavailable], found);
        Write(folder.Path, Version(4, "DES"));
        Refreshed(ChangeKind.Available, "");
        client.Send(Aes(256));
    }

    [Fact]
    public void SignedPoliciesOfACentralServer()
    {
        TestServer server = TestServer.Get();
        using var pair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using SigningKey signing = SigningKey.FromPem(Ascii(pair.ExportPkcs8PrivateKeyPem()));
        using TrustedKey trusted = TrustedKey.FromPem(Ascii(pair.ExportSubjectPublicKeyInfoPem()));
        using var folder = new Folder();
        string policies = Directory.CreateDirectory(folder.At("policies")).FullName;
        string clients = folder.At("who.yaml");
        void Give(string names) => File.WriteAllText(
            clients, $"format: 1\nclients:\n  - cn: client\n    policies: [{names}]\n");
        Write(policies, signing.Sign(Version(1, "DES")));
        File.WriteAllText(Path.Combine(policies, "other.yaml"), signing.Sign("format: 1\nname: other\n"));
        File.WriteAllText(Path.Combine(policies, "unsigned.yaml"), "format: 1\nname: unsigned\n");
        Give("other, payments");
        Assert.Contains("unsigned.yaml", Assert.Single(Admin.Validate(policies, clients, [trusted])));

        using (CentralServer central = CentralServer.Start(
            new CentralOptions(policies, server.File("server.pem"), server.File("server.key"), server.File("ca.pem"))
            {
                Address = "127.0.0.1:0",
                Every = TimeSpan.FromHours(1),
                SignedBy = [trusted],
                Clients = clients,
                State = folder.At("state"),
            }))
        {
            Assert.Contains("unsigned.yaml", central.Status());
            foreach (bool signed in new[] { false, true })
            {
                Give("other, payments");
                central.Refresh();
                var told = new ConcurrentQueue<Change>();
                using var store = new Store(
                    Source.Central(server.Connection(central.Port)), new StoreOptions { SignedBy = signed ? [trusted] : [] });
                using Guard guard = store.Guard(Mode.Enforce);
                store.OnChange(told.Enqueue);
                Give("payments");
                central.Refresh();
                store.Refresh(); // Told by the server, or read now: once either way.
                Assert.True(told.TryPeek(out Change? change));
                Assert.Equal(("other", signed ? ChangeKind.Kept : ChangeKind.Withdrawn), (change.Policy, change.Kind));
                IReadOnlyList<Policy> held = guard.Policies();
                Assert.Equal(signed ? 2 : 1, held.Count);
                foreach (Policy policy in held)
                {
                    policy.Dispose();
                }
            }

            // A signed file is written again with its key, not without.
            Fails(AgilityStatus.Failed, () => Admin.Deprecate(policies, "payments"));
            Admin.Deprecate(policies, "payments", signing);
            Assert.Equal(["payments"], central.Refresh());
            Admin.Restore(policies, "payments", signing);
            Assert.Equal(["payments"], central.Refresh());
        }

        // The state knows a later serial than the file.
        File.Delete(Path.Combine(policies, "unsigned.yaml"));
        Write(policies, signing.Sign(Version(1, "DES")));
        Assert.Contains(
            "serial 1 is not above 3", Assert.Single(Admin.Validate(policies, clients, [trusted], folder.At("state"))));
    }

    /// <summary>What holds bytes is compared by them, and hashed alike.</summary>
    [Fact]
    public void WhatHoldsBytesIsComparedByThem()
    {
        var one = new KeySignature("k", [1]);
        Assert.Equal(one, new KeySignature("k", [1]));
        Assert.Equal(one.GetHashCode(), new KeySignature("k", [1]).GetHashCode());
        Assert.NotEqual(one, new KeySignature("k", [2]));
        Assert.NotEqual(one, new KeySignature("other", [1]));
        static Encrypted Made(byte last) => new("k", [1]) { AuthenticatedEncryptionTag = [last] };
        Assert.Equal(Made(1), Made(1));
        Assert.Equal(Made(1).GetHashCode(), Made(1).GetHashCode());
        Assert.NotEqual(Made(1), Made(2));
    }
}
