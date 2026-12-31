#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using KmipKit.Vendors;
using Xunit;

namespace KmipKit.Tests;

public sealed class ClientTest
{
    [Fact]
    public void CommonPoolSendsByItself()
    {
        TestServer server = TestServer.Get();
        using (Pool pool = Pool.Open(server.Options(), 1))
        {
            Assert.NotEmpty(pool.Send(new DiscoverVersionsRequest()).ProtocolVersions!);
            Assert.Equal((1, 0), (pool.Idle, pool.InUse));
        }
        using (Pool pool = Pool.Open(server.EchoOptions(Encoding.Json), 1))
        {
            var refused = Assert.ThrowsAny<KmipException>(() => pool.Send(
                new GetRequest { UniqueIdentifier = "a-key" },
                new Call().WithClientCorrelationValue("by-the-pool")));
            Assert.Equal(ErrorKind.Server, refused.Kind);
            Assert.Contains("by-the-pool", refused.Message);
            Assert.Equal((1, 0), (pool.Idle, pool.InUse));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CommonPoolClosedAtOnce(bool waits)
    {
        using var asked = new ManualResetEventSlim();
        using var goesOn = new ManualResetEventSlim();
        Pool pool = Pool.Open(
            TestServer.Get().Options().WithRequestHook(_ =>
            {
                asked.Set();
                Assert.True(goesOn.Wait(TimeSpan.FromSeconds(30)));
                return Verdict.Send();
            }),
            1);
        Client client = pool.Acquire();
        Task<DiscoverVersionsResponse> sending = Task.Run(() => client.DiscoverVersions(new DiscoverVersionsRequest()));
        Assert.True(asked.Wait(TimeSpan.FromSeconds(30)));
        Task closed = Task.CompletedTask;
        if (waits)
        {
            closed = Task.Run(pool.Dispose);
            Assert.True(SpinWait.SpinUntil(() => pool.IsClosed, TimeSpan.FromSeconds(30)));
        }
        else
        {
            pool.CloseNow();
        }
        Assert.True(pool.IsClosed);
        Assert.Throws<ObjectDisposedException>(pool.Acquire);
        await Task.Delay(200);
        Assert.False(sending.IsCompleted);
        Assert.Equal(!waits, closed.IsCompleted);
        goesOn.Set();
        Assert.NotEmpty((await sending).ProtocolVersions!);
        await closed;
        Assert.Throws<ObjectDisposedException>(() => client.DiscoverVersions(new DiscoverVersionsRequest()));
        pool.Dispose();
    }

    [Fact]
    public void ConnectsTlsAndRunsFullKeyLifecycle()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());
        Assert.Equal(KmipVersion.V2_1, client.Version);
        Assert.False(client.IsClosed);

        var created = client.Create(new CreateRequest()
            .WithObjectType(ObjectType.SymmetricKey)
            .WithAttributes(new Attributes()
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
                .AddInteger(Tag.CryptographicLength, 256)
                .AddUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .AddName("csharp-lifecycle-test")));

        Assert.NotNull(created.UniqueIdentifier);
        Id id = created.UniqueIdentifier!;
        Assert.NotNull(created.RawTtlv);
        Assert.Null(created.RawJson);

        var got = client.Get(new GetRequest().WithUniqueIdentifier(id));
        Assert.Equal(id, got.UniqueIdentifier);
        Assert.NotNull(got.Object);
        byte[] keyBytes = client.KeyBytes(got.Object!);
        Assert.Equal(32, keyBytes.Length);

        client.Activate(new ActivateRequest().WithUniqueIdentifier(id));

        var plaintext = System.Text.Encoding.UTF8.GetBytes("hello from KmipKit C#");
        var enc = client.Encrypt(id, plaintext).Send();
        Assert.NotNull(enc.Data);
        var dec = client.Decrypt(id, enc.Data!)
            .With(r => { if (enc.IvCounterNonce is not null) r.IvCounterNonce = enc.IvCounterNonce; })
            .Send();
        Assert.Equal(plaintext, dec.Data);

        var destroyed = client.Retire(id, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        Assert.Equal(id, destroyed.UniqueIdentifier);
    }

    [Theory]
    [InlineData(Encoding.Ttlv)]
    [InlineData(Encoding.Json)]
    [InlineData(Encoding.Xml)]
    public void ConnectsHttpsKmip30AcrossAllEncodings(Encoding encoding)
    {
        var server = TestServer.Get();
        using var client = Client.Connect(
            server.HttpsOptions(encoding).WithHttps(false).WithHttpsPath("/kmip")); // The path turns it on.
        Assert.Equal(KmipVersion.V3_0, client.Version);

        var query = client.Query(new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]));
        Assert.NotNull(query);
        if (encoding == Encoding.Ttlv) Assert.NotNull(query.RawTtlv);
        if (encoding == Encoding.Json) Assert.NotNull(query.RawJson);
        if (encoding == Encoding.Xml) Assert.NotNull(query.RawXml);

        var created = client.CreateAesKey(128, KeyPurpose.Encrypt).WithName($"csharp-https-{encoding}").Send();
        Assert.NotNull(created.UniqueIdentifier);
        client.Destroy(created.UniqueIdentifier!).Send();
    }

    [Fact]
    public void ConnectsWithInMemoryPemAndEncryptedKeyAndPkcs12()
    {
        var server = TestServer.Get();
        byte[] caPem = File.ReadAllBytes(server.FilePath("ca.pem"));
        byte[] certPem = File.ReadAllBytes(server.FilePath("client.pem"));
        byte[] keyPem = File.ReadAllBytes(server.FilePath("client.key"));

        using (var client = Client.Connect(new ClientOptions("localhost")
            .WithPort(server.Port)
            .WithCaPem(caPem)
            .WithCertificatePem(certPem)
            .WithKeyPem(keyPem)))
        {
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }

        string encKeyPath = server.FilePath("client-encrypted.key");
        if (File.Exists(encKeyPath))
        {
            var ex = Assert.Throws<KmipLibraryException>(() => Client.Connect(server.Options().WithKeyFile(encKeyPath)));
            Assert.Equal(ErrorKind.Configuration, ex.Kind);

            using var client = Client.Connect(server.Options()
                .WithKeyFile(encKeyPath)
                .WithKeyPassphrase("kmipkit test passphrase"));
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }

        // The certificate of the server, which its authority signed too.
        string p12Path = server.FilePath("server.p12");
        {
            using var client = Client.Connect(new ClientOptions("localhost")
                .WithPort(server.Port)
                .WithCaPem(caPem)
                .WithPkcs12(File.ReadAllBytes(p12Path), "kmipkit test passphrase"));
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
    }

    [Fact]
    public void SendRawValidatePreviewAndSettingsWork()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());

        var req = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations, QueryFunction.QueryServerInformation]);
        client.ValidateRequest(req);
        string preview = client.PreviewRequest(req);
        Assert.Contains("Query", preview);

        Item raw = client.SendRaw(req);
        Assert.Equal(Tag.ResponsePayload, raw.Tag);
        Assert.True(raw.Children.Count > 0);

        client.AddVendor(new Vendor(Cosmian.Product, 5, 30, 0));
        client.SetSettings(new Settings().WithUnreadableAttributes(UnreadableAttributes.Keep));
        client.SetSettings(new Settings().WithMaskNames(MaskNames.Number).WithTextReading(TextReading.Strict));
        var eff = client.Settings();
        Assert.Equal(UnreadableAttributes.Keep, eff.UnreadableAttributes);
        Assert.Equal(MaskNames.Number, eff.MaskNames);
        Assert.Equal(TextReading.Strict, eff.TextReading);

        Item cred = Item.Structure(
            Tag.Credential,
            Item.Enumeration(Tag.CredentialType, CredentialType.UsernameAndPassword),
            Item.Structure(
                Tag.CredentialValue,
                Item.Text(Tag.Username, "alice"),
                Item.Text(Tag.Password, "secret")));
        client.AddCredential(cred);
        Assert.True(client.RemoveCredential(cred));
        Assert.False(client.RemoveCredential(cred));
    }

    /// <summary>A credential of the options is in every connection of a pool, and nothing shows its secret.</summary>
    [Fact]
    public void ACredentialOfAnyTypeInTheOptions()
    {
        Item device = Item.Structure(
            Tag.Credential,
            Item.Enumeration(Tag.CredentialType, CredentialType.Device),
            Item.Structure(
                Tag.CredentialValue,
                Item.Text(Tag.DeviceSerialNumber, "SN-0042"),
                Item.Text(Tag.Password, "hunter2")));
        var options = TestServer.Get().Options().WithCredential("someone", null).WithCredential(device);
        Assert.Same(device, Assert.Single(options.Credentials));
        Assert.DoesNotContain("hunter2", options.ToString());
        var request = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);
        using (var pool = Pool.Open(options, 2))
        using (var one = pool.Acquire())
        using (var two = pool.Acquire())
        {
            foreach (var client in new[] { one, two })
            {
                string preview = client.PreviewRequest(request);
                Assert.Contains("SN-0042", preview);
                Assert.Contains("someone", preview);
                Assert.DoesNotContain("hunter2", preview);
                client.Query(request);
            }
        }
        using (var pool = AsyncPool.Open(options, 1))
        {
            Assert.True(pool.RemoveCredential(device));
        }
        var wrong = TestServer.Get().Options().WithCredential(Item.Text(Tag.Username, "not a credential"));
        Assert.Equal(ErrorKind.InvalidArgument, Assert.ThrowsAny<KmipException>(() => Client.Connect(wrong)).Kind);
    }

    [Fact]
    public void TraceReceivesRequestAndResponseEvents()
    {
        var server = TestServer.Get();
        var events = new List<Event>();
        using var client = Client.Connect(server.Options().WithTrace(e => events.Add(e)));
        client.DiscoverVersions(new DiscoverVersionsRequest());
        Assert.Contains(events, e => e.Kind == EventKind.Request);
        Assert.Contains(events, e => e.Kind == EventKind.Response);

        events.Clear();
        client.SetTrace(null);
        client.DiscoverVersions(new DiscoverVersionsRequest());
        Assert.Empty(events);
    }

    [Fact]
    public void OneVersionInTheListIsAskedFor()
    {
        var server = TestServer.Get();
        var client = Client.Connect(server.Options().WithVersions(KmipVersion.V2_1));
        client.Dispose();
        Assert.Equal(KmipVersion.V2_1, client.Version);
        // The echo server refuses Discover Versions.
        ClientOptions echo = server.Options().WithPort(server.EchoPort).WithEncoding(Encoding.Json)
            .WithVersions(KmipVersion.V2_1);
        Assert.ThrowsAny<KmipException>(() => Client.Connect(echo));
        Client.Connect(echo.WithVersion(KmipVersion.V2_1)).Dispose();
    }

    [Fact]
    public void ARetryWithoutAttemptsIsRefused()
    {
        var options = TestServer.Get().Options();
        Client.Connect(options.WithRetry(Retry.Never())).Dispose();
        foreach (var retry in new[]
        {
            Retry.Times(0).WithBackoff(3),
            Retry.Of(0, TimeSpan.FromSeconds(1)),
            Retry.Times(0).MaxDelay(TimeSpan.FromSeconds(1)),
        })
        {
            Assert.Equal(ErrorKind.InvalidArgument,
                Assert.ThrowsAny<KmipException>(() => Client.Connect(options.WithRetry(retry))).Kind);
        }
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientOptions("localhost").WithPort(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Client.Connect(new ClientOptions("localhost") { Port = 0 }));
    }

    [Fact]
    public void BatchSendsMultipleOperationsAndHandlesPlaceholders()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());

        using var batch = client.Batch()
            .WithOnError(BatchErrorContinuationOption.Stop)
            .WithUnreadableAttributes(UnreadableAttributes.Keep);
        var rCreate = batch.Add(client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("csharp-batch-key").Request);
        var rActivate = batch.Add(new ActivateRequest().WithUniqueIdentifier(Id.Placeholder()));
        var rAttrs = batch.Add(new GetAttributesRequest()
            .WithUniqueIdentifier(Id.Placeholder())
            .WithAttributeReferences([Structures.AttributeReference(Tag.State), Structures.AttributeReference(Tag.Name)]));
        var rDestroy = batch.Add(new DestroyRequest().WithUniqueIdentifier("does-not-exist-in-batch"));

        BatchResults results = batch.Send();
        Assert.Equal(4, results.Count);
        Assert.False(results.IsEmpty);
        Assert.NotNull(results.RawTtlv);
        Assert.True(results.Succeeded(rCreate));
        Assert.True(results.Succeeded(rActivate));
        Assert.True(results.Succeeded(rAttrs));
        Assert.False(results.Succeeded(rDestroy));

        Id id = results.Get(rCreate).UniqueIdentifier!;
        Assert.Equal(id, results.Get(rActivate).UniqueIdentifier);
        Assert.Equal(State.Active, results.Get(rAttrs).Attributes?.First(Tag.State)?.EnumerationValue);

        var err = Assert.Throws<KmipServerException>(() => results.Get(rDestroy));
        Assert.Equal(ErrorKind.Server, err.Kind);

        client.Retire(id, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
    }

    /// <summary>The client offers the groups it is told, and says which one TLS agreed on.</summary>
    [Fact]
    public void TlsDetailsSayWhatWasAgreedOn()
    {
        var server = TestServer.Get();
        using (var client = Client.Connect(server.Options().WithGroups("secp384r1")))
        {
            TlsDetails details = client.TlsDetails()!;
            Assert.Equal("TLSv1.3", details.Version);
            Assert.StartsWith("TLS_", details.CipherSuite);
            Assert.Equal("secp384r1", details.Group);
            using var pool = AsyncPool.Open(server.Options().WithGroups("secp384r1"), 1);
            Assert.Equal(details, pool.TlsDetails());
        }
        var refused = Assert.Throws<KmipLibraryException>(
            () => Client.Connect(server.Options().WithGroups("NO-SUCH-GROUP")));
        Assert.Equal(ErrorKind.Configuration, refused.Kind);
        using var noTls = Client.Over(new DelegateTransport(request => request, () => { }), KmipVersion.V2_1);
        Assert.Null(noTls.TlsDetails());
    }

    /// <summary>The revocation lists in memory are as those of a file.</summary>
    [Fact]
    public void CommonRevocationListsFromText()
    {
        var server = TestServer.Get();
        byte[] nothing = File.ReadAllBytes(server.FilePath("ca.crl"));
        Client.Connect(server.Options().WithCrlPem(nothing)).Dispose();
        Client.Connect(server.Options().WithCrlPem(nothing).WithCrlFile(server.FilePath("ca.crl"))).Dispose();
        Client.Connect(server.Options().WithCrlFiles(server.FilePath("ca.crl"))).Dispose();
        string revoked = server.FilePath("revoked.crl");
        foreach (ClientOptions options in (ClientOptions[])
            [server.Options().WithCrlPem(File.ReadAllBytes(revoked)), server.Options().WithCrlFiles(revoked)])
        {
            var refused = Assert.Throws<KmipLibraryException>(() => Client.Connect(options));
            Assert.Equal(ErrorKind.Tls, refused.Kind);
            Assert.Contains("certificate revoked", refused.Message);
        }
    }

    [Fact]
    public void CommonTlsSessionReused()
    {
        var server = TestServer.Get();
        int port = int.Parse(server.Ask("resumes").Split(' ')[1], CultureInfo.InvariantCulture);
        int Resumed(ClientOptions options)
        {
            using (var client = Client.Connect(options.WithPort(port)))
            {
                for (int sent = 0; sent < 3; sent++)
                {
                    client.DiscoverVersions(new DiscoverVersionsRequest());
                }
            }
            return int.Parse(server.Ask($"resumed {port}").Split(' ')[2], CultureInfo.InvariantCulture);
        }
        int reused = Resumed(server.Options().WithConnection(ConnectionMode.PerRequest));
        Assert.True(reused > 0);
        Assert.Equal(reused, Resumed(
            server.Options().WithConnection(ConnectionMode.PerRequest).WithDisableTlsSessionReuse()));
        Assert.Equal(reused, Resumed(server.Options().WithVersion(KmipVersion.V2_1)
            .WithCertificateFile(server.FilePath("other.pem")).WithKeyFile(server.FilePath("other.key"))));
    }

    [Fact]
    public void CommonServerNamedByItsCommonName()
    {
        var server = TestServer.Get();
        int port = int.Parse(server.Ask("common-name").Split(' ')[1], CultureInfo.InvariantCulture);
        ClientOptions Named() => server.Options().WithHost("127.0.0.1").WithPort(port).WithServerName("kms.example.com");
        Client.Connect(Named().WithAllowCommonName()).Dispose();
        var refused = Assert.Throws<KmipLibraryException>(() => Client.Connect(Named()));
        Assert.Equal(ErrorKind.Tls, refused.Kind);
        Assert.Contains("Subject Alternative Name", refused.Message);
    }

    [Fact]
    public void CommonTlsCheckedWithoutConnecting()
    {
        var server = TestServer.Get();
        string none = server.FilePath("no-such-file");
        string encrypted = server.FilePath("client-encrypted.key");
        foreach (var (setting, options) in new (string, ClientOptions)[]
        {
            ("ca_file", server.Options().WithCaFile(none)),
            ("certificate_file", server.Options().WithCertificateFile(none)),
            ("key_file", server.Options().WithKeyFile(server.FilePath("server.key"))),
            ("key_passphrase", server.Options().WithKeyFile(encrypted)),
            ("key_passphrase", server.Options().WithKeyFile(encrypted).WithKeyPassphrase("hunter2")),
            ("cipher_list", server.Options().WithCipherList("NO-SUCH-CIPHER")),
            ("groups", server.Options().WithGroups("NO-SUCH-GROUP")),
            ("maximum_tls_version", server.Options()
                .WithMinimumTlsVersion(TlsVersion.Tls1_3).WithMaximumTlsVersion(TlsVersion.Tls1_2)),
            ("crl_file", server.Options().WithCrlFile(none)),
            ("crl_pem", server.Options().WithCrlPem([])),
        })
        {
            var found = Assert.Throws<KmipLibraryException>(options.CheckTls);
            Assert.Equal(ErrorKind.Configuration, found.Kind);
            Assert.Equal(setting, found.Values!.Setting);
            Assert.DoesNotContain("hunter2", found.Message);
            // And so does connecting.
            var refused = Assert.Throws<KmipLibraryException>(() => Client.Connect(options));
            Assert.Equal(found.Message, refused.Message);
            Assert.Equal(setting, refused.Values!.Setting);
        }
        // It needs no server, and what only the server can say is not an error.
        new ClientOptions().WithCertificateFile(server.FilePath("client.pem")).WithKeyFile(encrypted)
            .WithKeyPassphrase("kmipkit test passphrase").WithCrlFile(server.FilePath("revoked.crl")).CheckTls();
    }

    /// <summary>The signatures a client accepts, and the lists of revoked certificates it looks in.</summary>
    [Fact]
    public void WhatTheServerMaySignWithAndWhetherItWasRevoked()
    {
        var server = TestServer.Get();
        // Its key is on P-256.
        ClientOptions Good() => server.Options()
            .WithSignatureAlgorithms("ecdsa_secp256r1_sha256").WithCrlFile(server.FilePath("ca.crl"));
        Client.Connect(Good()).Dispose();
        using (var pool = AsyncPool.Open(Good(), 1))
        {
            Assert.NotNull(pool.TlsDetails());
        }
        KmipLibraryException Refused(ClientOptions options, ErrorKind kind)
        {
            var refused = Assert.Throws<KmipLibraryException>(() => Client.Connect(options));
            Assert.Equal(kind, refused.Kind);
            return refused;
        }
        Refused(server.Options().WithSignatureAlgorithms("rsa_pss_rsae_sha256"), ErrorKind.Tls);
        var unknown = Refused(
            server.Options().WithSignatureAlgorithms("ed25519:NO-SUCH-NAME"), ErrorKind.Configuration);
        Assert.Contains("NO-SUCH-NAME", unknown.Message);
        var revoked = Refused(server.Options().WithCrlFile(server.FilePath("revoked.crl")), ErrorKind.Tls);
        Assert.Contains("certificate revoked", revoked.Message);
        Refused(server.Options().WithCrlFile(server.FilePath("no-such.crl")), ErrorKind.Configuration);
        // The authority may be in any of several files.
        var authorities = server.Options().WithCaFile(null);
        Refused(authorities, ErrorKind.Tls);
        Client.Connect(authorities.WithCaFiles(server.FilePath("client.pem"), server.FilePath("ca.pem"))).Dispose();
    }

    /// <summary>An ephemeral Decrypt keeps its output on the server for the Encrypt after it.</summary>
    [Fact]
    public async Task AnEphemeralRequestKeepsItsDataOnTheServer()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());
        Id old = client.CreateAesKey(256, KeyPurpose.Encrypt).Send().UniqueIdentifier!;
        Id fresh = client.CreateAesKey(256, KeyPurpose.Encrypt).Send().UniqueIdentifier!;
        client.Activate(old).Send();
        client.Activate(fresh).Send();
        byte[] secret = System.Text.Encoding.UTF8.GetBytes("secret");
        EncryptResponse stored = client.Encrypt(old, secret).Send();

        (Receipt<DecryptResponse>, Receipt<EncryptResponse>) Fill(Batch batch)
        {
            var decrypted = batch.Add(new DecryptRequest
            {
                UniqueIdentifier = old,
                Data = stored.Data,
                IvCounterNonce = stored.IvCounterNonce,
                AuthenticatedEncryptionTag = stored.AuthenticatedEncryptionTag,
            });
            var encrypted = batch.Add(new EncryptRequest
            {
                UniqueIdentifier = fresh,
                Data = OperationData.OutputOf(KmipKit.Spec.Data.Decrypt),
            });
            Assert.Same(batch, batch.Ephemeral(decrypted));
            return (decrypted, encrypted);
        }

        void Check(BatchResults results, Receipt<DecryptResponse> decrypted, Receipt<EncryptResponse> encrypted)
        {
            Assert.Null(results.Get(decrypted).Data);
            EncryptResponse again = results.Get(encrypted);
            Assert.Equal(secret, client.Decrypt(fresh, again.Data!).With(request =>
            {
                request.IvCounterNonce = again.IvCounterNonce;
                request.AuthenticatedEncryptionTag = again.AuthenticatedEncryptionTag;
            }).Send().Data);
        }

        using (var batch = client.Batch())
        {
            var (decrypted, encrypted) = Fill(batch);
            using (var other = client.Batch())
            {
                Assert.Throws<ArgumentException>(() => other.Ephemeral(decrypted));
            }
            Check(batch.Send(), decrypted, encrypted);
            // It is sent once.
            Assert.ThrowsAny<KmipException>(() => batch.Ephemeral(decrypted));
        }
        await using (var pool = AsyncPool.Open(server.Options(), 1))
        {
            using var batch = pool.Batch();
            var (decrypted, encrypted) = Fill(batch);
            Check(await batch.SendAsync(), decrypted, encrypted);
        }
        Item reason = Structures.RevocationReason(RevocationReasonCode.CessationOfOperation);
        client.Retire(old, reason).Send();
        client.Retire(fresh, reason).Send();
    }

    /// <summary>Checking and previewing with a pool need no connection: nobody listens there.</summary>
    [Fact]
    public void APoolChecksARequestWithoutAConnection()
    {
        TestServer.Get();
        int asked = 0;
        var options = new ClientOptions("localhost").WithPort(1)
            .WithVersions(KmipVersion.V2_0, KmipVersion.V2_1)
            .WithRequestHook(_ =>
            {
                asked++;
                return Verdict.Send();
            });
        var ask = new GetRequest().WithUniqueIdentifier("a-key");
        var pool = Pool.Open(options, 1);
        using (pool)
        {
            pool.ValidateRequest(ask);
            Assert.Contains("a-key", pool.PreviewRequest(ask));
            Assert.Equal(2, asked);
            var notIn = Assert.ThrowsAny<KmipException>(
                () => pool.ValidateRequest(new GetRequest().WithUniqueIdentifier(Id.Name("a-key"))));
            Assert.True(notIn.IsNotInVersion);
            Assert.Equal(0, pool.Idle);
        }
        Assert.Throws<ObjectDisposedException>(() => pool.ValidateRequest(ask));
    }

    /// <summary>Not even a millisecond.</summary>
    [Fact]
    public void APoolWaitOfZeroDoesNotWait()
    {
        using var pool = Pool.Open(TestServer.Get().Options().WithPoolWait(TimeSpan.Zero), 1);
        using Client lent = pool.Acquire();
        Assert.Contains("after 0", Assert.Throws<KmipLibraryException>(() => pool.Acquire()).Message);
    }

    [Fact]
    public async Task PoolLendsClientsAcrossThreadsAndRespectsTryGet()
    {
        var server = TestServer.Get();
        using var pool = Pool.Open(server.Options().WithPoolWait(TimeSpan.FromMilliseconds(150)), 2);
        Assert.Equal(2, pool.Size);

        using (var c1 = pool.Acquire())
        using (var c2 = pool.TryAcquire())
        {
            Assert.NotNull(c2);
            Assert.Null(pool.TryAcquire());
            var timeout = Assert.Throws<KmipLibraryException>(() => pool.Acquire());
            Assert.Equal(ErrorKind.PoolTimeout, timeout.Kind);
            c1.DiscoverVersions(new DiscoverVersionsRequest());
            c2!.DiscoverVersions(new DiscoverVersionsRequest());
        }

        Assert.True(pool.Idle >= 1);

        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            using var c = pool.Acquire();
            c.DiscoverVersions(new DiscoverVersionsRequest());
        })).ToArray();
        await Task.WhenAll(tasks);
    }

    [Fact]
    public void CustomTransportWorksAndClosesOnDispose()
    {
        var server = TestServer.Get();
        // Use a real client to verify custom transport failure path & disposal cleanly.
        bool disposed = false;
        int calls = 0;
        var failing = new DelegateTransport(
            _ =>
            {
                calls++;
                throw new IOException("simulated link down");
            },
            () => disposed = true);

        using var client = Client.Over(failing, KmipVersion.V2_1);
        Assert.Equal(KmipVersion.V2_1, client.Version);
        var ex = Assert.Throws<KmipLibraryException>(() => client.Ping(new PingRequest()));
        Assert.Equal(ErrorKind.Connection, ex.Kind);
        Assert.Equal(1, calls);
        Assert.True(disposed);

        // Subsequent calls fail immediately without hitting the transport again.
        Assert.Throws<KmipLibraryException>(() => client.Ping(new PingRequest()));
        Assert.Equal(1, calls);
    }

    private sealed class DelegateTransport(Func<byte[], byte[]> exchange, Action onClose) : ITransport
    {
        public byte[] Exchange(byte[] request) => exchange(request);
        public void Dispose() => onClose();
    }
}
