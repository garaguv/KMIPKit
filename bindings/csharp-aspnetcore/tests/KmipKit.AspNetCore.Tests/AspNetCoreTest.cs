#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml.Linq;
using KmipKit.Spec;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace KmipKit.AspNetCore.Tests;

public sealed class AspNetCoreTest
{
    /// <summary>A host of the settings of the test server, changed by <paramref name="changes"/>.</summary>
    internal static IHost Host(
        Dictionary<string, string?>? changes = null, Action<IServiceCollection>? services = null, string? ring = null)
    {
        Dictionary<string, string?> settings = TestServer.Get().Settings();
        foreach (KeyValuePair<string, string?> change in changes ?? new())
        {
            settings[change.Key] = change.Value;
        }
        HostApplicationBuilder builder = Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(settings);
        services?.Invoke(builder.Services);
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
        builder.Services.AddHealthChecks().AddKmip();
        if (ring is not null)
        {
            builder.Services.AddDataProtection().SetApplicationName("test")
                .PersistKeysToFileSystem(new DirectoryInfo(ring)).ProtectKeysWithKmip();
        }
        return builder.Build();
    }

    internal static string AesKey()
    {
        using IHost host = Host();
        using Client client = host.Services.GetRequiredService<Pool>().Acquire();
        Id id = client.CreateAesKey(256).WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Send().UniqueIdentifier!;
        client.Activate(id).Send();
        return id.Text!;
    }

    private static async Task<HealthReportEntry> Check(IHost host) =>
        (await host.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync()).Entries["kmip"];

    [Fact]
    public async Task TheHostStartsWithTheSettings()
    {
        using IHost host = Host();
        await host.StartAsync();
        using Client client = host.Services.GetRequiredService<Pool>().Acquire();
        Assert.NotEmpty(client.DiscoverVersions(new DiscoverVersionsRequest()).ProtocolVersions!);
        Assert.Throws<InvalidOperationException>(() => host.Services.GetRequiredService<Envelope>());
        await host.StopAsync();
    }

    [Fact]
    public void TheProgramsOwnServicesAndCodeWin()
    {
        var mine = new ClientOptions { Host = "mine" };
        using (IHost host = Host(services: services => services.AddSingleton(mine)))
        {
            Assert.Same(mine, host.Services.GetRequiredService<ClientOptions>());
        }
        HostApplicationBuilder builder = Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(TestServer.Get().Settings());
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"), settings =>
        {
            settings.PoolSize = 1;
            settings.Client = options => options.ServerName = "from-code";
        });
        using IHost changed = builder.Build();
        Assert.Equal("from-code", changed.Services.GetRequiredService<ClientOptions>().ServerName);
        Assert.Equal(1, changed.Services.GetRequiredService<Pool>().Size);
    }

    [Fact]
    public void TheCallsAreMeasuredIfAsked()
    {
        using (IHost host = Host())
        {
            Assert.Null(host.Services.GetRequiredService<ClientOptions>().Trace);
        }
        HostApplicationBuilder builder = Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(TestServer.Get().Settings());
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"), settings => settings.Telemetry = true);
        using IHost with = builder.Build();
        Assert.NotNull(with.Services.GetRequiredService<ClientOptions>().Trace);
    }

    [Fact]
    public async Task ThePoolIsDisposedWithTheHost()
    {
        Pool pool;
        using (IHost host = Host())
        {
            await host.StartAsync();
            pool = host.Services.GetRequiredService<Pool>();
            await host.StopAsync();
        }
        Assert.ThrowsAny<Exception>(() => pool.Acquire());
    }

    [Fact]
    public async Task Health()
    {
        var secret = new Dictionary<string, string?> { ["KmipKit:Username"] = "someone", ["KmipKit:Password"] = "very-secret" };
        using (IHost host = Host(secret))
        {
            HealthReportEntry entry = await Check(host);
            Assert.Equal(HealthStatus.Healthy, entry.Status);
            Assert.Matches(@"^\d\.\d$", (string)entry.Data["version"]);
            Assert.False(entry.Data.ContainsKey("query"));
            Assert.Equal(Kmip.FipsState().InUse, entry.Data["fips"]);
            Assert.Equal(Kmip.FipsState().OpenSslVersion, entry.Data["openssl"]);
        }
        secret["KmipKit:Port"] = "1";
        using (IHost host = Host(secret))
        {
            HealthReportEntry entry = await Check(host);
            Assert.Equal(HealthStatus.Unhealthy, entry.Status);
            Assert.DoesNotContain("very-secret", entry.Description ?? "");
            Assert.DoesNotContain("very-secret", host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<KmipKitOptions>>().Value.ToString());
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("Query")]
    public async Task HealthyIsThatTheServerTakesTheClient(string refused)
    {
        var settings = new Dictionary<string, string?>
        {
            ["KmipKit:Port"] = TestServer.Get().Asking("someone hunter2", refused),
            ["KmipKit:Username"] = "someone",
            ["KmipKit:Password"] = "hunter2",
        };
        using (IHost host = Host(settings))
        {
            HealthReportEntry entry = await Check(host);
            Assert.Equal(HealthStatus.Healthy, entry.Status);
            Assert.Equal("2.1", entry.Data["version"]);
            Assert.Equal(refused.Length == 0 ? null : "Permission Denied", entry.Data.GetValueOrDefault("query"));
        }
        settings["KmipKit:Password"] = "not-this-one";
        using (IHost host = Host(settings))
        {
            HealthReportEntry entry = await Check(host);
            Assert.Equal(HealthStatus.Unhealthy, entry.Status);
            // Neither the password nor the words of the server.
            Assert.StartsWith("the server refused who the client is", entry.Description);
            Assert.DoesNotContain("not-this-one", entry.Description);
            Assert.DoesNotContain("who are you?", entry.Description);
        }
    }

    /// <summary>Whatever the reason, the words of the server may repeat the password.</summary>
    [Fact]
    public void TheHealthNeverHasTheWordsOfTheServer()
    {
        string said = KmipHealthCheck.Said(new KmipServerException(ErrorKind.Server, "no: hunter2"));
        Assert.StartsWith("the server answered with an error", said);
        Assert.DoesNotContain("hunter2", said);
    }

    [Fact]
    public async Task AServerThatDoesNotAnswerIsWaitedForByOneCheck()
    {
        // It takes connections and says nothing: the TLS handshake waits.
        using var silent = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        silent.Start();
        var held = new System.Collections.Concurrent.ConcurrentBag<System.Net.Sockets.TcpClient>();
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    held.Add(await silent.AcceptTcpClientAsync());
                }
            }
            catch (Exception)
            {
                // the test is over
            }
        });
        Dictionary<string, string?> settings = TestServer.Get().Settings();
        settings["KmipKit:Host"] = "127.0.0.1";
        settings["KmipKit:Port"] = ((System.Net.IPEndPoint)silent.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        HostApplicationBuilder builder = Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(settings);
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
        builder.Services.AddHealthChecks().AddKmip(timeout: TimeSpan.FromMilliseconds(200));
        using (IHost host = builder.Build())
        {
            for (int check = 0; check < 3; check++)
            {
                Assert.Equal(HealthStatus.Unhealthy, (await Check(host)).Status);
            }
            await Task.Delay(200);
            Assert.Single(held);
        }
        silent.Stop();
        foreach (System.Net.Sockets.TcpClient client in held)
        {
            client.Dispose();
        }
    }

    [Theory]
    [InlineData("KmipKit:Host", "", "KmipKit:Host: not set")]
    [InlineData("KmipKit:Transport", "carrier-pigeon", "KmipKit:Transport: carrier-pigeon")]
    [InlineData("KmipKit:KmipVersion", "1.4", "KmipKit:KmipVersion: 1.4")]
    [InlineData("KmipKit:Profile", "Nobody KMS 1.0.0", "KmipKit:Profile:")]
    [InlineData("KmipKit:Key", null, "KmipKit:Key: not set")]
    [InlineData("KmipKit:PoolSize", "0", "KmipKit:PoolSize")]
    [InlineData("KmipKit:MinimumTlsVersion", "1.1", "KmipKit:MinimumTlsVersion: 1.1")]
    [InlineData("KmipKit:MaximumTlsVersion", "TLS1.3", "KmipKit:MaximumTlsVersion: TLS1.3")]
    [InlineData("KmipKit:CrlFile", "no-such.crl", "KmipKit:CrlFile: ")]
    [InlineData("KmipKit:Ca", "no-such.pem", "KmipKit:Ca: ")]
    [InlineData("KmipKit:CipherList", "NO-SUCH-NAME", "KmipKit:CipherList: ")]
    [InlineData("KmipKit:CipherSuites", "NO-SUCH-NAME", "KmipKit:CipherSuites: ")]
    [InlineData("KmipKit:Groups", "NO-SUCH-NAME", "KmipKit:Groups: ")]
    [InlineData("KmipKit:SignatureAlgorithms", "NO-SUCH-NAME", "KmipKit:SignatureAlgorithms: ")]
    [InlineData("KmipKit:Pkcs12", "no-such.p12", "KmipKit:Pkcs12: ")]
    [InlineData("KmipKit:Pkcs12Password", "x", "KmipKit:Pkcs12Password: ")]
    [InlineData("KmipKit:HttpsPath", "/kms", "KmipKit:HttpsPath: ")]
    [InlineData("KmipKit:Timeout", "00:00:00", "KmipKit:Timeout: ")]
    [InlineData("KmipKit:ExchangeTimeout", "00:00:00", "KmipKit:ExchangeTimeout: ")]
    [InlineData("KmipKit:Connection", "none", "KmipKit:Connection: none")]
    [InlineData("KmipKit:DevicePassword", "x", "KmipKit:DevicePassword: ")]
    [InlineData("KmipKit:ConnectAtStart", "true", "KmipKit:ConnectAtStart: cannot connect", "1")]
    public async Task WrongSettingsSayWhichAtStart(string setting, string? value, string message, string? port = null)
    {
        var changes = new Dictionary<string, string?> { [setting] = value };
        if (port is not null)
        {
            changes["KmipKit:Port"] = port;
        }
        using IHost host = Host(changes);
        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() => host.StartAsync());
        Assert.Contains(message, failure.Message);
    }

    /// <summary>Each setting of TLS as what the connection is: the server has a key of a curve and TLS 1.3 alone.</summary>
    [Fact]
    public void TheSettingsOfTlsReachTheConnection()
    {
        using (IHost host = Host(new Dictionary<string, string?>
        {
            ["KmipKit:MinimumTlsVersion"] = "1.3",
            ["KmipKit:CipherSuites"] = "TLS_AES_128_GCM_SHA256",
            ["KmipKit:Groups"] = "secp384r1",
            ["KmipKit:SignatureAlgorithms"] = "ecdsa_secp256r1_sha256",
            ["KmipKit:CrlFile"] = TestServer.Get().PathOf("ca.crl"),
        }))
        {
            using Client client = host.Services.GetRequiredService<Pool>().Acquire();
            Assert.Equal("TLS_AES_128_GCM_SHA256", client.TlsDetails()!.CipherSuite);
            Assert.Equal("secp384r1", client.TlsDetails()!.Group);
        }
        foreach ((string setting, string value) in new[]
        {
            ("SignatureAlgorithms", "rsa_pss_rsae_sha256"), ("MaximumTlsVersion", "1.2"),
            ("CrlFile", TestServer.Get().PathOf("revoked.crl")),
        })
        {
            using IHost host = Host(new Dictionary<string, string?> { [$"KmipKit:{setting}"] = value });
            Pool pool = host.Services.GetRequiredService<Pool>();
            Assert.ThrowsAny<KmipException>(() => pool.Acquire());
        }
    }

    [Fact]
    public void TheNameOfTheServerIsNotTakenFromTheCommonNameUnlessToldSo()
    {
        string port = TestServer.Get().Say("common-name").Split(' ')[1];
        Pool PoolOf(IHost host) => host.Services.GetRequiredService<Pool>();
        Dictionary<string, string?> named = new()
        {
            ["KmipKit:Port"] = port,
            ["KmipKit:ServerName"] = "kms.example.com",
        };
        using (IHost host = Host(named))
        {
            var refused = Assert.ThrowsAny<KmipException>(() => PoolOf(host).Acquire());
            Assert.Contains("Subject Alternative Name", refused.Message, StringComparison.Ordinal);
        }
        named["KmipKit:AllowCommonName"] = "true";
        using (IHost host = Host(named))
        {
            PoolOf(host).Acquire().Dispose();
        }
        named["KmipKit:RequireSubjectAltName"] = "false";
        using (IHost host = Host(named))
        {
            var gone = Assert.Throws<InvalidOperationException>(() => PoolOf(host).Acquire());
            Assert.Contains("KmipKit:AllowCommonName", gone.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void TheTlsSessionsAreReusedUnlessToldOtherwise()
    {
        string port = TestServer.Get().Say("resumes").Split(' ')[1];
        foreach (string disabled in new[] { "true", "false" })
        {
            using IHost host = Host(new Dictionary<string, string?>
            {
                ["KmipKit:Port"] = port,
                ["KmipKit:Connection"] = "per-request",
                ["KmipKit:DisableTlsSessionReuse"] = disabled,
            });
            using (Client client = host.Services.GetRequiredService<Pool>().Acquire())
            {
                client.DiscoverVersions(new DiscoverVersionsRequest());
                client.DiscoverVersions(new DiscoverVersionsRequest());
            }
            Assert.Equal(disabled == "true", TestServer.Get().Say($"resumed {port}").EndsWith(" 0", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void AnEncryptedKeyAndTheWaitOfThePool()
    {
        using IHost host = Host(new Dictionary<string, string?>
        {
            ["KmipKit:Key"] = TestServer.Get().PathOf("client-encrypted.key"),
            ["KmipKit:KeyPassphrase"] = "kmipkit test passphrase",
            ["KmipKit:Connection"] = "per-request",
            ["KmipKit:PoolSize"] = "1",
            ["KmipKit:PoolWait"] = "00:00:00.050",
        });
        Pool pool = host.Services.GetRequiredService<Pool>();
        using Client client = pool.Acquire();
        client.DiscoverVersions(new DiscoverVersionsRequest());
        Assert.Equal(ErrorKind.PoolTimeout, Assert.ThrowsAny<KmipException>(() => pool.Acquire()).Kind);
    }

    /// <summary>What a server receives over HTTPS: the path, the certificate of the archive, and the device.</summary>
    [Fact]
    public async Task TheRestOfTheConnectionReachesTheServer()
    {
        TestServer server = TestServer.Get();
        const string Phrase = "kmipkit test passphrase";
        using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(server.PathOf("server.p12"), Phrase);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task<string> received = Task.Run(async () =>
        {
            using TcpClient tcp = await listener.AcceptTcpClientAsync();
            await using var tls = new SslStream(tcp.GetStream(), false, (_, client, _, _) => client is not null);
            await tls.AuthenticateAsServerAsync(certificate, true, false);
            var text = new System.Text.StringBuilder();
            var part = new byte[4096];
            while (!text.ToString().Contains("media-1"))
            {
                int read = await tls.ReadAsync(part);
                if (read == 0)
                {
                    break;
                }
                text.Append(System.Text.Encoding.UTF8.GetString(part, 0, read));
            }
            return text.ToString();
        });
        using (IHost host = Host(new Dictionary<string, string?>
        {
            ["KmipKit:Port"] = ((IPEndPoint)listener.LocalEndpoint).Port.ToString(),
            ["KmipKit:Cert"] = null,
            ["KmipKit:Key"] = null,
            ["KmipKit:Pkcs12"] = server.PathOf("server.p12"),
            ["KmipKit:Pkcs12Password"] = Phrase,
            ["KmipKit:Transport"] = "json-https",
            ["KmipKit:HttpsPath"] = "/kms",
            ["KmipKit:KmipVersion"] = "2.1",
            ["KmipKit:DeviceSerialNumber"] = "serial-1",
            ["KmipKit:DevicePassword"] = "hunter2",
            ["KmipKit:DeviceIdentifier"] = "device-1",
            ["KmipKit:NetworkIdentifier"] = "network-1",
            ["KmipKit:MachineIdentifier"] = "machine-1",
            ["KmipKit:MediaIdentifier"] = "media-1",
        }))
        {
            using Client client = host.Services.GetRequiredService<Pool>().Acquire();
            Assert.ThrowsAny<KmipException>(() => client.DiscoverVersions(new DiscoverVersionsRequest()));
        }
        string said = await received.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.StartsWith("POST /kms ", said);
        foreach (string sent in new[] { "serial-1", "hunter2", "device-1", "network-1", "machine-1", "media-1" })
        {
            Assert.Contains(sent, said);
        }
    }

    [Fact]
    public void TheSuiteOfTheEnvelope()
    {
        var settings = new Dictionary<string, string?> { ["KmipKit:Envelope:Key"] = AesKey() };
        foreach (uint suite in new uint[] { 1, 2 })
        {
            if (suite == 2)
            {
                settings["KmipKit:Envelope:Suite"] = "2";
            }
            using IHost host = Host(settings);
            using Client client = host.Services.GetRequiredService<Pool>().Acquire();
            byte[] sealedData = host.Services.GetRequiredService<Envelope>().Seal(client, "data"u8, "context"u8);
            Assert.Equal(suite, sealedData[5]);
        }
        settings["KmipKit:Envelope:Suite"] = "3";
        using IHost wrong = Host(settings);
        InvalidOperationException failure =
            Assert.Throws<InvalidOperationException>(() => wrong.Services.GetRequiredService<Envelope>());
        Assert.Contains("KmipKit:Envelope:Suite: 3", failure.Message);
    }

    [Fact]
    public async Task DataProtectionAfterARestartAndAChangeOfTheKmsKey()
    {
        string first = AesKey();
        string ring = Directory.CreateTempSubdirectory("kmipkit-aspnetcore-ring").FullName;
        try
        {
            var settings = new Dictionary<string, string?> { ["KmipKit:Envelope:Key"] = first };
            string protectedText;
            using (IHost host = Host(settings, ring: ring))
            {
                await host.StartAsync();
                protectedText = Protector(host).Protect("hello");
                await host.StopAsync();
            }
            // On disk, sealed: no key in the clear.
            string file = Directory.GetFiles(ring, "*.xml").Single();
            Assert.Contains("encryptedKey", File.ReadAllText(file));
            Assert.DoesNotContain("<masterKey", File.ReadAllText(file));
            using (IHost host = Host(settings, ring: ring))
            {
                Assert.Equal("hello", Protector(host).Unprotect(protectedText));
            }
            // Another KMS key, the former one accepted.
            settings["KmipKit:Envelope:Key"] = AesKey();
            settings["KmipKit:Envelope:Accept:0"] = first;
            using (IHost host = Host(settings, ring: ring))
            {
                Assert.Equal("hello", Protector(host).Unprotect(protectedText));
            }
            settings.Remove("KmipKit:Envelope:Accept:0");
            using (IHost host = Host(settings, ring: ring))
            {
                Assert.ThrowsAny<Exception>(() => Protector(host).Unprotect(protectedText));
            }
            // What the envelope sealed for something else is not a key of the ring.
            settings["KmipKit:Envelope:Key"] = first;
            using (IHost host = Host(settings, ring: ring))
            {
                using Client client = host.Services.GetRequiredService<Pool>().Acquire();
                byte[] other = host.Services.GetRequiredService<Envelope>().Seal(client, "<key/>"u8, "other"u8);
                var decryptor = new KmipXmlDecryptor(host.Services);
                Assert.ThrowsAny<Exception>(() =>
                    decryptor.Decrypt(new XElement("encryptedKey", new XElement("value", Convert.ToBase64String(other)))));
            }
        }
        finally
        {
            Directory.Delete(ring, recursive: true);
        }
    }

    private static IDataProtector Protector(IHost host) =>
        host.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("test");

    [Theory]
    [InlineData("docs/csharp/aspnetcore.md")]
    [InlineData("docs/csharp/field-encryption.md")]
    public async Task TheCSharpOfThePageCompiles(string name)
    {
        string page = (await File.ReadAllTextAsync(Path.Combine(TestServer.Repository, name)))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        // The block of crypto-agility needs KmipKit.Agility, which this package does not bring.
        string[] blocks = Regex.Matches(page, "```csharp\n(.*?)```", RegexOptions.Singleline)
            .Select(block => block.Groups[1].Value).Where(block => !block.Contains("Guard", StringComparison.Ordinal)).ToArray();
        Assert.True(blocks.Length >= 3);
        string directory = Directory.CreateTempSubdirectory("kmipkit-aspnetcore-guide-").FullName;
        try
        {
            for (int i = 0; i < blocks.Length; i++)
            {
                // The first block makes the builder; the others take it as given.
                string given = blocks[i].Contains("WebApplicationBuilder builder", StringComparison.Ordinal)
                    ? "string[] args" : "WebApplicationBuilder builder, ILogger logger";
                // A block that starts with a type is one or more types; any other is statements.
                string code = blocks[i].StartsWith("public ", StringComparison.Ordinal)
                    ? blocks[i] : $"class Block{i}\n{{\nstatic void Run({given})\n{{\n{blocks[i]}}}\n}}\n";
                await File.WriteAllTextAsync(Path.Combine(directory, $"Block{i}.cs"),
                    "#nullable enable\nusing KmipKit;\nusing KmipKit.AspNetCore;\nusing Microsoft.AspNetCore.DataProtection;\n"
                    + $"using Microsoft.EntityFrameworkCore;\nusing Microsoft.Extensions.Configuration;\n{code}");
            }
            await File.WriteAllTextAsync(Path.Combine(directory, "Guide.csproj"), $"""
                <Project Sdk="Microsoft.NET.Sdk">
                  <PropertyGroup>
                    <TargetFramework>net8.0</TargetFramework>
                    <ImplicitUsings>enable</ImplicitUsings>
                  </PropertyGroup>
                  <ItemGroup>
                    <FrameworkReference Include="Microsoft.AspNetCore.App" />
                    <PackageReference Include="Microsoft.EntityFrameworkCore.Sqlite" Version="8.0.34" />
                    <Using Include="Microsoft.AspNetCore.Builder;Microsoft.AspNetCore.Http;Microsoft.Extensions.DependencyInjection;Microsoft.Extensions.Logging" />
                    <Reference Include="KmipKit"><HintPath>{typeof(Client).Assembly.Location}</HintPath></Reference>
                    <Reference Include="KmipKit.AspNetCore"><HintPath>{typeof(KmipHealthCheck).Assembly.Location}</HintPath></Reference>
                  </ItemGroup>
                </Project>
                """);
            var start = new ProcessStartInfo(
                Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet")
            {
                RedirectStandardOutput = true,
                WorkingDirectory = directory,
            };
            // No process stays behind that would keep the output of this one open.
            foreach (string argument in new[] { "build", "--nologo", "-v:q", "-nodeReuse:false", "-p:UseSharedCompilation=false" })
            {
                start.ArgumentList.Add(argument);
            }
            using Process build = Process.Start(start)!;
            string output = await build.StandardOutput.ReadToEndAsync();
            Assert.True(build.WaitForExit(300_000));
            Assert.True(build.ExitCode == 0, output);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task TheExampleApplication()
    {
        string ring = Directory.CreateTempSubdirectory("kmipkit-aspnetcore-example").FullName;
        try
        {
            string output = await Run("KmipKit.AspNetCore.Example.dll", $"--KeyRing={ring}");
            Assert.Contains("kmip: Healthy ", output);
            Assert.Contains("characters, unprotected: hello", output);
        }
        finally
        {
            Directory.Delete(ring, recursive: true);
        }
    }

    [Fact]
    public async Task TheFieldEncryptionExample()
    {
        string output = await Run("KmipKit.AspNetCore.FieldEncryption.dll");
        Assert.Contains("found: ES9121000418450200051332", output);
        Assert.DoesNotContain("stored: ES91", output);
    }

    [Fact]
    public async Task TheTokensExample()
    {
        Dictionary<string, string?> settings = TestServer.Get().Settings();
        settings["KmipKit:Port"] = TestServer.Get().SigningPort();
        using IHost host = Host(settings);
        using Client client = host.Services.GetRequiredService<Pool>().Acquire();
        var ids = Enumerable.Range(0, 2).Select(_ => client.CreateKeyPair(CryptographicAlgorithm.Ec, 256)
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify).Send()).ToArray();
        client.Activate(ids[0].PrivateKeyUniqueIdentifier!).Send();
        string output = await Run("KmipKit.AspNetCore.Tokens.dll", $"--KmipKit:Port={settings["KmipKit:Port"]}",
            $"--Tokens:PrivateKey={ids[0].PrivateKeyUniqueIdentifier!.Text}",
            $"--Tokens:PublicKeys:0={ids[0].PublicKeyUniqueIdentifier!.Text}",
            $"--Tokens:PublicKeys:1={ids[1].PublicKeyUniqueIdentifier!.Text}", "--urls=http://127.0.0.1:0");
        Assert.Contains("the receiver reads: ana", output);
    }

    /// <summary>What an example writes, run as a program of its own with the settings of the test server.</summary>
    private static async Task<string> Run(string example, params string[] arguments)
    {
        var start = new ProcessStartInfo(
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, example));
        foreach (KeyValuePair<string, string?> setting in TestServer.Get().Settings())
        {
            start.ArgumentList.Add($"--{setting.Key}={setting.Value}");
        }
        start.ArgumentList.Add($"--KmipKit:Envelope:Key={AesKey()}");
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }
        using Process process = Process.Start(start)!;
        Task<string> errors = process.StandardError.ReadToEndAsync();
        string output = await process.StandardOutput.ReadToEndAsync();
        Assert.True(process.WaitForExit(120_000));
        Assert.True(process.ExitCode == 0, output + await errors);
        return output;
    }
}
