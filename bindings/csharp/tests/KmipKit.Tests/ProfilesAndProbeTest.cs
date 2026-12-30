#nullable enable

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class ProfilesAndProbeTest
{
    [Fact]
    public void BuiltInProfilesAndDetectionWork()
    {
        var server = TestServer.Get();
        var all = Profile.All();
        Assert.NotEmpty(all);

        var cosmian = Profile.Find("Cosmian KMS", "5.30.0");
        Assert.Equal("Cosmian KMS", cosmian.Product);
        Assert.Equal("5.30.0", cosmian.Version);
        Assert.Equal("cosmian_kms", cosmian.Name);
        Assert.True(cosmian.BuiltIn);
        Assert.NotEmpty(cosmian.Source);
        Assert.NotEmpty(cosmian.Entries());
        Assert.NotNull(cosmian.Identifies());
        Assert.NotNull(cosmian.Vendor());
        Assert.NotNull(cosmian.Settings());

        Assert.Equal(cosmian, Profile.Find("cosmian_kms", "5.30.0"));

        var bad = Assert.Throws<KmipLibraryException>(() => Profile.Find("NoSuchProduct", "1.0.0"));
        Assert.Equal(ErrorKind.InvalidArgument, bad.Kind);

        using var idClient = Client.Connect(server.IdentityOptions("cosmian|Cosmian KMS|5.30.0"));
        var detected = idClient.DetectProfile();
        Assert.Equal("Cosmian KMS", detected.Product);
        Assert.Equal("5.30.0", detected.Version);
        Assert.Equal(cosmian, detected.Profile);

        var query = idClient.Query(new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
        var identified = Profile.Identify(query);
        Assert.Equal(cosmian, identified.Profile);

        using var newerClient = Client.Connect(server.IdentityOptions("cosmian|Cosmian KMS|5.31.0"));
        var newer = newerClient.DetectProfile();
        Assert.Null(newer.Profile);
        Assert.Equal(cosmian, newer.Nearest);
    }

    [Theory]
    [InlineData("keytend-kmip-server", "0.10.0", "keytend_kmip_server")]
    [InlineData("PyKMIP", "0.11.0", "pykmip")]
    public void CommonProfileWithoutSettings(string product, string version, string name)
    {
        var server = TestServer.Get();
        var profile = Profile.Find(product, version);
        Assert.Equal(profile, Profile.Find(name, version));
        Assert.Equal(name, profile.Name);
        Assert.True(profile.BuiltIn);
        Assert.Null(profile.Vendor());
        Assert.Null(profile.Identifies());
        Assert.Empty(profile.Entries());
        Assert.Equivalent(new Settings(), profile.Settings(), strict: true);
        Assert.Null(profile.Negotiation());
        foreach (var encoding in new[] { Encoding.Json, Encoding.Xml })
        {
            string Sent(ClientOptions options)
            {
                using var client = Client.Connect(options);
                return Assert.Throws<KmipServerException>(() => client.Create(new CreateRequest()
                    .WithObjectType(ObjectType.SymmetricKey)
                    .WithAttributes(new Attributes().AddMask(Tag.CryptographicUsageMask,
                        (uint)(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt))))).ResultMessage!;
            }
            string plain = Sent(server.EchoOptions(encoding));
            Assert.Contains("CryptographicUsageMask", plain);
            Assert.Equal(plain, Sent(server.EchoOptions(encoding).WithProfile(profile)));
        }
        string Text(string source) =>
            $"format: 1\nproduct: {name}\nversions: [{version}]\nsource: {source}\nsettings: []\n";
        Profile.LoadText(Text("mine"));
        Assert.False(Profile.Find(product, version).BuiltIn);
        Assert.Single(Profile.All(), one => one.Name == name && one.Version == version);
        Assert.ThrowsAny<KmipException>(() => Profile.LoadText(Text("another")));
    }

    [Fact]
    public void EchoServerReflectsWireSettings()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.EchoOptions(Encoding.Json).WithTagNames(TagNames.Hexadecimal));
        var ex = Assert.Throws<KmipServerException>(() => client.Ping(new PingRequest()));
        Assert.Contains("0x420078", ex.ResultMessage ?? ex.Message);
    }

    [Fact]
    public void ProfileLoadingAndValidationWork()
    {
        TestServer.EnsureLibraryLoaded();
        string examplePath = Path.Combine(
            TestServer.RepositoryRoot(),
            "crates", "kmipkit", "tests", "profile-files", "example-kms.yaml");
        Assert.True(File.Exists(examplePath), $"missing {examplePath}");

        string yaml = File.ReadAllText(examplePath);
        Profile.Validate(yaml);

        var bad = Assert.Throws<KmipLibraryException>(() => Profile.Validate("not: [valid: profile"));
        Assert.True(bad.Values?.ProfileLine > 0);
        Assert.Equal(ErrorKind.InvalidArgument, bad.Kind);

        var asked = Assert.Throws<KmipLibraryException>(() => Profile.Find("Cosmian KMS", "5.0.0")).Values;
        Assert.Equal(("Cosmian KMS", "5.0.0"), (asked?.Product, asked?.ProductVersion));
        Assert.Contains("5.30.0", asked!.ProductVersions);
        // A BatchCount, an integer, of 3 bytes.
        byte[] ttlv = [0x42, 0, 0x0D, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0];
        var wrong = Assert.Throws<KmipLibraryException>(() => Item.Decode(Encoding.Ttlv, ttlv)).Values;
        Assert.Equal((TtlvProblem.InvalidLength, 3ul, ItemType.Integer), (wrong!.TtlvProblem, wrong.TtlvValue, wrong.FoundType));
        Assert.True(wrong.TtlvOffset >= 0);
        byte[] json = System.Text.Encoding.UTF8.GetBytes(
            "{\"tag\":\"RequestMessage\",\"value\":[{\"tag\":\"BatchCount\",\"type\":\"Integer\",\"value\":\"x\"}]}");
        var text = Assert.Throws<KmipLibraryException>(() => Item.Decode(Encoding.Json, json)).Values;
        Assert.Equal(("RequestMessage/BatchCount", -1L), (text?.ItemPath, text?.TtlvOffset));
        Assert.NotNull(text?.Problem);

        var loaded = Profile.FromFile(examplePath, "1.2.0");
        Assert.False(loaded.BuiltIn);
        Assert.Equal("1.2.0", loaded.Version);
        Assert.Equal(loaded, Profile.Find(loaded.Product, "1.2.0"));
    }

    private static readonly string Scenarios =
        Path.Combine(TestServer.RepositoryRoot(), "crates", "kmipkit-probe", "tests", "scenarios");

    public static TheoryData<string> EveryScenario()
    {
        var files = new TheoryData<string>();
        foreach (string file in Directory.GetFiles(Scenarios, "*.txt").Order(StringComparer.Ordinal))
        {
            files.Add(Path.GetFileName(file));
        }
        Assert.True(files.Count >= 6, $"only {files.Count} scenarios");
        return files;
    }

    /// <summary>The probe finds what every language finds, and leaves the server as it was.</summary>
    [Theory]
    [MemberData(nameof(EveryScenario))]
    public void CommonProbeScenarios(string file)
    {
        var server = TestServer.Get();
        string[] parts = File.ReadAllText(Path.Combine(Scenarios, file))
            .Replace("\r\n", "\n", StringComparison.Ordinal).Split("\nexpect\n", 2);
        string[] lines = parts[0].Split('\n');
        string[] ports = server.Ask("probe " + lines[0]["server ".Length..]).Split(' ');
        Assert.Equal("probe", ports[0]);
        ProbeOptions options = new ProbeOptions()
            .WithConnection(new ClientOptions("127.0.0.1")
                .WithServerName("localhost")
                .WithCaFile(server.FilePath("ca.pem"))
                .WithCertificateFile(server.FilePath("client.pem"))
                .WithKeyFile(server.FilePath("client.key")))
            .WithTlsPort(int.Parse(ports[1], CultureInfo.InvariantCulture))
            .WithHttpsPort(int.Parse(ports[2], CultureInfo.InvariantCulture))
            .WithRun("ab12cd34")
            .WithDate(new DateOnly(2026, 12, 10));
        using var stop = new CancellationTokenSource();
        bool cleanup = false;
        foreach (string line in lines.Skip(1))
        {
            string[] words = line.Split(' ', 2);
            switch (words[0])
            {
                case "vendor": options.WithVendor(words[1]); break;
                case "product": options.WithProduct(words[1]); break;
                case "product-version": options.WithProductVersion(words[1]); break;
                case "product-vendor": options.WithProductVendor(words[1]); break;
                case "read-only": options.WithReadOnly(); break;
                case "transports": options.WithTransports([.. words[1].Split(',').Select(Enum.Parse<ProbeTransport>)]); break;
                case "stop":
                    options.WithProgress((_, what) =>
                    {
                        if (what.StartsWith(words[1], StringComparison.Ordinal)) stop.Cancel();
                    });
                    break;
                case "cleanup": cleanup = true; break;
                default: throw new InvalidDataException($"not a line of a scenario: {line}");
            }
        }
        ProbeResult result = cleanup ? Probe.Cleanup(options, stop.Token) : Probe.Run(options, stop.Token);
        Assert.Equal(parts[1], Canonical(result, server.Ask("state " + ports[1])["state ".Length..]));
        Assert.StartsWith("# ", result.Report);
        Assert.Null(result.Transcript);
        Assert.Null(result.ReplayMismatch);
    }

    /// <summary>A result as the README of the scenarios writes it.</summary>
    private static string Canonical(ProbeResult result, string state)
    {
        var text = new StringBuilder();
        void Line(params object?[] parts) => text.AppendJoin('\t', parts).Append('\n');
        Line("exit", (uint)result.Exit);
        Line("stopped", result.Stopped ? "yes" : "no");
        Line("run", result.Run);
        foreach (string problem in result.Problems) Line("problem", problem);
        Line("identity", result.VendorIdentification, result.ServerName, result.ProductName, result.ServerVersion);
        foreach (ProbeFinding found in result.Findings)
        {
            Line("finding", found.Setting, (uint)found.Outcome, found.Value, found.Why, found.Text,
                string.Join(',', found.Evidence), string.Join(" / ", found.Details));
        }
        foreach (ProbeObservation seen in result.Observations)
        {
            Line("observation", seen.Subject, (uint)seen.Transport, seen.Version.Label(), (uint)seen.Verdict,
                string.Join(',', seen.Evidence), seen.Text);
        }
        foreach (ProbeObject made in result.Objects)
        {
            Line("object", made.UniqueIdentifier, made.Name, made.Kind, (uint)made.Remains, made.RemainsText, made.Destroyed);
        }
        foreach (ProbeLost lost in result.Lost) Line("lost", string.Join(',', lost.Names), lost.Why);
        Line("server", state);
        if (result.Profile is not null) text.Append("profile\n").Append(result.Profile);
        return Regex.Replace(text.ToString(), @"kmipkit-probe \d+\.\d+\.\d+", "kmipkit-probe X.Y.Z");
    }

    [Fact]
    public void ProbeCommandHelpAndReadOnlyRunWork()
    {
        var server = TestServer.Get();
        Assert.True(Kmip.HasProbe);

        // A probe sends its own requests: no hook may judge them.
        var refused = Assert.Throws<KmipLibraryException>(() => Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("127.0.0.1").WithRequestHook(_ => Verdict.Send()))));
        Assert.Contains("is not for a probe", refused.Message);

        int helpExit = Probe.Command(["--help"]);
        Assert.Equal(0, helpExit);

        var progressCount = 0;
        var result = Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("localhost")
                .WithCaFile(server.FilePath("ca.pem"))
                .WithCertificateFile(server.FilePath("client.pem"))
                .WithKeyFile(server.FilePath("client.key"))
                .WithTimeout(TimeSpan.FromSeconds(10)))
            .WithTlsPort(server.Port)
            .WithHttpsPort(server.HttpsPort)
            .WithTransports(ProbeTransport.TtlvTls)
            .WithProduct("Test Server")
            .WithProductVersion("1.0.0")
            .WithProductVendor("Test")
            .WithReadOnly(true)
            .WithRecord(true)
            .WithProgress((_, _) => Interlocked.Increment(ref progressCount)));

        Assert.False(result.Stopped);
        Assert.True(progressCount > 0);
        Assert.NotNull(result.Report);
        Assert.NotNull(result.Transcript);
        Assert.Empty(result.Objects);

        // The largest message and the deepest nesting of the connection count: no answer fits.
        var small = Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("localhost") { MaxMessageSize = 40, MaxDepth = 8 }
                .WithCaFile(server.FilePath("ca.pem"))
                .WithCertificateFile(server.FilePath("client.pem"))
                .WithKeyFile(server.FilePath("client.key")))
            .WithTlsPort(server.Port)
            .WithTransports(ProbeTransport.TtlvTls)
            .WithReadOnly(true));
        Assert.Equal(ProbeExit.Failed, small.Exit);

        // Pre-cancelled token stops immediately without leaving objects.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var stopped = Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("localhost")
                .WithCaFile(server.FilePath("ca.pem"))
                .WithCertificateFile(server.FilePath("client.pem"))
                .WithKeyFile(server.FilePath("client.key")))
            .WithTlsPort(server.Port)
            .WithTransports(ProbeTransport.TtlvTls)
            .WithReadOnly(true), cts.Token);
        Assert.True(stopped.Stopped);
        Assert.Equal(ProbeExit.Failed, stopped.Exit);
    }
}
