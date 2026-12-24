#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using KmipKit.Agility.Examples;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// The examples (bindings/csharp-agility/examples) run against the fake server, each as a program of its own as a reader
/// would run it, printing what those of the other languages print.
/// </summary>
public sealed class ExamplesTest
{
    /// <summary>Runs the example <paramref name="name"/> from the root of the repository: the lines it printed.</summary>
    private static string[] Run(string name, string? argument = null, int? port = null, string? second = null)
    {
        TestServer server = TestServer.Get();
        var start = new ProcessStartInfo(TestServer.Dotnet) { WorkingDirectory = TestServer.Repository };
        // Beside the tests, with its runtimeconfig.json.
        start.ArgumentList.Add(typeof(Common).Assembly.Location);
        start.ArgumentList.Add(name);
        if (argument is not null)
        {
            start.ArgumentList.Add(argument);
        }
        if (second is not null)
        {
            start.ArgumentList.Add(second);
        }
        start.Environment["KMIP_HOST"] = "localhost";
        start.Environment["KMIP_PORT"] = (port ?? server.Port).ToString(CultureInfo.InvariantCulture);
        start.Environment["KMIP_CA"] = server.File("ca.pem");
        start.Environment["KMIP_CERT"] = server.File("client.pem");
        start.Environment["KMIP_KEY"] = server.File("client.key");
        start.Environment["CENTRAL_CERT"] = server.File("server.pem");
        start.Environment["CENTRAL_KEY"] = server.File("server.key");
        return TestServer.Output(start).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => line.TrimEnd('\r')).ToArray();
    }

    [Fact]
    public void ThePolicy() => Assert.Collection(
        Run("PolicyExample"),
        line => Assert.Matches("^made .* as the recipe payments-dek says$", line),
        line => Assert.Matches("^refused, as the policy says: .*no-des", line));

    [Fact]
    public void TheRollout()
    {
        const string Refused = "Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired";
        Assert.Collection(
            Run("PolicyRolloutExample"),
            line => Assert.Equal("policy strict, rule aes-256: refused (would be, once enforced): " + Refused, line),
            line => Assert.StartsWith("warn mode: made ", line),
            line => Assert.Equal("policy strict, rule aes-256: refused: " + Refused, line),
            line => Assert.Matches("^enforced: refused: .*policy \"strict\", rule \"aes-256\": ", line),
            line => Assert.Equal("policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged", line),
            line => Assert.StartsWith("policy relaxed: made ", line));
    }

    [Fact]
    public void TheSignedPolicies()
    {
        using var pair = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        DirectoryInfo keys = Directory.CreateTempSubdirectory("kmipkit-agility-signed");
        try
        {
            string signing = Path.Combine(keys.FullName, "signing.pem");
            string trusted = Path.Combine(keys.FullName, "trusted.pem");
            File.WriteAllText(signing, pair.ExportPkcs8PrivateKeyPem());
            File.WriteAllText(trusted, pair.ExportSubjectPublicKeyInfoPem());
            Assert.Collection(
                Run("PolicySignedExample", signing, second: trusted),
                line => Assert.StartsWith("made ", line),
                line => Assert.Matches("^the store says: .*signature", line),
                line => Assert.Equal("AES-128 is still refused", line),
                line => Assert.Equal("the store says of the new signed version: Applied", line),
                line => Assert.Matches("^the store says of the older signed version: .*serial 1 is not above 2", line));
        }
        finally
        {
            keys.Delete(recursive: true);
        }
    }

    [Fact]
    public void TheStore()
    {
        const string Applied = "the store put a new version of payments in force";
        Assert.Collection(
            Run("StoreExample"),
            line => Assert.Equal(Applied, line),
            line => Assert.StartsWith("made ", line),
            line => Assert.Equal(Applied, line),
            line => Assert.Matches("^refused, as the new version says: .*ChaCha20", line),
            line => Assert.StartsWith("the store says of payments: ", line),
            line => Assert.StartsWith("made ", line));
    }

    [Fact]
    public void TheCertificates()
    {
        int port = TestServer.Get().Certificates();
        Assert.Collection(
            Run("CertificateExpiryExample", port: port),
            line => Assert.StartsWith("expires: fake-3, CN=web.example.com, O=Example, at ", line),
            line => Assert.StartsWith("not known: fake-5: ", line));
        Assert.Equal(["renewed: fake-6 replaces fake-3"], Run("CertificateExpiryExample", "fake-3", port));
        Assert.Single(Run("CertificateExpiryExample", port: port));
    }

    [Fact]
    public void TheCbom()
    {
        string printed = string.Join('\n', Run("KmsCbomExample", port: TestServer.Get().Certificates()));
        Assert.Contains("\"specVersion\": \"1.6\"", printed, StringComparison.Ordinal);
        Assert.Contains("\"assetType\": \"certificate\"", printed, StringComparison.Ordinal);
        Assert.Contains("\"name\": \"web-key\"", printed, StringComparison.Ordinal);
    }

    [Fact]
    public void TheAsynchronousPool() => Assert.Collection(
        Run("PolicyAsyncExample"),
        line => Assert.Matches("^made .* as the recipe payments-dek says$", line),
        line => Assert.Matches("^refused: .*no-des", line));

    [Fact]
    public void TheMark()
    {
        string[] lines = Run("PolicyTagExample");
        Assert.Equal(3, lines.Length);
        Assert.Matches("^policy \"payments\", version [0-9a-f]{16}, serial 1$", lines[0]);
        string[] made = lines[1].Split(" was made under ", 2);
        Assert.Contains(lines[0].Split(", ")[1]["version ".Length..], made[1]);
        Assert.Contains("\"recipe\":\"payments-dek\"", made[1]);
        // The server is shared by the tests: other keys may have the mark.
        Assert.Matches(@"^a Locate by it finds [1-9]\d* key\(s\), " + made[0] + " among them: true$", lines[2]);
    }

    [Fact]
    public void ThePolicyOnTheKms() => Assert.Collection(
        Run("PolicyFromKmipExample"),
        line => Assert.StartsWith("the store read the policy from the object ", line),
        line => Assert.StartsWith("made ", line),
        line => Assert.Equal("the store says of the policy: Applied", line),
        line => Assert.Matches("^refused, as the new version says: .*ChaCha20", line));

    [Fact]
    public void TheTargeting() => Assert.Collection(
        Run("PolicyTargetingExample"),
        line => Assert.Equal("given: [payments]", line),
        line => Assert.StartsWith("the store: orders Applied: fingerprint orders-", line),
        line => Assert.Equal("given: [orders, payments]", line),
        line => Assert.Equal("the store: orders Withdrawn: no longer given; no longer applied", line),
        line => Assert.Equal("given: [payments]", line));

    [Fact]
    public void TheDeprecatedPolicy()
    {
        string[] lines = Run("PolicyDeprecateExample");
        Assert.StartsWith("made ", lines[0]);
        Assert.EndsWith("payments.yaml: deprecated", lines[1]);
        Assert.Equal("the store: payments Deprecated", lines[2]);
        Assert.Matches("^refused: .*payments-dek", lines[3]);
        Assert.Equal("what the server knows:", lines[4]);
        Assert.Contains(lines, line => line.Contains("\"state\": \"deprecated\""));
        Assert.Equal("the store: payments Applied", lines[^2]);
        Assert.Matches("^made .* again$", lines[^1]);
    }

    /// <summary><paramref name="folder"/>, with the sample policy given to every program.</summary>
    private static string Central(Folder folder)
    {
        File.Copy(Path.Combine(TestServer.Repository, "docs/agility/samples/payments.yaml"), folder.At("payments.yaml"));
        File.WriteAllText(folder.At("clients.yaml"), "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n");
        return folder.Path;
    }

    [Fact]
    public void TheCheck()
    {
        using var folder = new Folder();
        // The fake server does not say what it is: no recipe is a yes.
        string[] lines = Run("PolicyCheckExample", Central(folder));
        Assert.Equal(12, lines.Length);
        Assert.StartsWith("next-dek: Unknown, ", lines[0]);
        Assert.StartsWith("next-signing: No, ", lines[2]);
        Assert.Equal(["client: Checked", "  main: KMIP 2.1", "  backup: KMIP 2.1"], [lines[3], lines[4], lines[8]]);
    }

    [Fact]
    public void TheRotation()
    {
        string[] lines = Run("PolicyRotateExample");
        Assert.Equal(
            [
                "rotated because it was due: false",
                "rotated: the new key is Active, the old one Active",
                "the name leads to the new key: true",
                "the old order is read: true",
                "every page was read: true",
            ],
            lines[..5]);
        Assert.Equal(
            [
                "the new key, Active: made under InForce, allowed today, due: false",
                "the old key, Active: made under InForce, allowed today, due: false",
            ],
            lines[5..^1].Order(StringComparer.Ordinal));
        Assert.Equal("the CBOM is CycloneDX 1.6: true", lines[^1]);
    }

    [Fact]
    public void TheMigration() => Assert.Equal(
        [
            "migrated, with 0 problems",
            "there is nothing more to migrate: true",
            "the server needs the plaintext to come to the program",
            "the letter is read with the new key: true",
            "the two signatures: Valid, Valid",
            "with one altered, refused: Invalid, Valid",
            "if one is enough: Invalid, Valid",
        ],
        Run("PolicyMigrateExample", port: TestServer.Get().Forgets));

    [Fact]
    public void TheCentralServer()
    {
        using var folder = new Folder();
        string[] lines = Run("CentralExample", Central(folder));
        Assert.StartsWith("the central server listens on 127.0.0.1:", lines[0]);
        Assert.Matches("^made .* as the recipe says$", lines[1]);
        // None if its own thread, which reads the folder every second, was first.
        Assert.Matches(@"^the server pushed [01] new version\(s\)$", lines[2]);
        Assert.Matches("^refused, as the new version says: .*ChaCha20", lines[3]);
        Assert.Equal("what the server knows:", lines[4]);
        Assert.Contains(lines, line => line.Contains("\"payments\""));
    }

    /// <summary>The helper of the examples: what they print of others cannot act on a terminal.</summary>
    [Fact]
    public void TheTextOfOthersIsEscaped() => Assert.Equal(
        "á \"b\" \\u{1b}[2J\\u{a}\\u{9b}\\u{202e}", Common.Escaped("á \"b\" \u001b[2J\n\u009b‮"));
}
