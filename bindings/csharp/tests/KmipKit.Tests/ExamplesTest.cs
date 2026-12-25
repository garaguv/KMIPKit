#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Xunit;

namespace KmipKit.Tests;

// One collection: these classes share the "signing" server, and ExamplesTest counts its objects before and
// after an example. In parallel, a key pair of another class was counted (two CI runs failed so).
[Collection("signing server")]
public sealed class ExamplesTest
{
    [Theory]
    [InlineData("Quickstart")]
    [InlineData("Connect")]
    [InlineData("BatchExample")]
    [InlineData("PoolExample")]
    [InlineData("AsyncPoolExample")]
    [InlineData("Diagnostics")]
    [InlineData("TelemetryExample")]
    public void RunsExampleAgainstTestServer(string exampleName) => Run(exampleName);

    /// <summary>What the guide shows after the marker <c>output: Name</c> is what the example prints.</summary>
    [Theory]
    [InlineData("ReencryptExample", "batches.md")]
    [InlineData("RequestHookExample", "request-hook.md")]
    public void PrintsWhatTheGuideShows(string exampleName, string page)
    {
        string text = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "docs", "csharp", page));
        Match shown = Regex.Match(text, $@"<!-- output: {exampleName} -->\s*```text\r?\n(.*?)```", RegexOptions.Singleline);
        Assert.True(shown.Success, $"{page} does not show what {exampleName} prints");
        // The fake server numbers its objects from the start of the tests; and Windows ends lines with \r\n.
        static string[] Lines(string output) =>
            Regex.Replace(output, @"fake-\d+", "fake-1").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(Lines(shown.Groups[1].Value), Lines(Run(exampleName)));
    }

    /// <summary>Against the server of the test server that authenticates its Encrypt (it says it is Acme KMS).</summary>
    [Fact]
    public void RunsTheEnvelopeExample()
    {
        var server = TestServer.Get();
        int port = server.IdentityPorts[System.Linq.Enumerable.ToList(TestServer.Identities).IndexOf("acme|Acme KMS|1.0.0")];
        string output = Run("EnvelopeExample", ("KMIP_PORT", port.ToString(CultureInfo.InvariantCulture)));
        Assert.Contains("under the KMS key created here", output, StringComparison.Ordinal);
        Assert.Contains("opened: ES91 2100 0418 4502 0005 1332", output, StringComparison.Ordinal);
        Assert.Contains("with another context: Integrity", output, StringComparison.Ordinal);
        Assert.Contains("rewrap_files: 2 rewrapped, 0 failed", output, StringComparison.Ordinal);
        Assert.Contains("again: 0 rewrapped, 2 already done", output, StringComparison.Ordinal);
        Assert.Contains("100 values sealed and opened with 2 calls to the KMS", output, StringComparison.Ordinal);
    }

    /// <summary>Against the server of the test server whose signatures are real.</summary>
    [Fact]
    public void PrintsWhatThePageOfTokensShows()
    {
        string before = TestServer.Get().Ask("signing");
        string page = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "docs", "jwt.md"));
        Match shown = Regex.Match(page, @"<!-- output: jwt -->\s*```text\r?\n(.*?)```", RegexOptions.Singleline);
        Assert.True(shown.Success, "the page shows what the example prints");
        static string Lines(string output) => output.Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Equal(Lines(shown.Groups[1].Value), Lines(Run("JwtExample", ("KMIP_PORT", before.Split(' ')[1]))));
    }

    /// <summary>Against the server of the test server whose signatures are real.</summary>
    [Fact]
    public void PrintsWhatThePageOfPlatformKeysShows()
    {
        string before = TestServer.Get().Ask("signing");
        string page = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "docs", "csharp", "platform-keys.md"));
        Match shown = Regex.Match(page, @"<!-- output: signing_key -->\s*```text\r?\n(.*?)```", RegexOptions.Singleline);
        Assert.True(shown.Success, "the page shows what the example prints");
        static string Lines(string output) => output.Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Equal(Lines(shown.Groups[1].Value), Lines(Run("SigningKeyExample", ("KMIP_PORT", before.Split(' ')[1]))));
        Assert.Equal(before, TestServer.Get().Ask("signing"));
    }

    /// <summary>
    /// A whole handshake between the TLS of Bouncy Castle, whose key is in the server of the test server whose
    /// signatures are real, and the <c>SslStream</c> of this system.
    /// </summary>
    [Fact]
    public void ATlsServerSignsItsHandshakeInTheKms()
    {
        string before = TestServer.Get().Ask("signing");
        string page = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "docs", "platform-keys.md"));
        Match shown = Regex.Match(page, @"<!-- output: tls_key -->\s*```text\r?\n(.*?)```", RegexOptions.Singleline);
        Assert.True(shown.Success, "the page shows what the example prints");
        string printed = Run("TlsKeyExample", ("KMIP_PORT", before.Split(' ')[1])).Replace("\r\n", "\n", StringComparison.Ordinal);
        // The SslStream of macOS has no TLS 1.3, and the page shows the line of the systems that have it.
        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            printed = printed.Replace("TLSv1.2", "TLSv1.3", StringComparison.Ordinal);
        }
        Assert.Equal(shown.Groups[1].Value.Replace("\r\n", "\n", StringComparison.Ordinal), printed);
        Assert.Equal(before, TestServer.Get().Ask("signing"));
    }

    /// <summary>Against a server that wraps for real, with the public key of a cloud.</summary>
    [Fact]
    public void WrapsAKeyForAws()
    {
        string port = ByokTest.Server("well").ToString(CultureInfo.InvariantCulture);
        string file = TestServer.Get().FilePath("wrapping-key.pem");
        string printed = Run("ByokExample", ("KMIP_PORT", port), ("WRAPPING_KEY", file));
        Assert.Equal("wrote 384 bytes for AWS KMS", printed.Trim());
        Assert.Equal(384, new FileInfo(TestServer.Get().FilePath("EncryptedKeyMaterial.bin")).Length);
    }

    /// <summary>Between two servers of the test server that have <em>Export</em> and <em>Import</em>.</summary>
    [Fact]
    public void MovesAKeyToAnotherServer()
    {
        string[] ports = TransferTest.Servers("import");
        string printed = Run("TransferExample", ("KMIP_PORT", ports[0]), ("KMIP_TARGET_PORT", ports[1]),
            ("KMIP_WRAPPING_KEY", "kek-source"), ("KMIP_TARGET_WRAPPING_KEY", "kek-target"));
        Assert.Contains("1 would move", printed, StringComparison.Ordinal);
        Assert.Contains("1 moved", printed, StringComparison.Ordinal);
        Assert.Equal(1, TransferTest.Holds(ports[1]));
    }

    /// <summary>
    /// Against the server of the test server that does ML-DSA and ML-KEM for real; without an OpenSSL
    /// that can, there is none, and the test says it was skipped.
    /// </summary>
    [Fact]
    public void PrintsWhatThePageOfPostQuantumKeysShows()
    {
        string port = TestServer.Get().Ask("post-quantum").Split(' ')[1];
        if (port == "0")
        {
            Console.Error.WriteLine("SKIPPED PostQuantumExample: the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)");
            return;
        }
        string page = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "docs", "post-quantum.md"));
        Match shown = Regex.Match(page, @"<!-- output: post_quantum -->\s*```text\r?\n(.*?)```", RegexOptions.Singleline);
        Assert.True(shown.Success, "the page shows what the example prints");
        static string Lines(string output) => output.Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Equal(Lines(shown.Groups[1].Value), Lines(Run("PostQuantumExample", ("KMIP_PORT", port))));
        Assert.Equal($"post-quantum {port} 0", TestServer.Get().Ask("post-quantum"));
    }

    /// <summary>The probe example takes KMIP_PORT and KMIP_TRACE, which the connection of a probe cannot.</summary>
    [Fact]
    public void RunsTheProbeExample()
    {
        string[] ports = TestServer.Get().Ask("probe cosmian").Split(' ');
        Run("ProbeExample", ("KMIP_PORT", ports[1]), ("KMIP_HTTPS_PORT", ports[2]), ("KMIP_TRACE", "1"));
    }

    private static string Run(string exampleName, params (string Name, string Value)[] more)
    {
        var server = TestServer.Get();
        string examplesDll = LocateExamplesAssembly();
        string libPath = LocateNativeLibrary();

        var psi = new ProcessStartInfo(LocateDotnet())
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(examplesDll);
        psi.ArgumentList.Add(exampleName);
        psi.Environment["KMIPKIT_LIBRARY"] = libPath;
        psi.Environment["KMIP_HOST"] = "localhost";
        psi.Environment["KMIP_PORT"] = server.Port.ToString(CultureInfo.InvariantCulture);
        psi.Environment["KMIP_CA"] = server.FilePath("ca.pem");
        psi.Environment["KMIP_CERT"] = server.FilePath("client.pem");
        psi.Environment["KMIP_KEY"] = server.FilePath("client.key");

        foreach ((string name, string value) in more)
        {
            psi.Environment[name] = value;
        }

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("failed to start example");
        // Both at once: a full pipe would stop the example.
        Task<string> errors = proc.StandardError.ReadToEndAsync();
        Task<string> output = proc.StandardOutput.ReadToEndAsync();
        if (!proc.WaitForExit(60_000))
        {
            proc.Kill();
            throw new TimeoutException($"example {exampleName} timed out");
        }
        string stdout = output.GetAwaiter().GetResult();
        string stderr = errors.GetAwaiter().GetResult();
        Assert.True(proc.ExitCode == 0, $"example {exampleName} exited with {proc.ExitCode}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        return stdout;
    }

    internal static string LocateDotnet()
    {
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(processPath) && Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return processPath;
        }
        string homeDotnet = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".dotnet",
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "dotnet.exe" : "dotnet");
        return File.Exists(homeDotnet) ? homeDotnet : "dotnet";
    }

    private static string LocateExamplesAssembly()
    {
        // Built with these tests, in their configuration: bin/<configuration>/net8.0.
        string config = new DirectoryInfo(Path.GetDirectoryName(typeof(ExamplesTest).Assembly.Location)!).Parent!.Name;
        return Path.Combine(
            TestServer.RepositoryRoot(), "bindings", "csharp", "examples", "bin", config, "net8.0", "KmipKit.Examples.dll");
    }

    internal static string LocateNativeLibrary()
    {
        string? env = Environment.GetEnvironmentVariable("KMIPKIT_LIBRARY");
        if (!string.IsNullOrEmpty(env)) return env;
        string root = TestServer.RepositoryRoot();
        string file = Library.NativeFileName();
        foreach (string profile in new[] { "debug", "release" })
        {
            string candidate = Path.Combine(root, "target", profile, file);
            if (File.Exists(candidate)) return candidate;
        }
        return file;
    }
}
