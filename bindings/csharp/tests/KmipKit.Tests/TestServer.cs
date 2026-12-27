#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;

namespace KmipKit.Tests;

/// <summary>
/// Manages a single shared instance of <c>kmipkit-test-server</c> for all integration tests:
/// KMIP 2.1 over TLS, KMIP 3.0 over HTTPS, echo server, unreadable server, other-identifier server,
/// and four product-identity servers.
/// </summary>
internal sealed class TestServer : IDisposable
{
    private static readonly object Sync = new();
    private static readonly object StartSync = new();
    private static TestServer? _started;
    private static string? _unavailable;

    internal static readonly IReadOnlyList<string> Identities =
    [
        "cosmian|Cosmian KMS|5.30.0",
        "cosmian|Cosmian KMS|5.31.0",
        "acme|Acme KMS|1.0.0",
        "example|Example KMS|1.2.0",
    ];

    private readonly Process _process;
    private readonly StreamReader _stdout;
    private readonly StreamWriter _stdin;
    private readonly object _askSync = new();

    internal int Port { get; }
    internal int HttpsPort { get; }
    internal int EchoPort { get; }
    internal int UnreadablePort { get; }
    internal int OtherIdentifierPort { get; }
    internal IReadOnlyList<int> IdentityPorts { get; }

    /// <summary>The port of the server that takes a name that another object has.</summary>
    internal int RepeatsPort { get; }
    internal string DirectoryPath { get; }

    private TestServer(Process process, string directory)
    {
        _process = process;
        DirectoryPath = directory;
        _stdout = process.StandardOutput;
        _stdin = process.StandardInput;

        string? ready = _stdout.ReadLine();
        if (ready is null || !ready.StartsWith("ready ", StringComparison.Ordinal))
        {
            throw new IOException($"the test server did not start: {ready}");
        }
        string[] ports = ready.Split(' ');
        Port = int.Parse(ports[1], CultureInfo.InvariantCulture);
        HttpsPort = int.Parse(ports[2], CultureInfo.InvariantCulture);

        EchoPort = ReadPortLine("echo ");
        UnreadablePort = ReadPortLine("unreadable ");
        OtherIdentifierPort = ReadPortLine("other-identifier ");

        var idPorts = new List<int>(Identities.Count);
        for (int i = 0; i < Identities.Count; i++)
        {
            idPorts.Add(ReadPortLine("identity "));
        }
        IdentityPorts = idPorts.AsReadOnly();
        RepeatsPort = ReadPortLine("forgets-output ");
    }

    private int ReadPortLine(string prefix)
    {
        string? line = _stdout.ReadLine();
        if (line is null || !line.StartsWith(prefix, StringComparison.Ordinal))
        {
            throw new IOException($"expected '{prefix}...' from test server, got: {line}");
        }
        return int.Parse(line.AsSpan(prefix.Length), CultureInfo.InvariantCulture);
    }

    internal static string RepositoryRoot()
    {
        string? env = Environment.GetEnvironmentVariable("KMIPKIT_REPOSITORY");
        if (!string.IsNullOrEmpty(env))
        {
            return Path.GetFullPath(env);
        }
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "Cargo.toml")) && Directory.Exists(Path.Combine(dir, "bindings", "csharp")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }
        return Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../.."));
    }

    private static bool _libraryLoaded;

    internal static void EnsureLibraryLoaded()
    {
        lock (Sync)
        {
            if (_libraryLoaded)
            {
                return;
            }
            LoadLibraryOnce();
            _libraryLoaded = true;
        }
    }

    private static void LoadLibraryOnce()
    {
        string? env = Environment.GetEnvironmentVariable("KMIPKIT_LIBRARY");
        if (!string.IsNullOrEmpty(env))
        {
            Kmip.LoadLibrary(env);
            return;
        }
        string root = RepositoryRoot();
        string libName = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? "kmipkit_c.dll"
            : RuntimeInformation.IsOSPlatform(OSPlatform.OSX)
                ? "libkmipkit_c.dylib"
                : "libkmipkit_c.so";
        foreach (string profile in new[] { "debug", "release" })
        {
            string candidate = Path.Combine(root, "target", profile, libName);
            if (File.Exists(candidate))
            {
                Kmip.LoadLibrary(candidate);
                return;
            }
        }
        Kmip.LoadLibrary();
    }

    internal static TestServer Get()
    {
        EnsureLibraryLoaded();
        lock (StartSync)
        {
            if (_started is null && _unavailable is null)
            {
                try
                {
                    _started = Start();
                }
                catch (Exception ex)
                {
                    _unavailable = ex.Message;
                }
            }
            if (_started is null)
            {
                throw new InvalidOperationException($"kmipkit-test-server unavailable: {_unavailable}");
            }
            return _started;
        }
    }

    /// <summary>A server of its own, for a test that counts what it stores.</summary>
    internal static TestServer Start()
    {
        string? given = Environment.GetEnvironmentVariable("KMIPKIT_TEST_SERVER");
        string program = !string.IsNullOrEmpty(given) ? given : LocateOrBuildServer();

        string tempDir = Path.Combine(Path.GetTempPath(), "kmipkit-csharp-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        var psi = new ProcessStartInfo(program)
        {
            RedirectStandardOutput = true,
            RedirectStandardInput = true,
            RedirectStandardError = false,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(tempDir);
        psi.ArgumentList.Add("--echo");
        psi.ArgumentList.Add("--unreadable");
        psi.ArgumentList.Add("--other-identifier");
        foreach (string identity in Identities)
        {
            psi.ArgumentList.Add("--identity");
            psi.ArgumentList.Add(identity);
        }
        psi.ArgumentList.Add("--forgets-output");

        Process process = Process.Start(psi) ?? throw new IOException("failed to start kmipkit-test-server");
        var server = new TestServer(process, tempDir);
        AppDomain.CurrentDomain.ProcessExit += (_, _) => server.Dispose();
        return server;
    }

    public void Dispose()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(3000);
            }
        }
        catch
        {
            // Ignore cleanup errors.
        }
        DeleteTree(DirectoryPath);
    }

    private static string LocateOrBuildServer()
    {
        string root = RepositoryRoot();
        string exe = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? "kmipkit-test-server.exe"
            : "kmipkit-test-server";
        string path = Path.Combine(root, "target", "debug", exe);
        if (File.Exists(path))
        {
            return path;
        }
        var psi = new ProcessStartInfo("cargo")
        {
            WorkingDirectory = root,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("build");
        psi.ArgumentList.Add("--quiet");
        psi.ArgumentList.Add("--locked");
        psi.ArgumentList.Add("-p");
        psi.ArgumentList.Add("kmipkit-test-server");
        using var build = Process.Start(psi) ?? throw new IOException("failed to launch cargo");
        string stderr = build.StandardError.ReadToEnd();
        build.WaitForExit();
        if (build.ExitCode != 0)
        {
            throw new IOException($"kmipkit-test-server build failed:\n{stderr}");
        }
        return path;
    }

    internal static void DeleteTree(string? dir)
    {
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir))
        {
            return;
        }
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // Ignore cleanup errors.
        }
    }

    internal string Ask(string command)
    {
        lock (_askSync)
        {
            _stdin.WriteLine(command);
            _stdin.Flush();
            return _stdout.ReadLine() ?? throw new IOException($"test server ended at: {command}");
        }
    }

    internal int Stored()
    {
        string line = Ask("stored?");
        return int.Parse(line.AsSpan("stored ".Length), CultureInfo.InvariantCulture);
    }

    internal string FilePath(string name) => Path.Combine(DirectoryPath, name);

    internal ClientOptions Options() => new ClientOptions()
        .WithHost("localhost")
        .WithPort(Port)
        .WithCaFile(FilePath("ca.pem"))
        .WithCertificateFile(FilePath("client.pem"))
        .WithKeyFile(FilePath("client.key"))
        .WithTimeout(TimeSpan.FromSeconds(10));

    internal ClientOptions HttpsOptions(Encoding encoding = Encoding.Ttlv) => Options()
        .WithPort(HttpsPort)
        .WithHttps(true)
        .WithEncoding(encoding);

    internal ClientOptions EchoOptions(Encoding encoding) => Options()
        .WithPort(EchoPort)
        .WithEncoding(encoding)
        .WithVersion(KmipVersion.V2_1);

    internal ClientOptions UnreadableOptions(Encoding encoding) => Options()
        .WithPort(UnreadablePort)
        .WithEncoding(encoding)
        .WithVersion(KmipVersion.V2_1);

    internal ClientOptions OtherIdentifierOptions() => Options()
        .WithPort(OtherIdentifierPort)
        .WithVersion(KmipVersion.V2_1);

    internal ClientOptions IdentityOptions(string identity)
    {
        int index = -1;
        for (int i = 0; i < Identities.Count; i++)
        {
            if (Identities[i] == identity)
            {
                index = i;
                break;
            }
        }
        if (index < 0)
        {
            throw new ArgumentException($"no test server says it is {identity}", nameof(identity));
        }
        return Options().WithPort(IdentityPorts[index]);
    }
}
