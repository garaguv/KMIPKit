#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace KmipKit.AspNetCore.Tests;

/// <summary>
/// The fake server of the Rust tests (crates/kmipkit-test-server), as the other C# packages start it: its server that
/// authenticates what it encrypts (the envelope needs it), and the certificates in its folder.
/// </summary>
internal sealed class TestServer
{
    private static readonly Lazy<TestServer> Started = new(() => new TestServer());

    private readonly string _folder = Directory.CreateTempSubdirectory("kmipkit-aspnetcore-test").FullName;

    private readonly Process _process;

    private TestServer()
    {
        var start = new ProcessStartInfo(Program()) { RedirectStandardInput = true, RedirectStandardOutput = true };
        foreach (string argument in new[] { _folder, "--identity", "a vendor||", "--forgets-output" })
        {
            start.ArgumentList.Add(argument);
        }
        Process process = _process = Process.Start(start)!;
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            process.Kill();
            process.WaitForExit(3000);
            Directory.Delete(_folder, recursive: true);
        };
        Assert.StartsWith("ready ", process.StandardOutput.ReadLine());
        string? identity = process.StandardOutput.ReadLine();
        Assert.StartsWith("identity ", identity);
        Port = int.Parse(identity!.Split(' ')[1], CultureInfo.InvariantCulture);
        string? forgets = process.StandardOutput.ReadLine();
        Assert.StartsWith("forgets-output ", forgets);
        Repeats = int.Parse(forgets!.Split(' ')[1], CultureInfo.InvariantCulture);
    }

    internal int Port { get; }

    /// <summary>The port of the server that takes a name that another object has.</summary>
    internal int Repeats { get; }

    /// <summary>A file the server wrote: a certificate, a key or a revocation list.</summary>
    internal string PathOf(string name) => Path.Combine(_folder, name);

    /// <summary>The port of the server whose key pairs and signatures are real.</summary>
    internal string SigningPort() => Say("signing").Split(' ')[1];

    /// <summary>The port of a new server that asks for that user, and refuses those operations if any.</summary>
    internal string Asking(string userAndPassword, string refused) =>
        Say($"asks {userAndPassword} {refused}".Trim()).Split(' ')[1];

    /// <summary>The port of a new server of KMIP 3.0 that names every object by a Reference.</summary>
    internal string References() => Say("references").Split(' ')[1];

    /// <summary>The port of a new server whose Locate gives one object at most, and says how many there are.</summary>
    internal string FirstAlone() => Say("first-alone").Split(' ')[1];

    /// <summary>
    /// The port of a new server whose Locate gives every object for any name, and that takes so long to answer each Get
    /// Attributes.
    /// </summary>
    internal string AnyName(int milliseconds) =>
        Say("any-name " + milliseconds.ToString(CultureInfo.InvariantCulture)).Split(' ')[1];

    /// <summary>The port of a new server that has Import.</summary>
    internal string Importing() => Say("transfer import").Split(' ')[2];

    /// <summary>Has it write those attributes with a value of another type; none for as they were.</summary>
    internal void Garbles(string tags) => Assert.Equal("garbles", Say("garbles " + tags));

    internal string Say(string order)
    {
        _process.StandardInput.Write(order + "\n");
        _process.StandardInput.Flush();
        return _process.StandardOutput.ReadLine()!;
    }

    internal static TestServer Get() => Started.Value;

    internal static string Repository { get; } = Root();

    [ModuleInitializer]
    internal static void Library()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("KMIPKIT_LIBRARY")))
        {
            string file = OperatingSystem.IsWindows() ? "kmipkit_c.dll"
                : OperatingSystem.IsMacOS() ? "libkmipkit_c.dylib" : "libkmipkit_c.so";
            Environment.SetEnvironmentVariable("KMIPKIT_LIBRARY", Path.Combine(Repository, "target", "debug", file));
        }
    }

    private static string Root()
    {
        string folder = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(folder, "Cargo.lock")))
        {
            folder = Path.GetDirectoryName(folder) ?? throw new InvalidOperationException("not in the repository");
        }
        return folder;
    }

    private static string Program()
    {
        if (Environment.GetEnvironmentVariable("KMIPKIT_TEST_SERVER") is { Length: > 0 } given)
        {
            return given;
        }
        var build = new ProcessStartInfo("cargo", "build --quiet --locked -p kmipkit-test-server") { WorkingDirectory = Repository };
        using Process cargo = Process.Start(build)!;
        cargo.WaitForExit();
        Assert.Equal(0, cargo.ExitCode);
        return Path.Combine(
            Repository, "target", "debug", "kmipkit-test-server" + (OperatingSystem.IsWindows() ? ".exe" : string.Empty));
    }

    /// <summary>The section KmipKit of this server, as appsettings.json would give it.</summary>
    internal Dictionary<string, string?> Settings() => new()
    {
        ["KmipKit:Host"] = "localhost",
        ["KmipKit:Port"] = Port.ToString(CultureInfo.InvariantCulture),
        ["KmipKit:Ca"] = Path.Combine(_folder, "ca.pem"),
        ["KmipKit:Cert"] = Path.Combine(_folder, "client.pem"),
        ["KmipKit:Key"] = Path.Combine(_folder, "client.key"),
        ["KmipKit:Timeout"] = "00:00:10",
    };
}
