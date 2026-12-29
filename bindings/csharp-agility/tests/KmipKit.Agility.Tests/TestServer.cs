#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using Xunit;

// One test at a time: they share the server, and some look at every key it has.
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace KmipKit.Agility.Tests;

/// <summary>
/// The fake server of the Rust tests (crates/kmipkit-test-server), started once for all the tests: KMIP 2.1 over TLS on the
/// loopback interface, and the certificates in its folder. The program is the one the environment variable
/// <c>KMIPKIT_TEST_SERVER</c> names, or else the one cargo builds.
/// </summary>
internal sealed class TestServer
{
    private static readonly Lazy<TestServer> Started = new(() => new TestServer());

    private readonly Folder _folder = new();
    private readonly Process _process;

    private TestServer()
    {
        var start = new ProcessStartInfo(Program())
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        foreach (string argument in new[] { _folder.Path, "--identity", "a vendor||", "--forgets-output" })
        {
            start.ArgumentList.Add(argument);
        }
        Process process = Process.Start(start)!;
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            process.Kill();
            process.WaitForExit(3000);
            _folder.Dispose();
        };
        _process = process;
        string? ready = process.StandardOutput.ReadLine();
        Assert.StartsWith("ready ", ready);
        string[] ports = ready!.Split(' ');
        Port = int.Parse(ports[1], CultureInfo.InvariantCulture);
        Https = int.Parse(ports[2], CultureInfo.InvariantCulture);
        Pairs = Read("identity");
        Forgets = Read("forgets-output");
    }

    private int Read(string word)
    {
        string? line = _process.StandardOutput.ReadLine();
        Assert.StartsWith(word + " ", line);
        return int.Parse(line!.Split(' ')[1], CultureInfo.InvariantCulture);
    }

    /// <summary>The port of a new one, which issues certificates and has some: "web" ends in 10 days.</summary>
    internal int Certificates() => Another("certificates");

    /// <summary>The port of a new one of <paramref name="kind"/>.</summary>
    internal int Another(string kind) => int.Parse(Say(kind, kind), CultureInfo.InvariantCulture);

    /// <summary>What the server answers to <paramref name="words"/>, after the word <paramref name="answer"/>.</summary>
    internal string Say(string words, string answer)
    {
        lock (_process)
        {
            _process.StandardInput.WriteLine(words);
            _process.StandardInput.Flush();
            string? said = _process.StandardOutput.ReadLine();
            Assert.StartsWith(answer + " ", said);
            return said![(answer.Length + 1)..];
        }
    }

    internal int Port { get; }

    /// <summary>The port of another one, over HTTPS.</summary>
    internal int Https { get; }

    /// <summary>The port of another one, which makes key pairs, signs, and authenticates what it encrypts.</summary>
    internal int Pairs { get; }

    /// <summary>
    /// The same, but it does not keep the output of one request for another of its message, as Cosmian KMS.
    /// </summary>
    internal int Forgets { get; }

    internal static TestServer Get() => Started.Value;

    internal static string Repository { get; } = Root();

    /// <summary>The libraries of the repository, for the tests and for the programs they start.</summary>
    [ModuleInitializer]
    internal static void Libraries()
    {
        foreach ((string variable, string name) in new[]
        {
            (Library.EnvironmentVariable, Native.LibraryName),
            (AgilityNative.EnvironmentVariable, AgilityNative.LibraryName),
        })
        {
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(variable)))
            {
                Environment.SetEnvironmentVariable(
                    variable, Path.Combine(Repository, "target", "debug", Library.NativeFileName(name)));
            }
        }
    }

    private static string Root()
    {
        string folder = AppContext.BaseDirectory;
        while (!System.IO.File.Exists(Path.Combine(folder, "Cargo.lock")))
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

    internal string File(string name) => Path.Combine(_folder.Path, name);

    /// <summary>A connection of a store to <paramref name="port"/>, as the program "client".</summary>
    internal ServerConnection Connection(int port) => new("localhost")
    {
        Port = (ushort)port,
        CaFile = File("ca.pem"),
        CertificateFile = File("client.pem"),
        KeyFile = File("client.key"),
    };

    /// <summary>
    /// A central server of <paramref name="folder"/>, with the policy payments given to the program "client".
    /// </summary>
    internal CentralServer Central(string folder)
    {
        AgilityTest.Write(folder, AgilityTest.Version(1, "DES"));
        System.IO.File.WriteAllText(
            Path.Combine(folder, "clients.yaml"), "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        // What changes is seen by Refresh(), and not before.
        return CentralServer.Start(new CentralOptions(folder, File("server.pem"), File("server.key"), File("ca.pem"))
        {
            Address = "127.0.0.1:0",
            Every = TimeSpan.FromHours(1),
        });
    }

    /// <summary>Options for the server at <paramref name="port"/>, with the client's certificate.</summary>
    internal ClientOptions Options(int? port = null) => new ClientOptions("localhost")
        .WithPort(port ?? Port)
        .WithCaFile(File("ca.pem"))
        .WithCertificateFile(File("client.pem"))
        .WithKeyFile(File("client.key"))
        .WithTimeout(TimeSpan.FromSeconds(10));

    /// <summary>Runs <paramref name="start"/> for at most two minutes: what it printed, if it ended well.</summary>
    internal static string Output(ProcessStartInfo start)
    {
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        using Process process = Process.Start(start)!;
        var printed = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(120_000))
        {
            process.Kill(entireProcessTree: true);
            Assert.Fail($"{start.FileName} did not end:\n{printed.Result}{errors.Result}");
        }
        Assert.True(process.ExitCode == 0, printed.Result + errors.Result);
        return printed.Result;
    }

    /// <summary>The dotnet that runs the tests, or that of the PATH.</summary>
    internal static string Dotnet =>
        Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
}

/// <summary>A folder of a test, deleted with what is in it.</summary>
internal sealed class Folder : IDisposable
{
    internal string Path { get; } = Directory.CreateTempSubdirectory("kmipkit-agility-csharp-test").FullName;

    internal string At(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => Directory.Delete(Path, recursive: true);
}

/// <summary>A guard and a client of it, whose hook keeps the operation of each request.</summary>
internal sealed class Connected : IDisposable
{
    internal Connected(int port, Policy policy)
    {
        using (policy)
        {
            Guard = new Guard(policy, Mode.Enforce);
        }
        Client = Client.Connect(TestServer.Get().Options(port).WithRequestHook(Judge));
    }

    internal Guard Guard { get; }

    internal Client Client { get; }

    internal List<uint> Sent { get; } = [];

    /// <summary>How many requests each message had.</summary>
    internal List<int> Items { get; } = [];

    /// <summary>Runs first, if there is one, and may give the verdict.</summary>
    internal Func<Item, Verdict?>? Before { get; set; }

    private Verdict Judge(Item message)
    {
        if (Before?.Invoke(message) is { } verdict)
        {
            return verdict;
        }
        Sent.Add(message.Find(Spec.Tag.Operation)!.EnumerationValue!.Value);
        Items.Add(message.ChildrenWith(Spec.Tag.BatchItem).Count);
        return Guard.Hook(message);
    }

    internal void Put(Policy policy)
    {
        using (policy)
        {
            Guard.SetPolicy(policy);
        }
    }

    /// <summary>An Active key, or pair, of <paramref name="recipe"/>: its identifier.</summary>
    internal Id Make(string recipe, string name)
    {
        Created made = Guard.CreateKey(Client, recipe, name);
        Client.Activate(made.UniqueIdentifier).Send();
        if (made.PublicKey is not null)
        {
            Client.Activate(made.PublicKey).Send();
        }
        Sent.Clear();
        return made.UniqueIdentifier;
    }

    public void Dispose()
    {
        Client.Dispose();
        Guard.Dispose();
    }

    internal static AgilityException Fails(AgilityStatus status, Action task)
    {
        AgilityException failed = Assert.Throws<AgilityException>(task);
        Assert.True(status == failed.Status, $"{failed.Status}: {failed.Message}");
        return failed;
    }
}
