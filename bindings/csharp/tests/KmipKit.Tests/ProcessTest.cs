#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace KmipKit.Tests;

/// <summary>What only a process of its own shows: loading, its end, signals (<see cref="ChildProgram"/>).</summary>
public sealed class ProcessTest
{
    [Fact]
    public void TheFirstCallMayBeAnyFunction()
    {
        var (code, output) = ChildProgram.Run("first-call");
        Assert.True(code == 0, output);
        Assert.Equal("16", output.Trim());
    }

    [Fact]
    public void ALibraryThatIsNotKmipkitIsRefusedAndForgotten()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // Another library every machine has: libc.
        }
        var (code, output) = ChildProgram.Run("other-library", "libc.so.6");
        Assert.True(code == 0, output);
        string[] lines = output.ReplaceLineEndings("\n").Trim().Split('\n');
        Assert.Equal(2, lines.Length);
        Assert.Contains("it has no kmip_abi_version", lines[0]);
        TestServer.EnsureLibraryLoaded();
        Assert.Equal(Kmip.LibraryVersion, lines[1]);
        Assert.StartsWith("OpenSSL ", Kmip.OpenSslVersion);
    }

    /// <summary>
    /// The library that a program started in the folder of <paramref name="library"/> loads, with
    /// <paramref name="named"/> in KMIPKIT_LIBRARY. That folder is also where the system looks: LD_LIBRARY_PATH on
    /// Linux, PATH on Windows.
    /// </summary>
    private static string LoadedBeside(string library, string named, params string[] package)
    {
        string folder = Path.GetDirectoryName(library)!;
        var environment = new Dictionary<string, string?>
        {
            ["KMIPKIT_LIBRARY"] = named,
            ["LD_LIBRARY_PATH"] = package.Length > 0 ? folder : null,
        };
        if (OperatingSystem.IsWindows())
        {
            environment["PATH"] = folder + ";" + Environment.GetEnvironmentVariable("PATH");
        }
        using var process = ChildProgram.StartIn(folder, environment, ["library-path", .. package]);
        string output = process.StandardOutput.ReadToEnd().Trim();
        process.WaitForExit();
        return output;
    }

    [Fact]
    public void ALibraryInTheWorkingFolderIsNotLoaded()
    {
        string library = ExamplesTest.LocateNativeLibrary();
        Assert.Equal("none", LoadedBeside(library, string.Empty));
        // A name without a folder is not one of the working folder either.
        Assert.Equal("none", LoadedBeside(library, Path.GetFileName(library)));
    }

    [Fact]
    public void ThePackagesOwnLibraryComesBeforeAnInstalledOne()
    {
        string library = ExamplesTest.LocateNativeLibrary();
        DirectoryInfo package = Directory.CreateTempSubdirectory("kmipkit-package-");
        try
        {
            if (OperatingSystem.IsLinux())
            {
                Assert.Equal(Native.LibraryName, LoadedBeside(library, string.Empty, package.FullName));
            }
            string own = Path.Combine(package.FullName, Library.NativeFileName(Native.LibraryName + "-bundled"));
            if (OperatingSystem.IsWindows())
            {
                File.Copy(library, own); // A link needs a privilege there.
            }
            else
            {
                File.CreateSymbolicLink(own, library);
            }
            Assert.Equal(own, LoadedBeside(library, string.Empty, package.FullName));
        }
        finally
        {
            package.Delete(recursive: true);
        }
    }

    [Fact]
    public void TheStateOfTheFipsModuleIsWhatOpenSslSays()
    {
        TestServer.EnsureLibraryLoaded();
        var state = Kmip.FipsState();
        Assert.Equal(state.FipsByDefault && state.ProviderLoaded, state.InUse);
        Assert.Equal(state.ProviderLoaded, state.ProviderVersion is not null);
        // The properties alone are not the module.
        string configuration = Path.GetTempFileName();
        try
        {
            File.WriteAllText(configuration, "openssl_conf = init\n[init]\nalg_section = algorithms\n[algorithms]\ndefault_properties = fips=yes\n");
            using var process = ChildProgram.Start(
                new Dictionary<string, string?> { ["OPENSSL_CONF"] = configuration }, "fips-state");
            string output = process.StandardOutput.ReadToEnd().Trim();
            process.WaitForExit();
            Assert.Equal(new FipsState(false, Kmip.OpenSslVersion, true, false, null, null).ToString(), output);
        }
        finally
        {
            File.Delete(configuration);
        }
    }

    [Fact]
    public void ALibraryOfAnotherAbiIsRefused()
    {
        Assert.Null(Library.AbiProblem("here", Abi.AbiVersion));
        Assert.Equal(
            "here: KMIPKit C library has ABI version 2, but this C# binding was generated for ABI version 3: "
            + "use a release of kmipkit_c with ABI 3 (docs/releases.md)",
            Library.AbiProblem("here", 2));
    }

    [Fact]
    public void ASinkThatNeverReturnsDoesNotHoldTheEndOfTheProcess()
    {
        var watch = Stopwatch.StartNew();
        var (code, output) = ChildProgram.Run("busy-sink");
        Assert.Equal("inside", output.Trim());
        Assert.Equal(7, code);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(60), $"{watch.Elapsed}");
    }

    [Fact]
    public void AnswersOfTheDefaultDepthAreRead()
    {
        var server = TestServer.Get();
        string port = server.Ask("deep 64")["deep ".Length..];
        var (code, output) = ChildProgram.Run("deep", port, server.DirectoryPath);
        Assert.True(code == 0, output);
        string[] lines = output.ReplaceLineEndings("\n").Trim().Split('\n');
        Assert.Equal(3, lines.Length);
        Assert.All(lines, line => Assert.Matches(@"^\w+ [56]\d True True$", line));
    }

    [Theory]
    [InlineData("INT", 130)]
    [InlineData("TERM", 143)]
    public void ASignalEndsAProbeOnceItsObjectsAreGone(string signal, int expected)
    {
        if (OperatingSystem.IsWindows())
        {
            return; // No kill there.
        }
        // A server of its own: what it stores is the probe's.
        using var server = TestServer.Start();
        using var probe = ProbeWithAnObject(server, "default");
        Signal(probe, signal);
        Assert.True(probe.WaitForExit(60_000), "the probe did not end");
        Assert.Equal(expected, probe.ExitCode);
        Assert.Equal(0, server.Stored());
    }

    [Fact]
    public void ASecondSignalDuringTheCleanupChangesNothing()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var server = TestServer.Start();
        using var probe = ProbeWithAnObject(server, "default");
        Signal(probe, "TERM");
        Signal(probe, "TERM", mayHaveEnded: true);
        Assert.True(probe.WaitForExit(60_000), "the probe did not end");
        Assert.Equal(143, probe.ExitCode);
        Assert.Equal(0, server.Stored());
    }

    /// <summary>With SIGTERM, what a Generic Host does.</summary>
    [Theory]
    [InlineData("INT")]
    [InlineData("TERM")]
    public async Task ASignalTheProgramCancelsStopsItsProbeAndNotTheProgram(string signal)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var server = TestServer.Start();
        using var probe = ProbeWithAnObject(server, "own");
        Signal(probe, signal);
        Task<string> output = probe.StandardOutput.ReadToEndAsync();
        if (!probe.WaitForExit(60_000))
        {
            probe.Kill();
            Assert.Fail("the probe did not end");
        }
        string[] said = (await output).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["own handler", "stopped True"], said.Order());
        Assert.Equal(0, probe.ExitCode);
        Assert.Equal(0, server.Stored());
    }

    [DllImport("libc", EntryPoint = "signal")]
    private static extern IntPtr SetSignal(int number, IntPtr handler);

    private static Process ProbeWithAnObject(TestServer server, string handler)
    {
        // What a shell starts in the background ignores SIGINT (2), and so do its children:
        // here it is as it was, SIG_DFL (0).
        SetSignal(2, IntPtr.Zero);
        var probe = ChildProgram.Start(
            new Dictionary<string, string?>(),
            "probe", server.Port.ToString(CultureInfo.InvariantCulture), server.DirectoryPath, handler);
        var limit = Stopwatch.StartNew();
        while (server.Stored() == 0)
        {
            Assert.False(probe.HasExited && server.Stored() == 0, $"the probe ended: {(probe.HasExited ? probe.StandardError.ReadToEnd() : "")}");
            Assert.True(limit.Elapsed < TimeSpan.FromSeconds(60), "the probe made no object");
            Thread.Sleep(5);
        }
        return probe;
    }

    private static void Signal(Process process, string signal, bool mayHaveEnded = false)
    {
        using var kill = Process.Start("kill", ["-" + signal, process.Id.ToString(CultureInfo.InvariantCulture)]);
        kill.WaitForExit();
        Assert.True(kill.ExitCode == 0 || mayHaveEnded, $"kill: {kill.ExitCode}");
    }

    [Fact]
    public async Task ALibraryNamedByTheEnvironmentIsTheOnlyOne()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // LD_LIBRARY_PATH.
        }
        using var process = ChildProgram.Start(
            new Dictionary<string, string?>
            {
                ["LD_LIBRARY_PATH"] = Path.GetDirectoryName(Path.GetFullPath(ExamplesTest.LocateNativeLibrary())),
                ["KMIPKIT_LIBRARY"] = "/nowhere/libkmipkit_c.so",
            },
            "first-call");
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(60_000), "it did not end");
        Assert.NotEqual(0, process.ExitCode);
        Assert.Contains("DllNotFoundException", await errors);
        Assert.Empty(await output);
    }
}
