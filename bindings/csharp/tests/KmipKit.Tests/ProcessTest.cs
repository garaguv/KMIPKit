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

    /// <summary>An older library: a copy of this one that has the function that came with the options by another name.</summary>
    [Theory]
    [InlineData("kmip_client_set_request_hook", "older-library", 2)]
    [InlineData("kmip_connection_close", "older-listener", 4)]
    public void AnOlderLibraryDoesNotIgnoreAnOption(string function, string program, int options) =>
        OlderLibrarySays("older than the options", program, options, function);

    [Fact]
    public void ALibraryWithoutEnvelopesSaysWhichReleaseHasThem() =>
        OlderLibrarySays("older than kmipkit_c 1.1.0", "older-envelope", 3,
            "kmip_envelope_new", "kmip_envelope_info", "kmip_envelope_info_file");

    /// <summary>What <paramref name="program"/> prints with a library that lacks <paramref name="functions"/>.</summary>
    private static void OlderLibrarySays(string expected, string program, int count, params string[] functions)
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // The names are looked for in another way.
        }
        TestServer.EnsureLibraryLoaded();
        string loaded = File.ReadLines("/proc/self/maps").First(line => line.Contains("libkmipkit_c", StringComparison.Ordinal));
        byte[] bytes = File.ReadAllBytes(loaded[loaded.IndexOf('/', StringComparison.Ordinal)..]);
        foreach (string function in functions)
        {
            byte[] name = System.Text.Encoding.ASCII.GetBytes($"\0{function}\0");
            int found = 0;
            for (int at = bytes.AsSpan().IndexOf(name); at >= 0; at = bytes.AsSpan().IndexOf(name))
            {
                bytes[at + name.Length - 2] = (byte)'X';
                found++;
            }
            Assert.True(found > 0);
        }
        string older = Path.Combine(Path.GetTempPath(), $"libkmipkit_c-{Guid.NewGuid():N}.so");
        File.WriteAllBytes(older, bytes);
        try
        {
            var (code, output) = ChildProgram.Run(program, older);
            Assert.True(code == 0, output);
            string[] lines = output.ReplaceLineEndings("\n").Trim().Split('\n');
            Assert.Equal(count, lines.Length);
            Assert.All(lines, line => Assert.Contains(expected, line));
        }
        finally
        {
            File.Delete(older);
        }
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
    public async Task ASignalTheProgramCancelsDoesNotStopItsProbe()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var server = TestServer.Start();
        using var probe = ProbeWithAnObject(server, "own");
        Signal(probe, "INT");
        Task<string> output = probe.StandardOutput.ReadToEndAsync();
        if (!probe.WaitForExit(60_000))
        {
            probe.Kill();
            Assert.Fail("the probe did not end");
        }
        Assert.Equal("own handler\nstopped False\n", await output);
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

    private static void Signal(Process process, string signal)
    {
        using var kill = Process.Start("kill", ["-" + signal, process.Id.ToString(CultureInfo.InvariantCulture)]);
        kill.WaitForExit();
        Assert.Equal(0, kill.ExitCode);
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
