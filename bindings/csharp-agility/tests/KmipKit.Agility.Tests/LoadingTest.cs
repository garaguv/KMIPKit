#nullable enable

using System;
using System.Diagnostics;
using System.IO;
using KmipKit.Agility.Examples;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>Where the library of the package is looked for, in a program of its own: it is loaded once in each.</summary>
public sealed class LoadingTest
{
    /// <summary>What an example says that finds no library, in <paramref name="folder"/>, where the system looks too.</summary>
    private static string NotFound(string folder)
    {
        var start = new ProcessStartInfo(TestServer.Dotnet)
        {
            WorkingDirectory = folder,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(typeof(Common).Assembly.Location);
        start.ArgumentList.Add("PolicyExample");
        start.ArgumentList.Add(Path.Combine(TestServer.Repository, "docs/agility/samples/payments.yaml"));
        start.Environment[AgilityNative.EnvironmentVariable] = string.Empty;
        if (OperatingSystem.IsWindows())
        {
            start.Environment["PATH"] = folder + ";" + Environment.GetEnvironmentVariable("PATH");
        }
        else if (OperatingSystem.IsLinux())
        {
            start.Environment["LD_LIBRARY_PATH"] = folder;
        }
        using Process process = Process.Start(start)!;
        string said = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.Contains("the C library of kmipkit-agility (kmipkit_agility_c) cannot be loaded", said);
        return said;
    }

    [Fact]
    public void ALibraryInTheWorkingFolderIsNotLoaded()
    {
        if (OperatingSystem.IsLinux())
        {
            return; // NotFound gives that folder to the loader there, and no loader looks in the working one.
        }
        NotFound(Path.GetDirectoryName(Environment.GetEnvironmentVariable(AgilityNative.EnvironmentVariable))!);
    }

    [Fact]
    public void ThePackagesOwnLibraryIsLookedForBeforeAnInstalledOne()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // Where a test can install one.
        }
        // Another library, so that it is passed over and the error has them in order.
        using var folder = new Folder();
        File.CreateSymbolicLink(
            folder.At("libkmipkit_agility_c.so"), Environment.GetEnvironmentVariable(Library.EnvironmentVariable)!);
        string said = NotFound(folder.Path);
        int own = said.IndexOf("libkmipkit_agility_c-bundled.so: not in the program's directory", StringComparison.Ordinal);
        int installed = said.IndexOf("libkmipkit_agility_c.so is not a kmipkit-agility library", StringComparison.Ordinal);
        Assert.True(own >= 0 && installed > own, said);
    }
}
