#nullable enable

using System;
using System.Diagnostics;
using Xunit;

namespace KmipKit.Agility.Tests;

/// <summary>
/// What needs a process of its own, since each library is loaded once in it: this assembly, started as a program. It
/// loads a profile into the core once the library of crypto-agility is loaded, without a connection of it, and says
/// the product that a server is measured as.
/// </summary>
internal static class ChildProgram
{
    private static int Main()
    {
        using Policy policy = Policy.FromYaml("format: 1\nname: orders\n");
        Profile.LoadText("format: 1\nproduct: Cosmian KMS\nidentifies:\n  vendor_identification: acme\n  version_from: server_version\n"
            + "versions: [9.9.9]\nsource: by hand\nsettings: []\n");
        KmsReport report = policy.CheckAnswer(
            Item.Structure(Spec.Tag.ResponsePayload, Item.Text(Spec.Tag.VendorIdentification, "acme")), KmipVersion.V2_1);
        Console.WriteLine(report.Measured?.Product ?? "none");
        return 0;
    }

    /// <summary>What it says.</summary>
    internal static string Run()
    {
        var start = new ProcessStartInfo(TestServer.Dotnet) { RedirectStandardOutput = true };
        start.ArgumentList.Add(typeof(ChildProgram).Assembly.Location);
        using Process process = Process.Start(start)!;
        string said = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
        return said.Trim();
    }
}
