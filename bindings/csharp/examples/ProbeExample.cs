#nullable enable

using System;
using System.IO;
using System.Threading;
using KmipKit;

namespace KmipKit.Examples;

/// <summary>Measure what a server needs beyond the standard, from a program's own code: what the probe found for each setting,
/// the profile it wrote and what became of the objects it made. The command <c>kmipkit-probe</c> is the same as a
/// program.</summary>
/// <remarks>
/// <code>KMIP_HTTPS_PORT=9998 dotnet run --project bindings/csharp/examples -- ProbeExample</code>
/// <para>The server is the one KMIP_HOST, KMIP_PORT... name, and the same over HTTPS at KMIP_HTTPS_PORT (9998 if not set).
/// KMIP_PROBE_VENDOR names the vendor tables of the product (cosmian), KMIP_PROBE_READ_ONLY makes it send nothing that creates
/// an object. KMIP_PROBE_PRODUCT, KMIP_PROBE_PRODUCT_VERSION and KMIP_PROBE_PRODUCT_VENDOR say what a server does not say of
/// itself: without them such a run fails. It writes profile.yaml and report.md here, and while it runs the ledger
/// kmipkit-probe.ledger, which it removes when nothing is left; if the program is killed, <c>Probe.Cleanup</c> reads
/// it.</para>
/// </remarks>
internal static class ProbeExample
{
    private const string Ledger = "kmipkit-probe.ledger";

    internal static int Run()
    {
        // Ctrl-C: the probe destroys what it has made, and its result says so.
        using var interrupted = new CancellationTokenSource();
        ConsoleCancelEventHandler stop = (_, pressed) =>
        {
            pressed.Cancel = true;
            interrupted.Cancel();
        };
        Console.CancelKeyPress += stop;
        try
        {
            return Example(interrupted.Token);
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
        finally
        {
            Console.CancelKeyPress -= stop;
        }
    }

    private static int Example(CancellationToken interrupted)
    {
        // Where the server is and who the client is, as for Client.Connect. The ports are the probe's own: it uses both, and
        // it tries every setting itself.
        ClientOptions connection = Common.StandardOptions();
        ProbeOptions options = new ProbeOptions()
            .WithTlsPort(connection.Port ?? 5696)
            .WithConnection(connection.WithPort(null).WithTrace(null))
            .WithVendor(Common.Variable("KMIP_PROBE_VENDOR"))
            .WithProduct(Common.Variable("KMIP_PROBE_PRODUCT"))
            .WithProductVersion(Common.Variable("KMIP_PROBE_PRODUCT_VERSION"))
            .WithProductVendor(Common.Variable("KMIP_PROBE_PRODUCT_VENDOR"))
            .WithReadOnly(Common.Variable("KMIP_PROBE_READ_ONLY") is not null)
            .WithLedger(Ledger);
        if (Common.Variable("KMIP_HTTPS_PORT") is { } port)
        {
            options.WithHttpsPort(Common.ParsePort(port));
        }

        ProbeResult result = Probe.Run(options, interrupted);
        Show(result);
        // The profile and the report are texts: the library writes neither. A program can load the first with
        // Profile.LoadText.
        if (result.Profile is not null)
        {
            File.WriteAllText("profile.yaml", result.Profile);
            Console.WriteLine("wrote profile.yaml");
        }
        File.WriteAllText("report.md", result.Report);
        Console.WriteLine("wrote report.md");
        // A run that only reads writes no ledger: one that is there is of an earlier run, and says what that one left on the
        // server.
        if (result.Exit != ProbeExit.Failed && !options.ReadOnly)
        {
            File.Delete(Ledger);
        }
        return (int)result.Exit;
    }

    /// <summary>What the server needs, and what became of the objects.</summary>
    private static void Show(ProbeResult result)
    {
        Console.WriteLine($"{result.ServerName ?? "a server without a name"} {result.ServerVersion}");
        foreach (ProbeFinding found in result.Findings)
        {
            if (found.Outcome == ProbeOutcome.Needs)
            {
                Console.WriteLine($"  {found.Setting}: {found.Value}");
            }
        }
        foreach (ProbeObservation seen in result.Observations)
        {
            if (seen.Verdict == ProbeVerdict.Deviates)
            {
                Console.WriteLine($"  departs from KMIP: {seen.Subject} (KMIP {seen.Version.Label()}): {seen.Text}");
            }
        }
        foreach (ProbeObject made in result.Objects)
        {
            Console.WriteLine($"  made {made.Name}"
                + (made.Remains == ProbeRemains.Left ? $": IT MAY STILL BE USABLE: {made.RemainsText}" : " and destroyed it"));
        }
        foreach (string problem in result.Problems)
        {
            Console.Error.WriteLine($"problem: {problem}");
        }
    }
}
