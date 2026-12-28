#nullable enable

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace KmipKit.Examples;

internal static class Program
{
    private static readonly Dictionary<string, Func<Task<int>>> Examples = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Quickstart"] = () => Task.FromResult(Quickstart.Run()),
        ["Connect"] = () => Task.FromResult(Connect.Run()),
        ["KeyLifecycle"] = () => Task.FromResult(KeyLifecycle.Run()),
        ["Encrypt"] = () => Task.FromResult(Encrypt.Run()),
        ["Sign"] = () => Task.FromResult(Sign.Run()),
        ["JwtExample"] = () => Task.FromResult(JwtExample.Run()),
        ["SigningKeyExample"] = () => Task.FromResult(SigningKeyExample.Run()),
        ["TlsKeyExample"] = () => Task.FromResult(TlsKeyExample.Run()),
        ["ByokExample"] = () => Task.FromResult(ByokExample.Run()),
        ["TapeExample"] = () => Task.FromResult(TapeExample.Run()),
        ["TransferExample"] = () => Task.FromResult(TransferExample.Run()),
        ["PostQuantumExample"] = () => Task.FromResult(PostQuantumExample.Run()),
        ["ConfigSecretExample"] = () => Task.FromResult(ConfigSecretExample.Run()),
        ["WrapExport"] = () => Task.FromResult(WrapExport.Run()),
        ["Certificate"] = () => Task.FromResult(Certificate.Run()),
        ["PoolExample"] = () => Task.FromResult(PoolExample.Run()),
        ["AsyncPoolExample"] = AsyncPoolExample.RunAsync,
        ["BatchExample"] = () => Task.FromResult(BatchExample.Run()),
        ["ReencryptExample"] = () => Task.FromResult(ReencryptExample.Run()),
        ["EnvelopeExample"] = () => Task.FromResult(EnvelopeExample.Run()),
        ["RequestHookExample"] = () => Task.FromResult(RequestHookExample.Run()),
        ["TelemetryExample"] = () => Task.FromResult(TelemetryExample.Run()),
        ["Profiles"] = () => Task.FromResult(Profiles.Run()),
        ["Diagnostics"] = () => Task.FromResult(Diagnostics.Run()),
        ["ProbeExample"] = () => Task.FromResult(ProbeExample.Run()),
        ["ListenerExample"] = () => Task.FromResult(ListenerExample.Run()),
    };

    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || !Examples.TryGetValue(args[0], out var run))
        {
            Console.Error.WriteLine("Usage: dotnet run --project bindings/csharp/examples -- <ExampleName>");
            Console.Error.WriteLine("Available examples: " + string.Join(", ", Examples.Keys));
            return args.Length == 0 ? 0 : 2;
        }
        return await run();
    }
}
