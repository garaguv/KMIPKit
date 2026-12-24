#nullable enable

using System;
using System.Collections.Generic;

namespace KmipKit.Agility.Examples;

internal static class Program
{
    private static readonly Dictionary<string, Func<string[], int>> Examples = new(StringComparer.OrdinalIgnoreCase)
    {
        ["PolicyExample"] = PolicyExample.Run,
        ["PolicyRolloutExample"] = PolicyRolloutExample.Run,
        ["PolicySignedExample"] = PolicySignedExample.Run,
        ["PolicyTagExample"] = _ => PolicyTagExample.Run(),
        ["PolicyAsyncExample"] = _ => PolicyAsyncExample.RunAsync().GetAwaiter().GetResult(),
        ["StoreExample"] = StoreExample.Run,
        ["PolicyFromKmipExample"] = _ => PolicyFromKmipExample.Run(),
        ["CentralExample"] = CentralExample.Run,
        ["PolicyTargetingExample"] = _ => PolicyTargetingExample.Run(),
        ["PolicyDeprecateExample"] = _ => PolicyDeprecateExample.Run(),
        ["PolicyCheckExample"] = PolicyCheckExample.Run,
        ["PolicyRotateExample"] = PolicyRotateExample.Run,
        ["PolicyMigrateExample"] = PolicyMigrateExample.Run,
        ["CertificateExpiryExample"] = CertificateExpiryExample.Run,
        ["KmsCbomExample"] = KmsCbomExample.Run,
    };

    private static int Main(string[] args)
    {
        if (args.Length == 0 || !Examples.TryGetValue(args[0], out var run))
        {
            Console.Error.WriteLine("Usage: dotnet run --project bindings/csharp-agility/examples -- <ExampleName> [argument]");
            Console.Error.WriteLine("Available examples: " + string.Join(", ", Examples.Keys));
            return args.Length == 0 ? 0 : 2;
        }
        return run(args[1..]);
    }
}
