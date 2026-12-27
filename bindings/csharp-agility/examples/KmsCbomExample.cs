#nullable enable

using System;

namespace KmipKit.Agility.Examples;

/// <summary>
/// What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys and its certificates on standard output, and on
/// standard error the keys that could not be read. It changes nothing. The server is named as for every example
/// (Common.cs).
/// </summary>
internal static class KmsCbomExample
{
    // [cbom]
    private static string Cbom(Client client)
    {
        Inventory keys = Inventory.Read(client);
        foreach (InventoryKey key in keys.Keys)
        {
            if (key.Error is not null)
            {
                Console.Error.WriteLine($"not read: {Common.Escaped(key.UniqueIdentifier.ToString())}: {Common.Escaped(key.Error)}");
            }
        }
        // The time is for Expiring, which a CBOM does not say.
        return keys.Cbom(Certificates.List(client, TimeSpan.Zero));
    }
    // [/cbom]

    internal static int Run(string[] args)
    {
        using Client client = Client.Connect(Common.Options());
        Console.WriteLine(Cbom(client));
        return 0;
    }
}
