#nullable enable

using System;

namespace KmipKit.Agility.Examples;

/// <summary>
/// The certificates of the server that end within 30 days and, if one is named, its renewal for the same key pair. Without
/// an argument it changes nothing. No policy is needed. The server is named as for every example (Common.cs).
/// </summary>
internal static class CertificateExpiryExample
{
    // [expiring]
    private static void Expiring(Client client)
    {
        CertificateInventory found = Certificates.List(client, TimeSpan.FromDays(30));
        if (!found.Complete)
        {
            Console.WriteLine("the server did not give every certificate it says it has");
        }
        foreach (InventoryCertificate one in found.Certificates)
        {
            string id = Common.Escaped(one.UniqueIdentifier.ToString());
            if (one.Expiring is null)
            {
                // Not a no: somebody has to look at it.
                Console.WriteLine($"not known: {id}: {Common.Escaped(one.Error)}");
            }
            else if (one.Expiring == true)
            {
                Console.WriteLine($"expires: {id}, {Common.Escaped(one.Subject)}, at {one.NotAfter:u}");
            }
        }
    }
    // [/expiring]

    // [renew]
    private static void Renew(Client client, string id)
    {
        // Of a new key: new RenewOptions { PublicKey = ... }, or CertificateRequest.
        Renewed renewed = Certificates.Renew(client, id);
        Console.WriteLine($"renewed: {Common.Escaped(renewed.Created.UniqueIdentifier.ToString())} replaces {id}");
        foreach (RotationProblem problem in renewed.Problems)
        {
            Console.WriteLine($"look at it before you install it: {problem.Kind}: {Common.Escaped(problem.Message)}");
        }
        // The old one is still in the server, and Active: revoke it once the
        // new one is installed everywhere.
    }
    // [/renew]

    internal static int Run(string[] args)
    {
        using Client client = Client.Connect(Common.Options());
        if (args.Length > 0)
        {
            Renew(client, args[0]);
        }
        else
        {
            Expiring(client);
        }
        return 0;
    }
}
