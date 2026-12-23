#nullable enable

using System;
using System.IO;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// A central server of policies and a program that listens to it: the server reads the policies from its folder and pushes
/// each new version to the program, which puts it in force; the keys are still made on the KMS, as the policy says.
/// <para>
/// The folder is the first argument: the server's own, with the policy payments.yaml and its clients.yaml. Besides the
/// variables of every example (KMIP_HOST, KMIP_CA, KMIP_CERT, KMIP_KEY...), for the KMS: CENTRAL_CERT and CENTRAL_KEY, the
/// central server's certificate for localhost and its key, signed by the authority of KMIP_CA, which also signed the
/// program's certificate (KMIP_CERT).
/// </para>
/// </summary>
internal static class CentralExample
{
    internal static int Run(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("usage: CentralExample <the server's folder>");
            return 2;
        }
        string folder = args[0];
        // [server]
        // 1. The central server: its folder, its certificate, and the
        //    authority the programs' certificates are signed by. Port 0 is any
        //    free port.
        using CentralServer central = CentralServer.Start(new CentralOptions(
            folder, Common.Required("CENTRAL_CERT"), Common.Required("CENTRAL_KEY"), Common.Required("KMIP_CA"))
        {
            Address = "127.0.0.1:0",
        });
        // 2. The program: a store of the central server, which reads each
        //    policy from it and listens to what it pushes, on a connection of
        //    its own.
        using var store = new Store(Source.Central(new ServerConnection("localhost")
        {
            Port = central.Port,
            CaFile = Common.Required("KMIP_CA"),
            CertificateFile = Common.Required("KMIP_CERT"),
            KeyFile = Common.Required("KMIP_KEY"),
        }));
        using Guard guard = store.Guard(Mode.Enforce);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        Console.WriteLine($"the central server listens on {central.Address}");
        // [/server]
        Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
        Console.WriteLine($"made {key.UniqueIdentifier} as the recipe says");
        Common.Retire(client, key.UniqueIdentifier);

        // [push]
        // 3. Whoever administers the policies writes a new version, which also
        //    refuses ChaCha20, in the server's folder. The server reads it
        //    within a second and pushes it; here it is asked to now.
        string next = File.ReadAllText(Path.Combine(folder, "payments.yaml")).Replace("serial: 1", "serial: 2")
            .Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
        // Written apart and renamed over the old one, so that nobody reads half of it.
        Common.Write(folder, next);
        Console.WriteLine($"the server pushed {central.Refresh().Count} new version(s)");
        // The program takes it as it arrives; a refresh makes sure it has.
        store.Refresh();
        // [/push]

        try
        {
            CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.ChaCha20, 256));
            Console.Error.WriteLine("the new version did not refuse ChaCha20");
            Common.Retire(client, made.UniqueIdentifier!.Text!);
            return 1;
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
        {
            Console.WriteLine($"refused, as the new version says: {refused.Message}");
        }

        // 4. What the server knows: each program, and the state of each policy
        //    there (status.json in its state folder says the same).
        Console.Write("what the server knows:\n" + central.Status());
        return 0;
    }
}
