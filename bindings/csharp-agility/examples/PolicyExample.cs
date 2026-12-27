#nullable enable

using System;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Make keys as a policy kept outside the program says, and see the policy refuse what it forbids. The policy is
/// docs/agility/samples/payments.yaml (or the file given as the first argument): the program asks for a "payments-dek" and
/// names no algorithm; a DES key is refused before the request leaves. The server is named as for every example
/// (Common.cs).
/// </summary>
internal static class PolicyExample
{
    // [example]
    private static int Example(Client client, Guard guard)
    {
        // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
        //    encrypt and decrypt. The program names no algorithm.
        Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
        Console.WriteLine($"made {key.UniqueIdentifier} as the recipe payments-dek says");
        try
        {
            // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
            CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.Des, 64));
            Console.Error.WriteLine("the policy did not refuse a DES key");
            Common.Retire(client, made.UniqueIdentifier!);
            return 1;
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
        {
            Console.WriteLine($"refused, as the policy says: {refused.Message}");
            return 0;
        }
        finally
        {
            Common.Retire(client, key.UniqueIdentifier);
        }
    }
    // [/example]

    internal static int Run(string[] args)
    {
        // [guard]
        using Policy policy = Policy.FromFile(args.Length > 0 ? args[0] : "docs/agility/samples/payments.yaml");
        using var guard = new Guard(policy, Mode.Enforce);
        // The guard is the hook of the client: every request goes through it.
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        return Example(client, guard);
        // [/guard]
    }
}
