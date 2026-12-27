#nullable enable

using System;
using System.IO;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Policies kept in a folder, changed while the program runs: a store reads them and puts each new version in force in its
/// guard. A stricter version refuses ChaCha20 from then on; a version with a mistake is reported, and the previous one
/// stays. The policy is docs/agility/samples/payments.yaml (or the file given as the first argument), copied to a folder of
/// the example's own.
/// </summary>
internal static class StoreExample
{
    // [told]
    /// <summary>What the store tells: on the thread that read the policy.</summary>
    private static void Told(Change change) => Console.WriteLine(change.Kind == ChangeKind.Applied
        ? $"the store put a new version of {change.Policy} in force"
        : $"the store says of {change.Policy}: {change.Message}");
    // [/told]

    private static void Make(Client client, Guard guard)
    {
        Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
        Console.WriteLine($"made {key.UniqueIdentifier} as the recipe payments-dek says");
        Common.Retire(client, key.UniqueIdentifier);
    }

    private static int Example(string folder, string first)
    {
        // [store]
        // 1. A store of the folder, and a guard that applies every policy in
        //    it. Without Every, no thread of its own: the program calls
        //    Refresh. The first guard reads every policy, and fails if one is
        //    invalid.
        using var store = new Store(Source.Folder(folder));
        store.OnChange(Told);
        using Guard guard = store.Guard(Mode.Enforce);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        // [/store]
        Make(client, guard);

        // 2. A new version, which also refuses ChaCha20: in force at the next
        //    refresh, and the program has not changed.
        Common.Write(folder, first.Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"));
        store.Refresh();
        try
        {
            CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.ChaCha20, 256));
            Console.Error.WriteLine("the new version did not refuse ChaCha20");
            Common.Retire(client, made.UniqueIdentifier!);
            return 1;
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
        {
            Console.WriteLine($"refused, as the new version says: {refused.Message}");
        }

        // 3. A version with a mistake: reported, and the previous one stays.
        Common.Write(folder, first.Replace("[DES, 3DES, RC4]", "[DES, 3DES, Rc4]"));
        store.Refresh();
        Make(client, guard);
        return 0;
    }

    internal static int Run(string[] args)
    {
        string first = File.ReadAllText(args.Length > 0 ? args[0] : "docs/agility/samples/payments.yaml");
        // The folder the policies are kept in; a real program is given one.
        DirectoryInfo folder = Directory.CreateTempSubdirectory("kmipkit-example-policies");
        try
        {
            Common.Write(folder.FullName, first);
            return Example(folder.FullName, first);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
}
