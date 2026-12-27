#nullable enable

using System;
using System.Collections.Concurrent;
using System.Threading;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Deprecating a policy, and restoring it: whoever administers the central server writes a new version that says
/// <c>deprecated: true</c> (<see cref="Admin.Deprecate"/>, or <c>kmipkit-agility-server deprecate</c>); the program stops
/// applying it, its recipes are gone, and the server's status says where the program stands. Nothing is deleted:
/// <see cref="Admin.Restore"/> brings it back as it was.
/// <para>
/// The variables are those of <see cref="CentralExample"/>; the folder of the server is one of the example's own.
/// </para>
/// </summary>
internal static class PolicyDeprecateExample
{
    /// <summary>A key as the recipe says, removed at once.</summary>
    private static Id Make(Client client, Guard guard)
    {
        Id key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek")).UniqueIdentifier;
        Common.Retire(client, key);
        return key;
    }

    private static void Told(Change change) => Console.WriteLine($"the store: {change.Policy} {change.Kind}");

    private static int Example(string folder)
    {
        Common.Write(folder, Common.Sample());
        Common.Write(folder, "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n", "clients.yaml");
        using var changes = new BlockingCollection<Change>();
        using CentralServer central = Common.Central(folder);
        using var store = new Store(Common.CentralSource(central));
        using Guard guard = store.Guard(Mode.Enforce);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        store.OnChange(changes.Add);
        Common.WaitListening(central);
        Console.WriteLine($"made {Make(client, guard)} as the recipe payments-dek says");

        // [deprecate]
        // Deprecated: a new version of the file, serial raised, with
        // deprecated: true; its rules and recipes stay in it.
        Console.WriteLine($"{Admin.Deprecate(folder, "payments")}: deprecated");
        Told(Common.Expect(changes, ChangeKind.Deprecated));
        try
        {
            Make(client, guard);
            Console.Error.WriteLine("a recipe of a deprecated policy was used");
            return 1;
        }
        catch (AgilityException refused) when (refused.Status == AgilityStatus.Refused)
        {
            Console.WriteLine($"refused: {refused.Message}");
        }
        // Where the program stands, once its answer is there.
        Thread.Sleep(500);
        Console.Write("what the server knows:\n" + central.Status());

        // Restored: the next version, as it was.
        Admin.Restore(folder, "payments");
        Told(Common.Expect(changes, ChangeKind.Applied));
        Console.WriteLine($"made {Make(client, guard)} again");
        // [/deprecate]
        return 0;
    }

    internal static int Run() => Common.InFolder("deprecate", Example);
}
