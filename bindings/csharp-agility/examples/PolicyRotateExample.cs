#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// A key asked for by its name, rotated, and the inventory: the program keeps the identifier of the key with what it
/// encrypts, so what was encrypted before the rotation is still read. It destroys at the end only the two keys it made. The
/// server is named as for every example (Common.cs).
/// </summary>
internal static class PolicyRotateExample
{
    private const string Orders = """
        format: 1
        name: orders
        recipes:
          orders-dek:
            object_type: Symmetric Key
            rotate_every: 90 days
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 256
              Cryptographic Usage Mask: [Encrypt, Decrypt]
        rules:
          - rule: aes-only
            operations: [Create]
            object_types: [Symmetric Key]
            field: Cryptographic Algorithm
            allow: AES

        """;

    private static string Shown(uint? state) => state switch
    {
        null => "not known",
        State.Active => "Active",
        State.Deactivated => "Deactivated",
        _ => $"in the state {state}",
    };

    /// <summary><paramref name="mine"/> receives each key made, for <see cref="Run"/> to destroy.</summary>
    private static void Example(Client client, Guard guard, string name, List<Id> mine)
    {
        // [rotate]
        // A key is made Pre-Active: the program activates it, once.
        mine.Add(guard.CreateKey(client, "orders-dek", name).UniqueIdentifier);
        client.Activate(mine[0]).Send();

        // The key in use, by its name. What is kept is the identifier of the
        // key with the data, not the name: the name will lead to another key.
        Id key = guard.Key(client, name);
        byte[] order = "order 1: 3 pens"u8.ToArray();
        CryptographicParameters gcm = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes);
        // To encrypt, the server makes the IV, and returns it.
        CryptographicParameters gcmRandomIv = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .WithRandomIv(true);
        EncryptResponse encrypted = client.Encrypt(key, order).WithParameters(gcmRandomIv).Send();

        // Just made, it is not due: nothing happens.
        Rotated? due = guard.RotateIfDue(client, "orders-dek", name);
        Console.WriteLine($"rotated because it was due: {Word(due is not null)}");
        if (due is not null)
        {
            mine.Add(due.Created.UniqueIdentifier);
        }

        // New material now, whatever its age.
        Rotated rotated = guard.Rotate(client, "orders-dek", name);
        Id made = rotated.Created.UniqueIdentifier;
        mine.Add(made);
        Console.WriteLine($"rotated: the new key is {Shown(rotated.State)}, the old one {Shown(rotated.ReplacedState)}");
        // The new key was made all the same: whether the program can go on
        // with it depends on the kind of each problem.
        foreach (RotationProblem problem in rotated.Problems)
        {
            Console.WriteLine($"problem: {problem.Kind}: {Common.Escaped(problem.Message)}");
        }
        Console.WriteLine($"the name leads to the new key: {Word(guard.Key(client, name) == made)}");

        // With the identifier kept, what the old key encrypted is still read.
        var decrypt = client.Decrypt(key, encrypted.Data!).WithParameters(gcm);
        if (encrypted.IvCounterNonce is not null)
        {
            decrypt.WithIv(encrypted.IvCounterNonce).WithTag(encrypted.AuthenticatedEncryptionTag!);
        }
        Console.WriteLine($"the old order is read: {Word(order.SequenceEqual(decrypt.Send().Data!))}");
        // [/rotate]

        // [inventory]
        // Every key this client can see; shown, only those of this example.
        Inventory inventory = guard.Inventory(client);
        Console.WriteLine($"every page was read: {Word(inventory.Complete)}");
        foreach (InventoryKey found in inventory.Keys.Where(found => mine.Contains(found.UniqueIdentifier)))
        {
            RulesToday today = found.Today;
            string rules = today.Answer == RulesAnswer.Allowed
                ? "allowed today" : $"{today.Rule}: {Common.Escaped(today.Why)}";
            Console.WriteLine($"{(found.Names.Count == 0 ? "the old key" : "the new key")}, {Shown(found.State)}: "
                + $"made under {found.MadeUnder}, {rules}, due: {(found.Due is { } isDue ? Word(isDue) : "not known")}");
        }
        // The same inventory as a CycloneDX CBOM, for tools that read one.
        string cbom = inventory.Cbom();
        Console.WriteLine($"the CBOM is CycloneDX 1.6: {Word(cbom.Contains("\"specVersion\": \"1.6\"", StringComparison.Ordinal))}");
        // [/inventory]
    }

    private static string Word(bool value) => value ? "true" : "false";

    internal static int Run(string[] args)
    {
        var mine = new List<Id>();
        using Policy policy = Policy.FromYaml(Orders);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        try
        {
            Example(client, guard, Common.UniqueName("orders"), mine);
        }
        finally
        {
            mine.ForEach(key => Common.Retire(client, key));
        }
        return 0;
    }
}
