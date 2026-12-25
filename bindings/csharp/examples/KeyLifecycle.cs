#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>The life of a key: create it, find it by name, put it in use, rotate it, retire it and destroy it.</summary>
/// <remarks>
/// <para>A key on a KMIP server has a <em>state</em>. It is created Pre-Active (nobody can use it yet), becomes Active, and
/// is revoked (Deactivated or Compromised) when it is retired. KMIP destroys an object only in the Pre-Active or Deactivated
/// state (KMIP 2.1 section 6.1.15), and a Compromised one becomes Destroyed Compromised (the state model, section 4.57), so
/// an Active key is revoked first: that works with every server. The library does not check the state; the server
/// does.</para>
/// <para>Each request is started with a shortcut (<c>client.CreateAesKey(256)</c>), refined, and sent with <c>Send()</c>.
/// Common.cs says which variables name the server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- KeyLifecycle</code>
/// </remarks>
internal static class KeyLifecycle
{
    internal static int Run() => Common.Run(Example);

    private static void PrintState(Client client, Id key)
    {
        // Ask for the attributes wanted, by tag; without any, the server returns all of them.
        Attributes? read = client.GetAttributes(key).WithAttribute(Tag.State).Send().Attributes;
        if (read?.First(Tag.State) is { } state)
        {
            Console.WriteLine("state: " + Common.NameOf(Tag.State, state.EnumerationValue!.Value));
        }
    }

    private static void Example(Client client)
    {
        string name = Common.UniqueName("lifecycle");
        // The two keys of this example; null until the server has made them.
        Id? key = null;
        Id? rotated = null;
        try
        {
            // 1. Create. The server makes the key; it never has to leave it. The usage mask says what the key may do, and
            //    the server refuses the rest. CreateAesKey puts the algorithm and the length in the attributes, then the
            //    name and the usage mask.
            key = client.CreateAesKey(256)
                .WithName(name)
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .Send().UniqueIdentifier!;
            Console.WriteLine($"created {key}");

            // 2. Find it again. A program usually keeps the name, not the identifier the server chose. Locate takes the
            //    attributes the objects wanted have: here, the name.
            foreach (Id found in client.Locate().WithName(name).Send().UniqueIdentifiers ?? [])
            {
                Console.WriteLine($"found by name: {found}");
            }

            // 3. Activate: from now on the key can be used.
            client.Activate(key).Send();
            PrintState(client, key);

            // 4. Rotate: a new key with the same attributes replaces this one. The server links the two, so the old one can
            //    still decrypt old data.
            rotated = client.ReKey(key).Send().UniqueIdentifier!;
            Console.WriteLine($"rotated: {key} is replaced by {rotated}");

            // 5. Retire both. KMIP does not let an Active key be destroyed: it is taken out of use first. The old key is
            //    Deactivated by the Re-key and the new one may not be Active yet, so Retire reads the state (Get
            //    Attributes), revokes the key (in KMIP 3.0, deactivates it) only if it is Active, and then destroys it.
            foreach (Id each in new[] { key, rotated })
            {
                client.Retire(each, Common.RevocationReason("the example is over")).Send();
                Console.WriteLine($"destroyed {each}");
            }
            key = rotated = null;
        }
        finally
        {
            // If something failed on the way, leave nothing behind all the same.
            Common.Remove(client, key);
            Common.Remove(client, rotated);
        }
    }
}
