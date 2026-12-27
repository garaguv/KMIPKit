#nullable enable

using System;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Keep a policy on a KMIP server, as an <em>Opaque Object</em> found by its name, and replace it: the store reads it from
/// there, and puts the new object in force at its next refresh. The program never reads the policy itself. The policy is
/// docs/agility/samples/payments.yaml, with another name; the server keeps the keys too, and needs a client certificate
/// (KMIP_CERT, KMIP_KEY).
/// </summary>
internal static class PolicyFromKmipExample
{
    /// <summary>
    /// The <em>Opaque Data Type</em> the policies are kept with: the specification defines none, so one of the extension
    /// range.
    /// </summary>
    private const uint PolicyDataType = 0x80000001;

    // [publish]
    /// <summary>Keeps <paramref name="text"/> on the server as an <em>Opaque Object</em> named <paramref name="name"/>.</summary>
    private static Id Publish(Client admin, string name, string text) =>
        admin.Register(Item.Structure(
                Tag.OpaqueObject,
                Item.Enumeration(Tag.OpaqueDataType, PolicyDataType),
                Item.Bytes(Tag.OpaqueDataValue, System.Text.Encoding.UTF8.GetBytes(text))))
            .WithName(name).Send().UniqueIdentifier!;

    /// <summary>
    /// Removes the object <paramref name="id"/>, once its <em>Get Attributes</em> says it is named <paramref name="name"/>:
    /// never an object of someone else's.
    /// </summary>
    private static void RetirePolicy(Client admin, Id id, string name)
    {
        if (admin.GetAttributes(id).WithAttribute(Tag.Name).Send().Attributes!.Name() == name)
        {
            Common.Retire(admin, id);
        }
        else
        {
            Console.Error.WriteLine($"{id} is not named \"{name}\": left as it is");
        }
    }
    // [/publish]

    // [store]
    /// <summary>
    /// A store that reads the policy <paramref name="name"/> from the server, with a connection of its own. Without
    /// <c>Every</c>, the program says when to refresh.
    /// </summary>
    private static Store Open(string name) => new(Source.Kmip(
        new ServerConnection(Common.Variable("KMIP_HOST") ?? "localhost")
        {
            Port = Common.Port(),
            CaFile = Common.Required("KMIP_CA"),
            CertificateFile = Common.Required("KMIP_CERT"),
            KeyFile = Common.Required("KMIP_KEY"),
        },
        [name]));
    // [/store]

    /// <summary><paramref name="kept"/> is the object of the policy on the server, which the caller removes.</summary>
    private static int Example(Client admin, string name, string first, ref Id? kept)
    {
        kept = Publish(admin, name, first);
        using Store store = Open(name);
        using Guard guard = store.Guard(Mode.Enforce);
        Console.WriteLine($"the store read the policy from the object {kept}");
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
        Console.WriteLine($"made {key.UniqueIdentifier} as the recipe payments-dek says");
        Common.Retire(client, key.UniqueIdentifier);

        // [replace]
        // The new version, which also refuses ChaCha20. Names are unique on a
        // server, so the old object is removed first, then the new one added.
        // A refresh in between finds no policy, and keeps the version in force
        // (or refuses, with WhenUnavailable.Refuse) until the next.
        string second = first.Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
        Id old = kept;
        kept = null;
        RetirePolicy(admin, old, name);
        kept = Publish(admin, name, second);
        foreach (Change change in store.Refresh())
        {
            Console.WriteLine($"the store says of the policy: {change.Kind}");
        }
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
            return 0;
        }
        // [/replace]
    }

    internal static int Run()
    {
        // The policy's name is the object's: unique to this run here.
        string name = Common.UniqueName("policy");
        string first = Common.Sample().Replace("name: payments", "name: " + name);
        // The client that keeps the policies on the server: in a real
        // deployment, whoever administers them. An attribute it cannot read is
        // kept as it came, so that the Name of an object can be checked on any
        // server before it is removed.
        using Client admin = Client.Connect(Common.Options().WithUnreadableAttributes(UnreadableAttributes.Keep));
        Id? kept = null;
        try
        {
            return Example(admin, name, first, ref kept);
        }
        finally
        {
            if (kept is not null)
            {
                RetirePolicy(admin, kept, name);
            }
        }
    }
}
