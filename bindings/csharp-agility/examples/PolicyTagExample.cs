#nullable enable

using System;
using System.Linq;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Which policies each key was made under: the guard writes them in the key (<em>Application Specific Information</em>,
/// namespace <c>kmipkit-agility</c>), the program reads them back, and a <em>Locate</em> by the same text finds every key
/// made under the same versions. The policy is docs/agility/samples/payments.yaml.
/// </summary>
internal static class PolicyTagExample
{
    // [read]
    /// <summary>
    /// The mark of a key, as the server keeps it; null if it has none. A key may have several <em>Application Specific
    /// Information</em>, each of a namespace: the guard's is one.
    /// </summary>
    private static string? Mark(Client client, Id key) =>
        client.GetAttributes(key).WithAttribute(Tag.ApplicationSpecificInformation).Send()
            .Attributes!.All(Tag.ApplicationSpecificInformation)
            .FirstOrDefault(information =>
                information.Child(Tag.ApplicationNamespace)?.TextValue == Guard.TagNamespace)
            ?.Child(Tag.ApplicationData)?.TextValue;
    // [/read]

    internal static int Run()
    {
        using Policy policy = Policy.FromYaml(Common.Sample());
        Console.WriteLine($"policy \"{policy.Name}\", version {policy.Version}, serial {policy.Serial}");
        using var guard = new Guard(policy, Mode.Enforce);
        // An attribute the library cannot read, which a server may send with
        // the one asked for, is kept apart: it does not hide the mark.
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook)
            .WithUnreadableAttributes(UnreadableAttributes.Keep));
        Id key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek")).UniqueIdentifier;
        try
        {
            if (Mark(client, key) is not { } mark)
            {
                Console.Error.WriteLine("the key has no mark");
                return 1;
            }
            Console.WriteLine($"{key} was made under {Common.Escaped(mark)}");
            // [locate]
            // Every key made under the same versions, by recipe.
            LocateResponse found = client.Locate()
                .WithAttribute(Item.Structure(
                    Tag.ApplicationSpecificInformation,
                    Item.Text(Tag.ApplicationNamespace, Guard.TagNamespace),
                    Item.Text(Tag.ApplicationData, mark)))
                .Send();
            Id[] keys = [.. found.UniqueIdentifiers ?? []];
            string among = keys.Contains(key) ? "true" : "false";
            Console.WriteLine($"a Locate by it finds {keys.Length} key(s), {key} among them: {among}");
            // [/locate]
            return 0;
        }
        finally
        {
            Common.Retire(client, key);
        }
    }
}
