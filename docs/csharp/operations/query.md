# Query (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

Each *Query Function* asks for one thing: the operations, the object
types, the name and version of the server, its profiles, its
capabilities, its extensions... The answer has what was asked for and
the server has to say.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Query` |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

What the server is and which operations it has.

```csharp
QueryResponse answer = client.Query(new QueryRequest().WithQueryFunctions([
    QueryFunction.QueryServerInformation, QueryFunction.QueryOperations]));
Console.WriteLine($"made by {answer.VendorIdentification}");
foreach (uint operation in answer.Operations ?? [])
{
    Console.WriteLine(Kmip.ValueName(Tag.Operation, operation));
}
```

## Advanced example

Before it starts, a program asks whether the server has all it needs, and
says what is missing. It is better than an error in the middle of the work.

```csharp
static List<string> Missing(Client client)
{
    QueryResponse server = client.Query(new QueryRequest().WithQueryFunctions([
        QueryFunction.QueryOperations, QueryFunction.QueryObjects, QueryFunction.QueryProfiles]));
    IReadOnlyList<uint> operations = server.Operations ?? [];
    IReadOnlyList<uint> types = server.ObjectTypes ?? [];
    IReadOnlyList<Item> profiles = server.ProfileInformation ?? [];

    var missing = new List<string>();
    foreach (uint operation in new[] { Operation.Create, Operation.Encrypt, Operation.Decrypt })
    {
        if (!operations.Contains(operation))
        {
            missing.Add($"the operation {Kmip.ValueName(Tag.Operation, operation)}");
        }
    }
    if (!types.Contains(ObjectType.SymmetricKey))
    {
        missing.Add("symmetric keys");
    }
    if (!profiles.Any(profile =>
            profile.Child(Tag.ProfileName)?.EnumerationValue == ProfileName.BaselineServer))
    {
        missing.Add("the Baseline Server profile");
    }
    return missing;
}
```

Some servers do not say their profiles, or not all of them: a missing
profile is a reason to look, not always a reason to stop.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `QueryFunctions` | `IReadOnlyList<uint>?` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `ObjectGroups` | `Item?` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `Tag.ObjectGroups`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Operations` | `IReadOnlyList<uint>?` | *Operation*, once for each one supported. Values of `Operation`. |
| `ObjectTypes` | `IReadOnlyList<uint>?` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `VendorIdentification` | `string?` | *Vendor Identification*: who made the server. |
| `ServerInformation` | `Item?` | *Server Information*. An item with tag `Tag.ServerInformation`. |
| `ApplicationNamespaces` | `IReadOnlyList<string>?` | *Application Namespace*, once for each one supported. |
| `ExtensionInformation` | `IReadOnlyList<Item>?` | *Extension Information*, once for each extension. Items with tag `Tag.ExtensionInformation`. |
| `AttestationTypes` | `IReadOnlyList<uint>?` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `RngParameters` | `IReadOnlyList<Item>?` | *RNG Parameters*, once for each random number generator. Items with tag `Tag.RngParameters`. |
| `ProfileInformation` | `IReadOnlyList<Item>?` | *Profile Information*, once for each profile. Items with tag `Tag.ProfileInformation`. |
| `ValidationInformation` | `IReadOnlyList<Item>?` | *Validation Information*, once for each validation. Items with tag `Tag.ValidationInformation`. |
| `CapabilityInformation` | `IReadOnlyList<Item>?` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag.CapabilityInformation`. |
| `ClientRegistrationMethods` | `IReadOnlyList<uint>?` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `DefaultsInformation` | `Item?` | *Defaults Information*. An item with tag `Tag.DefaultsInformation`. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks* the server supports. |
| `CredentialInformation` | `Item?` | *Credential Information*. KMIP 3.0. An item with tag `Tag.CredentialInformation`. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
