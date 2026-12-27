# Set Defaults (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.SetDefaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

An AES key whose request does not give a length has 256 bits from now on.

```csharp
client.SetDefaults(new SetDefaultsRequest().WithDefaultsInformation(
    Item.Structure(Tag.DefaultsInformation,
        Item.Structure(Tag.ObjectDefaults,
            Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey),
            Item.Structure(Tag.Attributes,
                Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes),
                Item.Integer(Tag.CryptographicLength, 256))))));

QueryResponse answer = client.Query(new QueryRequest()
    .WithQueryFunctions([QueryFunction.QueryDefaultsInformation]));
Console.Write(answer.DefaultsInformation?.Describe());
```

This removes every other default the server had.

## Advanced example

Adds a default for private keys and keeps the ones there are. [Query](query.md)
returns the current ones, and the request has them all.

```csharp
static void AddDefault(Client client, uint objectType, params Item[] attributes)
{
    Item? now = client.Query(new QueryRequest()
        .WithQueryFunctions([QueryFunction.QueryDefaultsInformation])).DefaultsInformation;
    var all = new List<Item>();
    if (now is not null)
    {
        foreach (Item defaults in now.ChildrenWith(Tag.ObjectDefaults))
        {
            Item? type = defaults.Child(Tag.ObjectType);
            if (type?.EnumerationValue != objectType)
            {
                all.Add(defaults);                  // of other objects: they stay
            }
        }
    }
    all.Add(Item.Structure(Tag.ObjectDefaults,
        Item.Enumeration(Tag.ObjectType, objectType),
        Item.Structure(Tag.Attributes, attributes)));
    client.SetDefaults(new SetDefaultsRequest()
        .WithDefaultsInformation(Item.Structure(Tag.DefaultsInformation, all)));
}

static void ProtectPrivateKeys(Client client) =>
    AddDefault(client, ObjectType.PrivateKey,
        Item.Bool(Tag.Sensitive, true),
        Item.Bool(Tag.Extractable, false));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `DefaultsInformation` | `Item?` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `Tag.DefaultsInformation`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
