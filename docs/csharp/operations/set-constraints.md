# Set Constraints (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.SetConstraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

From now on AES keys have 256 bits.

```csharp
client.SetConstraints(new SetConstraintsRequest().WithConstraints(
    Item.Structure(Tag.Constraints,
        Item.Structure(Tag.Constraint,
            Item.Structure(Tag.ObjectTypes,
                Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey)),
            Item.Structure(Tag.Attributes,
                Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes),
                Item.Integer(Tag.CryptographicLength, 256))))));
Console.Write(client.GetConstraints(new GetConstraintsRequest()).Constraints?.Describe());
```

This removes every other constraint the server had.

## Advanced example

Changes one constraint and keeps the others. The program reads them all,
puts the new one in the place of the old one for the same objects, and
writes them all back.

```csharp
static void RequireRsa(Client client, int length)
{
    Item? now = client.GetConstraints(new GetConstraintsRequest()).Constraints;
    var all = new List<Item>();
    if (now is not null)
    {
        foreach (Item constraint in now.ChildrenWith(Tag.Constraint))
        {
            Item? algorithm = constraint.Find(Tag.CryptographicAlgorithm);
            if (algorithm?.EnumerationValue != CryptographicAlgorithm.Rsa)
            {
                all.Add(constraint);                // not about RSA: it stays
            }
        }
    }
    all.Add(Item.Structure(Tag.Constraint,
        Item.Structure(Tag.ObjectTypes,
            Item.Enumeration(Tag.ObjectType, ObjectType.PrivateKey),
            Item.Enumeration(Tag.ObjectType, ObjectType.PublicKey)),
        Item.Structure(Tag.Attributes,
            Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Rsa),
            Item.Integer(Tag.CryptographicLength, length))));
    client.SetConstraints(new SetConstraintsRequest()
        .WithConstraints(Item.Structure(Tag.Constraints, all)));
}

// Without any constraint in the request, the server has none.
static void RemoveConstraints(Client client) =>
    client.SetConstraints(new SetConstraintsRequest());
```

If two programs do this at the same time, the changes of one of them are
lost.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Constraints` | `Item?` | *Constraints* to apply from now on. An item with tag `Tag.Constraints`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
