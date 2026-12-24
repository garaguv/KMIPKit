# Get Constraints (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.GetConstraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

Prints the limits of the server.

```csharp
Item? constraints = client.GetConstraints(new GetConstraintsRequest()).Constraints;
if (constraints is null || constraints.Count == 0)
{
    Console.WriteLine("there are no constraints");
}
else
{
    foreach (Item constraint in constraints.ChildrenWith(Tag.Constraint))
    {
        Console.Write(constraint.Describe());
    }
}
```

## Advanced example

Checks a key before creating it. The program can then say what is wrong in
its own words, and not only that the server refused the request. The answer
is the problem an AES key of that length has, or null if it has none.

```csharp
static string? ProblemWithAes(Client client, int length)
{
    Item? constraints = client.GetConstraints(new GetConstraintsRequest()).Constraints;
    if (constraints is null)
    {
        return null;
    }
    foreach (Item constraint in constraints.ChildrenWith(Tag.Constraint))
    {
        Item? types = constraint.Child(Tag.ObjectTypes);
        bool forKeys = types is null || types.ChildrenWith(Tag.ObjectType)
            .Any(type => type.EnumerationValue == ObjectType.SymmetricKey);
        Item? attributes = constraint.Child(Tag.Attributes);
        if (!forKeys || attributes is null)
        {
            continue;
        }
        Item? algorithm = attributes.Child(Tag.CryptographicAlgorithm);
        Item? limit = attributes.Child(Tag.CryptographicLength);
        bool forAes = algorithm is null || algorithm.EnumerationValue == CryptographicAlgorithm.Aes;
        if (forAes && limit is not null && length < limit.IntegerValue)
        {
            return $"the server asks for {limit.IntegerValue} bits";
        }
    }
    return null;
}
```

KMIP does not say whether the length of a constraint is the minimum or the
only one allowed. This reads it as the minimum: see what your server does.

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `Constraints` | `Item?` | *Constraints* the server applies. An item with tag `Tag.Constraints`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
