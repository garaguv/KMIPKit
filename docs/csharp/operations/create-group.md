# Create Group (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.CreateGroup` |
| Request | `CreateGroupRequest` |
| Response | `CreateGroupResponse` |

<!-- /generated -->

## Basic example

A group with a name.

```csharp
Id team = client.Send(new CreateGroupRequest()
    .WithAttributes(new Attributes().AddName("payments"))).UniqueIdentifier!;
Console.WriteLine($"group {team.Text}");
```

## Advanced example

Puts a key that exists in the group, and lists what the group has. The group
does not know its members: each object has a *Group Link* to the group, and
*Locate* finds the objects that have it.

```csharp
static IReadOnlyList<Id> AddToGroup(Client client, string key, Id group)
{
    Item member = Item.Reference(Tag.GroupLink, group.Text!);
    client.AddAttribute(key, member).Send();

    IReadOnlyList<Id> members = client.Locate().WithAttribute(member).Send().UniqueIdentifiers ?? [];
    foreach (Id id in members)
    {
        Attributes attributes = client.GetAttributes(id)
            .WithAttribute(Tag.ObjectType)
            .WithAttribute(Tag.Name)
            .Send().Attributes!;
        uint kind = attributes.First(Tag.ObjectType)!.EnumerationValue!.Value;
        Console.WriteLine($"{id.Text} {attributes.Name()} {Kmip.ValueName(Tag.ObjectType, kind)}");
    }
    return members;
}
```

An object may be in several groups: each *Group Link* is one more value.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Attributes` | `Attributes?` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
