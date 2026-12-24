# Deactivate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

Ends the use of a key. It may still decrypt and verify what it protected
before, if the server allows it.

```csharp
DeactivateResponse done = client.Deactivate(new DeactivateRequest().WithUniqueIdentifier(key));
Console.WriteLine($"{done.UniqueIdentifier!.Text} is out of use");
```

## Advanced example

Says why the key is out of use, for whoever reads its attributes later, and
checks that it is.

```csharp
client.Deactivate(new DeactivateRequest()
    .WithUniqueIdentifier(key)
    .WithDeactivationReason(Item.Structure(Tag.DeactivationReason,
        Item.Enumeration(Tag.DeactivationReasonCode, DeactivationReasonCode.Unspecified),
        Item.Text(Tag.DeactivationMessage, "replaced by the key of 2027"))));

Attributes after = client.GetAttributes(key)
    .WithAttribute(Tag.State)
    .WithAttribute(Tag.DeactivationReason)
    .Send().Attributes!;
if (after.First(Tag.State)!.EnumerationValue != State.Deactivated)
{
    throw new InvalidOperationException("the key is still in use");
}
Item? message = after.First(Tag.DeactivationReason)?.Child(Tag.DeactivationMessage);
if (message is not null)
{
    Console.WriteLine($"deactivated: {message.TextValue}");
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* of the object to deactivate. |
| `DeactivationReason` | `Item?` | *Deactivation Reason*. An item with tag `Tag.DeactivationReason`. |
| `DeactivationDate` | `long?` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
