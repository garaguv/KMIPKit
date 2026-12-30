# Re-key (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ReKey` |
| Request | `ReKeyRequest` |
| Response | `ReKeyResponse` |

<!-- /generated -->

## Basic example

Replaces a key with a new one that has the same attributes. The old one is
still there, to decrypt what it encrypted.

```csharp
ReKeyResponse replaced = client.ReKey(key).Send();
Console.WriteLine($"old {key}");
Console.WriteLine($"new {replaced.UniqueIdentifier!.Text}");
```

The name goes to the new key: a program that finds the key by its name uses
the new one from now on.

## Advanced example

Prepares today the key of tomorrow. The *Offset* is how many seconds pass
before the new key becomes active, which gives every program time to know
it. The second method goes from an old key to the one that replaced it, with
the link the server leaves.

```csharp
static Id PrepareNext(Client client, Id key) =>
    client.ReKey(new ReKeyRequest()
        .WithUniqueIdentifier(key)
        .WithOffset((uint)TimeSpan.FromDays(1).TotalSeconds))
        .UniqueIdentifier!;

// The key that replaced this one, or null if it is the last.
static string? Replacement(Client client, string oldKey)
{
    // Link in KMIP 2.x, Replacement Object Link in 3.0.
    uint tag = Item.LinkTag(LinkType.ReplacementObjectLink, client.Version);
    Attributes read = client.GetAttributes(oldKey).WithAttribute(tag).Send().Attributes!;
    // In 2.x, a Link may be of another type.
    foreach (Item attribute in read.All(tag))
    {
        ItemLink? link = attribute.AsLink();
        if (link is { LinkType: LinkType.ReplacementObjectLink })
        {
            return link.Value.LinkedObject;
        }
    }
    return null;
}
```

The name moves to the new key at once, not when it becomes active. Until
then, a program that looks for the key by its name has to ask for the one
whose *State* is *Active* and, if there is none, follow with the old key.
Some servers leave the old key Deactivated after the Re-key, also with an
*Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is Active until the
*Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `Offset` | `uint?` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `Attributes` | `Attributes?` | *Attributes* for the new key that differ from the old one. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->
