# Create Split Key (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server makes a key and splits it into parts, each an object of its
own, of which a number (the *Split Key Threshold*) rebuilds it. If the
request names a key, that key is split instead.

It is for keys nobody should be able to use alone: each part is given to
a different person or server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.CreateSplitKey` |
| Request | `CreateSplitKeyRequest` |
| Response | `CreateSplitKeyResponse` |

<!-- /generated -->

## Basic example

A new AES-256 key in three parts. With the method XOR all the parts are
needed to have the key again, so the threshold is three too.

```csharp
CreateSplitKeyResponse split = client.CreateSplitKey(new CreateSplitKeyRequest()
    .WithObjectType(ObjectType.SplitKey)
    .WithSplitKeyParts(3)
    .WithSplitKeyThreshold(3)
    .WithSplitKeyMethod(SplitKeyMethod.Xor)
    .WithAttributes(new Attributes()
        .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
        .AddInteger(Tag.CryptographicLength, 256)
        .AddMask(Tag.CryptographicUsageMask,
            CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)));
foreach (Id part in split.UniqueIdentifiers ?? [])
{
    Console.WriteLine($"part {part.Text}");
}
```

## Advanced example

Splits a key the server already has so that any two of three people can
rebuild it: one part may be lost, and one person alone can do nothing. This
needs a method of polynomials; XOR always needs every part.

```csharp
CreateSplitKeyResponse shares = client.CreateSplitKey(new CreateSplitKeyRequest()
    .WithObjectType(ObjectType.SplitKey)
    .WithUniqueIdentifier(key)                        // the key to split
    .WithSplitKeyParts(3)
    .WithSplitKeyThreshold(2)
    .WithSplitKeyMethod(SplitKeyMethod.PolynomialSharingGf2_8));

string[] people = ["ana", "luis", "marta"];
for (int i = 0; i < people.Length; i++)
{
    Id share = shares.UniqueIdentifiers![i];
    client.SetAttribute(share, Item.Text(Tag.ContactInformation, people[i])).Send();

    // Each part says which one it is and how many rebuild the key.
    Item part = client.Get(share).Send().Object!;
    Console.WriteLine($"{people[i]}: {share.Text}"
        + $", part {part.Child(Tag.KeyPartIdentifier)!.IntegerValue}"
        + $", any {part.Child(Tag.SplitKeyThreshold)!.IntegerValue} are enough");
}
```

The key that was split is still whole in the server.
[Destroy](destroy.md) it if only the parts must remain.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `uint` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `SplitKeyParts` | `int` | **Required.** *Split Key Parts*: how many parts. |
| `SplitKeyThreshold` | `int` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `SplitKeyMethod` | `uint` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `PrimeFieldSize` | `byte[]?` | *Prime Field Size*, a big integer, for the methods that use one. |
| `Attributes` | `Attributes?` | *Attributes* of the parts. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifiers` | `IReadOnlyList<Id>?` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
