# Export (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

As *Get*, plus every attribute of the object. What it returns is what
*Import* needs to store the object in another server as it was, with the
same identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Export` |
| Request | `ExportRequest` |
| Response | `ExportResponse` |

<!-- /generated -->

## Basic example

Reads an object with all its attributes and prints some of them.

```csharp
ExportResponse exported = client.Export(new ExportRequest().WithUniqueIdentifier(key));
Attributes attributes = exported.Attributes!;
Console.WriteLine($"name: {attributes.Name()}");
Console.WriteLine($"state: {Kmip.ValueName(Tag.State, attributes.First(Tag.State)!.EnumerationValue!.Value)}");
Console.WriteLine($"length: {attributes.First(Tag.CryptographicLength)!.IntegerValue}");
Console.WriteLine($"{attributes.Count} attributes in all");
```

`exported.Object` has the key itself, as in a [Get](get.md).

## Advanced example

Exports a key wrapped, ready for another server that has the same wrapping
key with the same identifier. The program that carries it never sees the
key.

```csharp
static Id MoveWrapped(Client source, Client target, string key, string wrappingKey)
{
    Item specification = Item.Structure(Tag.KeyWrappingSpecification,
        Item.Enumeration(Tag.WrappingMethod, WrappingMethod.Encrypt),
        Item.Structure(Tag.EncryptionKeyInformation,
            source.UniqueIdentifier(Tag.UniqueIdentifier, wrappingKey),
            new CryptographicParameters()
                .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap)
                .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
                .ToItem()),
        Item.Enumeration(Tag.EncodingOption, EncodingOption.NoEncoding));

    ExportResponse exported = source.Export(new ExportRequest()
        .WithUniqueIdentifier(key)
        .WithKeyWrappingSpecification(specification));
    if (exported.Object!.Find(Tag.KeyWrappingData) is null)
    {
        throw new InvalidOperationException("the server returned the key in the clear");
    }

    // The object says which key wrapped it: the target unwraps it and
    // stores the key.
    return target.Import(new ImportRequest()
        .WithUniqueIdentifier(exported.UniqueIdentifier)
        .WithObjectType(exported.ObjectType)
        .WithKeyWrapType(KeyWrapType.NotWrapped)
        .WithAttributes(exported.Attributes)
        .WithObject(exported.Object)).UniqueIdentifier!;
}
```

Without *Key Wrap Type* in the *Import*, the target stores the key wrapped,
as it arrived.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `KeyFormatType` | `uint` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `KeyWrapType` | `uint` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `KeyCompressionType` | `uint` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `KeyWrappingSpecification` | `Item?` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag.KeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `uint` | *Object Type* of the object. Values of `ObjectType`. |
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |
| `Attributes` | `Attributes?` | *Attributes*: all those of the object. |
| `Object` | `Item?` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
