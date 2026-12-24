# Export (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

As *Get*, plus every attribute of the object. What it returns is what
*Import* needs to store the object in another server as it was, with the
same identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.export` |
| Request | `ExportRequest` |
| Response | `ExportResponse` |

<!-- /generated -->

## Basic example

Reads an object with all its attributes and prints some of them.

```java
ExportResponse exported = client.export(new ExportRequest().uniqueIdentifier(key));
Attributes attributes = exported.attributes();
System.out.println("name: " + attributes.name());
System.out.println("state: " + Kmip.valueName(Tag.STATE, attributes.first(Tag.STATE).enumerationValue()));
System.out.println("length: " + attributes.first(Tag.CRYPTOGRAPHIC_LENGTH).integerValue());
System.out.println(attributes.size() + " attributes in all");
```

`exported.object()` has the key itself, as in a [Get](get.md).

## Advanced example

Exports a key wrapped, ready for another server that has the same wrapping
key with the same identifier. The program that carries it never sees the
key.

```java
static Id moveWrapped(Client source, Client target, String key, String wrappingKey) {
    Item specification = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
        Item.structure(Tag.ENCRYPTION_KEY_INFORMATION,
            source.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, wrappingKey),
            new CryptographicParameters()
                .blockCipherMode(BlockCipherMode.NISTKEYWRAP)
                .cryptographicAlgorithm(CryptographicAlgorithm.AES)
                .item()),
        Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING));

    ExportResponse exported = source.export(new ExportRequest()
        .uniqueIdentifier(key)
        .keyWrappingSpecification(specification));
    if (exported.object().find(Tag.KEY_WRAPPING_DATA) == null) {
        throw new IllegalStateException("the server returned the key in the clear");
    }

    // The object says which key wrapped it: the target unwraps it and
    // stores the key.
    return target.import_(new ImportRequest()
        .uniqueIdentifier(exported.uniqueIdentifier())
        .objectType(exported.objectType())
        .keyWrapType(KeyWrapType.NOT_WRAPPED)
        .attributes(exported.attributes())
        .object(exported.object())).uniqueIdentifier();
}
```

Without *Key Wrap Type* in the *Import*, the target stores the key wrapped,
as it arrived.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `keyFormatType` | `int` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `keyWrapType` | `int` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `keyCompressionType` | `int` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `keyWrappingSpecification` | `Item` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag.KEY_WRAPPING_SPECIFICATION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | *Object Type* of the object. Values of `ObjectType`. |
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: all those of the object. |
| `object` | `Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
