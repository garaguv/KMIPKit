# Export (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

Reads an object with all its attributes, and prints some of them.

```ts
import { Tag } from 'kmipkit';

const exported = await client.export({ uniqueIdentifier: key });
console.log('name:', exported.attributes.name);
for (const tag of [Tag.STATE, Tag.CRYPTOGRAPHIC_LENGTH, Tag.INITIAL_DATE]) {
  const attribute = exported.attributes.get(tag);
  if (attribute !== null) {
    console.log(attribute.describe());
  }
}
```

`exported.object` has the key in the clear. `keyBytes` reads it, as after
[*Get*](get.md).

## Advanced example

Moves a key to another server without showing it to the program: it travels
wrapped by a key that both servers have, with the same identifier in both.

```ts
import {
  BlockCipherMode,
  Client,
  CryptographicAlgorithm,
  cryptographicParameters,
  EncodingOption,
  Item,
  KeyWrapType,
  Tag,
  WrappingMethod,
} from 'kmipkit';

async function moveWrapped(
  source: Client,
  target: Client,
  identifier: string,
  sharedKey: string,
): Promise<void> {
  const specification = Item.structure(
    Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    Item.structure(
      Tag.ENCRYPTION_KEY_INFORMATION,
      Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, sharedKey, source.version),
      cryptographicParameters({
        blockCipherMode: BlockCipherMode.NISTKEYWRAP,
        cryptographicAlgorithm: CryptographicAlgorithm.AES,
      }),
    ),
    Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
  );
  const exported = await source.export({
    uniqueIdentifier: identifier,
    keyWrappingSpecification: specification,
  });
  await target.import({
    uniqueIdentifier: exported.uniqueIdentifier,
    objectType: exported.objectType,
    keyWrapType: KeyWrapType.NOT_WRAPPED, // unwrap it before storing it
    attributes: exported.attributes,
    object: exported.object,
  });
}
```

With `KeyWrapType.AS_REGISTERED`, the target stores the key as it arrives,
still wrapped.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `keyFormatType` | `KeyFormatType` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `keyWrapType` | `KeyWrapType` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `keyCompressionType` | `KeyCompressionType` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `keyWrappingSpecification` | `Item` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `KeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | *Object Type* of the object. Values of `ObjectType`. |
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: all those of the object. |
| `object` | `Item` | The object. The item of the object (Symmetric Key, Certificate...). |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
