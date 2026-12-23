# Get (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8, X.509...), and for the key
to be wrapped with another key of the server.

A program that uses the server's *Encrypt* or *Sign* does not need it.
Each *Get* is a copy of the key outside the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get` |
| Request | `GetRequest` |
| Response | `GetResponse` |

<!-- /generated -->

## Basic example

Reads a symmetric key and takes its bytes.

```ts
import { KeyFormatType } from 'kmipkit';

const got = await client.get(key, { keyFormatType: KeyFormatType.RAW });
const material = got.object.keyBytes(client.version);
console.log(`${got.uniqueIdentifier}: ${material.length * 8} bits`);
```

For a certificate, the bytes are in
`got.object.child(Tag.CERTIFICATE_VALUE)`, as
[Certify](certify.md) shows.

## Advanced example

Reads the key wrapped (encrypted) by another key of the server, with AES Key
Wrap. The key never crosses the network in the clear, and whoever has the
wrapping key can open it. A *Sensitive* key is given only like this.

```ts
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  EncodingOption,
  Item,
  Tag,
  WrappingMethod,
} from 'kmipkit';

const specification = Item.structure(
  Tag.KEY_WRAPPING_SPECIFICATION,
  Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
  Item.structure(
    Tag.ENCRYPTION_KEY_INFORMATION,
    Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, wrappingKey, client.version),
    cryptographicParameters({
      blockCipherMode: BlockCipherMode.NISTKEYWRAP,
      cryptographicAlgorithm: CryptographicAlgorithm.AES,
    }),
  ),
  Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
);
const got = await client.get(key, { keyWrappingSpecification: specification });

// The Key Value of a wrapped key is bytes, not a structure.
const wrapped = got.object.find(Tag.KEY_VALUE)?.getBytes();
if (wrapped == null) throw new Error('the server did not wrap the key');
console.log(wrapped.length, 'bytes'); // 40 for a key of 256 bits: RFC 3394 adds 8
```

The wrapping key needs the usage *Wrap Key* and has to be Active.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `keyFormatType` | `KeyFormatType` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `keyWrapType` | `KeyWrapType` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `keyCompressionType` | `KeyCompressionType` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `keyWrappingSpecification` | `Item` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `KeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | *Object Type* of the object. Values of `ObjectType`. |
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |
| `object` | `Item` | The object. The item of the object (Symmetric Key, Certificate...). |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
