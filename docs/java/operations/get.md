# Get (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8 for a private key, X.509 for a
public one...), and for the key to be wrapped with another key of the server.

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

```java
GetResponse got = client.get(key).send();
byte[] bytes = client.keyBytes(got.object());
System.out.println(bytes.length * 8 + " bits");
Arrays.fill(bytes, (byte) 0);      // the array is the program's to erase
```

The key is now in the memory of the program. If it is only for encrypting or
signing, the server can [do it](encrypt.md) and the key never leaves it.

## Advanced example

Reads a key wrapped (encrypted) with another key of the server, so that it
is never in the clear outside: to store it next to the data it protects, or
to give it to a device that has the wrapping key. The wrapping is AES Key
Wrap (RFC 3394).

```java
KeyWrappingSpecification specification = new KeyWrappingSpecification()
    .wrappingMethod(WrappingMethod.ENCRYPT)
    .encryptionKeyInformation(new KeyInformation()
        .uniqueIdentifier(wrappingKey)
        .cryptographicParameters(new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.NISTKEYWRAP)
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)))
    // The bytes of the key alone, as any other program unwraps them.
    .encodingOption(EncodingOption.NO_ENCODING);

SymmetricKey wrapped = SymmetricKey.of(client.get(key).wrappedWith(specification.item()).send().object());
KeyBlock block = wrapped.keyBlock();
if (block.keyWrappingData() == null) {
    throw new IllegalStateException("the server returned the key in the clear");
}
Files.write(Path.of("data-key.wrapped"), block.wrappedKeyValue());
```

The wrapping key must be active, with *Wrap Key* in its *Cryptographic Usage
Mask*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `keyFormatType` | `int` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `keyWrapType` | `int` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `keyCompressionType` | `int` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `keyWrappingSpecification` | `Item` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag.KEY_WRAPPING_SPECIFICATION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | *Object Type* of the object. Values of `ObjectType`. |
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |
| `object` | `Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
