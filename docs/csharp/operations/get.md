# Get (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8, X.509...), and for the key
to be wrapped with another key of the server.

A program that uses the server's *Encrypt* or *Sign* does not need it.
Each *Get* is a copy of the key outside the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Get` |
| Request | `GetRequest` |
| Response | `GetResponse` |

<!-- /generated -->

## Basic example

Reads a symmetric key and takes its bytes.

```csharp
GetResponse got = client.Get(key).Send();
byte[] bytes = client.KeyBytes(got.Object!);
Console.WriteLine($"{bytes.Length * 8} bits");
CryptographicOperations.ZeroMemory(bytes);        // the array is the program's to erase
```

The key is now in the memory of the program. If it is only for encrypting or
signing, the server can [do it](encrypt.md) and the key never leaves it.

## Advanced example

Reads a key wrapped (encrypted) with another key of the server, so that it
is never in the clear outside: to store it next to the data it protects, or
to give it to a device that has the wrapping key. The wrapping is AES Key
Wrap (RFC 3394).

```csharp
Item specification = Item.Structure(Tag.KeyWrappingSpecification,
    Item.Enumeration(Tag.WrappingMethod, WrappingMethod.Encrypt),
    Item.Structure(Tag.EncryptionKeyInformation,
        client.UniqueIdentifier(Tag.UniqueIdentifier, wrappingKey),
        new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap)
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .ToItem()),
    // The bytes of the key alone, as any other program unwraps them.
    Item.Enumeration(Tag.EncodingOption, EncodingOption.NoEncoding));

Item wrapped = client.Get(key).WithWrappedWith(specification).Send().Object!;
Item block = wrapped.Child(Tag.KeyBlock)!;
if (block.Child(Tag.KeyWrappingData) is null)
{
    throw new InvalidOperationException("the server returned the key in the clear");
}
// The Key Value of a wrapped key is a Byte String.
File.WriteAllBytes("data-key.wrapped", block.Child(Tag.KeyValue)!.BytesValue!);
```

The wrapping key must be active, with *Wrap Key* in its *Cryptographic Usage
Mask*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `KeyFormatType` | `uint` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `KeyWrapType` | `uint` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `KeyCompressionType` | `uint` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `KeyWrappingSpecification` | `Item?` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag.KeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `uint` | *Object Type* of the object. Values of `ObjectType`. |
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |
| `Object` | `Item?` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
