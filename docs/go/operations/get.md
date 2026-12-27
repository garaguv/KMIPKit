# Get (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8 for a private key, X.509 for a
public one...), and for the key to be wrapped with another key of the server.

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

```go
func readKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (kmipkit.Secret, error) {
	got, err := client.Get(ctx, kmipkit.NewGetRequest(key))
	if err != nil {
		return nil, err
	}
	defer got.Wipe() // the response holds the key too
	material, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return nil, err
	}
	fmt.Println(got.ObjectType, "of", 8*len(material), "bits")
	return material, nil // the caller erases it: material.Wipe()
}
```

## Advanced example

The key encrypted with another key of the server, the wrapping key. The
key is never in the clear outside the server: who receives it needs the
wrapping key to open it.

```go
func readWrapped(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, wrappingKey string,
) ([]byte, error) {
	// Inside a structure, an identifier has the type of the version.
	wrapper, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, wrappingKey, client.Version())
	if err != nil {
		return nil, err
	}
	specification := kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
		kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
		kmipkit.Structure(kmipkit.TagEncryptionKeyInformation,
			wrapper,
			kmipkit.CryptographicParameters{
				BlockCipherMode:        kmipkit.BlockCipherModeNISTKeyWrap,
				CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
			}.Item()),
		// Wrap the bytes of the key alone, as RFC 3394 does.
		kmipkit.Enumeration(kmipkit.TagEncodingOption, kmipkit.EncodingOptionNoEncoding))

	got, err := client.Get(ctx, kmipkit.NewGetRequest(key, kmipkit.WithWrapping(specification)))
	if err != nil {
		return nil, err
	}
	block := got.Object.Child(kmipkit.TagKeyBlock)
	if block.Child(kmipkit.TagKeyWrappingData) == nil {
		got.Wipe()
		return nil, errors.New("the server returned the key in the clear")
	}
	wrapped, ok := block.Child(kmipkit.TagKeyValue).AsBytes()
	if !ok {
		return nil, errors.New("the wrapped key has no bytes")
	}
	return wrapped, nil // 8 bytes longer than the key
}
```

The wrapping key needs the usage *Wrap Key*, and has to be Active.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `KeyFormatType` | `KeyFormatType` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `KeyWrapType` | `KeyWrapType` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `KeyCompressionType` | `KeyCompressionType` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `KeyWrappingSpecification` | `*Item` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `TagKeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | *Object Type* of the object. Values of `ObjectType`. |
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |
| `Object` | `*Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
