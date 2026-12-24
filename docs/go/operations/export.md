# Export (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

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

Reads an object with all its attributes, and prints some.

```go
func describeObject(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	exported, err := client.Export(ctx, &kmipkit.ExportRequest{UniqueIdentifier: id})
	if err != nil {
		return err
	}
	defer exported.Wipe() // it holds the key
	fmt.Println(exported.UniqueIdentifier, "is a", exported.ObjectType)
	if name, ok := exported.Attributes.Name(); ok {
		fmt.Println("name:", name)
	}
	if state, ok := exported.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok {
		fmt.Println("state:", kmipkit.State(state))
	}
	if created, ok := exported.Attributes.Get(kmipkit.TagInitialDate).AsDateTime(); ok {
		fmt.Println("created:", created)
	}
	return nil
}
```

## Advanced example

Exports a key wrapped, for another server that has the same wrapping key
under the same identifier. What travels between the two servers cannot be
read on the way. The answer is ready for [Import](import.md).

```go
func exportWrapped(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, wrappingKey string,
) (*kmipkit.ExportResponse, error) {
	wrapper, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, wrappingKey, client.Version())
	if err != nil {
		return nil, err
	}
	exported, err := client.Export(ctx, &kmipkit.ExportRequest{
		UniqueIdentifier: key,
		KeyWrappingSpecification: kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
			kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
			kmipkit.Structure(kmipkit.TagEncryptionKeyInformation,
				wrapper,
				kmipkit.CryptographicParameters{
					BlockCipherMode:        kmipkit.BlockCipherModeNISTKeyWrap,
					CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
				}.Item()),
			kmipkit.Enumeration(kmipkit.TagEncodingOption, kmipkit.EncodingOptionNoEncoding)),
	})
	if err != nil {
		return nil, err
	}
	// The Key Wrapping Data says how the key was wrapped, and with which
	// key. Without it, the key is in the clear.
	if exported.Object.Child(kmipkit.TagKeyBlock).Child(kmipkit.TagKeyWrappingData) == nil {
		exported.Wipe()
		return nil, fmt.Errorf("%v came without wrapping", key)
	}
	return exported, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `KeyFormatType` | `KeyFormatType` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `KeyWrapType` | `KeyWrapType` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `KeyCompressionType` | `KeyCompressionType` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `KeyWrappingSpecification` | `*Item` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `TagKeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | *Object Type* of the object. Values of `ObjectType`. |
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |
| `Attributes` | `*Attributes` | *Attributes*: all those of the object. |
| `Object` | `*Item` | The object. The item of the object (Symmetric Key, Certificate...). |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
