# Create Split Key (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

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

A new AES key in three parts, made with XOR: all three are needed to have
the key again.

```go
func createInThreeParts(ctx context.Context, client *kmipkit.Client) ([]kmipkit.ID, error) {
	split, err := client.CreateSplitKey(ctx, &kmipkit.CreateSplitKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSplitKey,
		SplitKeyParts:     3,
		SplitKeyThreshold: 3,
		SplitKeyMethod:    kmipkit.SplitKeyMethodXOR,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	})
	if err != nil {
		return nil, err
	}
	for n, part := range split.UniqueIdentifiers {
		fmt.Printf("part %d: %v\n", n+1, part)
	}
	return split.UniqueIdentifiers, nil
}
```

## Advanced example

A key the server already has, split so that any two of three people can
rebuild it. XOR cannot do that: a polynomial method can. Each part is then
marked with the person who answers for it.

```go
func splitAmong(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, holders [3]string,
) (map[string]kmipkit.ID, error) {
	split, err := client.CreateSplitKey(ctx, &kmipkit.CreateSplitKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSplitKey,
		UniqueIdentifier:  key, // split this one: no key is generated
		SplitKeyParts:     int32(len(holders)),
		SplitKeyThreshold: 2,
		SplitKeyMethod:    kmipkit.SplitKeyMethodPolynomialSharingGF2_8,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256),
	})
	if err != nil {
		return nil, err
	}
	if len(split.UniqueIdentifiers) != len(holders) {
		return nil, fmt.Errorf("%d parts, not %d", len(split.UniqueIdentifiers), len(holders))
	}
	parts := make(map[string]kmipkit.ID, len(holders))
	for n, holder := range holders {
		part := split.UniqueIdentifiers[n]
		contact := kmipkit.Text(kmipkit.TagContactInformation, holder)
		if _, err := client.SetAttribute(ctx, kmipkit.NewSetAttributeRequest(part, contact)); err != nil {
			return nil, fmt.Errorf("part %v: %w", part, err)
		}
		parts[holder] = part
	}
	return parts, nil
}
```

The key that was split is still whole in the server. If only the parts are
to stay, destroy it ([Destroy](destroy.md)) after a test that
[Join Split Key](join-split-key.md) rebuilds it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `SplitKeyParts` | `int32` | **Required.** *Split Key Parts*: how many parts. |
| `SplitKeyThreshold` | `int32` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `SplitKeyMethod` | `SplitKeyMethod` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `PrimeFieldSize` | `[]byte` | *Prime Field Size*, a big integer, for the methods that use one. |
| `Attributes` | `*Attributes` | *Attributes* of the parts. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifiers` | `[]ID` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
