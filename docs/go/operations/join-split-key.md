# Join Split Key (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.JoinSplitKey` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

Rebuilds an AES key from its three parts. The result is a new object.

```go
func joinKey(ctx context.Context, client *kmipkit.Client, parts []kmipkit.ID) (kmipkit.ID, error) {
	joined, err := client.JoinSplitKey(ctx, &kmipkit.JoinSplitKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers: parts,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("joined:", joined.UniqueIdentifier)
	return joined.UniqueIdentifier, nil
}
```

## Advanced example

A password that was kept in parts, rebuilt to be used again. It becomes a
*Secret Data*, so the request says of which type. The parts are destroyed
only when the new object is there.

```go
func recoverPassword(
	ctx context.Context, client *kmipkit.Client, parts []kmipkit.ID, name string,
) (kmipkit.ID, error) {
	joined, err := client.JoinSplitKey(ctx, &kmipkit.JoinSplitKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSecretData,
		SecretDataType:    kmipkit.SecretDataTypePassword,
		UniqueIdentifiers: parts, // as many as the threshold, or more
		Attributes: kmipkit.NewAttributes().
			AddName(name, kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey)),
	})
	if err != nil {
		return kmipkit.ID{}, err // nothing was lost: the parts are still there
	}

	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeSuperseded,
		Message: "joined into " + joined.UniqueIdentifier.Text,
	}
	var failed error
	for _, part := range parts {
		if _, err := client.Retire(ctx, part, reason); err != nil {
			failed = errors.Join(failed, fmt.Errorf("part %v: %w", part, err))
		}
	}
	return joined.UniqueIdentifier, failed
}
```

Parts that were not in the request, when there are more than the threshold,
have to be destroyed too: together they can still rebuild the secret.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `UniqueIdentifiers` | `[]ID` | *Unique Identifier* of each part to join; at least the threshold. |
| `SecretDataType` | `SecretDataType` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`; 0 if absent. |
| `Attributes` | `*Attributes` | *Attributes* of the new object. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
