# Re-key (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ReKey` |
| Request | `ReKeyRequest` |
| Response | `ReKeyResponse` |

<!-- /generated -->

## Basic example

Replaces a key. From now on the program encrypts with the new one.

```go
func rotateKey(ctx context.Context, client *kmipkit.Client, old kmipkit.ID) (kmipkit.ID, error) {
	rotated, err := client.ReKey(ctx, kmipkit.NewReKeyRequest(old))
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Printf("%v was replaced by %v\n", old, rotated.UniqueIdentifier)
	return rotated.UniqueIdentifier, nil
}
```

## Advanced example

A rotation announced in advance: the new key is made today and becomes
Active later, when every program has learnt of it. The server works out
the date from the *Offset*, in seconds.

```go
func rotateIn(
	ctx context.Context, client *kmipkit.Client, old kmipkit.ID, wait time.Duration,
) (key kmipkit.ID, from time.Time, err error) {
	offset := uint32(wait / time.Second)
	request := kmipkit.NewReKeyRequest(old)
	request.Offset = &offset // no shortcut has it: set on the request
	rotated, err := client.ReKey(ctx, request)
	if err != nil {
		return kmipkit.ID{}, time.Time{}, err
	}
	key = rotated.UniqueIdentifier

	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagActivationDate)))
	if err != nil {
		return key, time.Time{}, err
	}
	from, ok := read.Attributes.Get(kmipkit.TagActivationDate).AsDateTime()
	if !ok {
		return key, time.Time{}, fmt.Errorf("%v has no Activation Date", key)
	}
	fmt.Printf("%v replaces %v from %v\n", key, old, from)
	return key, from, nil
}
```

Until that date, look the old key up by its identifier: its *Name* is
already the new key's.
Some servers leave the old key Deactivated after the Re-key, also with an
*Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is Active until the
*Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `Offset` | `*uint32` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `Attributes` | `*Attributes` | *Attributes* for the new key that differ from the old one. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->
