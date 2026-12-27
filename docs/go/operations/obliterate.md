# Obliterate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Obliterate` |
| Request | `ObliterateRequest` |
| Response | `ObliterateResponse` |

<!-- /generated -->

## Basic example

Removes an object and the record that it existed.

```go
func obliterateObject(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	if _, err := client.Obliterate(ctx, &kmipkit.ObliterateRequest{UniqueIdentifier: id}); err != nil {
		return err
	}
	fmt.Println("removed:", id) // the answer has no fields
	return nil
}
```

## Advanced example

Removes a key whatever its state, and checks that the server does not know
it any more: for data that has to be erased by law or by contract.

```go
func eraseKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.Item()
	if _, err := client.Retire(ctx, key, reason); err != nil { // deactivated if Active, then destroyed
		return err
	}
	if _, err := client.Obliterate(ctx, &kmipkit.ObliterateRequest{UniqueIdentifier: key}); err != nil {
		return err
	}

	_, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err == nil {
		return fmt.Errorf("the server still has attributes of %v", key)
	}
	var failure *kmipkit.Error
	if errors.As(err, &failure) {
		switch failure.ResultReason {
		case kmipkit.ResultReasonObjectNotFound, kmipkit.ResultReasonItemNotFound:
			return nil // what was wanted: nobody knows it
		}
	}
	return fmt.Errorf("cannot tell whether %v is gone: %w", key, err)
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
