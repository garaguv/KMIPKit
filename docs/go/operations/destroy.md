# Destroy (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server destroys the key, or makes it impossible to reach. What it
knows about the object (its name, its dates, its state) stays, as a
record that it existed.

Only an object that is not Active is destroyed: a new one, or one that
was deactivated or revoked before.

> [!WARNING]
> **It cannot be undone**: what only that key could decrypt is lost.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Destroy` |
| Request | `DestroyRequest` |
| Response | `DestroyResponse` |

<!-- /generated -->

## Basic example

Destroys a key that is Deactivated, or that was never activated.

```go
func destroyKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	destroyed, err := client.Destroy(ctx, kmipkit.NewDestroyRequest(key))
	if err != nil {
		return err
	}
	fmt.Println("destroyed:", destroyed.UniqueIdentifier)
	return nil
}
```

## Advanced example

Takes keys out of use whatever their state. `client.Retire` is not an
operation of KMIP: the library sends *Get Attributes* to read the *State*,
then *Revoke* only if the key is Active (*Deactivate* in KMIP 3.0, unless
the reason is a compromise), and then *Destroy*.

```go
// retireKeys returns the keys that are still there, with the reasons.
func retireKeys(ctx context.Context, client *kmipkit.Client, keys []kmipkit.ID) (left []kmipkit.ID, err error) {
	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
		Message: "test environment removed",
	}.Item()
	for _, key := range keys {
		if _, failed := client.Retire(ctx, key, reason); failed != nil {
			left = append(left, key)
			err = errors.Join(err, fmt.Errorf("%v: %w", key, failed))
		}
	}
	return left, err
}
```

Each request is a message of its own. If *Destroy* fails after *Revoke*,
the key stays revoked: call `Retire` again. When the program knows the
state, `kmipkit.WithState(kmipkit.StateActive)` saves the first request.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to destroy. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
