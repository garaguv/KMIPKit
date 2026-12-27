# Set Constraints (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.SetConstraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

Asks for AES keys of 256 bits, and no other constraint.

```go
func onlyAES256(ctx context.Context, client *kmipkit.Client) error {
	_, err := client.SetConstraints(ctx, &kmipkit.SetConstraintsRequest{
		Constraints: kmipkit.Structure(kmipkit.TagConstraints,
			kmipkit.Structure(kmipkit.TagConstraint,
				kmipkit.Structure(kmipkit.TagObjectTypes,
					kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
				kmipkit.Structure(kmipkit.TagAttributes,
					kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
					kmipkit.Integer(kmipkit.TagCryptographicLength, 256)))),
	})
	return err // the answer has no fields
}
```

KMIP does not say whether the server takes the length as the only one or as
the shortest one: see what your server does.

## Advanced example

Adds a constraint and keeps those that are there: they are read, and all of
them are written back. The second function removes every constraint.

```go
func addConstraint(
	ctx context.Context, client *kmipkit.Client, constraint *kmipkit.Item,
) (restore func() error, err error) {
	current, err := client.GetConstraints(ctx, &kmipkit.GetConstraintsRequest{})
	if err != nil {
		return nil, err
	}
	before := current.Constraints
	all := append(before.Children(kmipkit.TagConstraint), constraint)
	if _, err := client.SetConstraints(ctx, &kmipkit.SetConstraintsRequest{
		Constraints: kmipkit.Structure(kmipkit.TagConstraints, all...),
	}); err != nil {
		return nil, err
	}
	// To put things back as they were, for a change on trial.
	return func() error {
		_, err := client.SetConstraints(ctx, &kmipkit.SetConstraintsRequest{Constraints: before})
		return err
	}, nil
}

func removeConstraints(ctx context.Context, client *kmipkit.Client) error {
	_, err := client.SetConstraints(ctx, &kmipkit.SetConstraintsRequest{
		Constraints: kmipkit.Structure(kmipkit.TagConstraints), // none
	})
	return err
}
```

Nothing protects the time between reading and writing: two administrators
at once can undo each other's change.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Constraints` | `*Item` | *Constraints* to apply from now on. An item with tag `TagConstraints`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
