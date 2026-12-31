# Get Constraints (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.GetConstraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

Prints what the server asks of the objects it makes or stores.

```go
func printConstraints(ctx context.Context, client *kmipkit.Client) error {
	answer, err := client.GetConstraints(ctx, &kmipkit.GetConstraintsRequest{})
	if err != nil {
		return err
	}
	constraints := answer.Constraints.Children(kmipkit.TagConstraint)
	if len(constraints) == 0 {
		fmt.Println("no constraints")
	}
	for _, constraint := range constraints {
		fmt.Println(constraint) // the whole structure, with its names
	}
	return nil
}
```

## Advanced example

Looks at the constraints before making an AES key, to tell the user what
the server wants instead of showing a refusal. KMIP does not say whether a
length is the only one or the shortest one: this program takes it as the
shortest.

```go
// shortestAES is the length the server asks of AES keys; 0 if it says none.
func shortestAES(ctx context.Context, client *kmipkit.Client) (bits int32, err error) {
	answer, err := client.GetConstraints(ctx, &kmipkit.GetConstraintsRequest{})
	if err != nil {
		return 0, err
	}
	for _, constraint := range answer.Constraints.Children(kmipkit.TagConstraint) {
		symmetric := false
		for _, item := range constraint.Child(kmipkit.TagObjectTypes).Children(kmipkit.TagObjectType) {
			objectType, _ := item.AsEnumeration()
			symmetric = symmetric || kmipkit.ObjectType(objectType) == kmipkit.ObjectTypeSymmetricKey
		}
		attributes := constraint.Child(kmipkit.TagAttributes)
		algorithm, named := attributes.Child(kmipkit.TagCryptographicAlgorithm).AsEnumeration()
		if !symmetric || named && kmipkit.CryptographicAlgorithm(algorithm) != kmipkit.CryptographicAlgorithmAES {
			continue // it is about something else
		}
		if length, ok := attributes.Child(kmipkit.TagCryptographicLength).AsInteger(); ok {
			bits = max(bits, length)
		}
	}
	return bits, nil
}

func createAllowed(ctx context.Context, client *kmipkit.Client, bits int32) (kmipkit.ID, error) {
	shortest, err := shortestAES(ctx, client)
	if err != nil {
		return kmipkit.ID{}, err
	}
	if bits < shortest {
		return kmipkit.ID{}, fmt.Errorf("the server wants AES keys of %d bits, not %d", shortest, bits)
	}
	created, err := client.CreateAESKey(ctx, bits, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		return kmipkit.ID{}, err // it may still be refused: Constraint Violation
	}
	return created.UniqueIdentifier, nil
}
```

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `Constraints` | `*Item` | *Constraints* the server applies. An item with tag `TagConstraints`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
