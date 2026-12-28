# Modify Attribute (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ModifyAttribute` |
| Request | `ModifyAttributeRequest` |
| Response | `ModifyAttributeResponse` |

<!-- /generated -->

## Basic example

Changes an attribute that has one value.

```go
func changeContact(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, contact string) error {
	modified, err := client.ModifyAttribute(ctx, kmipkit.NewModifyAttributeRequest(key,
		kmipkit.Text(kmipkit.TagContactInformation, contact)))
	if err != nil {
		return err // also if the key had no contact
	}
	fmt.Println("contact of", modified.UniqueIdentifier, "is now", contact)
	return nil
}
```

## Advanced example

Changes one name of a key that has several. The current name says which
one, so it also fails if another program changed it first: two programs do
not overwrite each other.

```go
func renameKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, from, to string) error {
	_, err := client.ModifyAttribute(ctx, kmipkit.NewModifyAttributeRequest(key, kmipkit.Name(to),
		kmipkit.WithReplacing(kmipkit.Name(from))))
	var failure *kmipkit.Error
	if errors.As(err, &failure) {
		switch failure.ResultReason {
		case kmipkit.ResultReasonAttributeNotFound, kmipkit.ResultReasonAttributeInstanceNotFound:
			return fmt.Errorf("%v is not called %q any more: %w", key, from, err)
		case kmipkit.ResultReasonNonUniqueNameAttribute:
			return fmt.Errorf("another object is called %q: %w", to, err)
		}
	}
	return err
}
```

Any other error is returned as it is. If `from` cannot be a name (it has a zero
byte, or is not UTF-8), nothing is sent, from 1.6.0 on: without the current name
the server would change whichever the key has.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CurrentAttribute` | `*Item` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `NewAttribute` | `*Item` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
