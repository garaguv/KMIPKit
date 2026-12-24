# Delete Attribute (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DeleteAttribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

Removes an attribute, with every value it has, by its tag.

```go
func removeContact(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	deleted, err := client.DeleteAttribute(ctx,
		kmipkit.NewDeleteAttributeRequest(key, kmipkit.TagContactInformation))
	if err != nil {
		return err
	}
	fmt.Println(deleted.UniqueIdentifier, "has no contact now")
	return nil
}
```

## Advanced example

Removes one name of a key and leaves the others. The value goes in
*Current Attribute*, which the shortcut does not have. The names are read
first, so that the key is not left without any.

```go
func removeName(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, name string) error {
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagName)))
	if err != nil {
		return err
	}
	if len(read.Attributes.All(kmipkit.TagName)) < 2 {
		return fmt.Errorf("%q may be the only name of %v", name, key)
	}
	_, err = client.DeleteAttribute(ctx, &kmipkit.DeleteAttributeRequest{
		UniqueIdentifier: key,
		CurrentAttribute: kmipkit.Name(name), // this value alone
	})
	return err
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CurrentAttribute` | `*Item` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `AttributeReference` | `*Item` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `TagAttributeReference`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
