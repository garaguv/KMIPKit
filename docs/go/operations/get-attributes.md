# Get Attributes (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.GetAttributes` |
| Request | `GetAttributesRequest` |
| Response | `GetAttributesResponse` |

<!-- /generated -->

## Basic example

Reads some attributes of a key, by their tags.

```go
func describeKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagName),
		kmipkit.WithAttributeReference(kmipkit.TagState),
		kmipkit.WithAttributeReference(kmipkit.TagCryptographicLength)))
	if err != nil {
		return err
	}
	if name, ok := read.Attributes.Name(); ok {
		fmt.Println("name:", name)
	}
	if state, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok {
		fmt.Println("state:", kmipkit.State(state))
	}
	if bits, ok := read.Attributes.Get(kmipkit.TagCryptographicLength).AsInteger(); ok {
		fmt.Println("bits:", bits)
	}
	return nil
}
```

## Advanced example

Every attribute of an object, for an inventory or to find out why it
cannot be used. One the library cannot read is set apart instead of
failing the call. The second function reads an attribute of the program's
own, named by its vendor and its name.

```go
func printAttributes(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	var read kmipkit.GetAttributesResponse
	// No attribute is named: all of them.
	if err := client.SendWith(ctx, kmipkit.NewGetAttributesRequest(id), &read,
		&kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}); err != nil {
		return err
	}
	for n := range read.Attributes.Len() {
		fmt.Println(read.Attributes.At(n)) // its name and its value
	}
	for _, unread := range read.UnreadAttributes {
		fmt.Println("not as KMIP defines it:", unread.Tag)
	}
	return nil
}

func tierOf(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) (string, error) {
	reference := kmipkit.Structure(kmipkit.TagAttributeReference,
		kmipkit.Text(kmipkit.TagVendorIdentification, "example"),
		kmipkit.Text(kmipkit.TagAttributeName, "tier"))
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(reference)))
	if err != nil {
		return "", err
	}
	tier, _ := read.Attributes.Get(kmipkit.TagAttribute).Child(kmipkit.TagAttributeValue).AsText()
	return tier, nil // "" if the object does not have it
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `AttributeReferences` | `[]*Item` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `TagAttributeReference`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |
| `Attributes` | `*Attributes` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
