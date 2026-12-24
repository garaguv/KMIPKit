# Get Attribute List (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.GetAttributeList` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

Prints which attributes an object has.

```go
func listAttributes(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	list, err := client.GetAttributeList(ctx, &kmipkit.GetAttributeListRequest{UniqueIdentifier: id})
	if err != nil {
		return err
	}
	for _, reference := range list.AttributeReferences {
		if tag, ok := reference.AsEnumeration(); ok {
			fmt.Println(kmipkit.Tag(tag)) // Cryptographic Length
			continue
		}
		// An attribute of a vendor: named by the vendor and the name.
		vendor, _ := reference.Child(kmipkit.TagVendorIdentification).AsText()
		name, _ := reference.Child(kmipkit.TagAttributeName).AsText()
		fmt.Printf("%s: %s\n", vendor, name)
	}
	return nil
}
```

## Advanced example

Gives an object a contact only if nobody gave it one. The value that is
there is not read and not replaced.

```go
func contactIfMissing(
	ctx context.Context, client *kmipkit.Client, id kmipkit.ID, contact string,
) (added bool, err error) {
	list, err := client.GetAttributeList(ctx, &kmipkit.GetAttributeListRequest{UniqueIdentifier: id})
	if err != nil {
		return false, err
	}
	for _, reference := range list.AttributeReferences {
		if tag, ok := reference.AsEnumeration(); ok && kmipkit.Tag(tag) == kmipkit.TagContactInformation {
			return false, nil
		}
	}
	// Add, not Set: if another program adds one meanwhile, the server
	// refuses this one instead of replacing the other.
	if _, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id,
		kmipkit.Text(kmipkit.TagContactInformation, contact))); err != nil {
		return false, err
	}
	return true, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |
| `AttributeReferences` | `[]*Item` | *Attribute Reference*: the attributes the object has. Items with tag `TagAttributeReference`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
