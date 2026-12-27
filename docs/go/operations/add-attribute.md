# Add Attribute (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.AddAttribute` |
| Request | `AddAttributeRequest` |
| Response | `AddAttributeResponse` |

<!-- /generated -->

## Basic example

Gives a key a second name. The first one stays.

```go
func addName(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, name string) error {
	added, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(key, kmipkit.Name(name)))
	if err != nil {
		return err
	}
	fmt.Println(added.UniqueIdentifier, "is also called", name)
	return nil
}
```

`kmipkit.Name` writes the name in the form of the connection's version.

## Advanced example

An attribute of the program's own, for what KMIP has no attribute for. It
is named by who defines it (the *Vendor Identification*) and by its name,
so it does not clash with those of other programs.

```go
func tagWithCostCenter(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, costCenter string) error {
	name := kmipkit.VendorAttributeName{VendorIdentification: "example.com", AttributeName: "cost-center"}
	attribute, err := kmipkit.VendorAttributeItem(name, costCenter)
	if err != nil {
		return err
	}
	if _, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(key, attribute)); err != nil {
		return err
	}

	// Read it back: it is asked for by the same name.
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(name)))
	if err != nil {
		return err
	}
	stored, ok := read.Attributes.VendorAttribute(name).AsText()
	if !ok || stored != costCenter {
		return fmt.Errorf("the server did not keep %s of %v", name.AttributeName, key)
	}
	return nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to add the attribute to. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `NewAttribute` | `*Item` | **Required.** *New Attribute*: the attribute to add. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
