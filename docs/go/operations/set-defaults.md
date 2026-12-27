# Set Defaults (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.SetDefaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

Makes 256 bits the length of every symmetric key that is asked for without
one.

```go
func default256(ctx context.Context, client *kmipkit.Client) error {
	_, err := client.SetDefaults(ctx, &kmipkit.SetDefaultsRequest{
		DefaultsInformation: kmipkit.Structure(kmipkit.TagDefaultsInformation,
			kmipkit.Structure(kmipkit.TagObjectDefaults,
				kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey),
				kmipkit.Structure(kmipkit.TagAttributes,
					kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
					kmipkit.Integer(kmipkit.TagCryptographicLength, 256)))),
	})
	return err // the answer has no fields
}
```

## Advanced example

Changes the defaults of one object type and keeps those of the others.
*Query* reads them, and all of them are written back.

```go
func replaceDefaults(
	ctx context.Context, client *kmipkit.Client, objectType kmipkit.ObjectType, attributes ...*kmipkit.Item,
) error {
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryDefaultsInformation},
	})
	if err != nil {
		return err
	}
	var defaults []*kmipkit.Item
	for _, current := range answer.DefaultsInformation.Children(kmipkit.TagObjectDefaults) {
		// Keep the others; this one is written anew.
		if of, _ := current.Child(kmipkit.TagObjectType).AsEnumeration(); kmipkit.ObjectType(of) != objectType {
			defaults = append(defaults, current)
		}
	}
	defaults = append(defaults, kmipkit.Structure(kmipkit.TagObjectDefaults,
		kmipkit.Enumeration(kmipkit.TagObjectType, objectType),
		kmipkit.Structure(kmipkit.TagAttributes, attributes...)))
	_, err = client.SetDefaults(ctx, &kmipkit.SetDefaultsRequest{
		DefaultsInformation: kmipkit.Structure(kmipkit.TagDefaultsInformation, defaults...),
	})
	return err
}

func defaultSecretUsage(ctx context.Context, client *kmipkit.Client) error {
	return replaceDefaults(ctx, client, kmipkit.ObjectTypeSecretData,
		kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey))
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `DefaultsInformation` | `*Item` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `TagDefaultsInformation`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
