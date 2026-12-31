# Adjust Attribute (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server does the sum, so two programs that count on the same object
do not overwrite each other, as they would reading and then setting.
Numbers, intervals and dates are incremented and decremented; a number
or a Boolean is negated. One the object does not have counts as zero, or
false.

The amount is of the type of the attribute: *Integer*, *Long Integer*, *Big
Integer*, *Interval*, *Date Time* or *Date Time Extended*. A Date Time is
moved by seconds, and a Date Time Extended by microseconds; a server may
want an Interval to move a date.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.AdjustAttribute` |
| Request | `AdjustAttributeRequest` |
| Response | `AdjustAttributeResponse` |

<!-- /generated -->

## Basic example

Makes the *Protection Period* of a key 30 days longer. The server adds to
the value it has.

```go
func protectLonger(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	const days30 = 30 * 24 * 60 * 60 // seconds
	adjusted, err := client.AdjustAttribute(ctx, &kmipkit.AdjustAttributeRequest{
		UniqueIdentifier:   key,
		AttributeReference: kmipkit.NewAttributeReference(kmipkit.TagProtectionPeriod),
		AdjustmentType:     kmipkit.AdjustmentTypeIncrement,
		AdjustmentValue:    kmipkit.Interval(kmipkit.TagAdjustmentValue, days30),
	})
	if err != nil {
		return err
	}
	fmt.Println("adjusted:", adjusted.UniqueIdentifier)
	return nil
}
```

The *Adjustment Value* has the type of the attribute: an interval here.

## Advanced example

Takes some days off, and tells the value that is left. The answer of
*Adjust Attribute* does not have it, so both requests go in one message:
the second reads what the first left.

```go
func shortenProtection(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, days uint32,
) (time.Duration, error) {
	batch := client.NewBatch()
	adjust, err := batch.Add(&kmipkit.AdjustAttributeRequest{
		UniqueIdentifier:   key,
		AttributeReference: kmipkit.NewAttributeReference(kmipkit.TagProtectionPeriod),
		AdjustmentType:     kmipkit.AdjustmentTypeDecrement,
		AdjustmentValue:    kmipkit.Interval(kmipkit.TagAdjustmentValue, days*24*60*60),
	}, nil)
	if err != nil {
		return 0, err
	}
	var read kmipkit.GetAttributesResponse
	get, err := batch.Add(kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagProtectionPeriod)), &read)
	if err != nil {
		return 0, err
	}

	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		return 0, err
	}
	if err := results.Err(adjust); err != nil {
		return 0, err // the batch stopped here: nothing changed
	}
	if err := results.Err(get); err != nil {
		return 0, err
	}
	seconds, ok := read.Attributes.Get(kmipkit.TagProtectionPeriod).AsInterval()
	if !ok {
		return 0, fmt.Errorf("%v has no Protection Period", key)
	}
	return time.Duration(seconds) * time.Second, nil
}
```

A Boolean is changed with `AdjustmentTypeNegate` and no value.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `AttributeReference` | `*Item` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `TagAttributeReference`. |
| `AdjustmentType` | `AdjustmentType` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `AdjustmentValue` | `*Item` | *Adjustment Value*: by how much (one, if absent). An item with tag `TagAdjustmentValue`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
