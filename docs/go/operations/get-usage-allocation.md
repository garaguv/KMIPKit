# Get Usage Allocation (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

A key with *Usage Limits* may protect only so many bytes or operations.
A program that uses its own copy of the key asks here for a part of what
is left, and the server takes it off the total.

It is not needed when the server does the work: *Encrypt* and *Sign*
take from the limit themselves.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.GetUsageAllocation` |
| Request | `GetUsageAllocationRequest` |
| Response | `GetUsageAllocationResponse` |

<!-- /generated -->

## Basic example

Reserves 1000 units of a key that has *Usage Limits*.

```go
func reserve(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	reserved, err := client.GetUsageAllocation(ctx, &kmipkit.GetUsageAllocationRequest{
		UniqueIdentifier: key,
		UsageLimitsCount: 1000, // bytes or objects, as the key says
	})
	if err != nil {
		return err // nothing was reserved
	}
	fmt.Println("1000 units of", reserved.UniqueIdentifier, "are ours")
	return nil
}
```

## Advanced example

A key for one gigabyte, used by a program that encrypts with its own copy.
It reserves 16 MiB at a time, so it sends few requests and loses little if
it stops. When the limit is spent, it has to change to another key.

```go
func createLimitedKey(ctx context.Context, client *kmipkit.Client) (kmipkit.ID, error) {
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt,
		kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagActivationDate, time.Now())),
		kmipkit.WithAttribute(kmipkit.Structure(kmipkit.TagUsageLimits,
			kmipkit.LongInteger(kmipkit.TagUsageLimitsTotal, 1<<30),
			kmipkit.Enumeration(kmipkit.TagUsageLimitsUnit, kmipkit.UsageLimitsUnitByte))))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return created.UniqueIdentifier, nil
}

var errSpent = errors.New("the key is spent: use another")

// allowance is what is left of the last block reserved, in bytes.
type allowance struct{ left int64 }

// take must be called before encrypting n bytes.
func (a *allowance) take(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, n int64) error {
	const block = 16 << 20
	if a.left < n {
		count := max(block, n-a.left)
		_, err := client.GetUsageAllocation(ctx, &kmipkit.GetUsageAllocationRequest{
			UniqueIdentifier: key, UsageLimitsCount: count})
		var failure *kmipkit.Error
		if errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonUsageLimitExceeded {
			return errSpent
		}
		if err != nil {
			return err
		}
		a.left += count
	}
	a.left -= n
	return nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object whose usage is reserved. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `UsageLimitsCount` | `int64` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
