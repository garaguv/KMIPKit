# Check (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Check` |
| Request | `CheckRequest` |
| Response | `CheckResponse` |

<!-- /generated -->

## Basic example

Asks whether a key may encrypt. A server says no in one of two ways: with
the mask in the answer, as KMIP says, or with an error.

```go
func mayEncrypt(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (bool, error) {
	intended := kmipkit.CryptographicUsageMaskEncrypt
	checked, err := client.Check(ctx, &kmipkit.CheckRequest{
		UniqueIdentifier:       key,
		CryptographicUsageMask: &intended,
	})
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonIncompatibleCryptographicUsageMask {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A mask in the answer is a no, and one that does not name the key allows nothing.
	return checked.UniqueIdentifier != (kmipkit.ID{}) && checked.CryptographicUsageMask == nil, nil
}
```

## Advanced example

Finds a key by its name, checks it and reads it, in one message. Each
request acts on the object of the one before it (the *ID Placeholder*).
The batch stops at the first failure, so a key that may not be used is not
returned: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0
refuse the *Check*. KMIP has another answer for a use that is denied, a
success with the values denied and no identifier, after which the *Get* has
no object to read: look at the answer to the *Check* before using the key.

```go
func getToEncrypt(ctx context.Context, client *kmipkit.Client, name string) (*kmipkit.GetResponse, error) {
	previous := kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)
	intended := kmipkit.CryptographicUsageMaskEncrypt
	var found kmipkit.LocateResponse
	var checked kmipkit.CheckResponse
	var got kmipkit.GetResponse

	batch := client.NewBatch()
	// One at most: with more, there is no "previous object".
	locate, err := batch.Add(kmipkit.NewLocateRequest(kmipkit.WithName(name), kmipkit.WithMaximumItems(1)), &found)
	if err != nil {
		return nil, err
	}
	check, err := batch.Add(&kmipkit.CheckRequest{UniqueIdentifier: previous, CryptographicUsageMask: &intended}, &checked)
	if err != nil {
		return nil, err
	}
	get, err := batch.Add(kmipkit.NewGetRequest(previous), &got)
	if err != nil {
		return nil, err
	}
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		return nil, err
	}

	if err := results.Err(locate); err != nil {
		return nil, err
	}
	if len(found.UniqueIdentifiers) == 0 {
		return nil, fmt.Errorf("no key is called %q", name)
	}
	if err := results.Err(check); err != nil {
		return nil, fmt.Errorf("check %q: %w", name, err)
	}
	// A mask in the answer is a no, and one that does not name the key allows nothing.
	if checked.UniqueIdentifier == (kmipkit.ID{}) || checked.CryptographicUsageMask != nil {
		got.Wipe() // nothing, if the server follows KMIP
		return nil, fmt.Errorf("%q may not be used to encrypt", name)
	}
	if err := results.Err(get); err != nil {
		return nil, err
	}
	return &got, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `UsageLimitsCount` | `*int64` | *Usage Limits Count*: the amount of usage the client intends. |
| `CryptographicUsageMask` | `*CryptographicUsageMask` | *Cryptographic Usage Mask*: the uses the client intends. |
| `LeaseTime` | `*uint32` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `UsageLimitsCount` | `*int64` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `CryptographicUsageMask` | `*CryptographicUsageMask` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `LeaseTime` | `*uint32` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
