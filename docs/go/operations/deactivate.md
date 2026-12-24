# Deactivate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

Ends the use of a key.

```go
func deactivateKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	deactivated, err := client.Deactivate(ctx, &kmipkit.DeactivateRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}
	fmt.Println("deactivated:", deactivated.UniqueIdentifier)
	return nil
}
```

## Advanced example

With the reason, for who reads the records later, and a look at the state
to be sure that the key is out of use.

```go
func deactivateBecause(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, why string) error {
	if _, err := client.Deactivate(ctx, &kmipkit.DeactivateRequest{
		UniqueIdentifier: key,
		DeactivationReason: kmipkit.Structure(kmipkit.TagDeactivationReason,
			kmipkit.Enumeration(kmipkit.TagDeactivationReasonCode, kmipkit.DeactivationReasonCodeUnspecified),
			kmipkit.Text(kmipkit.TagDeactivationMessage, why)),
	}); err != nil {
		return err
	}

	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return err
	}
	state, _ := read.Attributes.Get(kmipkit.TagState).AsEnumeration()
	if kmipkit.State(state) != kmipkit.StateDeactivated {
		return fmt.Errorf("%v is %v, not Deactivated", key, kmipkit.State(state))
	}
	return nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* of the object to deactivate. |
| `DeactivationReason` | `*Item` | *Deactivation Reason*. An item with tag `TagDeactivationReason`. |
| `DeactivationDate` | `*int64` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
