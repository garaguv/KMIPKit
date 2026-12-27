# Revoke (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

In KMIP 2.0 and 2.1, the *Revocation Reason* decides what happens:
*Key Compromise* or *CA Compromise* makes the object Compromised; any
other reason makes it Deactivated. In KMIP 3.0 it always makes it
Compromised, and *Deactivate* is the operation for a key that is
no longer needed.

A key that is Deactivated or Compromised protects nothing new. Whether
it still decrypts or verifies what it protected is the server's policy.

> [!WARNING]
> **There is no way back**: a revoked object is not activated again, and what it
> encrypted may stop being readable. Check the server's policy, and encrypt
> again with the new key before revoking the old one.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Revoke` |
| Request | `RevokeRequest` |
| Response | `RevokeResponse` |

<!-- /generated -->

## Basic example

A key that is no longer needed. The reason is kept with the key, and the
message is for who reads the records later.

```go
func revokeUnused(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
		Message: "the service was closed",
	}.Item()
	revoked, err := client.Revoke(ctx, kmipkit.NewRevokeRequest(key, reason))
	if err != nil {
		return err
	}
	fmt.Println("revoked:", revoked.UniqueIdentifier)
	return nil
}
```

That leaves the key Deactivated in KMIP 2.0 and 2.1. In KMIP 3.0 it would
be Compromised: use [Deactivate](deactivate.md) there.

## Advanced example

A key that somebody else may have. The request says since when, so that
what was signed or encrypted before that date can still be trusted. The
state is read after it, to be sure.

```go
func revokeCompromised(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, since time.Time, incident string,
) error {
	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeKeyCompromise,
		Message: "incident " + incident,
	}.Item()
	if _, err := client.Revoke(ctx, kmipkit.NewRevokeRequest(key, reason,
		kmipkit.WithCompromisedAt(since.Unix()))); err != nil {
		return err
	}

	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagState),
		kmipkit.WithAttributeReference(kmipkit.TagCompromiseOccurrenceDate)))
	if err != nil {
		return err
	}
	state, _ := read.Attributes.Get(kmipkit.TagState).AsEnumeration()
	if kmipkit.State(state) != kmipkit.StateCompromised {
		return fmt.Errorf("%v is %v, not Compromised", key, kmipkit.State(state))
	}
	if date, ok := read.Attributes.Get(kmipkit.TagCompromiseOccurrenceDate).AsDateTime(); ok {
		fmt.Printf("%v: do not trust what it protected after %v\n", key, date)
	}
	return nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to revoke. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `RevocationReason` | `*Item` | *Revocation Reason*. Required in KMIP 2.x. An item with tag `TagRevocationReason`. |
| `CompromiseOccurrenceDate` | `*int64` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
