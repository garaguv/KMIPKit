# Delegated Login (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DelegatedLogin` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

A ticket that may only encrypt, and only with one key.

```go
func ticketToEncrypt(ctx context.Context, client *kmipkit.Client, key string) (*kmipkit.Item, error) {
	object, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, key, client.Version())
	if err != nil {
		return nil, err
	}
	login, err := client.DelegatedLogin(ctx, &kmipkit.DelegatedLoginRequest{
		Rights: kmipkit.Structure(kmipkit.TagRights,
			kmipkit.Structure(kmipkit.TagRight,
				kmipkit.Structure(kmipkit.TagOperations,
					kmipkit.Enumeration(kmipkit.TagOperation, kmipkit.OperationEncrypt)),
				kmipkit.Structure(kmipkit.TagObjects, object))),
	})
	if err != nil {
		return nil, err
	}
	return login.Ticket, nil
}
```

## Advanced example

A ticket for a partner that has to encrypt up to 100 files with one key,
and verify signatures with another without a limit. The partner uses it
from its own client.

```go
// right is one operation on one object, n times at most (0: no limit).
func right(version kmipkit.Version, operation kmipkit.Operation, key string, n int64) (*kmipkit.Item, error) {
	object, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, key, version)
	if err != nil {
		return nil, err
	}
	granted := kmipkit.Structure(kmipkit.TagRight)
	if n > 0 {
		granted.Add(kmipkit.Structure(kmipkit.TagUsageLimits,
			kmipkit.LongInteger(kmipkit.TagUsageLimitsTotal, n),
			kmipkit.LongInteger(kmipkit.TagUsageLimitsCount, n),
			kmipkit.Enumeration(kmipkit.TagUsageLimitsUnit, kmipkit.UsageLimitsUnitObject)))
	}
	granted.Add(kmipkit.Structure(kmipkit.TagOperations, kmipkit.Enumeration(kmipkit.TagOperation, operation)))
	granted.Add(kmipkit.Structure(kmipkit.TagObjects, object))
	return granted, nil
}

func delegate(ctx context.Context, client, partner *kmipkit.Client, filesKey, signingKey string) error {
	encrypt, err := right(client.Version(), kmipkit.OperationEncrypt, filesKey, 100)
	if err != nil {
		return err
	}
	verify, err := right(client.Version(), kmipkit.OperationSignatureVerify, signingKey, 0)
	if err != nil {
		return err
	}
	login, err := client.DelegatedLogin(ctx, &kmipkit.DelegatedLoginRequest{
		LeaseTime: kmipkit.Interval(kmipkit.TagLeaseTime, 3600),
		Rights:    kmipkit.Structure(kmipkit.TagRights, encrypt, verify),
	})
	if err != nil {
		return err
	}
	// From here on, at the partner's end.
	return partner.AddCredential(kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeTicket),
		kmipkit.Structure(kmipkit.TagCredentialValue, login.Ticket)))
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `LeaseTime` | `*Item` | *Lease Time*: how long the ticket should last. An item with tag `TagLeaseTime`. |
| `RequestCount` | `*int32` | *Request Count*: how many requests may be made with the ticket. |
| `UsageLimits` | `*Item` | *Usage Limits* for the operations performed with the ticket. An item with tag `TagUsageLimits`. |
| `Rights` | `*Item` | **Required.** *Rights* the ticket gives its holder. An item with tag `TagRights`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Ticket` | `*Item` | *Ticket*: the ticket. An item with tag `TagTicket`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
