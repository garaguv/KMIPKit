# Login (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The client authenticates once, with its credentials, and gets a *Ticket*
to send instead of them. The request may limit its life: a date, a
number of requests, a kind of use.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Login` |
| Request | `LoginRequest` |
| Response | `LoginResponse` |

<!-- /generated -->

## Basic example

Gets a ticket and gives it to another client, which sends it with every
request from then on.

```go
// useTicket logs in with client. worker was connected without credentials.
func useTicket(ctx context.Context, client, worker *kmipkit.Client) error {
	login, err := client.Login(ctx, &kmipkit.LoginRequest{})
	if err != nil {
		return err
	}
	return worker.AddCredential(kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeTicket),
		kmipkit.Structure(kmipkit.TagCredentialValue, login.Ticket)))
}
```

A credential added to a client stays with it until it is closed.

## Advanced example

A ticket for one task: it lasts ten minutes and 50 requests at most, and it
ends with the task, also if the task fails or panics.

```go
func withTicket(ctx context.Context, client, worker *kmipkit.Client, task func(*kmipkit.Client) error) (err error) {
	requests := int32(50)
	login, err := client.Login(ctx, &kmipkit.LoginRequest{
		LeaseTime:    kmipkit.Interval(kmipkit.TagLeaseTime, 600), // seconds
		RequestCount: &requests,
	})
	if err != nil {
		return err
	}
	defer func() {
		// With a context of its own: the one of the task may be cancelled.
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, failed := client.Logout(end, &kmipkit.LogoutRequest{Ticket: login.Ticket}); failed != nil {
			err = errors.Join(err, fmt.Errorf("the ticket was not ended: %w", failed))
		}
	}()

	ticket := kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeTicket),
		kmipkit.Structure(kmipkit.TagCredentialValue, login.Ticket))
	if err := worker.AddCredential(ticket); err != nil {
		return err
	}
	// Runs before the Logout above: worker stops sending the ticket.
	defer worker.RemoveCredential(ticket)
	return task(worker)
}
```

`worker` can be used again after that, without the ticket.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `LeaseTime` | `*Item` | *Lease Time*: how long the ticket should last. An item with tag `TagLeaseTime`. |
| `RequestCount` | `*int32` | *Request Count*: how many requests may be made with the ticket. |
| `UsageLimits` | `*Item` | *Usage Limits* for the operations performed with the ticket. An item with tag `TagUsageLimits`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Ticket` | `*Item` | *Ticket*: the ticket. An item with tag `TagTicket`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **The ticket may not be what authenticates**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 give a ticket, and also do the request without any credential.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
