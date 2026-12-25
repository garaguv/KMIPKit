# Logout (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Logout` |
| Request | `LogoutRequest` |
| Response | `LogoutResponse` |

<!-- /generated -->

## Basic example

Ends a ticket.

```go
func logout(ctx context.Context, client *kmipkit.Client, ticket *kmipkit.Item) error {
	_, err := client.Logout(ctx, &kmipkit.LogoutRequest{Ticket: ticket})
	return err // the answer has no fields
}
```

## Advanced example

For a `defer`: it ends the ticket whatever happened before. A ticket that
had already expired is what was wanted, so it is not an error. Anything
else is, because the ticket may still be good for who has it.

```go
func endTicket(ctx context.Context, client *kmipkit.Client, ticket *kmipkit.Item) error {
	// The context of the work may be cancelled by now.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err := client.Logout(ctx, &kmipkit.LogoutRequest{Ticket: ticket})
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonInvalidTicket {
		return nil
	}
	return err
}

func nightlyReport(ctx context.Context, client *kmipkit.Client, report func(ticket *kmipkit.Item) error) (err error) {
	login, err := client.Login(ctx, &kmipkit.LoginRequest{})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, endTicket(ctx, client, login.Ticket)) }()
	return report(login.Ticket)
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Ticket` | `*Item` | **Required.** *Ticket* to invalidate. An item with tag `TagTicket`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
