# Logout (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.logout` |
| Request | `LogoutRequest` |
| Response | `LogoutResponse` |

<!-- /generated -->

## Basic example

Ends a ticket before its time.

```ts
const ticket = (await client.login()).ticket;
// ... the work that is done with the ticket ...
await client.logout({ ticket });
```

## Advanced example

Ends the ticket whatever happens in the work. If the ticket has already
expired, that is what was wanted, so it is not an error.

```ts
import { Item, ResultReason, ServerError, Tag } from 'kmipkit';

/** Runs `body` with a ticket that is not valid any more when it ends. */
async function withTicket<T>(
  seconds: number,
  body: (ticket: Item) => Promise<T>,
): Promise<T> {
  const { ticket } = await client.login({
    leaseTime: Item.interval(Tag.LEASE_TIME, seconds),
  });
  try {
    return await body(ticket);
  } finally {
    try {
      await client.logout({ ticket });
    } catch (error) {
      // Its time ended before: there is nothing to close.
      const ended =
        error instanceof ServerError &&
        error.resultReason === ResultReason.INVALID_TICKET;
      if (!ended) throw error;
    }
  }
}

await withTicket(300, async (ticket) => {
  console.log('ticket ready:', ticket.tag === Tag.TICKET);
});
```

*Logout* itself is sent with the credentials of `client`, not with the
ticket. How another client uses the ticket is in [Login](login.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item \| Given<types.Ticket>` | **Required.** *Ticket* to invalidate. An item with tag `Tag.TICKET`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
