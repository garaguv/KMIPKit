# Logout (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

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

```python
ticket = client.login().ticket
# ... the work that is done with the ticket ...
client.logout(ticket=ticket)
```

## Advanced example

Ends the ticket whatever happens in the work. If the ticket has already
expired, that is what was wanted, so it is not an error.

```python
from collections.abc import Iterator
from contextlib import contextmanager

from kmipkit import Item, ServerError
from kmipkit.constants import ResultReason, Tag


@contextmanager
def temporary_ticket(seconds: int) -> Iterator[Item]:
    ticket = client.login(lease_time=Item.interval(Tag.LEASE_TIME, seconds)).ticket
    try:
        yield ticket
    finally:
        try:
            client.logout(ticket=ticket)
        except ServerError as refused:
            if refused.result_reason != ResultReason.INVALID_TICKET:
                raise


with temporary_ticket(300) as ticket:
    print("ticket ready:", ticket.tag == Tag.TICKET)
```

*Logout* itself is sent with the credentials of `client`, not with the
ticket. How another client uses the ticket is in [Login](login.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item \| Structure \| None` | **Required.** *Ticket* to invalidate. An item with tag `Tag.TICKET`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
