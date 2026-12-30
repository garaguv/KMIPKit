# Login (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The client authenticates once, with its credentials, and gets a *Ticket*
to send instead of them. The request may limit its life: a date, a
number of requests, a kind of use.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.login` |
| Request | `LoginRequest` |
| Response | `LoginResponse` |

<!-- /generated -->

## Basic example

Gets a ticket and uses it, in place of the user and the password, in the
requests of another connection. `ticket_options` are the options of that
connection, without `username` and `password`.

```python
from kmipkit import Client, Item, Options
from kmipkit.constants import CredentialType, Tag


def open_with_ticket(ticket_options: Options) -> Client:
    ticket = client.login().ticket
    other = Client(ticket_options)
    other.add_credential(
        Item.structure(
            Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
            Item.structure(Tag.CREDENTIAL_VALUE, ticket),
        )
    )
    return other
```

From then on, every request of the new client has the ticket. Treat the
ticket as a password.

## Advanced example

A session that ends by itself: the ticket is good for ten minutes and a
hundred requests, and it is closed at the end of the `with` block, whatever
happens inside.

```python
from collections.abc import Iterator
from contextlib import contextmanager

from kmipkit import Client, Item, Options
from kmipkit.constants import CredentialType, Tag


@contextmanager
def session(ticket_options: Options) -> Iterator[Client]:
    ticket = client.login(
        lease_time=Item.interval(Tag.LEASE_TIME, 10 * 60),
        request_count=100,
    ).ticket
    try:
        with Client(ticket_options) as limited:
            limited.add_credential(
                Item.structure(
                    Tag.CREDENTIAL,
                    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
                    Item.structure(Tag.CREDENTIAL_VALUE, ticket),
                )
            )
            yield limited
    finally:
        client.logout(ticket=ticket)


with session(options) as limited:
    print(limited.get_attributes(key).attributes.name)
```

*Logout* is sent by the client that logged in, so it does not spend a
request of the ticket.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `Item \| Structure \| None` | *Lease Time*: how long the ticket should last. An item with tag `Tag.LEASE_TIME`. |
| `request_count` | `int \| None` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `Item \| Structure \| None` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag.USAGE_LIMITS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Tag.TICKET`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **The ticket may not be what authenticates**: Cosmian KMS 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 give a ticket, and also do the request without any credential.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
