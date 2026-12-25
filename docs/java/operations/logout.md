# Logout (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.logout` |
| Request | `LogoutRequest` |
| Response | `LogoutResponse` |

<!-- /generated -->

## Basic example

Ends a ticket. From then on the server refuses it.

```java
Item ticket = client.login(new LoginRequest()).ticket();
client.logout(new LogoutRequest().ticket(ticket));
System.out.println("the ticket has ended");
```

## Advanced example

A ticket that ends with the block that uses it, also when the block fails. A
ticket that ended before by itself is not an error here.

```java
static void withSession(Client client, java.util.function.Consumer<Item> work) {
    Item ticket = client.login(new LoginRequest()).ticket();
    try {
        work.accept(ticket);
    } finally {
        logout(client, ticket);
    }
}

static void logout(Client client, Item ticket) {
    try {
        client.logout(new LogoutRequest().ticket(ticket));
    } catch (KmipServerException refused) {
        if (refused.resultReason() != ResultReason.INVALID_TICKET) {
            throw refused;
        }
        // It had expired, or had no requests left: there is nothing to end.
    }
}
```

`work` gives the ticket to the clients that need it
([Login](login.md#advanced-example)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | **Required.** *Ticket* to invalidate. An item with tag `Tag.TICKET`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
