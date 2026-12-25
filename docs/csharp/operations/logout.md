# Logout (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Logout` |
| Request | `LogoutRequest` |
| Response | `LogoutResponse` |

<!-- /generated -->

## Basic example

Ends a ticket. From then on the server refuses it.

```csharp
Item ticket = client.Login(new LoginRequest()).Ticket!;
client.Logout(new LogoutRequest().WithTicket(ticket));
Console.WriteLine("the ticket has ended");
```

## Advanced example

A ticket that ends with the block that uses it, also when the block fails. A
ticket that ended before by itself is not an error here.

```csharp
static void WithSession(Client client, Action<Item> work)
{
    Item ticket = client.Login(new LoginRequest()).Ticket!;
    try
    {
        work(ticket);
    }
    finally
    {
        Logout(client, ticket);
    }
}

static void Logout(Client client, Item ticket)
{
    try
    {
        client.Logout(new LogoutRequest().WithTicket(ticket));
    }
    catch (KmipServerException refused) when (refused.ResultReason == ResultReason.InvalidTicket)
    {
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
| `Ticket` | `Item?` | **Required.** *Ticket* to invalidate. An item with tag `Tag.Ticket`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
