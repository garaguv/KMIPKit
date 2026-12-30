# Login (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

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

Gets a ticket and adds it to the client, which sends it with every request
from then on.

```csharp
Item ticket = client.Login(new LoginRequest()).Ticket!;
client.AddCredential(Item.Structure(Tag.Credential,
    Item.Enumeration(Tag.CredentialType, CredentialType.Ticket),
    Item.Structure(Tag.CredentialValue, ticket)));
Console.WriteLine($"{(client.Locate().Send().UniqueIdentifiers ?? []).Count} objects");
```

The server has to know who asks for the ticket: by the certificate of the
connection or by a [user name and
password](../connecting.md#user-names-passwords-and-other-credentials).

## Advanced example

A ticket for one short task: it lasts ten minutes and serves for twenty
requests, so it is worth little if somebody copies it. The task runs on
another client, and the ticket ends with the task, whatever happens.

```csharp
static void WithTicket(Client login, Client worker, Action<Client> task)
{
    Item ticket = login.Login(new LoginRequest()
        .WithLeaseTime(Item.Interval(Tag.LeaseTime, (uint)TimeSpan.FromMinutes(10).TotalSeconds))
        .WithRequestCount(20)).Ticket!;
    Item credential = Item.Structure(Tag.Credential,
        Item.Enumeration(Tag.CredentialType, CredentialType.Ticket),
        Item.Structure(Tag.CredentialValue, ticket));
    try
    {
        worker.AddCredential(credential);
        task(worker);
    }
    finally
    {
        worker.RemoveCredential(credential);
        login.Logout(new LogoutRequest().WithTicket(ticket));
    }
}
```

`worker` stops sending the ticket before it ends: the client can be used
again. *Logout* is sent by the client that logged in, so it does not spend a
request of the ticket.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `LeaseTime` | `Item?` | *Lease Time*: how long the ticket should last. An item with tag `Tag.LeaseTime`. |
| `RequestCount` | `int?` | *Request Count*: how many requests may be made with the ticket. |
| `UsageLimits` | `Item?` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag.UsageLimits`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Ticket` | `Item?` | *Ticket*: the ticket. An item with tag `Tag.Ticket`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **The ticket may not be what authenticates**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 give a ticket, and also do the request without any credential.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
