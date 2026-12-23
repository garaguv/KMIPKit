# Login (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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
requests of another connection. `ticketOptions` are the options of that
connection, without `username` and `password`.

```ts
import { Client, CredentialType, Item, type Options, Tag } from 'kmipkit';

async function openWithTicket(ticketOptions: Options): Promise<Client> {
  const ticket = (await client.login()).ticket;
  const other = await Client.connect(ticketOptions);
  await other.addCredential(
    Item.structure(
      Tag.CREDENTIAL,
      Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
      Item.structure(Tag.CREDENTIAL_VALUE, ticket),
    ),
  );
  return other;
}
```

From then on, every request of the new client has the ticket. Treat the
ticket as a password.

## Advanced example

A session that ends by itself: the ticket is good for ten minutes and a
hundred requests, and it is closed when `body` ends, whatever happens
inside.

```ts
import { Client, CredentialType, Item, type Options, Tag } from 'kmipkit';

/** Runs `body` with a client that has a ticket and nothing else. */
async function session<T>(
  ticketOptions: Options,
  body: (limited: Client) => Promise<T>,
): Promise<T> {
  const { ticket } = await client.login({
    leaseTime: Item.interval(Tag.LEASE_TIME, 10 * 60),
    requestCount: 100,
  });
  try {
    const limited = await Client.connect(ticketOptions);
    try {
      limited.addCredential(
        Item.structure(
          Tag.CREDENTIAL,
          Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
          Item.structure(Tag.CREDENTIAL_VALUE, ticket.clone()),
        ),
      );
      return await body(limited);
    } finally {
      await limited.close();
    }
  } finally {
    await client.logout({ ticket });
  }
}

await session(options, async (limited) => {
  console.log((await limited.getAttributes(key)).attributes.name);
});
```

`clone` makes a copy of the ticket, because an item belongs to the structure
it is put in. *Logout* is sent by the client that logged in, so it does not
spend a request of the ticket.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `leaseTime` | `Item` | *Lease Time*: how long the ticket should last. An item with tag `LeaseTime`. |
| `requestCount` | `number` | *Request Count*: how many requests may be made with the ticket. |
| `usageLimits` | `Item` | *Usage Limits* for the operations performed with the ticket. An item with tag `UsageLimits`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Ticket`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **Few servers have it**: most authenticate with the certificate of the TLS connection.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
