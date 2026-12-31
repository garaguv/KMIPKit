# Delegated Login (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delegatedLogin` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

Gets a ticket that can only encrypt with one key, to give it to another
program.

```ts
import { Item, Operation, Tag } from 'kmipkit';

const right = Item.structure(
  Tag.RIGHT,
  Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.ENCRYPT)),
  Item.structure(
    Tag.OBJECTS,
    Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, key, client.version),
  ),
);
const ticket = (
  await client.delegatedLogin({ rights: Item.structure(Tag.RIGHTS, right) })
).ticket;
console.log(ticket.tag === Tag.TICKET);
```

A field that is missing from a right does not limit it: without *Objects*,
the ticket could encrypt with any key.

## Advanced example

A ticket for a job that runs on another machine: for one hour, it may
decrypt with one key a thousand times at most, and read the attributes of two.
The job uses the ticket from its own client.

```ts
import {
  Client,
  CredentialType,
  Item,
  Operation,
  type Options,
  Tag,
  UsageLimitsUnit,
} from 'kmipkit';

function right(operation: Operation, keys: string[], uses: number | null = null): Item {
  const allowed = Item.structure(Tag.RIGHT);
  if (uses !== null) {
    allowed.add(
      Item.structure(
        Tag.USAGE_LIMITS,
        Item.longInteger(Tag.USAGE_LIMITS_TOTAL, uses),
        Item.longInteger(Tag.USAGE_LIMITS_COUNT, uses),
        Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT),
      ),
    );
  }
  const identifiers = keys.map((each) =>
    Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, each, client.version),
  );
  allowed.add(
    Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, operation)),
  );
  allowed.add(Item.structure(Tag.OBJECTS, ...identifiers));
  return allowed;
}

async function ticketForJob(dataKey: string, oldKey: string): Promise<Item> {
  const rights = Item.structure(
    Tag.RIGHTS,
    right(Operation.DECRYPT, [dataKey], 1000),
    right(Operation.GET_ATTRIBUTES, [dataKey, oldKey]),
  );
  return (
    await client.delegatedLogin({
      rights,
      leaseTime: Item.interval(Tag.LEASE_TIME, 60 * 60),
    })
  ).ticket;
}

/** What the job does when it receives the ticket. */
async function openJobClient(jobOptions: Options, ticket: Item): Promise<Client> {
  const job = await Client.connect(jobOptions);
  await job.addCredential(
    Item.structure(
      Tag.CREDENTIAL,
      Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
      Item.structure(Tag.CREDENTIAL_VALUE, ticket),
    ),
  );
  return job;
}
```

The order of the fields in a right counts: limits, operations, objects. To
send the ticket to the other machine use a protected channel, as for a
password.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `leaseTime` | `Item` | *Lease Time*: how long the ticket should last. An item with tag `Tag.LEASE_TIME`. |
| `requestCount` | `number` | *Request Count*: how many requests may be made with the ticket. |
| `usageLimits` | `Item \| Given<types.UsageLimits>` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag.USAGE_LIMITS`. |
| `rights` | `Item \| Given<types.Rights>` | **Required.** *Rights* the ticket gives its holder. An item with tag `Tag.RIGHTS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Tag.TICKET`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
