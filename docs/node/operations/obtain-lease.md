# Obtain Lease (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.obtainLease` |
| Request | `ObtainLeaseRequest` |
| Response | `ObtainLeaseResponse` |

<!-- /generated -->

## Basic example

Asks how long the program may go on using a key it has read.

```ts
const lease = await client.obtainLease({ uniqueIdentifier: key });
const changed = new Date(Number(lease.lastChangeDate) * 1000);
console.log(
  `use it for ${lease.leaseTime} seconds; last changed on ${changed.toISOString()}`,
);
```

## Advanced example

A copy of the key in memory that respects the lease. While the lease lasts,
nothing is sent. When it ends, the program asks for another, and reads the
key again only if it changed in the meantime.

```ts
import { Client } from 'kmipkit';

class LeasedKey {
  readonly #client: Client;
  readonly #identifier: string;
  #material: Buffer | undefined;
  #changed: number | bigint = 0;
  #expires = 0;

  constructor(server: Client, identifier: string) {
    this.#client = server;
    this.#identifier = identifier;
  }

  async material(): Promise<Buffer> {
    if (this.#material !== undefined && performance.now() < this.#expires) {
      return this.#material;
    }
    const asked = performance.now(); // before asking: the lease runs from then
    const lease = await this.#client.obtainLease({
      uniqueIdentifier: this.#identifier,
    });
    if (this.#material === undefined || lease.lastChangeDate !== this.#changed) {
      const got = await this.#client.get(this.#identifier);
      this.#material = got.object.keyBytes(this.#client.version);
      this.#changed = lease.lastChangeDate;
    }
    // Zero means that there is no limit.
    this.#expires = lease.leaseTime === 0 ? Infinity : asked + lease.leaseTime * 1000;
    if (performance.now() >= this.#expires) {
      throw new Error('the lease ended before the key arrived');
    }
    return this.#material;
  }
}

const leased = new LeasedKey(client, key);
console.log((await leased.material()).length, 'bytes');
```

If the server refuses the lease, the error goes out of `material` and the
old copy is not used, which is what a lease is for.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |
| `leaseTime` | `number` | *Lease Time*: how long the client may use the object, in seconds. |
| `lastChangeDate` | `bigint` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
