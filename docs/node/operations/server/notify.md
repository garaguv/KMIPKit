# Notify, sent by the server (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../../node.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `NotifyRequest` |
| Response | `NotifyResponse` |

<!-- /generated -->

## Basic example

A handler that prints what changed in an object.

```ts
await client.serve({
  onNotify(request) {
    console.log(request.uniqueIdentifier, 'changed:');
    for (const attribute of request.attributes ?? []) {
      console.log('  now', attribute.describe());
    }
    for (const reference of request.deletedAttributes ?? []) {
      console.log('  deleted', reference.describe());
    }
  },
});
```

For a server that connects to the program, give the handler to a
[listener](../../server-requests.md#running-a-listener).

## Advanced example

Keeps in order a copy of the keys in memory. The handler only drops the key
that changed, which takes no time, and the program reads it again the next
time it needs it, with another connection.

```ts
import { Client, type Handler, NotifyRequest } from 'kmipkit';

class KeyCache implements Handler {
  readonly #reading: Client; // not the one that serves: that one is busy
  readonly #keys = new Map<string, Buffer>();
  #changes = 0;

  constructor(reading: Client) {
    this.#reading = reading;
  }

  onNotify(request: NotifyRequest): void {
    this.#changes += 1;
    this.#keys.delete(String(request.uniqueIdentifier));
  }

  async get(identifier: string): Promise<Buffer> {
    const kept = this.#keys.get(identifier);
    if (kept !== undefined) return kept;
    const before = this.#changes;
    const { object } = await this.#reading.get(identifier);
    const material = object.keyBytes(this.#reading.version);
    // Do not keep it if something changed while it was being read.
    if (this.#changes === before) this.#keys.set(identifier, material);
    return material;
  }
}

function start(serving: Client, reading: Client): KeyCache {
  const cache = new KeyCache(reading);
  // It ends when the server closes the connection: the program goes on meanwhile.
  serving
    .serve(cache)
    .catch((error: unknown) => console.error('no more changes:', error));
  return cache;
}
```

A change can be lost if the connection is down when it happens. Empty the
cache when you connect again.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | **Required.** *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `deletedAttributes` | `readonly Item[]` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
