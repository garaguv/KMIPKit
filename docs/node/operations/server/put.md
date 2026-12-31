# Put, sent by the server (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../../node.md): [every operation](../../operations.md).

The server sends a key, a certificate or another object without being
asked: a new one, or one that takes the place of another (*Put
Function*). The client answers that it has it, with nothing else, or
refuses it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `PutRequest` |
| Response | `PutResponse` |

<!-- /generated -->

## Basic example

A handler that stores the object that the server sends. Returning from
`onPut` accepts it: the library writes the answer.

```ts
import { Item, Refusal, ResultReason } from 'kmipkit';

const received = new Map<string, Item>();

await client.serve({
  onPut({ uniqueIdentifier, object }) {
    if (uniqueIdentifier == null || object == null) {
      throw new Refusal(ResultReason.INVALID_MESSAGE, 'no identifier or no object');
    }
    received.set(String(uniqueIdentifier), object);
    console.log('received', uniqueIdentifier);
  },
});
```

`client.serve` uses the connection of the client. If it is the server that
connects to the program, use a
[listener](../../server-requests.md#running-a-listener) with the same handler.

## Advanced example

A handler that accepts only symmetric keys, replaces the old key when the
server says so, and answers only when the new one is on the disk. If it
answered first and then failed, the server would believe that the client has
the key.

```ts
import { randomUUID } from 'node:crypto';
import { open, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { type Handler, type Identifier, PutFunction, PutRequest, Refusal, ResultReason, Tag, Version } from 'kmipkit';

class KeyFolder implements Handler {
  readonly #folder: string; // of this user only

  constructor(folder: string) {
    this.#folder = folder;
  }

  #path(identifier: Identifier | null | undefined): string {
    if (typeof identifier !== 'string') {
      throw new Refusal(ResultReason.INVALID_FIELD, 'an identifier is not a text');
    }
    // It comes from outside: it must not choose the folder.
    return join(this.#folder, Buffer.from(identifier).toString('hex'));
  }

  async onPut(request: PutRequest): Promise<void> {
    const { object } = request;
    if (object?.tag !== Tag.SYMMETRIC_KEY) {
      throw new Refusal(
        ResultReason.INVALID_OBJECT_TYPE,
        'only symmetric keys are stored here',
      );
    }
    const target = this.#path(request.uniqueIdentifier);
    const old =
      request.putFunction === PutFunction.REPLACE
        ? this.#path(request.replacedUniqueIdentifier)
        : target;

    // A new file that only this user can read. Better still: encrypt it before writing it.
    const temporary = join(this.#folder, randomUUID());
    // Any version will do (onMessage is told the real one): the bytes of a symmetric key
    // are the same in all.
    const material = object.keyBytes(Version.V2_1);
    try {
      const file = await open(temporary, 'wx', 0o600);
      try {
        await file.writeFile(material);
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(temporary, target); // all or nothing
      if (old !== target) await rm(old, { force: true }); // it may be new to this client
    } catch (error) {
      await rm(temporary, { force: true });
      throw error;
    } finally {
      material.fill(0);
    }
  }
  // Returning is the answer: from here on, the server counts on it.
}
```

If the disk fails, throwing is enough: the server gets a *General
Failure*, without the text of the error, and can send the key again.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | **Required.** *Unique Identifier* of the object. |
| `putFunction` | `PutFunction` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `replacedUniqueIdentifier` | `Identifier` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `object` | `Item \| ManagedObject` | **Required.** The object. An item whose tag is the type of the object. |
| `attributes` | `Attributes` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
