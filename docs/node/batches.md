# Batches and asynchronous operations

Part of the [Node.js guide](../node.md).

A KMIP message carries one or more requests, which the server performs in
order and answers in one message. That saves round trips, and lets a request
act on what the one before it made. The program is
[`batch.ts`](../../bindings/node/examples/batch.ts), which prints:

<!-- node-output: batch -->
```text
one message created fake-2 and returned its 32 bytes
destroy: done
get after destroy: refused (KMIP server: Get refused (Object Destroyed): "fake-2 is destroyed")
```

| To | Read |
|---|---|
| Build, send and read a batch | [Several requests in one message](#several-requests-in-one-message) |
| Know what a failed request does to the others | [Each request has its own outcome](#each-request-has-its-own-outcome) |
| Use what one request made in the next | [Chaining requests](#chaining-requests) |
| Change the key under data without seeing the data | [Keeping an output on the server](#keeping-an-output-on-the-server-ephemeral) |
| Let the server answer later | [Asynchronous operations](#asynchronous-operations) |

A batch is one message. To send many requests at once, each with its own
answer as soon as it comes, use an [`AsyncPool`](concurrency.md).

## Several requests in one message

`client.batch()` makes one; an `AsyncPool` has it too. Every operation is a method
of it, which adds its request and gives a `Receipt`:

```ts
import { Id, KeyPurpose } from 'kmipkit';

const batch = client.batch();
const created = batch.createAesKey(256, KeyPurpose.ENCRYPT, { name: 'backups' });
const activated = batch.activate(Id.placeholder()); // the key just made
const results = await batch.send();
const { uniqueIdentifier } = results.get(created); // each `get` throws if that request was refused
results.get(activated);
console.log(uniqueIdentifier, 'is Active');
```

| | |
|---|---|
| `client.batch(options?)`, `asyncPool.batch(options?)` | [Its settings](settings.md#batch), and `errorContinuation`: what the server does after a failure |
| `client.batch({ keepPayloads: true })` | Whether `results.payload` gives the payload of every answer, those `get` reads too, each then kept twice. Off by default; in `batch.options` too. From 1.5.0 on. |
| the operations, `batch.add(request)` | Add one request; give its `Receipt` |
| `batch.extensions(receipt, [item])` | Sends fields of a vendor in that request, after its own, and in no other. Called again, it adds. From 1.4.0 on ([vendors](vendors.md)). |
| `batch.requests`, `batch.length` | What it has |
| `batch.send()` | Sends it, once, and gives its `BatchResults`. One of an asynchronous pool takes a `signal` |
| `results.get(receipt)` | The response of that request, with its type, or throws its error |
| `results.payload(receipt)` | The payload of an answer that `get` cannot read, as an `Item` with every field the server sent, and of the answer to a request of `addOperation` ([a payload you write yourself](requests.md#a-payload-you-write-yourself)). Throws the error of a request the server refused; for a response that was read, a `RangeError`, unless the batch says `keepPayloads`. |
| `results.error(receipt)` | Its error, or `null` |
| `results.rawTtlv`, `rawJson`, `rawXml` | The response message as it arrived |

A receipt of another batch is a `RangeError`.

A batch is sent once: after that, adding to it and sending it again are an
`InvalidRequest`, and another has to be made. If the error of `send` says that
nothing was sent (`error.nothingWasSent`: a batch with no request, a request hook
that refused, a server that cannot be reached), the batch stays as it was, and can be
sent again, with the `options` it has then: one that was taken back is not sent.

A request is read when it is added. One that the KMIP version of the connection does
not have, or that cannot be written, is refused there, and the batch keeps the
others. An object can be changed and added again, and a `Buffer` of it can be erased
at once.

```ts
import { DestroyRequest } from 'kmipkit';

const old = ['key-1', 'key-2', 'key-3'];
const all = client.batch();
const request = new DestroyRequest();
for (const id of old) {
  request.uniqueIdentifier = id;
  all.add(request); // or all.destroy(id)
}
```

## Each request has its own outcome

`send` rejects only if the message could not be exchanged. A request
that the server refuses is the error of that request alone, thrown by
`results.get`: a `ServerError`, or `NotPerformed` if the server skipped it
because an earlier one failed. **A program that does not call `get` or
`error` for each receipt does not see that something failed.**

KMIP's default is to stop at the first failure.
`BatchErrorContinuationOption.CONTINUE` goes on, and `UNDO` asks the server
to undo what was done.

## Chaining requests

A request can name what an earlier one of the same batch made:

| Field | Value | Means |
|---|---|---|
| *Unique Identifier* | `Id.placeholder()` | The object of the request before |
| *Unique Identifier* | `Id.index(n)` | The `n`th identifier of the batch, counting from 0; a negative number counts back |
| *Data* | `DataSource.outputOf(Data.ENCRYPT)` | What an earlier *Encrypt* gave (`Data.DECRYPT`, `Data.HASH`...) |
| *Data* | `DataSource.index(n)` | The `n`th data of the batch, counting from 0; a negative number counts back |

Not every server has these references: Eviden KMS (formerly Cosmian KMS) 5.30.0 takes the one to
an earlier output for the data itself
([below](#keeping-an-output-on-the-server-ephemeral)). The
[battery](../../verifications/runners/node/README.md) says what a server does with
them.

### Keeping an output on the server (Ephemeral)

Each request answers with its output. `batch.ephemeral(receipt)` asks the
server to keep the *Data* of that one, for a later request to name. So data
moves to a new key without the plaintext ever reaching the program
([`reencrypt.ts`](../../bindings/node/examples/reencrypt.ts)):

```ts
import { BlockCipherMode, cryptographicParameters, Data, DataSource } from 'kmipkit';

const newKey = wrappingKey;
const gcm = cryptographicParameters({
  blockCipherMode: BlockCipherMode.GCM,
  ivLength: 96, // in bits
  tagLength: 16, // in bytes: GCM needs both
  randomIv: true, // the server makes the IV
});
const stored = await client.encrypt(key, data, { cryptographicParameters: gcm });

const batch = client.batch();
const decrypted = batch.decrypt(key, stored.data, {
  cryptographicParameters: gcm,
  ivCounterNonce: stored.ivCounterNonce,
  authenticatedEncryptionTag: stored.authenticatedEncryptionTag,
});
const encrypted = batch.encrypt(newKey, DataSource.outputOf(Data.DECRYPT), {
  cryptographicParameters: gcm,
});
batch.ephemeral(decrypted); // its answer has no data
const results = await batch.send();
results.get(decrypted); // throws if it was refused
const moved = results.get(encrypted); // with its own IV and tag
```

<!-- node-output: reencrypt -->
```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

**Try it against each server with a test key first.** One that ignores
*Ephemeral* returns the plaintext anyway, and one may encrypt something else,
as Eviden KMS 5.30.0 does
([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `BatchOptions.anyOrder`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is an `InvalidRequest`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is an `InvalidResponse`, with
`IdentifierCheck.OFF` too: the order of the answers says nothing here.

## Asynchronous operations

This is KMIP's word for a server that answers later; it has nothing to do
with promises. With `asynchronous` in the [`call`](settings.md#call) (or in
the options of a batch), the server may leave the request pending. The call
is then a `Pending` error, whose `correlationValue` is what *Poll* and
*Cancel* take:

```ts
import { setTimeout as wait } from 'node:timers/promises';

import { AsynchronousIndicator, Pending, ReKeyResponse } from 'kmipkit';

try {
  await client.reKey(key, { call: { asynchronous: AsynchronousIndicator.OPTIONAL } });
} catch (error) {
  if (!(error instanceof Pending)) throw error;
  let asynchronousCorrelationValue = error.correlationValue;
  for (;;) {
    try {
      const polled = await client.poll({ asynchronousCorrelationValue });
      // The answer is that of Re-key; `polled.fields` has it as items.
      console.log(ReKeyResponse.fromPoll(polled, client.version).uniqueIdentifier);
      break;
    } catch (still) {
      if (!(still instanceof Pending)) throw still;
      asynchronousCorrelationValue = still.correlationValue;
      await wait(1_000);
    }
  }
}
```

Every response has `fromPoll`.
`client.cancel({ asynchronousCorrelationValue })` gives up on it.

`await client.waitFor(pending.correlationValue, { upToMs: 60_000 })` asks until the server has the answer or the time ends,
with pauses that grow (`WaitOptions`). Every error has the value to wait again with, and a *Poll* whose answer was lost is told as such, and
never as `Pending`: `error.values.interrupted`. `Pool` and `AsyncPool` have it too. From 2.0.0 on. To close the client waits for
the wait to end; to close the pool stops it.
