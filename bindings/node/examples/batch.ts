// Send several requests in one message: a batch.
//
// The server performs the requests of a batch in order and answers them all in
// one message. A request may leave out the object it acts on: the server then
// uses the object of the request before it (the *ID Placeholder*), so a key can
// be created and read, or created and activated, without a round trip in
// between.
//
//     node batch.ts

import type { BatchResults, Client, Identifier, Receipt, Response } from 'kmipkit';
import { BatchErrorContinuationOption, CryptographicUsageMask, Id } from 'kmipkit';

import { retire, run, uniqueName } from './_common.ts';

/** What happened to one request of a batch, in a few words. */
function outcome(results: BatchResults, receipt: Receipt<Response>): string {
  const error = results.error(receipt);
  return error === null ? 'done' : `refused (${error.message})`;
}

async function destroy(client: Client, key: Identifier): Promise<void> {
  // 2. Each request has its own outcome. `sendBatch` fails only if the message
  //    could not be exchanged; a request the server refuses is an error of that
  //    request alone. By default the server stops at the first failure;
  //    CONTINUE asks it to go on.
  const batch = client.batch({ errorContinuation: BatchErrorContinuationOption.CONTINUE });
  const destroyed = batch.destroy(key);
  const fetchedAgain = batch.get(key);
  const results = await client.sendBatch(batch);

  console.log(`destroy: ${outcome(results, destroyed)}`);
  console.log(`get after destroy: ${outcome(results, fetchedAgain)}`);
  // The key must be gone whatever the second request said: `get` throws the
  // error of the request if it had one.
  results.get(destroyed);
}

await run(async (client) => {
  // 1. Two requests, one message. Each method of a batch adds the request of
  //    its operation and gives a receipt: the methods of the client, the
  //    shortcuts among them. The second names no object: it acts on the one the
  //    first made.
  const batch = client.batch();
  const created = batch.createAesKey(256, {
    name: uniqueName('batch'),
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  const fetched = batch.get(Id.placeholder());
  const results = await client.sendBatch(batch);

  // A receipt remembers the operation, so each answer has its own type.
  const key = results.get(created).uniqueIdentifier;
  try {
    const material = results.get(fetched).object.keyBytes(client.version);
    console.log(
      `one message created ${String(key)} and returned its ${String(material.length)} bytes`,
    );
    material.fill(0);
    await destroy(client, key);
  } catch (error) {
    // The key was made, whatever came after.
    await retire(client, key);
    throw error;
  }
});
