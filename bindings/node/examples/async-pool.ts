// Many requests at once: the asynchronous pool, what a web service uses.
//
// It has the methods of the client, and no client to ask for and give back:
// each request takes a connection when one is free. One thread of the library
// sends them all, over the connections of the pool.
//
//     node async-pool.ts

import {
  AsyncPool,
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
} from 'kmipkit';

import { main, options, reason, uniqueName } from './_common.ts';

const TASKS = 8;
const CONNECTIONS = 3;
const MESSAGES = 10;

await main(async () => {
  // The options are the ones of a client: what they say about retries,
  // connections per request, the trace or the encoding means the same. The first
  // connection is opened now, to agree with the server on the version of KMIP.
  const settings = { ...options(), retry: { attempts: 3, delayMs: 100 } };
  const pool = await AsyncPool.connect(settings, CONNECTIONS);
  try {
    const gcm = cryptographicParameters({
      blockCipherMode: BlockCipherMode.GCM,
      ivLength: 96, // in bits
      tagLength: 16, // in bytes: GCM needs both
      randomIv: true, // the server makes the IV
      cryptographicAlgorithm: CryptographicAlgorithm.AES,
    });
    const created = await pool.createAesKey(256, {
      name: uniqueName('async'),
      usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    });
    const key = created.uniqueIdentifier;
    try {
      await pool.activate(key);

      // Each task encrypts its messages one after the other; the tasks go at
      // once, over the connections of the pool.
      const started = performance.now();
      const tasks = Array.from({ length: TASKS }, async (_, task) => {
        for (let message = 0; message < MESSAGES; message += 1) {
          const data = Buffer.from(`message ${String(message)} of task ${String(task)}`);
          await pool.encrypt(key, data, { cryptographicParameters: gcm });
        }
      });
      // Looked at once all have ended: none uses the key when it goes.
      for (const outcome of await Promise.allSettled(tasks)) {
        if (outcome.status === 'rejected') throw outcome.reason;
      }
      console.log(
        `${String(TASKS * MESSAGES)} messages encrypted by ${String(TASKS)} tasks over ` +
          `${String(pool.idle)} connections in ${(performance.now() - started).toFixed(3)} ms`,
      );
    } finally {
      // Remove the key, whatever happened and whatever state it is in.
      await pool.retire(key, reason());
    }
  } finally {
    // Waits for everything in flight.
    await pool.close();
  }
});
