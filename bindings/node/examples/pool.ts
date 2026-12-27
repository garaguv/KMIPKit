// Several clients at once: a pool of connections.
//
// A client is one connection and serves one request at a time: calls made at
// once on it take turns. A pool opens connections as they are needed, up to a
// limit, and lends them to whoever asks. It is what to use for work that needs
// one client for several calls (an envelope, a trace of its own); for calls
// that are independent, async-pool.ts is simpler and faster.
//
//     node pool.ts

import type { Identifier } from 'kmipkit';
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  EncryptRequest,
  Pool,
} from 'kmipkit';

import { createAesKey, main, options, retire, uniqueName } from './_common.ts';

const WORKERS = 8;
const CONNECTIONS = 3;
const MESSAGES = 10;

async function work(pool: Pool, key: Identifier, number: number): Promise<void> {
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    randomIv: true, // the server makes the IV
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
  });
  for (let message = 0; message < MESSAGES; message += 1) {
    // The pool takes a connection for one request and has it back at the end:
    // `use` is for several in a row. Waits here if the three connections are in
    // use, without blocking the event loop.
    await pool.send(
      new EncryptRequest({
        uniqueIdentifier: key,
        cryptographicParameters: gcm,
        data: Buffer.from(`message ${String(message)} of ${String(number)}`),
      }),
    );
  }
}

await main(async () => {
  // How the program reaches the server is said here, once, in the options:
  // retries, the pool, and `connection: Connection.PER_REQUEST` to open and
  // close a connection for each request instead of keeping them open.
  //
  // Every client of the pool opens a new connection by itself if its own is
  // lost, and sends again a request that only reads. `retry` says how many times
  // and how long to wait: here three, after 100, 200 and 400 ms.
  const settings = { ...options(), retry: { attempts: 3, delayMs: 100 } };
  const pool = await Pool.connect(settings, CONNECTIONS);
  let key: Identifier | undefined;
  try {
    key = await pool.use(async (client) => {
      const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
      return await createAesKey(client, uniqueName('pool'), usage);
    });
    await pool.use((client) => client.activate(key!));

    const started = performance.now();
    await Promise.all(Array.from({ length: WORKERS }, (_, number) => work(pool, key!, number)));
    console.log(
      `${String(WORKERS * MESSAGES)} messages encrypted by ${String(WORKERS)} workers over ` +
        `${String(pool.idle)} connections in ${(performance.now() - started).toFixed(3)} ms`,
    );
  } finally {
    // Remove the key, whatever happened. The clients a pool lent are closed
    // with it.
    if (key !== undefined) await pool.use((client) => retire(client, key));
    await pool.close();
  }
});
