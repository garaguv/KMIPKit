// One guard for an asynchronous pool: the hook is in the options of the pool,
// so every request goes through the same policy on whatever connection it
// leaves, and a key is made by recipe with the request the guard writes. The
// policy is docs/agility/samples/payments.yaml.
//
//     node policy-async.ts

import { AsyncPool, CreateRequest, CryptographicAlgorithm, Refused } from 'kmipkit';
import { Guard, Mode, Policy } from 'kmipkit-agility';

import { options, reason, SAMPLE, symmetricKey, uniqueName } from './_common.ts';

// [create]
/** Makes the key the recipe says, with the request the guard writes: what `guard.createKey` does on a
 * client, on a pool. */
async function createKey(
  pool: AsyncPool,
  guard: Guard,
  recipe: string,
  name: string,
): Promise<string> {
  const request = guard.keyRequest(recipe, name, pool.version);
  if (!(request instanceof CreateRequest)) throw new Error(`${recipe} is the recipe of a pair`);
  return String((await pool.send(request)).uniqueIdentifier);
}
// [/create]

// [async]
async function example(pool: AsyncPool, guard: Guard): Promise<void> {
  const key = await createKey(pool, guard, 'payments-dek', uniqueName('async-dek'));
  console.log(`made ${key} as the recipe payments-dek says`);
  try {
    // Another request, on any connection of the pool: the same policy refuses a
    // DES key, and nothing is sent.
    const made = await pool.send(symmetricKey(CryptographicAlgorithm.DES, 64));
    throw new Error(`the policy did not refuse ${String(made.uniqueIdentifier)}`);
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log(`refused: ${error.message}`);
  } finally {
    await pool.retire(key, reason());
  }
}
// [/async]

// [pool]
// Every connection the pool opens asks this guard.
const guard = new Guard(Policy.fromFile(SAMPLE), Mode.ENFORCE);
const pool = await AsyncPool.connect(options(guard.hook), 2);
try {
  await example(pool, guard);
} finally {
  await pool.close();
}
// [/pool]
