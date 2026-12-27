// One guard for an asynchronous pool: the hook is in the options of the pool,
// so every request goes through the same policy on whatever connection it
// leaves, and the guard makes a key by recipe through the pool. The policy is
// docs/agility/samples/payments.yaml.
//
//     node policy-async.ts

import { AsyncPool, CryptographicAlgorithm, Refused } from 'kmipkit';
import { Guard, Mode, Policy } from 'kmipkit-agility';

import { options, reason, SAMPLE, symmetricKey, uniqueName } from './_common.ts';

// [async]
async function example(pool: AsyncPool, guard: Guard): Promise<void> {
  const { uniqueIdentifier: key } = await guard.createKey(
    pool,
    'payments-dek',
    uniqueName('async-dek'),
  );
  console.log(`made ${String(key)} as the recipe payments-dek says`);
  try {
    // Another request, on any connection of the pool: the same policy refuses a
    // DES key, and nothing is sent.
    const made = await pool.send(symmetricKey(CryptographicAlgorithm.DES, 64));
    throw new Error(`the policy did not refuse ${String(made.uniqueIdentifier)}`);
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log(`refused: ${error.message}`);
  } finally {
    await pool.retire(String(key), reason());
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
