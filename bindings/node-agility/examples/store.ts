// Policies kept in a folder, changed while the program runs: a store reads them
// and puts each new version in force in its guard. A stricter version refuses
// ChaCha20 from then on; a version with a mistake is reported, and the previous
// one stays. The policy is docs/agility/samples/payments.yaml, copied to a
// folder of the example's own.
//
//     node store.ts

import { readFileSync } from 'node:fs';

import { Client, CryptographicAlgorithm, Refused } from 'kmipkit';
import type { Change, Guard } from 'kmipkit-agility';
import { ChangeKind, Mode, Source, Store } from 'kmipkit-agility';

import { inFolder, options, retire, SAMPLE, symmetricKey, uniqueName, write } from './_common.ts';

// [told]
/** What the store tells, on the event loop. */
function told({ kind, policy, message }: Change): void {
  if (kind === ChangeKind.APPLIED) {
    console.log(`the store put a new version of ${policy} in force`);
  } else {
    console.log(`the store says of ${policy}: ${message}`);
  }
}
// [/told]

async function make(client: Client, guard: Guard): Promise<void> {
  const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
  console.log(`made ${String(key.uniqueIdentifier)} as the recipe payments-dek says`);
  await retire(client, key.uniqueIdentifier);
}

// The folder the policies are kept in; a real program is given one.
await inFolder('policies', async (folder) => {
  const first = readFileSync(SAMPLE, 'utf8');
  await write(folder, first);
  // [store]
  // 1. A store of the folder, and a guard that applies every policy in it.
  //    Without `everyMs` it reads when the program calls refresh. The first
  //    guard reads every policy, and fails if one is invalid.
  const store = new Store(Source.folder(folder));
  store.onChange(told);
  const guard = await store.guard(Mode.ENFORCE);
  const client = await Client.connect(options(guard.hook));
  // [/store]
  try {
    await make(client, guard);

    // 2. A new version, which also refuses ChaCha20: in force at the next
    //    refresh, and the program has not changed.
    await write(folder, first.replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]'));
    await store.refresh();
    try {
      const made = await client.send(symmetricKey(CryptographicAlgorithm.CHACHA20, 256));
      await retire(client, String(made.uniqueIdentifier));
      throw new Error('the new version did not refuse ChaCha20');
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      console.log(`refused, as the new version says: ${error.message}`);
    }

    // 3. A version with a mistake: reported, and the previous one stays.
    await write(folder, first.replace('[DES, 3DES, RC4]', '[DES, 3DES, Rc4]'));
    await store.refresh();
    await make(client, guard);
  } finally {
    await client.close();
    await store.close();
  }
});
