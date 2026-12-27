// Deprecating a policy, and restoring it: whoever administers the central
// server writes a new version that says `deprecated: true` (`deprecate`, or
// `kmipkit-agility-server deprecate`); the program stops applying it, its
// recipes are gone, and the server's status says where the program stands.
// Nothing is deleted: `restore` brings it back as it was.
//
// The variables are those of central.ts; the folder of the server is one of the
// example's own.
//
//     node policy-deprecate.ts

import { setTimeout } from 'node:timers/promises';

import { Client } from 'kmipkit';
import type { Change, Guard } from 'kmipkit-agility';
import {
  AgilityError,
  AgilityStatus,
  ChangeKind,
  deprecate,
  Mode,
  restore,
  Store,
} from 'kmipkit-agility';

import {
  centralFolder,
  centralServer,
  centralSource,
  expect,
  inFolder,
  kindName,
  options,
  retire,
  uniqueName,
  waitListening,
} from './_common.ts';

/** A key as the recipe says, removed at once. */
async function make(client: Client, guard: Guard): Promise<string> {
  const { uniqueIdentifier } = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
  await retire(client, uniqueIdentifier);
  return String(uniqueIdentifier);
}

function told(change: Change): void {
  console.log(`the store: ${change.policy} ${kindName(change.kind)}`);
}

await inFolder('deprecate', async (folder) => {
  centralFolder(folder);
  const changes: Change[] = [];
  const central = await centralServer(folder);
  const store = new Store(centralSource(central));
  let client: Client | undefined;
  try {
    const guard = await store.guard(Mode.ENFORCE);
    client = await Client.connect(options(guard.hook));
    store.onChange((change) => changes.push(change));
    await waitListening(central);
    console.log(`made ${await make(client, guard)} as the recipe payments-dek says`);

    // [deprecate]
    // Deprecated: a new version of the file, serial raised, with deprecated:
    // true; its rules and recipes stay in it.
    console.log(`${await deprecate(folder, 'payments')}: deprecated`);
    told(await expect(changes, ChangeKind.DEPRECATED));
    try {
      await make(client, guard);
      throw new Error('a recipe of a deprecated policy was used');
    } catch (error) {
      if (!(error instanceof AgilityError) || error.status !== AgilityStatus.REFUSED) throw error;
      console.log(`refused: ${error.message}`);
    }
    // Where the program stands, once its answer is there.
    await setTimeout(500);
    console.log('what the server knows:');
    const plain = (_: string, each: unknown) => (typeof each === 'bigint' ? String(each) : each);
    console.log(JSON.stringify(await central.status(), plain, 2));

    // Restored: the next version, as it was.
    await restore(folder, 'payments');
    told(await expect(changes, ChangeKind.APPLIED));
    console.log(`made ${await make(client, guard)} again`);
    // [/deprecate]
  } finally {
    await client?.close();
    await store.close();
    await central.close();
  }
});
