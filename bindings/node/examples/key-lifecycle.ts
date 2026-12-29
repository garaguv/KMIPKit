// The life of a key: create it, find it by name, put it in use, rotate it,
// retire it and destroy it.
//
// A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
// use it yet), becomes Active, and is revoked (Deactivated or Compromised)
// when it is retired. KMIP destroys an object only in the Pre-Active or
// Deactivated state (KMIP 2.1 6.1.15), and a Compromised one becomes Destroyed
// Compromised (the state model, 4.57), so an Active key is revoked first: that
// works with every server. The library does not check the state; the server
// does.
//
// Each call is a shortcut of the Rust client, with the same name and arguments
// (docs/node/shortcuts.md).
//
//     node key-lifecycle.ts

import type { Client, Identifier } from 'kmipkit';
import { CryptographicUsageMask, Tag } from 'kmipkit';

import { nameOf, reason, retire, run, uniqueName } from './_common.ts';

async function printState(client: Client, key: Identifier): Promise<void> {
  // Ask for the attributes wanted, by tag; without any, the server returns all
  // of them.
  const { attributes } = await client.getAttributes(key, { attributeReferences: [Tag.STATE] });
  const state = attributes?.get(Tag.STATE)?.getEnumeration();
  if (state != null) console.log(`state: ${nameOf(Tag.STATE, state)}`);
}

await run(async (client) => {
  const name = uniqueName('lifecycle');
  // The two keys of this example; undefined until the server has made them.
  let key: Identifier | undefined;
  let rotated: Identifier | undefined;
  try {
    // 1. Create. The server makes the key; it never has to leave it. The usage
    //    mask says what the key may do, and the server refuses the rest.
    //    `createAesKey` puts the algorithm and the length in the attributes,
    //    then the name and the usage mask.
    const created = await client.createAesKey(256, {
      name,
      usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    });
    key = created.uniqueIdentifier;
    console.log(`created ${String(key)}`);

    // 2. Find it again. A program usually keeps the name, not the identifier
    //    the server chose. Locate takes the attributes the objects wanted have:
    //    here, the name.
    const { uniqueIdentifiers } = await client.locate({ name });
    for (const found of uniqueIdentifiers ?? []) console.log(`found by name: ${String(found)}`);

    // 3. Activate: from now on the key can be used.
    await client.activate(key);
    await printState(client, key);

    // 4. Rotate: a new key with the same attributes replaces this one. The
    //    server links the two, so the old one can still decrypt old data.
    rotated = (await client.reKey(key)).uniqueIdentifier;
    console.log(`rotated: ${String(key)} is replaced by ${String(rotated)}`);

    // 5. Retire both. KMIP does not let an Active key be destroyed: it is taken
    //    out of use first. Some servers leave the old key Deactivated after the
    //    Re-key (Cosmian KMS 5.30.0 does) and the new one may not be Active yet,
    //    so `retire` reads the state (Get Attributes), revokes the key (in KMIP
    //    3.0, deactivates it) only if it is Active, and then destroys it.
    for (const each of [key, rotated]) {
      await client.retire(each, reason('the example is over'));
      console.log(`destroyed ${String(each)}`);
    }
    key = rotated = undefined;
  } finally {
    // If something failed on the way, leave nothing behind all the same.
    await retire(client, key);
    await retire(client, rotated);
  }
});
