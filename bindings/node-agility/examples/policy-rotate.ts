// A key asked for by its name, rotated, and the inventory: the program keeps
// the identifier of the key with what it encrypts, so what was encrypted before
// the rotation is still read. It destroys at the end only the two keys it made.
// The server is named as for every example (_common.ts).
//
//     node policy-rotate.ts

import type { Identifier } from 'kmipkit';
import {
  BlockCipherMode,
  Client,
  CryptographicAlgorithm,
  cryptographicParameters,
  Tag,
  valueName,
} from 'kmipkit';
import { Guard, Mode, Policy } from 'kmipkit-agility';

import { options, retire, uniqueName } from './_common.ts';

const ORDERS = `format: 1
name: orders
recipes:
  orders-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-only
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Algorithm
    allow: AES
`;

const shown = (state: number | null): string =>
  (state !== null && valueName(Tag.STATE, state)) || `not known (${String(state)})`;

/** `mine` receives each key made, to be destroyed at the end. */
async function example(
  client: Client,
  guard: Guard,
  name: string,
  mine: Identifier[],
): Promise<void> {
  // [rotate]
  // A key is made Pre-Active: the program activates it, once.
  const made = await guard.createKey(client, 'orders-dek', name);
  mine.push(made.uniqueIdentifier);
  await client.activate(made.uniqueIdentifier);

  // The key in use, by its name. What is kept is the identifier of the key with
  // the data, not the name: the name will lead to another key.
  const key = await guard.key(client, name);
  const order = Buffer.from('order 1: 3 pens');
  const gcm = {
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
  };
  // To encrypt, the server makes the IV, and returns it.
  const encrypted = await client.encrypt(key, order, {
    cryptographicParameters: cryptographicParameters({ ...gcm, randomIv: true }),
  });

  // Just made, it is not due: nothing happens.
  const due = await guard.rotateIfDue(client, 'orders-dek', name);
  console.log(`rotated because it was due: ${String(due !== null)}`);
  if (due !== null) mine.push(due.created.uniqueIdentifier);

  // New material now, whatever its age.
  const rotated = await guard.rotate(client, 'orders-dek', name);
  mine.push(rotated.created.uniqueIdentifier);
  console.log(
    `rotated: the new key is ${shown(rotated.state)}, ` +
      `the old one ${shown(rotated.replacedState)}`,
  );
  // The new key was made all the same: whether the program can go on with it
  // depends on the kind of each problem. JSON.stringify escapes the server's text.
  for (const { kind, message } of rotated.problems) {
    console.log(`problem: ${kind}: ${JSON.stringify(message)}`);
  }
  const inUse = (await guard.key(client, name)) === rotated.created.uniqueIdentifier;
  console.log(`the name leads to the new key: ${String(inUse)}`);

  // With the identifier kept, what the old key encrypted is still read.
  const read = await client.decrypt(key, encrypted.data, {
    cryptographicParameters: cryptographicParameters(gcm),
    ivCounterNonce: encrypted.ivCounterNonce,
    authenticatedEncryptionTag: encrypted.authenticatedEncryptionTag,
  });
  console.log(`the old order is read: ${String(read.data?.equals(order))}`);
  // [/rotate]

  // [inventory]
  // Every key this client can see; shown, only those of this example.
  const inventory = await guard.inventory(client);
  console.log(`every page was read: ${String(inventory.complete)}`);
  for (const found of inventory.keys) {
    if (!mine.some((key) => String(key) === String(found.uniqueIdentifier))) continue;
    const { rules, rule, why } = found.today;
    console.log(
      `${found.names.length > 0 ? 'the new key' : 'the old key'}, ${shown(found.state)}: ` +
        `made under "${found.madeUnder}", ` +
        `${rules === 'allowed' ? 'allowed today' : `${rule ?? rules}: ${JSON.stringify(why)}`}, ` +
        `due: ${String(found.due)}`,
    );
  }
  // The same inventory as a CycloneDX CBOM, for tools that read one.
  const cyclonedx16 = inventory.cbom().includes('"specVersion": "1.6"');
  console.log(`the CBOM is CycloneDX 1.6: ${String(cyclonedx16)}`);
  // [/inventory]
}

const guard = new Guard(Policy.fromYaml(ORDERS), Mode.ENFORCE);
const client = await Client.connect(options(guard.hook));
const mine: Identifier[] = [];
try {
  await example(client, guard, uniqueName('orders'), mine);
} finally {
  for (const key of mine) await retire(client, key);
  await client.close();
}
