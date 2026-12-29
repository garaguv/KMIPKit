// Keep a policy on a KMIP server, as an Opaque Object found by its name, and
// replace it: the store reads it from there, and puts the new object in force
// at its next refresh. The program never reads the policy itself. The policy is
// docs/agility/samples/payments.yaml, with another name; the server keeps the
// keys too, and needs a client certificate (KMIP_CERT, KMIP_KEY).
//
//     node policy-from-kmip.ts

import { readFileSync } from 'node:fs';

import type { Identifier } from 'kmipkit';
import { Client, CryptographicAlgorithm, Item, Refused, Tag, UnreadableAttributes } from 'kmipkit';
import { Mode, Source, Store } from 'kmipkit-agility';

import {
  kindName,
  options,
  required,
  retire,
  SAMPLE,
  symmetricKey,
  uniqueName,
  variable,
} from './_common.ts';

/** The Opaque Data Type the policies are kept with: the specification defines none, so one of the
 * extension range. */
const POLICY_DATA_TYPE = 0x80000001;

// [publish]
/** Keeps `text` on the server as an Opaque Object named `name`. */
async function publish(admin: Client, name: string, text: string): Promise<Identifier> {
  const policy = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, Buffer.from(text)),
  );
  return (await admin.register(policy, { name })).uniqueIdentifier;
}

/** Removes the object, once its Get Attributes says it is named `name`: never an object of someone
 * else's. */
async function retirePolicy(admin: Client, identifier: Identifier, name: string): Promise<void> {
  const answer = await admin.getAttributes(identifier, { attributeReferences: [Tag.NAME] });
  if (answer.attributes?.name === name) await retire(admin, identifier);
  else console.error(`${String(identifier)} is not named ${name}: left as it is`);
}
// [/publish]

// [store]
/** A store that reads the policy `name` from the server, with a connection of its own. Without
 * `everyMs`, the program says when to refresh. */
function openStore(name: string): Store {
  const server = {
    host: variable('KMIP_HOST') ?? 'localhost',
    port: Number(variable('KMIP_PORT') ?? 5696),
    caFile: variable('KMIP_CA'),
    certificateFile: required('KMIP_CERT'),
    keyFile: required('KMIP_KEY'),
  };
  return new Store(Source.kmip(server, [name]));
}
// [/store]

/** `kept` has the object of the policy on the server, which the caller removes. */
async function example(
  admin: Client,
  name: string,
  first: string,
  kept: Identifier[],
): Promise<void> {
  kept.push(await publish(admin, name, first));
  const store = openStore(name);
  let client: Client | undefined;
  try {
    const guard = await store.guard(Mode.ENFORCE);
    client = await Client.connect(options(guard.hook));
    console.log(`the store read the policy from the object ${String(kept[0])}`);
    const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
    console.log(`made ${String(key.uniqueIdentifier)} as the recipe payments-dek says`);
    await retire(client, key.uniqueIdentifier);

    // [replace]
    // The new version, which also refuses ChaCha20. Names are unique on a
    // server, so the old object is removed first, then the new one added. A
    // refresh in between finds no policy, and keeps the version in force (or
    // refuses, with Unavailable.REFUSE) until the next.
    const second = first.replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]');
    await retirePolicy(admin, kept.pop()!, name);
    kept.push(await publish(admin, name, second));
    for (const { kind } of await store.refresh()) {
      console.log(`the store says of the policy: ${kindName(kind)}`);
    }
    try {
      const made = await client.send(symmetricKey(CryptographicAlgorithm.CHACHA20, 256));
      await retire(client, made.uniqueIdentifier);
      throw new Error('the new version did not refuse ChaCha20');
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      console.log(`refused, as the new version says: ${error.message}`);
    }
    // [/replace]
  } finally {
    await client?.close();
    await store.close();
  }
}

// The policy's name is the object's: unique to this run here.
const name = uniqueName('policy');
const first = readFileSync(SAMPLE, 'utf8').replace('name: payments', `name: ${name}`);
// The client that keeps the policies on the server: in a real deployment,
// whoever administers them. An attribute it cannot read is kept as it came, so
// that the Name of an object can be checked on any server before it is removed.
const admin = await Client.connect({
  ...options(),
  unreadableAttributes: UnreadableAttributes.KEEP,
});
const kept: Identifier[] = [];
try {
  await example(admin, name, first, kept);
} finally {
  for (const identifier of kept) await retirePolicy(admin, identifier, name);
  await admin.close();
}
