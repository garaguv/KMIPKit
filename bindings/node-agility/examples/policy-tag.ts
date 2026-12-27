// Which policies each key was made under: the guard writes them in the key
// (Application Specific Information, namespace kmipkit-agility), the program
// reads them back, and a Locate by the same text finds every key made under the
// same versions. The policy is docs/agility/samples/payments.yaml.
//
//     node policy-tag.ts

import type { Identifier } from 'kmipkit';
import { Attributes, Client, Item, Tag, UnreadableAttributes } from 'kmipkit';
import { Guard, Mode, Policy, TAG_NAMESPACE } from 'kmipkit-agility';

import { options, retire, SAMPLE, uniqueName } from './_common.ts';

// [read]
/** The mark of a key, as the server keeps it; null if it has none. A key may have several Application
 * Specific Information, each of a namespace: the guard's is one. */
async function markOf(client: Client, key: Identifier): Promise<string | null> {
  const { attributes } = await client.getAttributes(key, {
    attributeReferences: [Tag.APPLICATION_SPECIFIC_INFORMATION],
  });
  for (const information of [...(attributes ?? new Attributes())]) {
    if (information.child(Tag.APPLICATION_NAMESPACE)?.getText() === TAG_NAMESPACE) {
      return information.child(Tag.APPLICATION_DATA)?.getText() ?? null;
    }
  }
  return null;
}
// [/read]

async function example(client: Client, key: Identifier): Promise<void> {
  const mark = await markOf(client, key);
  if (mark === null) throw new Error('the key has no mark');
  console.log(`${String(key)} was made under ${mark}`);
  // [locate]
  // Every key made under the same versions, by recipe.
  const information = Item.structure(
    Tag.APPLICATION_SPECIFIC_INFORMATION,
    Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
    Item.text(Tag.APPLICATION_DATA, mark),
  );
  const located = await client.locate({ attributes: new Attributes(information) });
  const found = (located.uniqueIdentifiers ?? []).map(String);
  console.log(
    `a Locate by it finds ${String(found.length)} key(s), ` +
      `${String(key)} among them: ${String(found.includes(String(key)))}`,
  );
  // [/locate]
}

const policy = Policy.fromFile(SAMPLE);
const guard = new Guard(policy, Mode.ENFORCE);
console.log(`policy "${policy.name}", version ${policy.version}, serial ${String(policy.serial)}`);
const client = await Client.connect({
  ...options(guard.hook),
  // An attribute the library cannot read, which a server may send with the one
  // asked for, is kept apart: it does not hide the mark.
  unreadableAttributes: UnreadableAttributes.KEEP,
});
try {
  const { uniqueIdentifier } = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
  try {
    await example(client, uniqueIdentifier);
  } finally {
    await retire(client, uniqueIdentifier);
  }
} finally {
  await client.close();
}
