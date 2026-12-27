// A setting of a program that comes from the KMS: the configuration has the
// name of the secret (`name=database-password`) and the program reads its value
// once, when it starts. If it cannot be read, the program does not start.
//
// Copy `secret`. The rest registers a secret to read, and destroys it at the
// end. docs/config-secrets.md says what to look after. From 1.3.0 on.
//
//     node config-secret.ts

import { isUtf8 } from 'node:buffer';

import type { Client, Id } from 'kmipkit';
import { KeyFormatType, secretData, SecretDataType, State, Tag } from 'kmipkit';

import { retire, run, uniqueName } from './_common.ts';

// [secret]
/** The text of the secret `reference` names: `name=NAME`, or a Unique Identifier. It fails if there is
 * not exactly one, if it was revoked, if its state cannot be read, if it is empty or if it is not
 * text; no message has the value. */
export async function secret(client: Client, reference: string): Promise<string> {
  let id: string | Id = reference;
  if (reference.startsWith('name=')) {
    const located = await client.locate({ name: reference.slice('name='.length) });
    const found = located.uniqueIdentifiers ?? [];
    // A server may give the first alone, and say how many there are.
    const count = found.length === 1 ? Math.max(1, located.locatedItems ?? 1) : found.length;
    if (count !== 1) {
      throw new Error(`${reference}: the KMS has ${String(count)} objects with that name`);
    }
    id = found[0]!;
  }
  const read = await client.getAttributes(id, { attributeReferences: [Tag.STATE] });
  // Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
  if (read.unreadAttributes.some((item) => item.tag === Tag.STATE)) {
    throw new Error(`${reference}: its state cannot be read`);
  }
  const state = read.attributes?.get(Tag.STATE)?.getEnumeration();
  if (state !== undefined && state !== State.PRE_ACTIVE && state !== State.ACTIVE) {
    throw new Error(`${reference}: it was revoked or destroyed`);
  }
  const { object } = await client.get(id);
  if (object.tag !== Tag.SECRET_DATA) throw new Error(`${reference}: it is not a Secret Data`);
  const value = object.keyBytes(client.version);
  try {
    if (value.length === 0) throw new Error(`${reference}: it is empty`);
    if (!isUtf8(value)) throw new Error(`${reference}: it is not text in UTF-8`);
    return value.toString();
  } finally {
    value.fill(0);
  }
}
// [/secret]

await run(async (client) => {
  const name = uniqueName('database-password');
  const password = secretData(SecretDataType.PASSWORD, {
    keyFormatType: KeyFormatType.OPAQUE,
    keyMaterial: Buffer.from('correct horse'),
  });
  const { uniqueIdentifier } = await client.register(password, { name });
  try {
    const value = await secret(client, `name=${name}`);
    console.log(`a password of ${String(value.length)} characters`);
    try {
      await secret(client, `name=${name}-of-another-program`);
    } catch (missing) {
      const why = (missing as Error).message.split(': ').at(-1)!;
      console.log(`the program would not start: ${why}`);
      return;
    }
    throw new Error('a secret that is not there was read');
  } finally {
    await retire(client, uniqueIdentifier);
  }
});
