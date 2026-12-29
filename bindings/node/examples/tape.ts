// The key of a tape, as the *Tape Library Client* profile of KMIP asks: made with the barcode of the
// cartridge and with the bytes (the KAD) by which the tape names it, and found again with what the
// tape says (docs/tape.md). From 1.6.0 on.
//
//     node tape.ts

import type { Client } from 'kmipkit';
import { CryptographicUsageMask, ObjectType, Tag, tape, TapeFormat } from 'kmipkit';

import { retire, run, uniqueName } from './_common.ts';

const NONE = new Uint8Array();

/** The tape is back in the drive: which is its key? */
async function find(client: Client, kad: Uint8Array): Promise<void> {
  console.log('key identifier:', tape.keyIdentifier(TapeFormat.LTO6, kad, NONE));
  // By the KAD, never by the barcode: two keys can have the same.
  const attributes = tape
    .attributesToLocate(TapeFormat.LTO6, kad, NONE)
    .addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY);
  const [key, ...others] = (await client.locate({ attributes })).uniqueIdentifiers ?? [];
  if (key === undefined || others.length > 0) throw new Error('not one key for this tape');
  const { object } = await client.get(key);
  const bytes = object.keyBytes(client.version);
  console.log(`found the key of the tape: ${String(bytes.length * 8)} bits`);
  bytes.fill(0);
}

await run(async (client) => {
  // The program chooses it, writes it on the tape and never repeats it: at most 32 bytes of
  // unauthenticated KAD and 60 of authenticated in LTO-6.
  // This one is new for each process only: enough here, where its key is destroyed.
  const kad = Buffer.from(uniqueName('tape'));
  const { uniqueIdentifier } = await client.createAesKey(256, {
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    attributes: tape.attributesToCreate(TapeFormat.LTO6, kad, NONE, 'XXA012L6'),
  });
  try {
    await find(client, kad);
  } finally {
    await retire(client, uniqueIdentifier);
  }
});
