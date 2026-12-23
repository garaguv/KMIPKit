// Envelope encryption: seal data here with a key of its own, used once, that a
// key of the KMS protects.
//
// The KMS sees 32 bytes per message, never the data, and its key never leaves
// it. The context ("table=users;column=iban") is not stored: data opens only
// with the context it was sealed with. Then the KMS key is rotated: a folder of
// sealed files moves to a new KMS key with `rewrapFiles`. docs/envelope.md says
// when to use this, and how.
//
//     node envelope.ts

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { Client } from 'kmipkit';
import { CryptographicUsageMask, Envelope, Integrity, statusName } from 'kmipkit';

import { createAesKey, retire, run, uniqueName } from './_common.ts';

async function example(client: Client, key: string): Promise<void> {
  const iban = Buffer.from('ES91 2100 0418 4502 0005 1332');
  const context = Buffer.from('table=users;column=iban');
  const envelope = new Envelope(key);
  try {
    // One Encrypt of the KMS: it encrypts the data key, not the data.
    const sealed = await envelope.seal(client, iban, context);
    // What the sealed data says of itself, without the KMS.
    const info = Envelope.info(sealed);
    const named = info.key === key ? 'created here' : info.key;
    console.log(
      `${String(iban.length)} bytes sealed to ${String(sealed.length)}, under the KMS key ${named}`,
    );

    // One Decrypt of the KMS. The Buffer is the program's to erase.
    const opened = await envelope.open(client, sealed, context);
    console.log(`opened: ${opened.toString()}`);
    opened.fill(0);

    // With another context it does not open.
    try {
      await envelope.open(client, sealed, Buffer.from('table=users;column=name'));
      throw new Error('sealed data opened with another context');
    } catch (moved) {
      if (!(moved instanceof Integrity)) throw moved;
      console.log(`with another context: ${statusName(moved.kind) ?? '?'}`);
    }
  } finally {
    await envelope.close();
  }
}

/** After a rotation of the KMS key: sealed files move from the `old` key to the `fresh` one, in place.
 * Only the data keys are encrypted again. */
async function rotateFiles(client: Client, old: string, fresh: string): Promise<void> {
  const folder = await mkdtemp(join(tmpdir(), 'kmipkit-envelope-'));
  // The new key seals; the old one is still accepted, to open what it sealed.
  const [before, envelope] = [new Envelope(old), new Envelope(fresh, { accept: [old] })];
  try {
    const files = [join(folder, 'a.sealed'), join(folder, 'b.sealed')];
    for (const file of files) {
      await writeFile(
        file,
        await before.seal(client, Buffer.from('a backup'), Buffer.from('backups')),
      );
    }
    const report = await envelope.rewrapFiles(client, files);
    console.log(
      `rewrapFiles: ${String(report.rewrapped)} rewrapped, ${String(report.failed.size)} failed`,
    );
    // A second run (as after a stop) finds by their header that they are done.
    const again = await envelope.rewrapFiles(client, files);
    console.log(
      `again: ${String(again.rewrapped)} rewrapped, ${String(again.already)} already done`,
    );
  } finally {
    await before.close();
    await envelope.close();
    await rm(folder, { recursive: true });
  }
}

await run(async (client) => {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const keys: string[] = [];
  try {
    // Two Active AES keys that may Encrypt and Decrypt: KMS keys.
    for (const what of ['envelope', 'envelope-new']) {
      const key = await createAesKey(client, uniqueName(what), usage);
      keys.push(key);
      await client.activate(key);
    }
    await example(client, keys[0]!);
    await rotateFiles(client, keys[0]!, keys[1]!);
  } finally {
    for (const key of keys) await retire(client, key);
  }
});
