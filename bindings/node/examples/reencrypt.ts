// Change the key under encrypted data without the plaintext reaching the
// program: one batch that decrypts with the old key and encrypts with the new
// one, on the server.
//
// The *Decrypt* is marked *Ephemeral* (`batch.ephemeral(receipt)`): the server
// keeps its output instead of returning it, and the *Encrypt* after it in the
// batch names that output instead of bytes
// (`DataSource.outputOf(Data.DECRYPT)`). What comes back is only the new
// ciphertext. This is how data moves to a new key, or a new algorithm, without
// the plaintext ever travelling.
//
//     node reencrypt.ts

import type { Client, Identifier } from 'kmipkit';
import {
  BlockCipherMode,
  cryptographicParameters,
  CryptographicUsageMask,
  Data,
  DataSource,
} from 'kmipkit';

import { createAesKey, retire, run, uniqueName } from './_common.ts';

async function reencrypt(client: Client, old: Identifier, fresh: Identifier): Promise<void> {
  // 1. Data encrypted some time ago with the old key: what a program has
  //    stored.
  const plaintext = Buffer.from('the payroll of December');
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    randomIv: true, // the server makes the IV
  });
  const stored = await client.encrypt(old, plaintext, { cryptographicParameters: gcm });
  if (stored.data === null) throw new Error('the server encrypted nothing');

  // 2. One message: decrypt with the old key, and encrypt with the new one what
  //    that decrypt produced. `DataSource.outputOf(Data.DECRYPT)` names the
  //    output of the last Decrypt of the batch instead of bytes. The IV and the
  //    tag the server chose (AES-GCM has both) go back with the ciphertext.
  // [batch]
  const batch = client.batch();
  const decrypted = batch.decrypt(old, stored.data, {
    cryptographicParameters: gcm,
    ivCounterNonce: stored.ivCounterNonce,
    authenticatedEncryptionTag: stored.authenticatedEncryptionTag,
  });
  const encrypted = batch.encrypt(fresh, DataSource.outputOf(Data.DECRYPT), {
    cryptographicParameters: gcm,
  });
  // The plaintext stays on the server: the answer to the decrypt has no data.
  batch.ephemeral(decrypted);
  const results = await client.sendBatch(batch);
  // [/batch]

  if (results.get(decrypted).data !== null) {
    throw new Error('the server does not keep the plaintext to itself');
  }
  console.log('the plaintext came back: false');
  // What decrypting it needs is kept: the ciphertext, its IV and its tag.
  const { data, ivCounterNonce, authenticatedEncryptionTag } = results.get(encrypted);
  if (data === null) throw new Error('the server encrypted nothing');
  console.log(`encrypted again with the new key: ${String(data.length)} bytes`);

  // 3. The new ciphertext opens with the new key; the old key can now be
  //    retired.
  const opened = await client.decrypt(fresh, data, {
    cryptographicParameters: gcm,
    ivCounterNonce,
    authenticatedEncryptionTag,
  });
  if (opened.data?.equals(plaintext) !== true) {
    throw new Error('the new key does not give the plaintext back');
  }
  console.log(`the new key opens it: ${opened.data.toString()}`);
}

await run(async (client) => {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const keys: Identifier[] = [];
  try {
    for (const what of ['reencrypt-old', 'reencrypt-new']) {
      const key = await createAesKey(client, uniqueName(what), usage);
      keys.push(key);
      await client.activate(key);
    }
    await reencrypt(client, keys[0]!, keys[1]!);
  } finally {
    for (const key of keys) await retire(client, key);
  }
});
