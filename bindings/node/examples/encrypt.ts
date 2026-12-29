// Encrypt and decrypt with a key that never leaves the server.
//
// The program sends the data and gets the ciphertext back; it never sees the
// key. This is what a KMS is for: nothing that runs the program can leak the
// key, and the server decides who may use it.
//
//     node encrypt.ts

import type { Client, Identifier } from 'kmipkit';
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  KmipError,
} from 'kmipkit';

import { createAesKey, retire, run, uniqueName } from './_common.ts';

async function example(client: Client, key: Identifier): Promise<void> {
  // How to encrypt: AES in GCM mode, which also authenticates the data.
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    randomIv: true, // the server makes the IV
  });
  const plaintext = Buffer.from('the invoice of March');
  // Data that is authenticated but not encrypted: decrypting with other
  // additional data fails.
  const context = Buffer.from('customer 42');

  // The arguments of the Rust call in its order, then the fields by name.
  const encrypted = await client.encrypt(key, plaintext, {
    cryptographicParameters: gcm,
    authenticatedEncryptionAdditionalData: context,
  });
  // Three things come back, and all three are needed to decrypt: store them
  // together. None of them is secret.
  const { data, ivCounterNonce, authenticatedEncryptionTag } = encrypted;
  if (data === null || ivCounterNonce === null || authenticatedEncryptionTag === null) {
    throw new Error('the server did not return the ciphertext, an IV and a tag');
  }
  console.log(
    `${String(plaintext.length)} bytes encrypted to ${String(data.length)} ` +
      `(IV ${String(ivCounterNonce.length)} bytes, ` +
      `tag ${String(authenticatedEncryptionTag.length)} bytes)`,
  );

  const how = { cryptographicParameters: gcm, ivCounterNonce, authenticatedEncryptionTag };
  const decrypted = await client.decrypt(key, data, {
    ...how,
    authenticatedEncryptionAdditionalData: context,
  });
  // The plaintext is a secret: a response does not print it, and the library
  // erased its own copy when it was read.
  if (decrypted.data?.equals(plaintext) !== true) {
    throw new Error('the server did not return the plaintext');
  }
  console.log(`decrypted: ${decrypted.data.toString()}`);

  // With another context the server refuses: the data was tampered with.
  try {
    await client.decrypt(key, data, {
      ...how,
      authenticatedEncryptionAdditionalData: Buffer.from('customer 43'),
    });
    throw new Error('with another context: accepted');
  } catch (refusal) {
    if (!(refusal instanceof KmipError)) throw refusal;
    console.log(`with another context: refused (${refusal.message})`);
  }
}

await run(async (client) => {
  const key = await createAesKey(
    client,
    uniqueName('encrypt'),
    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  );
  try {
    await client.activate(key);
    await example(client, key);
  } finally {
    await retire(client, key);
  }
});
