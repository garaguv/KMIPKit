// Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it
// with the public key AWS gives, and the program writes the file that
// `aws kms import-key-material` takes. For Azure and Google it is the same call
// with another `Cloud` (docs/byok.md has the commands of each). From 1.3.0 on.
//
// `WRAPPING_KEY` names the file with the public key; the result is written
// beside it.
//
//     WRAPPING_KEY=WrappingPublicKey.bin node byok.ts

import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import { byok, Cloud, CryptographicUsageMask } from 'kmipkit';

import { createAesKey, retire, run, uniqueName, variable } from './_common.ts';

const file = variable('WRAPPING_KEY');
if (file === undefined) {
  console.error('WRAPPING_KEY is not set: the file with the public key the cloud gave');
  process.exit(1);
}

await run(async (client) => {
  const wrappingKey = await readFile(file);

  // The key to take to the cloud; yours is there already.
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const key = await createAesKey(client, uniqueName('byok'), usage);
  try {
    const wrapped = await byok.wrap(client, key, Cloud.AWS, wrappingKey);
    await writeFile(join(dirname(file), 'EncryptedKeyMaterial.bin'), wrapped);
    console.log(`wrote ${String(wrapped.length)} bytes for AWS KMS`);
  } finally {
    await retire(client, key);
  }
});
