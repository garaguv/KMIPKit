// Sign with a private key that never leaves the server, and verify the
// signature.
//
//     node sign.ts

import type { Client, Identifier } from 'kmipkit';
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  HashingAlgorithm,
  MaskGenerator,
  PaddingMethod,
  ValidityIndicator,
} from 'kmipkit';

import { retire, run } from './_common.ts';

async function example(client: Client, privateKey: Identifier, publicKey: Identifier) {
  await client.activate(privateKey);
  await client.activate(publicKey);
  // RSASSA-PSS with SHA-256. Saying it in every request, instead of relying on
  // what the server does by default, gives the same signature scheme on every
  // server.
  const pss = cryptographicParameters({
    paddingMethod: PaddingMethod.PSS,
    hashingAlgorithm: HashingAlgorithm.SHA_256,
    saltLength: 32, // that of the digest
    maskGenerator: MaskGenerator.MGF1,
    maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
    cryptographicAlgorithm: CryptographicAlgorithm.RSA,
  });
  const document = Buffer.from('pay 100 to Ana');

  const signed = await client.sign(privateKey, document, { cryptographicParameters: pss });
  const signature = signed.signatureData;
  if (signature === null) throw new Error('the server did not return the signature');
  console.log(`signature of ${String(signature.length)} bytes`);

  // Anyone with the public key can verify: here the server does. (The public
  // key can also be fetched with `get` and used locally.)
  for (const [what, data] of [
    ['the document', document],
    ['another document', Buffer.from('pay 900 to Ana')],
  ] as const) {
    const verified = await client.signatureVerify(publicKey, data, signature, {
      cryptographicParameters: pss,
    });
    const valid = verified.validityIndicator === ValidityIndicator.VALID;
    console.log(`${what}: valid = ${String(valid)}`);
  }
}

await run(async (client) => {
  // A key pair is two objects: the private key signs, the public key verifies.
  // The algorithm and the length are for both; each key gets its own usage
  // mask, `usage: [private, public]`.
  const pair = await client.createKeyPair(CryptographicAlgorithm.RSA, 2048, {
    usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
  });
  const { privateKeyUniqueIdentifier, publicKeyUniqueIdentifier } = pair;
  try {
    await example(client, privateKeyUniqueIdentifier, publicKeyUniqueIdentifier);
  } finally {
    await retire(client, privateKeyUniqueIdentifier);
    await retire(client, publicKeyUniqueIdentifier);
  }
});
