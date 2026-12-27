// A private key that never leaves the KMS, for a library that takes a function
// that signs: `sign` is that function.
//
// `node:tls`, `node:https` and what is over them take no such key:
// docs/node/platform-keys.md says what to use with them. From 1.3.0 on.
//
// It prints the public key in PEM and the signature of "hello" in base64: any
// tool verifies them.
//
//     node signing-key.ts

import { verify } from 'node:crypto';

import type { Identifier } from 'kmipkit';
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicDomainParameters,
  CryptographicUsageMask,
  HashingAlgorithm,
  KmipKey,
  Pool,
  RecommendedCurve,
} from 'kmipkit';

import { main, options, retire } from './_common.ts';

async function example(pool: Pool, made: Identifier[]): Promise<void> {
  // A real program has the identifiers of its key in its settings.
  const [privateKey, publicKey] = await pool.use(async (client) => {
    const curve = cryptographicDomainParameters({ recommendedCurve: RecommendedCurve.P_256 });
    const pair = await client.createKeyPair(CryptographicAlgorithm.EC, 256, {
      commonAttributes: new Attributes(curve),
      usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
    });
    made.push(pair.privateKeyUniqueIdentifier, pair.publicKeyUniqueIdentifier);
    await client.activate(made[0]!);
    return made as [string, string];
  });
  const key = await KmipKey.read(pool, privateKey, publicKey);

  /** The signature of `message` with ECDSA and SHA-256, in DER. Any number of calls at once: each
   * takes a client of the pool. A library that gives the digest and not the message needs
   * `digested: true`. */
  const sign = (message: Uint8Array): Promise<Buffer> =>
    key.sign(message, { hashingAlgorithm: HashingAlgorithm.SHA_256 });

  const message = Buffer.from('hello');
  const signature = await sign(message);
  console.log(key.publicKey.export({ format: 'pem', type: 'spki' }).toString().trimEnd());
  console.log(signature.toString('base64'));
  console.log(
    `node:crypto verifies it: ${String(verify('sha256', message, key.publicKey, signature))}`,
  );
}

await main(async () => {
  const pool = await Pool.connect(options(), 4);
  const made: Identifier[] = [];
  try {
    await example(pool, made);
  } finally {
    await pool.use(async (client) => {
      for (const id of made) await retire(client, id);
    });
    await pool.close();
  }
});
