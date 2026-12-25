// Key pairs of the server of the tests whose signatures are real.

import type { Client } from '../src/index.ts';
import { Attributes, CreateKeyPairRequest, CryptographicUsageMask, Tag } from '../src/index.ts';

/** An Active pair that signs: its private and its public key. */
export async function activePair(
  client: Client,
  algorithm: number,
  length = 0,
): Promise<[privateKey: string, publicKey: string]> {
  const common = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
  if (length > 0) common.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length);
  const made = await client.send(
    new CreateKeyPairRequest({
      commonAttributes: common,
      privateKeyAttributes: new Attributes().addUsage(
        CryptographicUsageMask.SIGN | CryptographicUsageMask.DECRYPT,
      ),
      publicKeyAttributes: new Attributes().addUsage(CryptographicUsageMask.VERIFY),
    }),
  );
  const privateKey = String(made.privateKeyUniqueIdentifier);
  await client.activate(privateKey);
  return [privateKey, String(made.publicKeyUniqueIdentifier)];
}
