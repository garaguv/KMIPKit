// Take a key out of the server safely: wrapped (encrypted) with another key,
// so that it never travels or rests in the clear.
//
// The usual reason is moving a key to another system that holds the same
// wrapping key, or keeping a backup that is useless without the server.
//
//     node wrap-export.ts

import type { Client, Item } from 'kmipkit';
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  EncodingOption,
  Tag,
  types,
  WrappingMethod,
} from 'kmipkit';

import { createAesKey, nameOf, retire, run, uniqueName } from './_common.ts';

/** How to wrap: encrypt the key bytes with the wrapping key, using AES Key Wrap (RFC 3394), the
 * algorithm made for this. */
function specification(wrappingKey: string): Item {
  return types.keyWrappingSpecification.toItem({
    wrappingMethod: WrappingMethod.ENCRYPT,
    encryptionKeyInformation: {
      uniqueIdentifier: wrappingKey,
      cryptographicParameters: {
        blockCipherMode: BlockCipherMode.NISTKEYWRAP,
        cryptographicAlgorithm: CryptographicAlgorithm.AES,
      },
    },
    // Wrap the key bytes alone, not a TTLV structure around them: what any
    // other implementation of RFC 3394 unwraps.
    encodingOption: EncodingOption.NO_ENCODING,
  });
}

async function example(client: Client, wrappingKey: string, dataKey: string): Promise<void> {
  await client.activate(wrappingKey);
  await client.activate(dataKey);

  const wrapped = await client.get(dataKey, {
    keyWrappingSpecification: specification(wrappingKey),
  });
  const { wrappedKeyValue, keyWrappingData } = types.symmetricKey.fromItem(wrapped.object).keyBlock;
  if (wrappedKeyValue === null || keyWrappingData === null)
    throw new Error('the server returned the key unwrapped');
  // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
  console.log(`the key, wrapped: ${String(wrappedKeyValue.length)} bytes`);

  // The key block says how it was wrapped, for whoever unwraps it.
  console.log(`wrapping method: ${nameOf(Tag.WRAPPING_METHOD, keyWrappingData.wrappingMethod)}`);

  // For comparison, the same key in the clear. A server lets a key out like
  // this only if it is extractable and not sensitive; many keys should be
  // neither.
  const { object } = await client.get(dataKey);
  // The bytes of the key, whatever the format the server sent it in.
  const key = object.keyBytes(client.version);
  console.log(`the key, in the clear: ${String(key.length)} bytes`);
  key.fill(0);
}

await run(async (client) => {
  let wrappingKey: string | undefined;
  let dataKey: string | undefined;
  try {
    // The wrapping key: it may wrap and unwrap other keys, nothing else.
    wrappingKey = await createAesKey(
      client,
      uniqueName('wrapping'),
      CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY,
    );
    // The key to take out.
    dataKey = await createAesKey(
      client,
      uniqueName('data'),
      CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    );
    await example(client, wrappingKey, dataKey);
  } finally {
    await retire(client, dataKey);
    await retire(client, wrappingKey);
  }
});
