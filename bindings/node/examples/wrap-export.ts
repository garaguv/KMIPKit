// Take a key out of the server safely: wrapped (encrypted) with another key,
// so that it never travels or rests in the clear.
//
// The usual reason is moving a key to another system that holds the same
// wrapping key, or keeping a backup that is useless without the server.
//
//     node wrap-export.ts

import type { Client } from 'kmipkit';
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  EncodingOption,
  Item,
  ItemType,
  Tag,
  WrappingMethod,
} from 'kmipkit';

import { createAesKey, nameOf, retire, run, uniqueName } from './_common.ts';

/** How to wrap: encrypt the key bytes with the wrapping key, using AES Key Wrap (RFC 3394), the
 * algorithm made for this. *Key Wrapping Specification* is a structure built as an item, with two more
 * inside. */
function specification(client: Client, wrappingKey: string): Item {
  const parameters = cryptographicParameters({
    blockCipherMode: BlockCipherMode.NISTKEYWRAP,
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
  });
  // Inside an item, an identifier has the type the version of KMIP of the
  // connection gives it; this function chooses it.
  const identifier = Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, wrappingKey, client.version);
  return Item.structure(
    Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    Item.structure(Tag.ENCRYPTION_KEY_INFORMATION, identifier, parameters),
    // Wrap the key bytes alone, not a TTLV structure around them: what any
    // other implementation of RFC 3394 unwraps.
    Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
  );
}

async function example(client: Client, wrappingKey: string, dataKey: string): Promise<void> {
  await client.activate(wrappingKey);
  await client.activate(dataKey);

  const wrapped = await client.get(dataKey, {
    keyWrappingSpecification: specification(client, wrappingKey),
  });
  // The object is an item: a Symmetric Key, with a Key Block inside. The *Key
  // Value* of a wrapped key is a Byte String; of one in the clear, a structure
  // with the Key Material in it.
  const block = wrapped.object.child(Tag.KEY_BLOCK);
  const value = block?.child(Tag.KEY_VALUE);
  if (value?.type !== ItemType.BYTE_STRING)
    throw new Error('the server returned the key unwrapped');
  // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
  console.log(`the key, wrapped: ${String(value.getBytes()!.length)} bytes`);

  // The key block says how it was wrapped, for whoever unwraps it.
  const method = block?.child(Tag.KEY_WRAPPING_DATA)?.child(Tag.WRAPPING_METHOD)?.getEnumeration();
  if (method == null) throw new Error('the wrapped key does not say how it was wrapped');
  console.log(`wrapping method: ${nameOf(Tag.WRAPPING_METHOD, method)}`);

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
