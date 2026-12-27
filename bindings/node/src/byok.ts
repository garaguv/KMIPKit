// Bring your own key: a key of the KMS, wrapped by the KMS for a cloud that
// imports it (docs/byok.md).

import { Client } from './client.ts';
import type { Cloud } from './constants.ts';
import { identifier, idPointer } from './convert.ts';
import type { Id } from './core.ts';
import { attemptOff } from './errors.ts';
import * as ffi from './ffi.ts';
import { takeBuffer } from './item.ts';
import { off } from './native.ts';
import { bytes, number, text } from './values.ts';

/**
 * Has the KMS wrap `key` (its *Unique Identifier*) for `cloud`, and gives the bytes of the file the
 * cloud imports. The key is never in clear here.
 *
 *     const wrappingKey = await readFile('WrappingPublicKey.bin');
 *     const wrapped = await byok.wrap(client, key, Cloud.AWS, wrappingKey);
 *     await writeFile('EncryptedKeyMaterial.bin', wrapped);
 *
 * `wrappingKey` is the public key the cloud gave, in PEM or DER. `kekId` is its identifier in Azure
 * (`kid`), with its version, and nothing for the others.
 *
 * What it makes in the KMS it destroys at the end, also after an error; `key` is not changed. A
 * `ConfigurationError` if the cloud does not import that key or `wrappingKey` is not one of it, and
 * nothing was made; a `ServerError` if the KMS refused, and its `hint` says what it lacks; an
 * `InvalidResponse` if it did not wrap the key as it was asked. It needs kmipkit_c 1.3.0.
 */
export async function wrap(
  client: Client,
  key: string | Id,
  cloud: Cloud,
  wrappingKey: Uint8Array,
  kekId?: string | null,
): Promise<Buffer> {
  const named = identifier(key, 'key');
  const to = number(cloud, 'uint32_t', 'cloud');
  // Copied before anything waits for the client.
  const wrapping = Buffer.from(bytes(wrappingKey, 'wrappingKey'));
  const kek = kekId === undefined || kekId === null ? null : text(kekId, 'kekId');
  return await Client.within(client, async (of, keep) => {
    const out = keep.struct(ffi.kmip_buffer);
    const [k, w, wl] = [idPointer(named, keep, 'key'), keep.bytes(wrapping), wrapping.length];
    const id = kek === null ? null : keep.text(kek);
    await attemptOff(keep, (error) =>
      off().kmip_byok_wrap(of, k, to, w, wl, id, out.address, error),
    );
    return takeBuffer(out);
  });
}
