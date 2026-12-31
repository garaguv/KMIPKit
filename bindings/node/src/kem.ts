// An AES key that two sides have from a KEM: what `encapsulateAesKey` and `decapsulateAesKey` give.

import { bytesFromC, callToC, idFromC, idPointer, type Keep } from './convert.ts';
import type { Call, Id } from './core.ts';
import { type Left, readLeft } from './errors.ts';
import type * as ffi from './ffi.ts';
import type { Pointer, Struct } from './native.ts';
import { bytes, number } from './values.ts';

/** An AES key that the other side can make too. From 2.0.0 on. */
export interface SharedKey {
  /** The AES key, *Active* and in the server. It is not *Extractable*. Its name is random: give it
   * another with *Modify Attribute*. */
  readonly key: string | Id;
  /** What the other side needs to make the same key: it is no secret. Empty for who received it. */
  readonly encapsulated: Buffer;
  /** The key of the KEM that was used, by its identifier. */
  readonly kemKey: string | Id;
  /** The shared secret, if it could not be destroyed. Whoever may use it can derive this key again:
   * destroy it. Empty: nothing was left. */
  readonly left: readonly Left[];
}

/** What a shared key is asked with. */
export interface SharedKeyOptions {
  /** What the key may be used for (`CryptographicUsageMask`), if not *Encrypt* and *Decrypt*. */
  readonly usage?: number | undefined;
  /** What each request is sent with. What is of one request alone is refused. */
  readonly call?: Call | undefined;
}

/** The arguments of C before the answer: `encapsulated` only for who receives. */
export function sharedToC(
  kemKey: string | Id,
  what: string,
  encapsulated: Uint8Array | undefined,
  bits: number,
  information: Uint8Array,
  options: SharedKeyOptions,
  keep: Keep,
  cancellable: boolean,
) {
  const key = idPointer(kemKey, keep, what);
  const long = number(bits, 'int32_t', 'bits');
  const { length } = bytes(information, 'information');
  const usage = options.usage === undefined ? 0 : number(options.usage, 'uint32_t', 'usage');
  if (options.usage === 0) throw new RangeError('usage says what the key may be used for');
  const rest = [
    long,
    keep.bytes(information),
    length,
    usage,
    callToC(options.call, keep, cancellable),
  ] as const;
  const sent: [Pointer | null, number] =
    encapsulated === undefined
      ? [null, 0]
      : [keep.bytes(encapsulated), bytes(encapsulated, 'encapsulated').length];
  return { key, sent, rest };
}

/** A copy of a `kmip_shared_key`. */
export function sharedFromC(c: Struct<typeof ffi.kmip_shared_key>): SharedKey {
  return Object.freeze({
    key: idFromC(c.get('key'))!,
    encapsulated: bytesFromC(c.get('encapsulated')) ?? Buffer.alloc(0),
    kemKey: idFromC(c.get('kem_key'))!,
    left: readLeft(c.get('left')),
  });
}
