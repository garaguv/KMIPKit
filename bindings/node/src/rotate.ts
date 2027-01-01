/** What `Client.rotateKey` did.
 *
 * @module
 */

import { idFromC } from './convert.ts';
import type { Id } from './core.ts';
import * as ffi from './ffi.ts';
import type { Struct } from './native.ts';
import { readList, readText } from './native.ts';

/** Something that is not as it should be although the new key was made
 * (`RotatedKey.problems`). From 2.0.0 on. */
export interface KeyProblem {
  /** What it is, for a program to decide by (`KeyProblemKind`). */
  readonly kind: number;
  /** The same in words, with the identifier of the key. */
  readonly message: string;
}

/** What `Client.rotateKey` did: the server has the new key, whatever `problems` says. From
 * 2.0.0 on. */
export interface RotatedKey {
  /** The new key; of a pair, the private one. */
  readonly uniqueIdentifier: string | Id;
  /** Of a pair, the new public key; else null. */
  readonly publicKey: string | Id | null;
  /** The state of the new key (`State`), or null if it could not be read. */
  readonly state: number | null;
  /** Of a pair, the state of the new public key, or null. */
  readonly publicState: number | null;
  /** The key it replaces, which the server keeps: what decrypts the data that was encrypted
   * before. */
  readonly replaced: string | Id;
  /** Of a pair, the public key that was replaced; else null. */
  readonly replacedPublicKey: string | Id | null;
  /** The state the server left the replaced key in, or null if it could not be read. */
  readonly replacedState: number | null;
  /** Of a pair, the state of the replaced public key, or null. */
  readonly replacedPublicState: number | null;
  /** What is not as it should be although the new key was made. Empty if nothing is. */
  readonly problems: readonly KeyProblem[];
}

/** @internal */
export function rotatedFromC(c: Struct<typeof ffi.kmip_rotated_key>): RotatedKey {
  const pair = c.get('is_pair');
  return {
    uniqueIdentifier: idFromC(c.get('unique_identifier'))!,
    publicKey: pair ? idFromC(c.get('public_key')) : null,
    state: c.get('state') || null,
    publicState: c.get('public_state') || null,
    replaced: idFromC(c.get('replaced'))!,
    replacedPublicKey: pair ? idFromC(c.get('replaced_public_key')) : null,
    replacedState: c.get('replaced_state') || null,
    replacedPublicState: c.get('replaced_public_state') || null,
    problems: readList(ffi.kmip_key_problem, c.get('problems')).map((problem) => ({
      kind: problem.get('kind'),
      message: readText(problem.get('message')) ?? '',
    })),
  };
}
