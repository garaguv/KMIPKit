// What re-encryption and the two signatures take and give (decision 0040),
// and the same in C.

import type { EncryptResponse, Identifier } from 'kmipkit';
import { Id, IdKind, Item } from 'kmipkit';
import type { Arena, ByValue, Memory, Pointer, Struct } from 'kmipkit/internal';
import { bytes, fields, kindOf, readSized, readText, readValue, text } from 'kmipkit/internal';

import * as ffi from './ffi.ts';
import { readItem } from './held.ts';
import { needs } from './library.ts';

/** What an `Encrypted` is made of. */
export interface EncryptedFields {
  /** The key's: its identifier and not its name, which will lead to another. An `Id.reference` if it
   * is a *Reference* of KMIP 3.0 (from 1.4.0 on). */
  readonly uniqueIdentifier: Identifier;
  readonly data: Uint8Array;
  readonly ivCounterNonce?: Uint8Array | null | undefined;
  readonly authenticatedEncryptionTag?: Uint8Array | null | undefined;
  readonly authenticatedEncryptionAdditionalData?: Uint8Array | null | undefined;
  /** Those it was encrypted with; null for the key's own. */
  readonly cryptographicParameters?: Item | null | undefined;
}

/** Data a key encrypted, and all that *Decrypt* needs: what a program keeps, whole. */
export interface Encrypted extends EncryptedFields {
  readonly data: Buffer;
  readonly ivCounterNonce: Buffer | null;
  readonly authenticatedEncryptionTag: Buffer | null;
  readonly authenticatedEncryptionAdditionalData: Buffer | null;
  readonly cryptographicParameters: Item | null;
}

/** One of the two keys of a `Guard.signDual`. */
export interface SignWith {
  /** A recipe that makes a pair. */
  readonly recipe: string;
  /** The name of the key in use. */
  readonly name: string;
  /** The *Cryptographic Parameters* to sign with; null for the key's own. */
  readonly cryptographicParameters?: Item | null | undefined;
}

/** A signature, and what verifies it. */
export interface KeySignature {
  /** The identifier of the public key of the one that signed. An `Id.reference` if it is a *Reference*
   * of KMIP 3.0 (from 1.4.0 on). */
  readonly publicKey: Identifier;
  readonly signature: Uint8Array;
  /** Those it was made with; null for the key's own. If they come with the data, trust them as little
   * as the identifier: somebody else may choose a weak hash. */
  readonly cryptographicParameters?: Item | null | undefined;
}

/** The identifier a server gave an object, or null: a reference, a placeholder or an index is not
 * one, nor is an empty text. */
export function identifierText(identifier: Identifier | null | undefined): string | null {
  return typeof identifier === 'string' && identifier !== '' ? identifier : null;
}

function copyOf(value: Uint8Array | null | undefined): Buffer | null {
  return value === null || value === undefined ? null : Buffer.from(value);
}

const MORE: ReadonlySet<string> = new Set([
  'authenticatedEncryptionAdditionalData',
  'cryptographicParameters',
]);

/** What *Encrypt* answered, with what an answer does not have: what `Guard.reencrypt` takes. A
 * `TypeError` if it has no data or does not name the key. */
export function encryptedOf(
  answer: EncryptResponse,
  more: Pick<
    EncryptedFields,
    'authenticatedEncryptionAdditionalData' | 'cryptographicParameters'
  > = {},
): Encrypted {
  const { authenticatedEncryptionAdditionalData, cryptographicParameters } = fields(
    more,
    MORE,
    'what encryptedOf is told',
  );
  const key = identifierText(answer.uniqueIdentifier);
  if (answer.data === null || key === null) {
    throw new TypeError('the answer of Encrypt has no data, or does not name the key');
  }
  return {
    uniqueIdentifier: key,
    data: answer.data,
    ivCounterNonce: answer.ivCounterNonce,
    authenticatedEncryptionTag: answer.authenticatedEncryptionTag,
    authenticatedEncryptionAdditionalData: copyOf(authenticatedEncryptionAdditionalData),
    cryptographicParameters: cryptographicParameters ?? null,
  };
}

const ENCRYPTED: ReadonlySet<string> = new Set([
  'uniqueIdentifier',
  'data',
  'ivCounterNonce',
  'authenticatedEncryptionTag',
  'authenticatedEncryptionAdditionalData',
  'cryptographicParameters',
]);
const SIGN_WITH: ReadonlySet<string> = new Set(['recipe', 'name', 'cryptographicParameters']);
const SIGNATURE: ReadonlySet<string> = new Set([
  'publicKey',
  'signature',
  'cryptographicParameters',
]);

/** An identifier for a call: its text, and what it is. */
export function namedToC(value: Identifier, arena: Arena, what: string): [Memory, number] {
  if (!(value instanceof Id)) return [arena.text(text(value, what)), IdKind.TEXT];
  if (value.kind !== IdKind.REFERENCE) {
    throw new TypeError(`${what} is a text or an Id.reference, and not another Id`);
  }
  needs('1.3.0', `${what} that is an Id.reference`);
  return [arena.text(value.text!), IdKind.REFERENCE];
}

function namedFromC(at: Pointer | null, kind: number): Identifier {
  const said = readText(at)!;
  return kind === IdKind.REFERENCE ? Id.reference(said) : said;
}

type Bytes = Struct<(typeof ffi.kmip_agility_task)['fields']['data'][1]>;

/** `value` for a call, for as long as `arena` lives; without a pointer if there is none. */
export function lendBytes(
  value: Uint8Array | null | undefined,
  to: Bytes,
  arena: Arena,
  what: string,
): void {
  if (value === null || value === undefined) return;
  const given = bytes(value, what);
  to.set('data', arena.bytes(given)).set('len', given.length);
}

/** *Cryptographic Parameters* for a call. */
export function lendParameters(value: Item | null | undefined, to: Bytes, arena: Arena): void {
  if (value === null || value === undefined) return;
  if (!(value instanceof Item)) {
    throw new TypeError(`cryptographicParameters is an Item, not ${kindOf(value)}`);
  }
  const encoded = value.encode();
  try {
    lendBytes(encoded, to, arena, 'cryptographicParameters');
  } finally {
    encoded.fill(0);
  }
}

export function encryptedToC(given: EncryptedFields, arena: Arena): Pointer {
  const value = fields(given, ENCRYPTED, 'an Encrypted');
  const c = arena.struct(ffi.kmip_agility_encrypted);
  const [key, kind] = namedToC(value.uniqueIdentifier, arena, 'uniqueIdentifier');
  c.set('unique_identifier', key).set('identifier_kind', kind);
  lendBytes(bytes(value.data, 'data'), c.get('data'), arena, 'data');
  lendBytes(value.ivCounterNonce, c.get('iv_counter_nonce'), arena, 'ivCounterNonce');
  lendBytes(
    value.authenticatedEncryptionTag,
    c.get('authenticated_encryption_tag'),
    arena,
    'authenticatedEncryptionTag',
  );
  lendBytes(
    value.authenticatedEncryptionAdditionalData,
    c.get('authenticated_encryption_additional_data'),
    arena,
    'authenticatedEncryptionAdditionalData',
  );
  lendParameters(value.cryptographicParameters, c.get('cryptographic_parameters'), arena);
  return c.address;
}

export function signWithToC(given: SignWith, arena: Arena): Pointer {
  const value = fields(given, SIGN_WITH, 'a SignWith');
  const c = arena.struct(ffi.kmip_agility_sign_with);
  c.set('recipe', arena.text(text(value.recipe, 'the recipe')));
  c.set('name', arena.text(text(value.name, 'the name')));
  lendParameters(value.cryptographicParameters, c.get('cryptographic_parameters'), arena);
  return c.address;
}

export function signatureToC(given: KeySignature, arena: Arena): Pointer {
  const value = fields(given, SIGNATURE, 'a KeySignature');
  const c = arena.struct(ffi.kmip_agility_signature);
  const [key, kind] = namedToC(value.publicKey, arena, 'the publicKey');
  c.set('public_key', key).set('public_key_kind', kind);
  lendBytes(bytes(value.signature, 'the signature'), c.get('signature'), arena, 'the signature');
  lendParameters(value.cryptographicParameters, c.get('cryptographic_parameters'), arena);
  return c.address;
}

function valueOf(c: Bytes): ByValue {
  return [c.get('data'), c.get('len')];
}

/** A copy of what a step has. */
export function encryptedFromC(at: Pointer | null): Encrypted | null {
  if (at === null) return null;
  const c = readSized(ffi.kmip_agility_encrypted, at);
  return {
    uniqueIdentifier: namedFromC(c.get('unique_identifier'), c.get('identifier_kind')),
    data: readValue(valueOf(c.get('data'))) ?? Buffer.alloc(0),
    ivCounterNonce: readValue(valueOf(c.get('iv_counter_nonce'))),
    authenticatedEncryptionTag: readValue(valueOf(c.get('authenticated_encryption_tag'))),
    authenticatedEncryptionAdditionalData: readValue(
      valueOf(c.get('authenticated_encryption_additional_data')),
    ),
    cryptographicParameters: readItem(valueOf(c.get('cryptographic_parameters'))),
  };
}

/** A copy of one of the signatures of a step. */
export function signatureFromC(at: Pointer | null): KeySignature | null {
  if (at === null) return null;
  const c = readSized(ffi.kmip_agility_signature, at);
  return {
    publicKey: namedFromC(c.get('public_key'), c.get('public_key_kind')),
    signature: readValue(valueOf(c.get('signature'))) ?? Buffer.alloc(0),
    cryptographicParameters: readItem(valueOf(c.get('cryptographic_parameters'))),
  };
}
