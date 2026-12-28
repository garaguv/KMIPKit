// What re-encryption and the two signatures take and give (decision 0040),
// and the same in C.

import type { EncryptResponse, Identifier } from 'kmipkit';
import { Id, IdKind, Item } from 'kmipkit';
import type { Arena, ByValue, Pointer, Struct } from 'kmipkit/internal';
import {
  bytes,
  fields,
  flag,
  kindOf,
  readSized,
  readText,
  readValue,
  text,
} from 'kmipkit/internal';

import * as ffi from './ffi.ts';
import { readItem } from './held.ts';

/** What an `Encrypted` is made of. */
export interface EncryptedFields {
  /** The key's: its identifier and not its name, which will lead to another. */
  readonly uniqueIdentifier: string;
  readonly data: Uint8Array;
  readonly ivCounterNonce?: Uint8Array | null | undefined;
  readonly authenticatedEncryptionTag?: Uint8Array | null | undefined;
  readonly authenticatedEncryptionAdditionalData?: Uint8Array | null | undefined;
  /** Those it was encrypted with; null for the key's own. */
  readonly cryptographicParameters?: Item | null | undefined;
  /** Whether `uniqueIdentifier` is a *Reference* of KMIP 3.0; not if it is not given.
   * Keep it with the rest. From 1.4.0 on. */
  readonly reference?: boolean | undefined;
}

/** Data a key encrypted, and all that *Decrypt* needs: what a program keeps, whole. */
export interface Encrypted extends EncryptedFields {
  readonly data: Buffer;
  readonly ivCounterNonce: Buffer | null;
  readonly authenticatedEncryptionTag: Buffer | null;
  readonly authenticatedEncryptionAdditionalData: Buffer | null;
  readonly cryptographicParameters: Item | null;
}

/** An old key, and how the data under it was encrypted: what the program knows of it, and not what the
 * data says (`ReencryptOptions.oldKeys`). From 1.6.0 on. */
export interface OldKey {
  /** The identifier of the key. */
  readonly uniqueIdentifier: string;
  /** The *Cryptographic Parameters* the data under it has to say, all of them; null if it has to say
   * none, and they are the key's own. */
  readonly cryptographicParameters?: Item | null | undefined;
  /** Whether `uniqueIdentifier` is a *Reference* of KMIP 3.0; not if it is not given. */
  readonly reference?: boolean | undefined;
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
  /** The identifier of the public key of the one that signed. */
  readonly publicKey: string;
  readonly signature: Uint8Array;
  /** Those it was made with; null for the key's own. If they come with the data, trust them as little
   * as the identifier: somebody else may choose a weak hash. */
  readonly cryptographicParameters?: Item | null | undefined;
  /** Whether `publicKey` is a *Reference* of KMIP 3.0; not if it is not given.
   * Keep it with the rest. From 1.4.0 on. */
  readonly reference?: boolean | undefined;
}

/** The identifier `text`, of the kind the library says (`KMIP_ID_*`): the text itself, or an `Id` if it
 * is a *Reference* of KMIP 3.0. */
export function identifierFromC(text: string, kind: number | undefined): Identifier {
  return kind === IdKind.REFERENCE ? Id.reference(text) : text;
}

/** That of the library's JSON, with the kind next to it, which one before 1.5.0 does not say. */
export function identifierIn(text: string | null, kind?: number | null): Identifier | null {
  return text === null ? null : identifierFromC(text, kind ?? undefined);
}

/** The text of `identifier`, whichever its kind: no export says it. */
export function bare(identifier: Identifier): string {
  return typeof identifier === 'string' ? identifier : (identifier.text ?? '');
}

function copyOf(value: Uint8Array | null | undefined): Buffer | null {
  return value === null || value === undefined ? null : Buffer.from(value);
}

const MORE: ReadonlySet<string> = new Set([
  'authenticatedEncryptionAdditionalData',
  'cryptographicParameters',
]);

/** What *Encrypt* answered, with what an answer does not have: what `Guard.reencrypt` takes. A
 * `TypeError` if it has no data, or does not name the key with the identifier the server assigned or a
 * *Reference* of KMIP 3.0 to it: a *Name* will lead to another key. */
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
  const key = answer.uniqueIdentifier;
  const reference = key instanceof Id && key.kind === IdKind.REFERENCE;
  if (answer.data === null || !key || !bare(key) || !(reference || typeof key === 'string')) {
    throw new TypeError('the answer of Encrypt has no data, or does not name the key');
  }
  return {
    uniqueIdentifier: bare(key),
    data: answer.data,
    ivCounterNonce: answer.ivCounterNonce,
    authenticatedEncryptionTag: answer.authenticatedEncryptionTag,
    authenticatedEncryptionAdditionalData: copyOf(authenticatedEncryptionAdditionalData),
    cryptographicParameters: cryptographicParameters ?? null,
    reference,
  };
}

const ENCRYPTED: ReadonlySet<string> = new Set([
  'uniqueIdentifier',
  'data',
  'ivCounterNonce',
  'authenticatedEncryptionTag',
  'authenticatedEncryptionAdditionalData',
  'cryptographicParameters',
  'reference',
]);
const OLD_KEY: ReadonlySet<string> = new Set([
  'uniqueIdentifier',
  'cryptographicParameters',
  'reference',
]);
const SIGN_WITH: ReadonlySet<string> = new Set(['recipe', 'name', 'cryptographicParameters']);
const SIGNATURE: ReadonlySet<string> = new Set([
  'publicKey',
  'signature',
  'cryptographicParameters',
  'reference',
]);

type Named = Struct<(typeof ffi.kmip_agility_step)['fields']['unique_identifier'][1]>;

/** An identifier for a call. */
export function namedToC(value: Identifier, to: Named, arena: Arena, what: string): void {
  if (!(value instanceof Id)) {
    to.set('text', arena.text(text(value, what)));
    return;
  }
  if (value.kind !== IdKind.REFERENCE) {
    throw new TypeError(`${what} is a text or an Id.reference, and not another Id`);
  }
  to.set('text', arena.text(value.text!)).set('kind', IdKind.REFERENCE);
}

/** A copy of one the library gave, or null. */
export function namedFromC(from: Named): Identifier | null {
  return identifierIn(readText(from.get('text')), from.get('kind'));
}

/** The key of an `Encrypted` or of a `KeySignature`, as `namedToC`. */
function keyToC(
  key: string,
  reference: boolean | undefined,
  to: Named,
  arena: Arena,
  what: string,
): void {
  const said = text(key, what);
  namedToC(flag(reference ?? false, 'reference') ? Id.reference(said) : said, to, arena, what);
}

/** Only there if it is one: programs spread the rest of an `Encrypted` into `decrypt`, which refuses
 * a field it does not know. */
function referenceFromC(kind: number): { reference?: true } {
  return kind === IdKind.REFERENCE ? { reference: true } : {};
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
  lendItem(value, to, arena, 'cryptographicParameters');
}

/** `value` in TTLV for a call, whose copy here is erased. */
export function lendItem(value: Item, to: Bytes, arena: Arena, what: string): void {
  const encoded = value.encode();
  try {
    lendBytes(encoded, to, arena, what);
  } finally {
    encoded.fill(0);
  }
}

export function encryptedToC(given: EncryptedFields, arena: Arena): Pointer {
  const value = fields(given, ENCRYPTED, 'an Encrypted');
  const c = arena.struct(ffi.kmip_agility_encrypted);
  const key = c.get('unique_identifier');
  keyToC(value.uniqueIdentifier, value.reference, key, arena, 'uniqueIdentifier');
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

/** The old keys of a task. */
export function oldKeysToC(
  given: readonly OldKey[],
  task: Struct<typeof ffi.kmip_agility_task>,
  arena: Arena,
): void {
  if (!Array.isArray(given)) {
    throw new TypeError(`oldKeys is an array, not ${kindOf(given)}`);
  }
  if (given.length === 0) return;
  const keys = given.map((one: OldKey) => {
    const value = fields(one, OLD_KEY, 'an OldKey');
    const c = arena.struct(ffi.kmip_agility_old_key);
    const key = c.get('unique_identifier');
    keyToC(value.uniqueIdentifier, value.reference, key, arena, 'uniqueIdentifier');
    lendParameters(value.cryptographicParameters, c.get('cryptographic_parameters'), arena);
    return c.address;
  });
  task.set('old_keys', arena.array('p', keys)).set('old_keys_count', keys.length);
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
  keyToC(value.publicKey, value.reference, c.get('public_key'), arena, 'the publicKey');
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
    uniqueIdentifier: readText(c.get('unique_identifier').get('text'))!,
    data: readValue(valueOf(c.get('data'))) ?? Buffer.alloc(0),
    ivCounterNonce: readValue(valueOf(c.get('iv_counter_nonce'))),
    authenticatedEncryptionTag: readValue(valueOf(c.get('authenticated_encryption_tag'))),
    authenticatedEncryptionAdditionalData: readValue(
      valueOf(c.get('authenticated_encryption_additional_data')),
    ),
    cryptographicParameters: readItem(valueOf(c.get('cryptographic_parameters'))),
    ...referenceFromC(c.get('unique_identifier').get('kind')),
  };
}

/** A copy of one of the signatures of a step. */
export function signatureFromC(at: Pointer | null): KeySignature | null {
  if (at === null) return null;
  const c = readSized(ffi.kmip_agility_signature, at);
  return {
    publicKey: readText(c.get('public_key').get('text'))!,
    signature: readValue(valueOf(c.get('signature'))) ?? Buffer.alloc(0),
    cryptographicParameters: readItem(valueOf(c.get('cryptographic_parameters'))),
    ...referenceFromC(c.get('public_key').get('kind')),
  };
}
