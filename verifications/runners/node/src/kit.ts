// Small steps most checks share: making keys on the server, reading
// attributes, building parameters. The counterpart of verifications/runners/c/kit.c
// and verifications/runners/rust/src/kit.rs.
//
// Every step that talks to the server returns a false value (false, or null
// where it gives something) with the failure recorded in the session if the
// server or the library did not do it.

import {
  ActivateRequest,
  cryptographicParameters,
  type CryptographicParametersFields,
  Attributes,
  BlockCipherMode,
  CreateKeyPairRequest,
  CreateRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  ExportRequest,
  GetAttributesRequest,
  GetRequest,
  HashingAlgorithm,
  Item,
  ItemType,
  KeyFormatType,
  KmipError,
  LinkType,
  MaskGenerator,
  NameType,
  ObjectType,
  PaddingMethod,
  ReKeyRequest,
  RegisterRequest,
  type Request,
  type Response,
  RevokeRequest,
  Tag,
  Version,
  tagInVersion,
  tagName,
} from 'kmipkit';

import type { Session } from './harness.ts';
import { ok, publicKeyToDer } from './local.ts';

// Encrypt and Decrypt.
export const CIPHER_USAGE = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
// MAC Generate and MAC Verify.
export const MAC_USAGE = CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.MAC_VERIFY;
// Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by
// encrypting).
export const WRAP_USAGE =
  CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY | CIPHER_USAGE;
// What the private and the public key of an encapsulation are for. KMIP has no
// usage of its own for it; these are those of agreeing on a key.
export const KEM_USAGE = [
  CryptographicUsageMask.UNWRAP_KEY | CryptographicUsageMask.DECRYPT,
  CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.ENCRYPT,
] as const;

// ---- Bytes --------------------------------------------------------------------
/** Bytes that are different for every `seed`, to use as keys and data. */
export function kitBytes(seed: number, length: number): Buffer {
  return Buffer.from([...Array(length).keys()].map((i) => (i * 31 + seed) & 0xff));
}

/** Lower-case hexadecimal, shortened in the middle when long. */
export function hexOf(data: Buffer): string {
  const text = data.toString('hex');
  if (text.length > 48) {
    return `${text.slice(0, 16)}…${text.slice(-16)} (${data.length} bytes)`;
  }
  return text;
}

// ---- Reading items ----------------------------------------------------------
/** The first item with this tag, or null. */
export function itemsGet(items: readonly Item[], tag: number): Item | null {
  return items.find((item) => item.tag === tag) ?? null;
}

/** Whether one of the items is equal to `item`. */
export function itemsContain(items: readonly Item[], item: Item): boolean {
  return items.some((one) => itemEqual(one, item));
}

/**
 * The text of a Name; null if the item is another thing. KMIP 3.0 made a
 * Text String of what is in 2.x a structure with the text and its type
 * (`makeName` builds the structure, and the library writes it as the
 * version has it): the same name is read back in either form.
 */
export function nameText(item: Item): string | null {
  if (item.tag !== Tag.NAME) {
    return null;
  }
  const text = item.getText();
  if (text !== null) {
    return text;
  }
  if (childEnumeration(item, Tag.NAME_TYPE) !== NameType.UNINTERPRETED_TEXT_STRING) {
    return null;
  }
  const value = item.child(Tag.NAME_VALUE);
  return value !== null ? value.getText() : null;
}

/**
 * Whether two items are the same: tag, type and value, all the way down
 * (they are written the same), or the same Name in the form of two versions
 * (`nameText`).
 */
export function itemEqual(a: Item | null, b: Item | null): boolean {
  if (a === null || b === null) {
    return a === null && b === null;
  }
  const [name, other] = [nameText(a), nameText(b)];
  if (name !== null && other !== null) {
    return name === other;
  }
  return a.equals(b);
}

/**
 * The value of the Enumeration `tag` directly inside `parent`; 0 if there
 * is none (no enumeration of KMIP has the value 0 but Result Status).
 */
export function childEnumeration(parent: Item | null, tag: number): number {
  const child = parent !== null ? parent.child(tag) : null;
  const value = child !== null ? child.getEnumeration() : null;
  return value || 0;
}

/**
 * The bytes of the Byte String or Big Integer `tag` directly inside
 * `parent`; null if there is none.
 */
export function childBytes(parent: Item | null, tag: number): Buffer | null {
  const child = parent !== null ? parent.child(tag) : null;
  return child !== null ? child.getBytes() : null;
}

/** The text of an item, or null. */
export function itemText(item: Item | null): string | null {
  return item !== null ? item.getText() : null;
}

/** The text of the item `tag` directly inside `parent`, or null. */
export function childText(parent: Item | null, tag: number): string | null {
  return itemText(parent !== null ? parent.child(tag) : null);
}

/**
 * An item in one line, for messages: what `Item.describe()` says, with
 * its lines joined. "nothing" for null.
 */
export function itemLine(item: Item | null): string {
  if (item === null) {
    return 'nothing';
  }
  const described = item.describe();
  // One item per line, indented, becomes "Parent, Child: value, ...": the
  // lines joined with commas, without the indentation.
  const lines = described.split('\n').map((line) => line.trimStart());
  return lines.filter((line) => line).join(', ');
}

/** The same for several items: "[a; b]". */
export function itemsLine(items: readonly Item[]): string {
  return '[' + items.map((item) => itemLine(item)).join('; ') + ']';
}

// ---- Building items ---------------------------------------------------------
/** The attribute Name, of type Uninterpreted Text String. */
export function makeName(name: string): Item {
  return Item.structure(
    Tag.NAME,
    Item.text(Tag.NAME_VALUE, name),
    Item.enumeration(Tag.NAME_TYPE, NameType.UNINTERPRETED_TEXT_STRING),
  );
}

/** A Link attribute of `linkType` to the object `linked`. */
export function makeLink(s: Session, linkType: number, linked: string): Item {
  return Item.structure(
    Tag.LINK,
    Item.enumeration(Tag.LINK_TYPE, linkType),
    Item.uniqueIdentifier(Tag.LINKED_OBJECT_IDENTIFIER, linked, s.version),
  );
}

/**
 * The tag of the attribute that holds a link of this type: 2.x has one
 * Link with its type inside; 3.0, an attribute for each type.
 */
export function linkTag(s: Session, linkType: number): number {
  if (s.version < Version.V3_0) {
    return Tag.LINK;
  }
  const tags: ReadonlyMap<number, number> = new Map([
    [LinkType.CERTIFICATE_LINK, Tag.CERTIFICATE_LINK],
    [LinkType.PRIVATE_KEY_LINK, Tag.PRIVATE_KEY_LINK],
    [LinkType.PUBLIC_KEY_LINK, Tag.PUBLIC_KEY_LINK],
    [LinkType.PKCS_12_CERTIFICATE_LINK, Tag.PKCS_12_CERTIFICATE_LINK],
    [LinkType.PKCS_12_PASSWORD_LINK, Tag.PKCS_12_PASSWORD_LINK],
    [LinkType.REPLACED_OBJECT_LINK, Tag.REPLACED_OBJECT_LINK],
    [LinkType.REPLACEMENT_OBJECT_LINK, Tag.REPLACEMENT_OBJECT_LINK],
  ]);
  return tags.get(linkType) ?? Tag.LINK;
}

/**
 * The attribute that says `linked` is linked so, as the version has it
 * (`linkTag`).
 */
export function makeLinkAttribute(s: Session, linkType: number, linked: string): Item {
  const tag = linkTag(s, linkType);
  if (tag === Tag.LINK) {
    return makeLink(s, linkType, linked);
  }
  return Item.reference(tag, linked);
}

/** An Attribute Reference to a standard attribute. */
export function makeReference(attributeTag: number): Item {
  return Item.enumeration(Tag.ATTRIBUTE_REFERENCE, attributeTag);
}

/** The fields every key block ends with. */
function finishBlock(block: Item, algorithm: number, bits: number): Item {
  if (algorithm !== 0) {
    block.add(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm));
  }
  if (bits !== 0) {
    block.add(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, bits));
  }
  return block;
}

/**
 * A key block whose key material is a byte string in `formatType`.
 * `algorithm` 0 and `bits` 0 leave those fields out.
 */
export function makeKeyBlock(
  formatType: number,
  material: Buffer,
  algorithm: number = 0,
  bits: number = 0,
): Item {
  return finishBlock(
    Item.structure(
      Tag.KEY_BLOCK,
      Item.enumeration(Tag.KEY_FORMAT_TYPE, formatType),
      Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, material)),
    ),
    algorithm,
    bits,
  );
}

/**
 * A key block with a transparent key structure: `material` is the Key
 * Material structure.
 */
export function makeTransparentBlock(
  formatType: number,
  material: Item,
  algorithm: number = 0,
  bits: number = 0,
): Item {
  return finishBlock(
    Item.structure(
      Tag.KEY_BLOCK,
      Item.enumeration(Tag.KEY_FORMAT_TYPE, formatType),
      Item.structure(Tag.KEY_VALUE, material),
    ),
    algorithm,
    bits,
  );
}

/**
 * A managed object that is a key block and nothing else: `tag` is
 * Tag.SYMMETRIC_KEY, Tag.PUBLIC_KEY or Tag.PRIVATE_KEY.
 */
export function makeKey(tag: number, block: Item): Item {
  return Item.structure(tag, block);
}

/** A Symmetric Key with `material` in the Raw format. */
export function symmetricKey(material: Buffer, algorithm: number, bits: number): Item {
  return makeKey(Tag.SYMMETRIC_KEY, makeKeyBlock(KeyFormatType.RAW, material, algorithm, bits));
}

const OBJECT_TYPES = new Map<number, number>([
  [Tag.CERTIFICATE, ObjectType.CERTIFICATE],
  [Tag.SYMMETRIC_KEY, ObjectType.SYMMETRIC_KEY],
  [Tag.PUBLIC_KEY, ObjectType.PUBLIC_KEY],
  [Tag.PRIVATE_KEY, ObjectType.PRIVATE_KEY],
  [Tag.SPLIT_KEY, ObjectType.SPLIT_KEY],
  [Tag.SECRET_DATA, ObjectType.SECRET_DATA],
  [Tag.OPAQUE_OBJECT, ObjectType.OPAQUE_OBJECT],
  [Tag.PGP_KEY, ObjectType.PGP_KEY],
  [Tag.CERTIFICATE_REQUEST, ObjectType.CERTIFICATE_REQUEST],
]);

/**
 * The Object Type of a managed object item, from its tag; 0 if it is
 * not one.
 */
export function objectType(item: Item | null): number {
  return item !== null ? (OBJECT_TYPES.get(item.tag) ?? 0) : 0;
}

/** Cryptographic parameters for a block cipher mode (`padding` 0: none). */
export function mode(algorithm: number, blockCipherMode: number, padding: number = 0): Item {
  return cryptographicParameters(modeFields(algorithm, blockCipherMode, padding));
}

/** The same before it is an item. GCM has its Tag Length, which KMIP 2.1 (4.16) says SHALL be provided. */
export function modeFields(
  algorithm: number,
  blockCipherMode: number,
  padding: number = 0,
): CryptographicParametersFields {
  return {
    blockCipherMode,
    ...(blockCipherMode === BlockCipherMode.GCM && { tagLength: 16 }),
    paddingMethod: padding,
    cryptographicAlgorithm: algorithm,
  };
}

/**
 * Cryptographic parameters naming an algorithm, a padding and a hash (0:
 * not given).
 */
export function padded(algorithm: number, padding: number, hashing: number = 0): Item {
  return cryptographicParameters(paddedFields(algorithm, padding, hashing));
}

/** The same before it is an item. The paddings with a mask, OAEP and PSS, name its hash too, the same one:
 * KMIP 2.1 (4.16) says SHA-1 for one that is left out, whatever the other is. PSS has its Salt Length too,
 * that of the digest: one left out is the block size. */
export function paddedFields(
  algorithm: number,
  padding: number,
  hashing: number = 0,
): CryptographicParametersFields {
  const masked = hashing !== 0 && (padding === PaddingMethod.OAEP || padding === PaddingMethod.PSS);
  return {
    paddingMethod: padding,
    hashingAlgorithm: hashing,
    ...(masked && { maskGenerator: MaskGenerator.MGF1, maskGeneratorHashingAlgorithm: hashing }),
    ...(masked && padding === PaddingMethod.PSS && { saltLength: SALT_LENGTHS.get(hashing) }),
    cryptographicAlgorithm: algorithm,
  };
}

/** The bytes of each digest, for the Salt Length of PSS. */
const SALT_LENGTHS = new Map<number, number>([
  [HashingAlgorithm.SHA_256, 32],
  [HashingAlgorithm.SHA_384, 48],
  [HashingAlgorithm.SHA_512, 64],
]);

/**
 * The attributes for registering a key: Cryptographic Algorithm,
 * Cryptographic Length and Cryptographic Usage Mask.
 */
export function keyAttributes(algorithm: number, bits: number, usage: number): Attributes {
  return new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
}

// ---- Steps ------------------------------------------------------------------
/** Create: an AES key, named, in the Pre-Active state. Its identifier. */
export async function createAes(s: Session, bits: number, usage: number): Promise<string | null> {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits)
    .addName(s.newName())
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return null;
  }
  s.track(created.uniqueIdentifier);
  return String(created.uniqueIdentifier);
}

/** Activate. */
export async function activate(s: Session, identifier: string): Promise<boolean> {
  return (await s.go('Activate', new ActivateRequest({ uniqueIdentifier: identifier }))) !== null;
}

/** Create and Activate: an AES key ready to use. */
export async function activeAes(s: Session, bits: number, usage: number): Promise<string | null> {
  const identifier = await createAes(s, bits, usage);
  if (identifier === null || !(await activate(s, identifier))) {
    return null;
  }
  return identifier;
}

/** Register: stores `item` with `attributes` and a name. */
export async function register(
  s: Session,
  item: Item,
  attributes: Attributes | null = null,
): Promise<string | null> {
  if (attributes === null) {
    attributes = new Attributes();
  }
  attributes.addName(s.newName());
  const registered = await s.go(
    'Register',
    new RegisterRequest({ objectType: objectType(item), attributes, object: item }),
  );
  if (registered === null) {
    return null;
  }
  s.track(registered.uniqueIdentifier);
  return String(registered.uniqueIdentifier);
}

/**
 * The Cryptographic Length of a key of `length` bytes: that of a 3DES key
 * does not count the parity bit every byte has.
 */
export function keyBits(algorithm: number, length: number): number {
  return length * (algorithm === CryptographicAlgorithm.TRIPLE_DES ? 7 : 8);
}

/** Register and Activate: a symmetric key the check knows the bytes of. */
export async function registerSymmetric(
  s: Session,
  algorithm: number,
  material: Buffer,
  usage: number,
  parameters: Item | null = null,
): Promise<string | null> {
  const bits = keyBits(algorithm, material.length);
  const key = symmetricKey(material, algorithm, bits);
  const attributes = keyAttributes(algorithm, bits, usage);
  // Cryptographic Parameters, as an attribute of the key.
  if (parameters !== null) attributes.addItem(parameters);
  const identifier = await register(s, key, attributes);
  if (identifier === null || !(await activate(s, identifier))) {
    return null;
  }
  return identifier;
}

/**
 * `byValue`: the algorithm goes as its number, unchecked, which is how
 * an algorithm of a later KMIP version is put in a message of this one.
 */
async function makePair(
  s: Session,
  algorithm: number,
  byValue: boolean,
  bits: number,
  curve: number,
  privateUsage: number,
  publicUsage: number,
): Promise<[string, string] | null> {
  const name = s.newName();
  const common = new Attributes();
  if (byValue) {
    common.addRaw(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm));
  } else {
    common.addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
  }
  if (bits !== 0) {
    common.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits);
  }
  if (curve !== 0) {
    common.addItem(
      Item.structure(
        Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS,
        Item.enumeration(Tag.RECOMMENDED_CURVE, curve),
      ),
    );
  }
  const privateAttributes = new Attributes()
    .addName(`${name}-private`)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, privateUsage);
  const publicAttributes = new Attributes()
    .addName(`${name}-public`)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, publicUsage);
  const pair = await s.go(
    'Create Key Pair',
    new CreateKeyPairRequest({
      commonAttributes: common,
      privateKeyAttributes: privateAttributes,
      publicKeyAttributes: publicAttributes,
    }),
  );
  if (pair === null) {
    return null;
  }
  s.track(pair.publicKeyUniqueIdentifier);
  s.track(pair.privateKeyUniqueIdentifier);
  return [String(pair.privateKeyUniqueIdentifier), String(pair.publicKeyUniqueIdentifier)];
}

/**
 * Create Key Pair, leaving both keys Pre-Active: (private, public).
 * `bits` 0 and `curve` 0 leave Cryptographic Length and Cryptographic
 * Domain Parameters out.
 */
export async function createKeyPair(
  s: Session,
  algorithm: number,
  bits: number,
  curve: number,
  privateUsage: number,
  publicUsage: number,
): Promise<[string, string] | null> {
  return await makePair(s, algorithm, false, bits, curve, privateUsage, publicUsage);
}

/**
 * The same, with the algorithm sent as its number, unchecked: an
 * algorithm of a later KMIP version in a message of this one.
 */
export async function createKeyPairByValue(
  s: Session,
  algorithm: number,
  bits: number,
  curve: number,
  privateUsage: number,
  publicUsage: number,
): Promise<[string, string] | null> {
  return await makePair(s, algorithm, true, bits, curve, privateUsage, publicUsage);
}

/** Create Key Pair and Activate both keys. */
export async function keyPair(
  s: Session,
  algorithm: number,
  bits: number,
  curve: number,
  privateUsage: number,
  publicUsage: number,
): Promise<[string, string] | null> {
  const pair = await createKeyPair(s, algorithm, bits, curve, privateUsage, publicUsage);
  if (pair === null || !(await activate(s, pair[0])) || !(await activate(s, pair[1]))) {
    return null;
  }
  return pair;
}

/** The same, with the algorithm sent as its number. */
export async function keyPairByValue(
  s: Session,
  algorithm: number,
  bits: number,
  curve: number,
  privateUsage: number,
  publicUsage: number,
): Promise<[string, string] | null> {
  const pair = await createKeyPairByValue(s, algorithm, bits, curve, privateUsage, publicUsage);
  if (pair === null || !(await activate(s, pair[0])) || !(await activate(s, pair[1]))) {
    return null;
  }
  return pair;
}

/** Get Attributes: the attributes with these tags (all, if none). */
export async function attributes(
  s: Session,
  identifier: string,
  tags: readonly number[] = [],
): Promise<Item[] | null> {
  const request = new GetAttributesRequest({ uniqueIdentifier: identifier });
  if (tags.length > 0) {
    request.attributeReferences = tags.map((tag) => makeReference(tag));
  }
  const answer = await s.go('Get Attributes', request);
  if (answer === null) {
    return null;
  }
  return [...answer.attributes];
}

/**
 * What `attribute()` gives when the step failed, apart from null (the
 * object does not have the attribute).
 */
export class Failed {
  readonly failed = true;
}

export const FAILED = new Failed();

/**
 * Get Attributes: the one attribute with this tag; null if the object
 * does not have it; FAILED if the step failed.
 */
export async function attribute(
  s: Session,
  identifier: string,
  tag: number,
): Promise<Item | Failed | null> {
  const found = await attributes(s, identifier, [tag]);
  if (found === null) {
    return FAILED;
  }
  return itemsGet(found, tag);
}

/** Whether the attempt failed because the server says that it does not have the object, and not that
 * this client may not see it. */
export function wasGone(s: Session): boolean {
  const gone = ['Item Not Found', 'Object Not Found', 'Object Destroyed'];
  return s.wasRefused() && gone.includes(s.refusalReason());
}

/** What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV. */
export function isSealed(s: Session, iv: Uint8Array, tag: Uint8Array): boolean {
  return (
    s.ensure(tag.length === 16, `the tag has ${tag.length} bytes, and 16 were asked for`) &&
    s.ensure(iv.length > 0, 'the IV/Counter/Nonce is empty')
  );
}

/** Tracks those of `found`, what Locate gives by a Name that only this check uses, that have it,
 * and gives them. A server may give others too, which are not of the check: they are told, and never
 * destroyed. */
export async function trackNamed(
  s: Session,
  found: readonly string[],
  name: string,
): Promise<string[]> {
  const own: string[] = [];
  const failure = s.setAside();
  for (const identifier of found) {
    const names = (await attributes(s, identifier, [Tag.NAME])) ?? [];
    s.forgive();
    if (names.some((its) => nameText(its) === name)) {
      s.track(identifier);
      own.push(identifier);
    } else {
      s.note(`Locate gives ${identifier} too, which is not of this check: it is left as it was`);
    }
  }
  s.putBack(failure);
  return own;
}

/** Get Attributes: the State of an object. */
export async function state(s: Session, identifier: string): Promise<number | null> {
  const found = await attribute(s, identifier, Tag.STATE);
  if (found instanceof Failed) {
    return null;
  }
  const value = found !== null ? found.getEnumeration() : null;
  if (value === null) {
    s.failWrong(`Get Attributes(State) returned ${itemLine(found)}`);
    return null;
  }
  return value;
}

/** Fails unless the object is in `expected` state. */
export async function expectState(
  s: Session,
  identifier: string,
  expected: number,
): Promise<boolean> {
  const found = await state(s, identifier);
  if (found === null) {
    return false;
  }
  return s.ensure(
    found === expected,
    `the State is ${s.enumName(Tag.STATE, found)}, expected ` + s.enumName(Tag.STATE, expected),
  );
}

/** Revoke with this reason. */
export async function revoke(
  s: Session,
  identifier: string,
  revocationReasonCode: number,
): Promise<boolean> {
  const reason = Item.structure(
    Tag.REVOCATION_REASON,
    Item.enumeration(Tag.REVOCATION_REASON_CODE, revocationReasonCode),
    Item.text(Tag.REVOCATION_MESSAGE, 'kmipkit interoperability test'),
  );
  return (
    (await s.go(
      'Revoke',
      new RevokeRequest({ uniqueIdentifier: identifier, revocationReason: reason }),
    )) !== null
  );
}

/** Get: the object. */
export async function get(s: Session, identifier: string): Promise<Item | null> {
  const got = await s.go('Get', new GetRequest({ uniqueIdentifier: identifier }));
  return got !== null ? got.object : null;
}

const KEY_BLOCK_HOLDERS: readonly number[] = [
  Tag.PRIVATE_KEY,
  Tag.PUBLIC_KEY,
  Tag.SYMMETRIC_KEY,
  Tag.PGP_KEY,
  Tag.SECRET_DATA,
  Tag.SPLIT_KEY,
];

/** The key block of an object, or null if it is one that has none. */
export function keyBlock(item: Item | null): Item | null {
  return item !== null && KEY_BLOCK_HOLDERS.includes(item.tag) ? item.child(Tag.KEY_BLOCK) : null;
}

/** The Key Material of a key block that is not wrapped, or null. */
export function keyMaterial(block: Item | null): Item | null {
  // A wrapped key has Key Wrapping Data, and its Key Value is not to be
  // read as key material.
  if (block === null || block.child(Tag.KEY_WRAPPING_DATA) !== null) {
    return null;
  }
  const value = block.child(Tag.KEY_VALUE);
  return value !== null ? value.child(Tag.KEY_MATERIAL) : null;
}

/**
 * The key (or secret) of an object as bytes, if its key material is a
 * byte string that is not wrapped; null, recording nothing, if it is not.
 */
export function keyBytes(s: Session, item: Item | null): Buffer | null {
  if (item === null) {
    return null;
  }
  try {
    return item.keyBytes(s.version);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    return null;
  }
}

/** Get: the bytes of a Symmetric Key. */
export async function getBytes(s: Session, identifier: string): Promise<Buffer | null> {
  return await bytesOf(s, identifier, ObjectType.SYMMETRIC_KEY);
}

/** Get: the bytes of an object, which must be of this type. */
export async function bytesOf(
  s: Session,
  identifier: string,
  expected: number,
): Promise<Buffer | null> {
  const item = await get(s, identifier);
  if (
    item === null ||
    !s.ensure(
      objectType(item) === expected,
      `Get returned a ${describe(s, item)}, not a ` + s.enumName(Tag.OBJECT_TYPE, expected),
    )
  ) {
    return null;
  }
  const block = keyBlock(item);
  if (block === null) {
    s.failWrong('Get returned no key block');
    return null;
  }
  return blockBytes(s, block);
}

/** Re-key: the new key, which must be another object. */
export async function reKey(
  s: Session,
  old: string,
  offset: number | null = null,
  attributes: Attributes | null = null,
): Promise<string | null> {
  const request = new ReKeyRequest({ uniqueIdentifier: old, offset, attributes });
  const answer = await s.go('Re-key', request);
  if (answer === null) {
    return null;
  }
  const fresh = String(answer.uniqueIdentifier);
  s.track(fresh);
  if (!s.ensure(fresh !== old, 'Re-key returned the same Unique Identifier')) {
    return null;
  }
  return fresh;
}

/** Get in a format (0: the server's choice): the key block. */
export async function getBlock(
  s: Session,
  identifier: string,
  formatType: number = 0,
): Promise<Item | null> {
  const got = await s.go(
    'Get',
    new GetRequest({ uniqueIdentifier: identifier, keyFormatType: formatType }),
  );
  if (got === null) {
    return null;
  }
  const block = keyBlock(got.object);
  if (block === null) {
    s.failWrong(`Get returned no key block: ${describe(s, got.object)}`);
  }
  return block;
}

/**
 * The byte-string key material of a key block; fails the check if it
 * has none.
 */
export function blockBytes(s: Session, block: Item | null): Buffer | null {
  const material = keyMaterial(block);
  const formatType = childEnumeration(block, Tag.KEY_FORMAT_TYPE);
  if (material !== null && material.type === ItemType.BYTE_STRING) {
    return material.getBytes() || Buffer.alloc(0);
  }
  if (
    material !== null &&
    formatType === KeyFormatType.TRANSPARENT_SYMMETRIC_KEY &&
    material.child(Tag.KEY) !== null
  ) {
    return childBytes(material, Tag.KEY) || Buffer.alloc(0);
  }
  s.failWrong(
    `the key block (${s.enumName(Tag.KEY_FORMAT_TYPE, formatType)}) has no ` +
      'byte-string key material: ' +
      (material === null ? 'nothing' : 'another structure'),
  );
  return null;
}

/**
 * The SubjectPublicKeyInfo of a public key, by whatever name this server
 * gives it: a check that tries something else does not fail for a format.
 *
 * It is the format X.509 of KMIP, whose PKCS#8 is of private keys only. A
 * server that refuses it is asked as Cosmian KMS calls it, and then for the
 * key as it gives it when nobody says a format.
 */
export async function publicKeyInfo(s: Session, identifier: string): Promise<Buffer | null> {
  const asked = await getBlock(s, identifier, KeyFormatType.X_509);
  if (asked !== null) return blockBytes(s, asked);
  if (!s.wasRefused()) return null;
  const refused = s.setAside();
  const pkcs8 = await getBlock(s, identifier, KeyFormatType.PKCS_8);
  if (pkcs8 !== null) {
    const der = blockBytes(s, pkcs8);
    if (der !== null) {
      s.note(
        'the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP ' +
          'has for private keys only',
      );
    }
    return der;
  }
  if (!s.wasRefused()) return null;
  s.forgive();
  const block = await getBlock(s, identifier);
  if (block === null) {
    s.forgive();
    s.putBack(refused);
    return null;
  }
  const came = childEnumeration(block, Tag.KEY_FORMAT_TYPE);
  s.note(
    'the server refuses the public key in X.509: read as it gives it, ' +
      s.enumName(Tag.KEY_FORMAT_TYPE, came),
  );
  // Not at the top: these modules import this one.
  if (came === KeyFormatType.RAW) {
    const raw = blockBytes(s, block);
    const algorithm = childEnumeration(block, Tag.CRYPTOGRAPHIC_ALGORITHM);
    return raw && (await import('./checks/algorithms.ts')).publicKeyInfo(s, algorithm, raw);
  }
  const key = (await import('./checks/objects.ts')).publicOf(s, block);
  return key && ok(s, publicKeyToDer(key));
}

/** What an object is, without its secrets, for messages. */
export function describe(s: Session, item: Item | null): string {
  const kind = s.enumName(Tag.OBJECT_TYPE, objectType(item));
  const block = keyBlock(item);
  if (block === null) {
    return kind;
  }
  const wrapped = block.child(Tag.KEY_WRAPPING_DATA) !== null ? ' (wrapped)' : '';
  const formatType = s.enumName(Tag.KEY_FORMAT_TYPE, childEnumeration(block, Tag.KEY_FORMAT_TYPE));
  return `${kind} with a ${formatType} key block${wrapped}`;
}

// ---- Reading what the library rejects ---------------------------------------
// INTEROP (2026-12-08, Cosmian KMS 5.30.0)
// Change: a copy of an item of a response in which Short Unique Identifier
//   sent as a Text String becomes a Byte String, and Protection Period,
//   Rotate Interval and Rotate Offset sent as Long Integers become Intervals.
// Reason: Cosmian KMS sends them so, the library rejects the whole response
//   (rightly), and the checks of Export and Get Attributes could not look at
//   the rest of it. The variants "as the library reads it" of those checks
//   record the rejection itself.
// Standard: KMIP 2.1 section 4.47 (Short Unique Identifier is a Byte String),
//   4.38, 4.63 and 4.66 (Interval).
//
// The attributes of a later KMIP version than the message's are left out
// too: the server has no business sending them, and the library rejects them.
const INTERVALS: readonly number[] = [
  Tag.PROTECTION_PERIOD,
  Tag.ROTATE_INTERVAL,
  Tag.ROTATE_OFFSET,
];

function tolerable(item: Item, version: number): Item {
  const tag = item.tag;
  const kind = item.type;
  if (kind === ItemType.STRUCTURE) {
    const copy = Item.structure(tag);
    for (const child of item) {
      // A tag the standard does not define at all (a vendor's) stays.
      if (
        tag === Tag.ATTRIBUTES &&
        tagName(child.tag) !== null &&
        !tagInVersion(child.tag, version)
      ) {
        continue;
      }
      copy.add(tolerable(child, version));
    }
    return copy;
  }
  if (kind === ItemType.TEXT_STRING && tag === Tag.SHORT_UNIQUE_IDENTIFIER) {
    return Item.bytes(tag, Buffer.from(item.getText() || ''));
  }
  const seconds = kind === ItemType.LONG_INTEGER ? item.getLongInteger() : null;
  if (seconds !== null && INTERVALS.includes(tag)) {
    return Item.interval(tag, seconds < 0 || seconds > 0xffffffff ? 0xffffffff : Number(seconds));
  }
  return item.clone();
}

/**
 * Sends a request and gives the payload of the response as the server
 * sent it (`sendRaw`), after tolerating what Cosmian KMS 5.30.0 sends in a
 * way the library rejects (see above). It arrives whole the flexible way
 * too: a raw send never sets attributes apart.
 */
export async function sendTolerant(
  s: Session,
  step: string,
  request: Request<Response>,
): Promise<Item | null> {
  let sent;
  const client = await s.client();
  if (client === null) {
    return null;
  }
  try {
    sent = await client.sendRaw(request);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.isConnectionFailure) {
      await s.reconnect();
    }
    s.failStep(step, error);
    return null;
  }
  return tolerable(sent, s.version);
}

/** What Export answered, read by `export()`. */
interface Exported {
  objectType: number;
  uniqueIdentifier: string | null;
  object: Item;
  attributes: Item[];
}

/**
 * Export, read tolerantly (see send_tolerant): the check "Export as the
 * library reads it" records what happens without that.
 */
export async function export_(s: Session, request: ExportRequest): Promise<Exported | null> {
  const payload = await sendTolerant(s, 'Export', request);
  if (payload === null) {
    return null;
  }
  const attributesItem = payload.child(Tag.ATTRIBUTES);
  // The object is the field that is a managed object.
  let found = null;
  for (const child of payload) {
    if (objectType(child) !== 0) {
      found = child;
    }
  }
  if (found === null) {
    s.failWrong('Export: the response has no object');
    return null;
  }
  return {
    objectType: childEnumeration(payload, Tag.OBJECT_TYPE),
    uniqueIdentifier: childText(payload, Tag.UNIQUE_IDENTIFIER),
    object: found,
    attributes: attributesItem !== null ? [...attributesItem] : [],
  };
}

/** Get Attributes for every attribute, read tolerantly. */
export async function allAttributes(s: Session, identifier: string): Promise<Item[] | null> {
  const payload = await sendTolerant(
    s,
    'Get Attributes',
    new GetAttributesRequest({ uniqueIdentifier: identifier }),
  );
  if (payload === null) {
    return null;
  }
  const found = payload.child(Tag.ATTRIBUTES);
  return found !== null ? [...found] : [];
}
