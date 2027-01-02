// Managed objects, base objects, transparent key structures and key format
// types. The counterpart of verifications/runners/c/checks_objects.c and
// verifications/runners/rust/src/checks/objects.rs: the same checks, in the same order.

import {
  cryptographicParameters,
  Attributes,
  BlockCipherMode,
  CertificateRequestType,
  CertificateType,
  CreateRequest,
  CredentialType,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  DecryptRequest,
  EncryptRequest,
  ExportRequest,
  GetAttributesRequest,
  GetRequest,
  HashRequest,
  HashingAlgorithm,
  ImportRequest,
  Item,
  ItemType,
  KeyCompressionType,
  KeyFormatType,
  LinkType,
  MacRequest,
  ObjectType,
  PaddingMethod,
  QueryFunction,
  QueryRequest,
  RecommendedCurve,
  SecretDataType,
  SignatureVerifyRequest,
  SplitKeyMethod,
  Tag,
  ValidityIndicator,
  valueName,
} from 'kmipkit';
import type { KeyObject, X509Certificate } from 'node:crypto';
import { createDiffieHellman, createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import * as kit from '../kit.ts';
import * as local from '../local.ts';

import { Area } from '../catalogue.ts';
import { type Session, Way } from '../harness.ts';
import { option } from '../options.ts';
import {
  certificateDer,
  expectInvalid,
  gcmRandomIv,
  getCertificate,
  registerPassword,
} from './operations.ts';

const SIGN = CryptographicUsageMask.SIGN;
const VERIFY = CryptographicUsageMask.VERIFY;

// What a private key that is registered to be used may do, and its public key.
const PRIVATE_USAGE = SIGN | CryptographicUsageMask.DECRYPT | CryptographicUsageMask.UNWRAP_KEY;
const PUBLIC_USAGE = VERIFY | CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY;

// The curve of the EC keys these checks register.
const CURVE = local.Curve.P256;

// ---- Small things -------------------------------------------------------------
/**
 * A positive number as KMIP writes a Big Integer: two's complement, so
 * with a zero byte in front when its top bit is set.
 */
function signedNumber(number: Buffer): Buffer {
  return (number[0] ?? 0) & 0x80 ? Buffer.concat([Buffer.alloc(1), number]) : number;
}

/**
 * The number in the Big Integer `tag` of a transparent key structure (as
 * OpenSSL reads it: unsigned); null if the structure does not have it.
 */
function numberOf(material: Item | null, tag: number): bigint | null {
  const data = kit.childBytes(material, tag);
  return data !== null ? local.big(data) : null;
}

/** Fails unless Get returned the kind of object `tag` is the item of. */
function expectObject(s: Session, item: Item | null, tag: number): boolean {
  const found = item !== null ? item.tag : 0;
  return s.ensure(found === tag, `Get returned a ${kit.describe(s, item)}`);
}

function formatName(s: Session, formatType: number): string {
  return s.enumName(Tag.KEY_FORMAT_TYPE, formatType);
}

function formatOf(block: Item | null): number {
  return kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE);
}

function expectFormat(s: Session, block: Item | null, formatType: number): boolean {
  return s.ensure(
    formatOf(block) === formatType,
    `the key came in the format ${formatName(s, formatOf(block))}, expected ` +
      formatName(s, formatType),
  );
}

const CURVES = new Map<number, local.Curve>([
  [RecommendedCurve.P_256, local.Curve.P256],
  [RecommendedCurve.P_384, local.Curve.P384],
  [RecommendedCurve.P_521, local.Curve.P521],
  [RecommendedCurve.SECP256K1, local.Curve.K256],
  [RecommendedCurve.P_224, local.Curve.P224],
  [RecommendedCurve.P_192, local.Curve.P192],
  [RecommendedCurve.BRAINPOOLP256R1, local.Curve.BRAINPOOL_P256],
]);

/**
 * The local curve of a Recommended Curve; null, failing the check, for
 * one this suite does not use.
 */
function curveOf(s: Session, curve: number): local.Curve | null {
  const found = CURVES.get(curve) ?? null;
  if (found === null) {
    s.failWrong(`the key is on the curve ${s.enumName(Tag.RECOMMENDED_CURVE, curve)}`);
  }
  return found;
}

/** Why the local side could not do the last thing asked of it. */
function reason(error: unknown): string {
  return String(error);
}

// ---- Keys out of key blocks ------------------------------------------------------
/**
 * The RSA private key in a Transparent RSA Private Key that has, at
 * least, the modulus and both exponents. null if it cannot be held.
 */
function rsaPrivate(material: Item): KeyObject | null {
  const number = (tag: number) => kit.childBytes(material, tag);
  const n = number(Tag.MODULUS);
  const e = number(Tag.PUBLIC_EXPONENT);
  const d = number(Tag.PRIVATE_EXPONENT);
  if (n === null || e === null || d === null) {
    return null;
  }
  // Without the CRT values the key can still be held.
  const crt = [Tag.P, Tag.Q, Tag.PRIME_EXPONENT_P, Tag.PRIME_EXPONENT_Q, Tag.CRT_COEFFICIENT]
    .map(number)
    .filter((value) => value !== null);
  return local.rsaPrivate({ n, e, d, crt: crt.length === 5 ? crt : null });
}

/**
 * The tag of what comes first inside the SEQUENCE a key in DER is, after
 * `version` bytes: what tells one structure of a key from another.
 */
function firstTag(der: Buffer, version: number): number | null {
  const inside = 2 + (der.length > 1 && der[1]! & 0x80 ? der[1]! & 0x7f : 0) + version;
  return der.length > inside ? der[inside]! : null;
}

// The tag after the version number of a private key: a SEQUENCE (the
// algorithm), an INTEGER (the modulus) or an OCTET STRING (the key).
// What `node:crypto` calls them.
const PRIVATE_TYPES: ReadonlyMap<number, 'pkcs1' | 'sec1'> = new Map([
  [KeyFormatType.PKCS_1, 'pkcs1'],
  [KeyFormatType.ECPRIVATEKEY, 'sec1'],
]);

const PRIVATE_TAGS: ReadonlyMap<number, number> = new Map([
  [KeyFormatType.PKCS_8, 0x30],
  [KeyFormatType.PKCS_1, 0x02],
  [KeyFormatType.ECPRIVATEKEY, 0x04],
]);

/**
 * The private key in a key block, read as its format says, whose numbers
 * must fit together; null, with the failure recorded, if it cannot be
 * read.
 */
export function privateOf(s: Session, block: Item | null): KeyObject | null {
  const key = readPrivate(s, block);
  if (key === null || !s.ensure(works(key), 'the private key does not belong to its public key')) {
    return null;
  }
  return key;
}

/**
 * Whether the private part of an RSA or EC key is the one of its public
 * part, which is all that comparing public keys looks at.
 */
function works(key: KeyObject): boolean {
  const data = Buffer.from('signed with the key returned');
  const signature = local.sign(key, HashingAlgorithm.SHA_256, local.RsaScheme.PKCS1, data);
  return (
    signature !== null &&
    Boolean(local.verify(key, HashingAlgorithm.SHA_256, local.RsaScheme.PKCS1, data, signature))
  );
}

function readPrivate(s: Session, block: Item | null): KeyObject | null {
  const formatType = formatOf(block);
  const material = kit.keyMaterial(block);
  const kind = material !== null ? material.type : null;
  if (material !== null && kind === ItemType.BYTE_STRING) {
    const der = material.getBytes() || Buffer.alloc(0);
    const expected = PRIVATE_TAGS.get(formatType) ?? null;
    try {
      if (expected !== null && firstTag(der, 3) !== expected) {
        throw new Error('it is another structure');
      }
      return createPrivateKey({
        key: der,
        format: 'der',
        type: PRIVATE_TYPES.get(formatType) ?? 'pkcs8',
      });
    } catch (error) {
      s.failWrong(
        `OpenSSL cannot read the ${formatName(s, formatType)} private key: ` + reason(error),
      );
      return null;
    }
  }
  if (
    material !== null &&
    kind === ItemType.STRUCTURE &&
    formatType === KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY &&
    material.child(Tag.MODULUS) !== null &&
    material.child(Tag.PRIVATE_EXPONENT) !== null &&
    material.child(Tag.PUBLIC_EXPONENT) !== null
  ) {
    const key = rsaPrivate(material);
    // rsaPrivate() makes no key of numbers that do not fit together.
    s.ensure(key !== null, 'the private key does not belong to its public key');
    return key;
  }
  if (
    material !== null &&
    kind === ItemType.STRUCTURE &&
    formatType === KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY &&
    material.child(Tag.D) !== null
  ) {
    const curve = curveOf(s, kit.childEnumeration(material, Tag.RECOMMENDED_CURVE));
    if (curve === null) {
      return null;
    }
    return local.ok(s, local.ecPrivate(curve, kit.childBytes(material, Tag.D) ?? Buffer.alloc(0)));
  }
  s.failWrong(
    `the ${formatName(s, formatType)} key block does not hold a private key this ` +
      'suite can read',
  );
  return null;
}

/** The public key in a key block, read as its format says. */
export function publicOf(s: Session, block: Item | null): KeyObject | null {
  const formatType = formatOf(block);
  const material = kit.keyMaterial(block);
  const kind = material !== null ? material.type : null;
  if (material !== null && kind === ItemType.BYTE_STRING) {
    // A PKCS#1 RSAPublicKey starts with a number, a SubjectPublicKeyInfo
    // with a SEQUENCE.
    const der = material.getBytes() || Buffer.alloc(0);
    try {
      if (firstTag(der, 0) !== (formatType === KeyFormatType.PKCS_1 ? 0x02 : 0x30)) {
        throw new Error('it is another structure');
      }
      return createPublicKey({
        key: der,
        format: 'der',
        type: formatType === KeyFormatType.PKCS_1 ? 'pkcs1' : 'spki',
      });
    } catch (error) {
      s.failWrong(
        `OpenSSL cannot read the ${formatName(s, formatType)} public key: ` + reason(error),
      );
      return null;
    }
  }
  if (
    material !== null &&
    kind === ItemType.STRUCTURE &&
    formatType === KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY &&
    material.child(Tag.MODULUS) !== null &&
    material.child(Tag.PUBLIC_EXPONENT) !== null
  ) {
    return local.ok(
      s,
      local.rsaPublic(
        kit.childBytes(material, Tag.MODULUS) || Buffer.alloc(0),
        kit.childBytes(material, Tag.PUBLIC_EXPONENT) || Buffer.alloc(0),
      ),
    );
  }
  if (
    material !== null &&
    kind === ItemType.STRUCTURE &&
    formatType === KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY &&
    material.child(Tag.Q_STRING) !== null
  ) {
    const curve = curveOf(s, kit.childEnumeration(material, Tag.RECOMMENDED_CURVE));
    if (curve === null) {
      return null;
    }
    return local.ok(
      s,
      local.ecPublic(curve, kit.childBytes(material, Tag.Q_STRING) || Buffer.alloc(0)),
    );
  }
  s.failWrong(
    `the ${formatName(s, formatType)} key block does not hold a public key this ` +
      'suite can read',
  );
  return null;
}

/**
 * Fails unless both are the same key: their public parts are compared,
 * so one may be private and the other public. `found` null is a key that
 * could not be read, whose failure is already recorded.
 */
function sameKey(s: Session, found: KeyObject | null, expected: KeyObject | null): boolean {
  if (found === null || expected === null) {
    return false;
  }
  // Not their DER: that of an EC key read from a compressed point has the
  // point compressed, and it is the same key.
  const publicPart = (key: KeyObject) => (key.type === 'private' ? createPublicKey(key) : key);
  return s.ensure(
    publicPart(found).equals(publicPart(expected)),
    'the key returned is not the key that was stored',
  );
}

/** The key in a key block: the private one, or the public one. */
function keyOf(s: Session, block: Item | null, private_: boolean): KeyObject | null {
  return private_ ? privateOf(s, block) : publicOf(s, block);
}

/**
 * Get in the format `asked` (0: the server's choice) and fail unless the
 * key block comes in the format `expected` (0: whichever) and holds `key`.
 */
async function getIsKey(
  s: Session,
  identifier: string,
  asked: number,
  expected: number,
  private_: boolean,
  key: KeyObject,
): Promise<boolean> {
  const block = await kit.getBlock(s, identifier, asked);
  if (block === null) {
    return false;
  }
  if (expected !== 0 && !expectFormat(s, block, expected)) {
    return false;
  }
  return sameKey(s, keyOf(s, block, private_), key);
}

/** Whether a public key of the server is `key`. */
async function publicKeyIs(s: Session, identifier: string, key: KeyObject): Promise<boolean> {
  const der = await kit.publicKeyInfo(s, identifier);
  return der !== null && sameKey(s, local.readPublicKey(s, der), key);
}

/**
 * KMIP says of PKCS#8 that it is an encoded private key: a server that
 * refuses to have a public key so does nothing wrong. The first time, the
 * standard way, it may be refused for something else.
 */
function ofPrivateKeys(s: Session, passed: boolean): boolean {
  if (passed || !s.wasRefused() || s.way !== Way.FLEXIBLE) return passed;
  const refused = s.setAside()!;
  return s.failNotInVersion(`KMIP has PKCS#8 for private keys only (${refused.text})`);
}

/**
 * The traditional encoding of a private key: PKCS#1 RSAPrivateKey for
 * RSA, SEC 1 ECPrivateKey for EC.
 */
function traditionalPrivateDer(key: KeyObject): Buffer | null {
  return local.attempt(() =>
    key.asymmetricKeyType === 'rsa'
      ? key.export({ format: 'der', type: 'pkcs1' })
      : key.export({ format: 'der', type: 'sec1' }),
  );
}

/** The PKCS#1 RSAPublicKey of an RSA key. */
function pkcs1PublicDer(key: KeyObject): Buffer | null {
  return local.attempt(() => local.publicOf(key).export({ format: 'der', type: 'pkcs1' }));
}

/**
 * Registers a local key pair (PKCS#8 and SubjectPublicKeyInfo) and
 * activates both keys.
 */
async function registerPair(
  s: Session,
  key: KeyObject,
  algorithm: number,
  bits: number,
): Promise<[string, string] | null> {
  let der = local.ok(s, local.privateKeyToPkcs8(key));
  if (der === null) {
    return null;
  }
  let item = kit.makeKey(
    Tag.PRIVATE_KEY,
    kit.makeKeyBlock(KeyFormatType.PKCS_8, der, algorithm, bits),
  );
  const privateId = await kit.register(s, item, kit.keyAttributes(algorithm, bits, PRIVATE_USAGE));
  if (privateId === null) {
    return null;
  }
  der = local.ok(s, local.publicKeyToDer(key));
  if (der === null) {
    return null;
  }
  item = kit.makeKey(Tag.PUBLIC_KEY, kit.makeKeyBlock(KeyFormatType.X_509, der, algorithm, bits));
  const publicId = await kit.register(s, item, kit.keyAttributes(algorithm, bits, PUBLIC_USAGE));
  if (publicId === null) {
    return null;
  }
  if (!(await kit.activate(s, privateId)) || !(await kit.activate(s, publicId))) {
    return null;
  }
  return [privateId, publicId];
}

/**
 * Registers and activates the RSA key pair of the run (local.rsaKey()):
 * (private, public).
 */
export async function registerRsa(s: Session): Promise<[string, string] | null> {
  return await registerPair(s, local.rsaKey(), CryptographicAlgorithm.RSA, 2048);
}

/**
 * Registers and activates the RSA public key of the run as a wrapping key,
 * with these Cryptographic Parameters as an attribute.
 */
export async function registerRsaPublic(s: Session, parameters: Item): Promise<string | null> {
  const der = local.ok(s, local.publicKeyToDer(local.rsaKey()));
  if (der === null) {
    return null;
  }
  const algorithm = CryptographicAlgorithm.RSA;
  const block = kit.makeKeyBlock(KeyFormatType.X_509, der, algorithm, 2048);
  const attributes = kit.keyAttributes(algorithm, 2048, PUBLIC_USAGE).addItem(parameters);
  const publicId = await kit.register(s, kit.makeKey(Tag.PUBLIC_KEY, block), attributes);
  return publicId !== null && (await kit.activate(s, publicId)) ? publicId : null;
}

/** The KMIP length of a local EC key on `curve`. */
function ecBits(curve: local.Curve): number {
  if (curve === local.Curve.P384) return 384;
  return curve === local.Curve.P521 ? 521 : 256;
}

/**
 * Registers and activates the EC key pair of the run on `curve`:
 * (private, public).
 */
export async function registerEc(s: Session, curve: local.Curve): Promise<[string, string] | null> {
  return await registerPair(s, local.ecKey(curve), CryptographicAlgorithm.EC, ecBits(curve));
}

// ---- Managed objects ------------------------------------------------------------
async function symmetricCreateAndGet(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, kit.CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const item = await kit.get(s, identifier);
  if (item === null) {
    return false;
  }
  return expectObject(s, item, Tag.SYMMETRIC_KEY);
}

async function symmetricRegisterAndGet(s: Session): Promise<boolean> {
  const material = kit.kitBytes(20, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    kit.CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const got = await kit.getBytes(s, identifier);
  if (got === null) {
    return false;
  }
  return s.ensure(local.same(got, material), 'Get returned other key material');
}

/**
 * A Secret Data that is a password in a key block of `formatType`, with
 * neither algorithm nor length.
 */
export function passwordObject(formatType: number, secret: Buffer): Item {
  return Item.structure(
    Tag.SECRET_DATA,
    Item.enumeration(Tag.SECRET_DATA_TYPE, SecretDataType.PASSWORD),
    kit.makeKeyBlock(formatType, secret, 0, 0),
  );
}

async function secretRegisterAndGet(s: Session): Promise<boolean> {
  const secret = Buffer.from('a secret that is not a key');
  const attributes = new Attributes().addMask(
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    CryptographicUsageMask.DERIVE_KEY,
  );
  const identifier = await kit.register(s, passwordObject(KeyFormatType.RAW, secret), attributes);
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.SECRET_DATA)) {
    return false;
  }
  const kind = kit.childEnumeration(got, Tag.SECRET_DATA_TYPE);
  if (
    !s.ensure(
      kind === SecretDataType.PASSWORD,
      `the Secret Data Type is ${s.enumName(Tag.SECRET_DATA_TYPE, kind)}`,
    )
  ) {
    return false;
  }
  const found = kit.blockBytes(s, got.child(Tag.KEY_BLOCK));
  if (found === null) {
    return false;
  }
  return s.ensure(local.same(found, secret), 'Get returned another secret');
}

async function secretCreateAndGet(s: Session): Promise<boolean> {
  const attributes = new Attributes()
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
    .addName(s.newName());
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SECRET_DATA, attributes }),
  );
  if (created === null) {
    return false;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.SECRET_DATA)) {
    return false;
  }
  const found = kit.blockBytes(s, got.child(Tag.KEY_BLOCK));
  if (found === null) {
    return false;
  }
  return s.ensure(found.length === 32, `the secret has ${found.length} bytes, expected 32`);
}

async function privateCreateAndGet(s: Session): Promise<boolean> {
  const pair = await kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
  if (pair === null) {
    return false;
  }
  const privateBlock = await kit.getBlock(s, pair[0], 0);
  if (privateBlock === null) {
    return false;
  }
  const privateKey = privateOf(s, privateBlock);
  if (privateKey === null) {
    return false;
  }
  const publicBlock = await kit.getBlock(s, pair[1], 0);
  if (publicBlock === null) {
    return false;
  }
  return sameKey(s, privateKey, publicOf(s, publicBlock));
}

async function privateRegisterAndGet(s: Session): Promise<boolean> {
  const pair = await registerRsa(s);
  if (pair === null) {
    return false;
  }
  const item = await kit.get(s, pair[0]);
  if (item === null || !expectObject(s, item, Tag.PRIVATE_KEY)) {
    return false;
  }
  return sameKey(s, privateOf(s, kit.keyBlock(item)), local.rsaKey());
}

async function publicRegisterAndGet(s: Session): Promise<boolean> {
  const pair = await registerRsa(s);
  if (pair === null) {
    return false;
  }
  const item = await kit.get(s, pair[1]);
  if (item === null || !expectObject(s, item, Tag.PUBLIC_KEY)) {
    return false;
  }
  return sameKey(s, publicOf(s, kit.keyBlock(item)), local.rsaKey());
}

/** A Certificate object with an X.509 certificate. */
function certificateObject(der: Buffer): Item {
  return Item.structure(
    Tag.CERTIFICATE,
    Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
    Item.bytes(Tag.CERTIFICATE_VALUE, der),
  );
}

async function certificateRegisterAndGet(s: Session): Promise<boolean> {
  const der = local.ok(s, local.certificate(local.rsaKey(), 'kmipkit-interop-certificate'));
  if (der === null) {
    return false;
  }
  const identifier = await kit.register(s, certificateObject(der));
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.CERTIFICATE)) {
    return false;
  }
  const kind = kit.childEnumeration(got, Tag.CERTIFICATE_TYPE);
  if (
    !s.ensure(
      kind === CertificateType.X_509,
      `the Certificate Type is ${s.enumName(Tag.CERTIFICATE_TYPE, kind)}`,
    )
  ) {
    return false;
  }
  return s.ensure(
    local.same(kit.childBytes(got, Tag.CERTIFICATE_VALUE), der),
    'Get returned another certificate',
  );
}

async function requestRegisterAndGet(s: Session): Promise<boolean> {
  const der = local.ok(s, local.certificateRequest(local.rsaKey(), 'kmipkit-interop-request'));
  if (der === null) {
    return false;
  }
  const item = Item.structure(
    Tag.CERTIFICATE_REQUEST,
    Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
    Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, der),
  );
  const identifier = await kit.register(s, item);
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.CERTIFICATE_REQUEST)) {
    return false;
  }
  const kind = kit.childEnumeration(got, Tag.CERTIFICATE_REQUEST_TYPE);
  if (
    !s.ensure(
      kind === CertificateRequestType.PKCS_10,
      'the Certificate Request Type is ' + s.enumName(Tag.CERTIFICATE_REQUEST_TYPE, kind),
    )
  ) {
    return false;
  }
  return s.ensure(
    local.same(kit.childBytes(got, Tag.CERTIFICATE_REQUEST_VALUE), der),
    'Get returned another certificate request',
  );
}

// An extension value: the standard defines no Opaque Data Type. It is not a
// number of KMIP, so `constants` has no name for it.
const VENDOR_OPAQUE_DATA_TYPE = 0x80000001;

async function opaqueRegisterAndGet(s: Session): Promise<boolean> {
  const value = kit.kitBytes(21, 100);
  const item = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, VENDOR_OPAQUE_DATA_TYPE),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, value),
  );
  const identifier = await kit.register(s, item);
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.OPAQUE_OBJECT)) {
    return false;
  }
  if (
    !s.ensure(
      local.same(kit.childBytes(got, Tag.OPAQUE_DATA_VALUE), value),
      'Get returned other data',
    )
  ) {
    return false;
  }
  const kind = kit.childEnumeration(got, Tag.OPAQUE_DATA_TYPE);
  return s.ensure(
    kind === VENDOR_OPAQUE_DATA_TYPE,
    `the Opaque Data Type is 0x${kind.toString(16).padStart(8, '0').toUpperCase()}`,
  );
}

/** The Integer `tag` directly inside `parent`; -1 if there is none. */
function childInteger(parent: Item | null, tag: number): number {
  const child = parent !== null ? parent.child(tag) : null;
  const value = child !== null ? child.getInteger() : null;
  return value === null ? -1 : value;
}

async function splitRegisterAndGet(s: Session): Promise<boolean> {
  const material = kit.kitBytes(22, 32);
  const item = Item.structure(
    Tag.SPLIT_KEY,
    Item.integer(Tag.SPLIT_KEY_PARTS, 3),
    Item.integer(Tag.KEY_PART_IDENTIFIER, 1),
    Item.integer(Tag.SPLIT_KEY_THRESHOLD, 3),
    Item.enumeration(Tag.SPLIT_KEY_METHOD, SplitKeyMethod.XOR),
    kit.makeKeyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256),
  );
  const identifier = await kit.register(
    s,
    item,
    kit.keyAttributes(CryptographicAlgorithm.AES, 256, kit.CIPHER_USAGE),
  );
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.SPLIT_KEY)) {
    return false;
  }
  const parts = childInteger(got, Tag.SPLIT_KEY_PARTS);
  const part = childInteger(got, Tag.KEY_PART_IDENTIFIER);
  const threshold = childInteger(got, Tag.SPLIT_KEY_THRESHOLD);
  const method = kit.childEnumeration(got, Tag.SPLIT_KEY_METHOD);
  // The Rust verifier prints the whole Split Key here, with its key
  // material masked; the values compared say the same.
  if (
    !s.ensure(
      parts === 3 && part === 1 && threshold === 3 && method === SplitKeyMethod.XOR,
      `the split key came back with other values: Split Key Parts ${parts}, Key Part ` +
        `Identifier ${part}, Split Key Threshold ${threshold}, Split Key Method ` +
        s.enumName(Tag.SPLIT_KEY_METHOD, method),
    )
  ) {
    return false;
  }
  const found = kit.blockBytes(s, got.child(Tag.KEY_BLOCK));
  if (found === null) {
    return false;
  }
  return s.ensure(local.same(found, material), 'Get returned other key material');
}

async function pgpCreateGetRegister(s: Session): Promise<boolean> {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048)
    .addName(s.newName());
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.PGP_KEY, attributes }),
  );
  if (created === null) {
    return false;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);
  const key = await kit.get(s, identifier);
  if (key === null || !expectObject(s, key, Tag.PGP_KEY)) {
    return false;
  }
  const version = childInteger(key, Tag.PGP_KEY_VERSION);
  s.note(
    `PGP Key Version ${version}, key block format ` +
      formatName(s, formatOf(key.child(Tag.KEY_BLOCK))),
  );
  const material = kit.keyMaterial(kit.keyBlock(key));
  const expected = material !== null ? material.clone() : null;
  const copy = await kit.register(s, key);
  if (copy === null) {
    return false;
  }
  const again = await kit.get(s, copy);
  if (again === null || !expectObject(s, again, Tag.PGP_KEY)) {
    return false;
  }
  const copied = childInteger(again, Tag.PGP_KEY_VERSION);
  return (
    s.ensure(copied === version, `the registered copy has PGP Key Version ${copied}`) &&
    s.ensure(
      kit.itemEqual(kit.keyMaterial(kit.keyBlock(again)), expected),
      'the registered copy has other key material',
    )
  );
}

/** A public key of RFC 4880, with the name `kmipkit-interop`: a new one, of nobody. */
const OPENPGP = Buffer.from(`-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGs08xkBCAC5XWQtrUWdhRbApIeX+gzKvIuT+95qc7iJ+I2D/vEvbLRwAhTx
91y3/4dBs/6m8Na0doB8/MuUOkwK2IpqjcXZF+nYahly7iFCH4dWxe09hKEokgj5
pBhcPEi6OLJjmP74A54uzIq8+EwYPoRyVVn+po70d1nzfpMYrweVmbf2zQGZiwRZ
rdevS0eAvhWvbYrC+8YkprsR+53BR1quuf0ZYOdTIYoRTn2yWyKHmf92Z2Zo13Ys
R1dDDGIhNgNdzVTz0W3xx7JNAexss2cNhOVwFqQKMpxKxoS9wkicJcanHucsblS/
vnITE39SwcXW9ksn9ZrovErmrYK/XeQXer8bABEBAAG0D2ttaXBraXQtaW50ZXJv
cIkBTgQTAQoAOBYhBK/zfNXaXgikxy6BI6V7fzY34IxYBQJrNPMZAhsDBQsJCAcC
BhUKCQgLAgQWAgMBAh4BAheAAAoJEKV7fzY34IxY7j4IAI3QZ5HxgL8Vf4xKR5kQ
T1fk5+hXSnYOfZwGki3IkoaWS8skQIeko2B9HA2INBq7lIOlkijG2NPrY4Lm4y4V
QjX8YPpKMXXVoYssZqi8u52758xnkizG3cd2RSNy1BXUCXl8BIUc8nxgWciHgkve
qm4jafeZqHHkZ95oen61gYxfhHpCEhDT+h9h87jFTBcCNIq8eFXU33INfa0WAgIu
pmSws92NvWtrQyTbyFg/qaJQVbFBzN9xOla/v/ZT28BlacFbC/CGUgNxK08iAQzp
bhvrrAN3nhWtA15Fms+72Kq4CW9T3Jg0jrLAGYWURSLirvL9Xnt1kwhP007pHWsh
8qQ=
=1heq
-----END PGP PUBLIC KEY BLOCK-----`);

/** The packets of an OpenPGP key, armored or not. A server may write the armor
 * again: other lines, other headers, no checksum (RFC 9580, 6.1). */
function openPgpPackets(key: Buffer): Buffer {
  const armor = key.toString('latin1').trimStart();
  if (!armor.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----')) {
    return key;
  }
  const lines = armor.split('\n').map((line) => line.trim());
  const body = lines.filter((line) => !/^-----|^=|:/.test(line));
  return Buffer.from(body.join(''), 'base64');
}

async function pgpRegisterMadeHere(s: Session): Promise<boolean> {
  const rsa = CryptographicAlgorithm.RSA;
  const item = Item.structure(
    Tag.PGP_KEY,
    Item.integer(Tag.PGP_KEY_VERSION, 4),
    kit.makeKeyBlock(KeyFormatType.RAW, OPENPGP, rsa, 2048),
  );
  const attributes = kit.keyAttributes(rsa, 2048, CryptographicUsageMask.VERIFY);
  const identifier = await kit.register(s, item, attributes);
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.PGP_KEY)) {
    return false;
  }
  const version = childInteger(got, Tag.PGP_KEY_VERSION);
  if (!s.ensure(version === 4, `the key returned has PGP Key Version ${version}`)) {
    return false;
  }
  return s.ensure(
    openPgpPackets(kit.keyBytes(s, got) ?? Buffer.alloc(0)).equals(openPgpPackets(OPENPGP)),
    'the key returned is not the key that was stored',
  );
}

async function objectTypes(s: Session): Promise<void> {
  const area = Area.OBJECT_TYPE;

  // [managed-objects/symmetric-key/create-and-get]
  // Get gives a Symmetric Key for a key that the server made.
  // KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Create (6.1.8).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key',
    'Create and Get',
    'Create (Symmetric Key, AES-256); Get',
    symmetricCreateAndGet,
  );
  // [managed-objects/symmetric-key/register-and-get]
  // Get gives the same bytes that were registered.
  // KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SymmetricKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </SymmetricKey>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key',
    'Register and Get',
    'Register (Symmetric Key, Raw); Get',
    symmetricRegisterAndGet,
  );

  // [managed-objects/secret-data/register-and-get]
  // Get gives the same Secret Data, a password: its type and its bytes.
  // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SecretData"/>
  //     <Attributes>
  //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SecretData>
  //       <SecretDataType type="Enumeration" value="Password"/>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(26 bytes)"/>
  //         </KeyValue>
  //       </KeyBlock>
  //     </SecretData>
  //   </RequestPayload>
  await s.check(
    area,
    'Secret Data',
    'Register and Get',
    'Register (Secret Data, Password, Raw); Get',
    secretRegisterAndGet,
  );
  // [managed-objects/secret-data/create-and-get]
  // The server makes a secret of 256 bits, and Get gives it as Secret Data of 32 bytes.
  // It makes 2 checks: Secret Data | Secret Data (Create).
  // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Create (6.1.8).
  // It sends, in KMIP 2.1, for Secret Data:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SecretData"/>
  //     <Attributes>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    area,
    'Secret Data',
    'Create and Get',
    'Create (Secret Data, Cryptographic Length 256); Get',
    secretCreateAndGet,
  );
  s.also(Area.KEY_GENERATION, 'Secret Data (Create)');

  // [managed-objects/private-key/create-key-pair-and-get]
  // Get gives the private key of a pair that the server made, and it is that of its public key.
  // It makes 2 checks: Private Key | Public Key.
  // KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1,
  // 6.1.11 in 3.0).
  // It sends, in KMIP 2.1, for Private Key:
  //   <Operation type="Enumeration" value="CreateKeyPair"/>
  //   <RequestPayload>
  //     <CommonAttributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //     </CommonAttributes>
  //     <PrivateKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-private"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Sign"/>
  //     </PrivateKeyAttributes>
  //     <PublicKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-public"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //     </PublicKeyAttributes>
  //   </RequestPayload>
  await s.check(
    area,
    'Private Key',
    'Create Key Pair and Get',
    'Create Key Pair (RSA 2048); Get the private key',
    privateCreateAndGet,
  );
  s.also(area, 'Public Key');
  // [managed-objects/private-key/register-and-get]
  // Get gives the same private key that was registered.
  // KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Sign Decrypt UnwrapKey"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="PKCS_8"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(1217 bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    area,
    'Private Key',
    'Register and Get',
    'Register (Private Key, RSA 2048, PKCS#8); Get',
    privateRegisterAndGet,
  );
  // [managed-objects/public-key]
  // Get gives the same public key that was registered.
  // KMIP: Public Key (2.6 in 2.0 and 2.1, 2.2.6 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PublicKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Verify Encrypt WrapKey"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PublicKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="X_509"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(294 bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PublicKey>
  //   </RequestPayload>
  await s.check(
    area,
    'Public Key',
    'Register and Get',
    'Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get',
    publicRegisterAndGet,
  );

  // [managed-objects/certificate]
  // Get gives the same X.509 certificate that was registered, byte for byte.
  // It makes 2 checks: Certificate | Certificate: X.509.
  // KMIP: Certificate (2.1 in 2.0 and 2.1, 2.2.1 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1, for Certificate:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="Certificate"/>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <Certificate>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <CertificateValue type="ByteString" value="(bytes)"/>
  //     </Certificate>
  //   </RequestPayload>
  await s.check(
    area,
    'Certificate',
    'Register and Get',
    'Register (Certificate, X.509 DER); Get',
    certificateRegisterAndGet,
  );
  s.also(Area.KEY_FORMAT, 'Certificate: X.509');

  // [managed-objects/certificate-request]
  // Get gives the same PKCS#10 request that was registered, byte for byte.
  // It makes 2 checks: Certificate Request | Certificate Request: PKCS#10.
  // KMIP: Certificate Request (2.2 in 2.0 and 2.1, 2.2.2 in 3.0); Register (6.1.39 in 2.0, 6.1.43
  // in 2.1, 6.1.50 in 3.0).
  // It sends, in KMIP 2.1, for Certificate Request:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="CertificateRequest"/>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <CertificateRequest>
  //       <CertificateRequestType type="Enumeration" value="PKCS_10"/>
  //       <CertificateRequestValue type="ByteString" value="(667 bytes)"/>
  //     </CertificateRequest>
  //   </RequestPayload>
  await s.check(
    area,
    'Certificate Request',
    'Register and Get',
    'Register (Certificate Request, PKCS#10 DER); Get',
    requestRegisterAndGet,
  );
  s.also(Area.KEY_FORMAT, 'Certificate Request: PKCS#10');

  // [managed-objects/opaque-object]
  // Get gives the same bytes that were registered, and their type, which is of a vendor.
  // KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="OpaqueObject"/>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <OpaqueObject>
  //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
  //       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
  //     </OpaqueObject>
  //   </RequestPayload>
  await s.check(
    area,
    'Opaque Object',
    'Register and Get',
    'Register (Opaque Object, a vendor Opaque Data Type); Get',
    opaqueRegisterAndGet,
  );

  // [managed-objects/split-key/register-and-get]
  // Get gives the same part of a key that was registered: which one it is, of how many, the
  // threshold and its bytes.
  // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SplitKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SplitKey>
  //       <SplitKeyParts type="Integer" value="3"/>
  //       <KeyPartIdentifier type="Integer" value="1"/>
  //       <SplitKeyThreshold type="Integer" value="3"/>
  //       <SplitKeyMethod type="Enumeration" value="XOR"/>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </SplitKey>
  //   </RequestPayload>
  await s.check(
    area,
    'Split Key',
    'Register and Get',
    'Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get',
    splitRegisterAndGet,
  );

  // [managed-objects/pgp-key/create-get-and-register-what-get]
  // The server makes a PGP key, and what Get gives of it can be registered again as it came.
  // KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Create (6.1.8).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PGPKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    area,
    'PGP Key',
    'Create, Get, and Register what Get returned',
    'Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get',
    pgpCreateGetRegister,
  );
  // [managed-objects/pgp-key/register-a-key-block-made-here]
  // The server takes a PGP key whose bytes it is not asked to understand.
  // KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
  // 6.1.50 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PGPKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PGPKey>
  //       <PGPKeyVersion type="Integer" value="4"/>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(928 bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PGPKey>
  //   </RequestPayload>
  await s.check(
    area,
    'PGP Key',
    'Register a key block made here',
    'Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives ' +
      'the same key',
    pgpRegisterMadeHere,
  );
}

// ---- Base objects ------------------------------------------------------------------
async function vendorAttribute(s: Session): Promise<boolean> {
  // A vendor attribute travels as an Attribute structure.
  const vendor = Item.structure(
    Tag.ATTRIBUTE,
    Item.text(Tag.VENDOR_IDENTIFICATION, 'kmipkit'),
    Item.text(Tag.ATTRIBUTE_NAME, 'interop-note'),
    Item.text(Tag.ATTRIBUTE_VALUE, 'set by the client'),
  );
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, kit.CIPHER_USAGE)
    .addItem(vendor);
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return false;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);

  const reference = Item.structure(
    Tag.ATTRIBUTE_REFERENCE,
    Item.text(Tag.VENDOR_IDENTIFICATION, 'kmipkit'),
    Item.text(Tag.ATTRIBUTE_NAME, 'interop-note'),
  );
  const answer = await s.go(
    'Get Attributes',
    new GetAttributesRequest({ uniqueIdentifier: identifier, attributeReferences: [reference] }),
  );
  if (answer === null) {
    return false;
  }
  const found = [...answer.attributes];
  return s.ensure(
    kit.itemsContain(found, vendor),
    `Get Attributes returned ${kit.itemsLine(found)}`,
  );
}

async function credentialInHeader(s: Session): Promise<boolean> {
  const credential = Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
    Item.structure(
      Tag.CREDENTIAL_VALUE,
      Item.text(Tag.USERNAME, 'kmipkit-interop-user'),
      Item.text(Tag.PASSWORD, 'not checked by a server that trusts the certificate'),
    ),
  );
  if (!(await s.withCredential(credential))) {
    return false;
  }
  const answered =
    (await s.go(
      'Query',
      new QueryRequest({ queryFunctions: [QueryFunction.QUERY_SERVER_INFORMATION] }),
    )) !== null;
  // The next check does not inherit the credential.
  await s.reconnect();
  return answered;
}

async function deviceInHeader(s: Session): Promise<boolean> {
  const credential = Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
    Item.structure(
      Tag.CREDENTIAL_VALUE,
      Item.text(Tag.DEVICE_SERIAL_NUMBER, 'kmipkit-interop-serial'),
      Item.text(Tag.PASSWORD, 'not checked by a server that trusts the certificate'),
      Item.text(Tag.DEVICE_IDENTIFIER, 'kmipkit-interop-device'),
      Item.text(Tag.NETWORK_IDENTIFIER, 'kmipkit-interop-network'),
      Item.text(Tag.MACHINE_IDENTIFIER, 'kmipkit-interop-machine'),
      Item.text(Tag.MEDIA_IDENTIFIER, 'kmipkit-interop-media'),
    ),
  );
  if (!(await s.withCredential(credential))) {
    return false;
  }
  const answered =
    (await s.go(
      'Query',
      new QueryRequest({ queryFunctions: [QueryFunction.QUERY_SERVER_INFORMATION] }),
    )) !== null;
  // The next check does not inherit the credential.
  await s.reconnect();
  return answered;
}

async function noCredential(s: Session): Promise<boolean> {
  if (option('username') === null) {
    s.note('no request of this run has a Credential (no --username)');
  }
  await s.reach({ noCredential: true });
  const request = new QueryRequest({ queryFunctions: [QueryFunction.QUERY_SERVER_INFORMATION] });
  return (await s.go('Query', request)) !== null;
}

function gcm(): Item {
  return kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0);
}

async function nonceFromClient(s: Session): Promise<boolean> {
  const material = kit.kitBytes(24, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    kit.CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const plaintext = Buffer.from("the nonce is the client's");
  const iv = kit.kitBytes(25, 12);
  const encrypted = await s.go(
    'Encrypt',
    new EncryptRequest({
      uniqueIdentifier: identifier,
      data: plaintext,
      cryptographicParameters: gcm(),
      ivCounterNonce: iv,
    }),
  );
  if (encrypted === null) {
    return false;
  }
  const sealed = local.ok(
    s,
    local.seal(local.aesGcm(material), material, iv, Buffer.alloc(0), plaintext),
  );
  if (sealed === null) {
    return false;
  }
  const [ciphertext, tag] = sealed;
  if (
    !s.ensure(
      local.same(encrypted.data, ciphertext),
      'the ciphertext is not AES-GCM under the IV the client gave',
    )
  ) {
    return false;
  }
  return s.ensure(
    local.same(encrypted.authenticatedEncryptionTag, tag),
    'the tag is not the one OpenSSL computes',
  );
}

async function additionalData(s: Session): Promise<boolean> {
  const material = kit.kitBytes(26, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    kit.CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const plaintext = Buffer.from('bound to its header');
  const aad = Buffer.from('header');
  const encrypted = await s.go(
    'Encrypt',
    new EncryptRequest({
      uniqueIdentifier: identifier,
      data: plaintext,
      cryptographicParameters: gcmRandomIv(),
      authenticatedEncryptionAdditionalData: aad,
    }),
  );
  if (encrypted === null) {
    return false;
  }
  const ciphertext = encrypted.data;
  const iv = encrypted.ivCounterNonce;
  const tag = encrypted.authenticatedEncryptionTag;
  if (ciphertext === null) return s.failWrong('no Data');
  if (iv === null) return s.failWrong('no IV/Counter/Nonce');
  if (tag === null) return s.failWrong('no Authenticated Encryption Tag');
  if (!kit.isSealed(s, iv, tag)) return false;
  const opened = local.openAead(local.aesGcm(material), material, iv, aad, ciphertext, tag);
  if (
    !s.ensure(
      opened !== null && local.same(opened, plaintext),
      'OpenSSL cannot open the ciphertext with the same additional data',
    )
  ) {
    return false;
  }

  function decrypt(additional: Buffer): DecryptRequest {
    return new DecryptRequest({
      uniqueIdentifier: identifier,
      data: ciphertext,
      cryptographicParameters: gcm(),
      ivCounterNonce: iv,
      authenticatedEncryptionTag: tag,
      authenticatedEncryptionAdditionalData: additional,
    });
  }

  const same = await s.go('Decrypt with the same additional data', decrypt(aad));
  if (same === null || !s.ensure(local.same(same.data, plaintext), 'Decrypt returned other data')) {
    return false;
  }
  if (
    (await s.go('Decrypt with other additional data', decrypt(Buffer.from('another header')))) !==
    null
  ) {
    return s.failWrong('Decrypt accepted other additional data');
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`Decrypt with other additional data: ${s.refusalReason()}`);
  s.forgive();
  return true;
}

async function hashInParts(s: Session): Promise<boolean> {
  const parameters = cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
  const first = await s.go(
    'Hash (Init)',
    new HashRequest({
      cryptographicParameters: parameters,
      data: Buffer.from('a'),
      initIndicator: true,
    }),
  );
  if (first === null) {
    return false;
  }
  let correlation = first.correlationValue;
  if (!s.ensure(correlation !== null, 'no Correlation Value after Init Indicator')) {
    return false;
  }
  const middle = await s.go(
    'Hash (middle)',
    new HashRequest({
      cryptographicParameters: parameters,
      data: Buffer.from('b'),
      correlationValue: correlation,
    }),
  );
  if (middle === null) {
    return false;
  }
  correlation = middle.correlationValue || correlation;
  const last = await s.go(
    'Hash (Final)',
    new HashRequest({
      cryptographicParameters: parameters,
      data: Buffer.from('c'),
      correlationValue: correlation,
      finalIndicator: true,
    }),
  );
  if (last === null) {
    return false;
  }
  const expected = local.ok(s, local.hashed(HashingAlgorithm.SHA_256, Buffer.from('abc')));
  if (expected === null) {
    return false;
  }
  return s.ensure(
    local.same(last.data, expected),
    'the digest of the parts is not SHA-256 of the whole',
  );
}

async function macInParts(s: Session): Promise<boolean> {
  const material = kit.kitBytes(27, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.HMAC_SHA256,
    material,
    kit.MAC_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const parameters = kit.padded(CryptographicAlgorithm.HMAC_SHA256, 0, 0);
  const first = await s.go(
    'MAC (Init)',
    new MacRequest({
      uniqueIdentifier: identifier,
      data: Buffer.from('one '),
      cryptographicParameters: parameters,
      initIndicator: true,
    }),
  );
  if (first === null) {
    return false;
  }
  let correlation = first.correlationValue;
  if (!s.ensure(correlation !== null, 'no Correlation Value after Init Indicator')) {
    return false;
  }
  const middle = await s.go(
    'MAC (middle)',
    new MacRequest({
      uniqueIdentifier: identifier,
      data: Buffer.from('two '),
      cryptographicParameters: parameters,
      correlationValue: correlation,
    }),
  );
  if (middle === null) {
    return false;
  }
  correlation = middle.correlationValue || correlation;
  const last = await s.go(
    'MAC (Final)',
    new MacRequest({
      uniqueIdentifier: identifier,
      data: Buffer.from('three'),
      cryptographicParameters: parameters,
      correlationValue: correlation,
      finalIndicator: true,
    }),
  );
  if (last === null) {
    return false;
  }
  const expected = local.ok(
    s,
    local.hmac(HashingAlgorithm.SHA_256, material, Buffer.from('one two three')),
  );
  if (expected === null) {
    return false;
  }
  return s.ensure(
    local.same(last.macData, expected),
    'the MAC of the parts is not the MAC of the whole',
  );
}

/** What an absent Data of a response adds to the parts joined: nothing. */
function orEmpty(data: Buffer | null): Buffer {
  return data !== null ? data : Buffer.alloc(0);
}

async function cipherInParts(s: Session): Promise<boolean> {
  const material = kit.kitBytes(28, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    kit.CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const iv = kit.kitBytes(29, 16);
  const parameters = kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.CBC, PaddingMethod.PKCS5);
  const [head, tail] = [kit.kitBytes(30, 32), kit.kitBytes(31, 20)];

  const first = await s.go(
    'Encrypt (Init)',
    new EncryptRequest({
      uniqueIdentifier: identifier,
      data: head,
      cryptographicParameters: parameters,
      ivCounterNonce: iv,
      initIndicator: true,
    }),
  );
  if (first === null) {
    return false;
  }
  if (!s.ensure(first.correlationValue !== null, 'no Correlation Value after Init Indicator')) {
    return false;
  }
  const last = await s.go(
    'Encrypt (Final)',
    new EncryptRequest({
      uniqueIdentifier: identifier,
      data: tail,
      cryptographicParameters: parameters,
      correlationValue: first.correlationValue,
      finalIndicator: true,
    }),
  );
  if (last === null) {
    return false;
  }
  const ciphertext = Buffer.concat([orEmpty(first.data), orEmpty(last.data)]);
  const whole = Buffer.concat([head, tail]);
  const expected = local.ok(s, local.crypt('aes-256-cbc', true, material, iv, whole, true));
  if (expected === null) {
    return false;
  }
  if (
    !s.ensure(
      local.same(ciphertext, expected),
      'the ciphertext of the parts is not the ciphertext of the whole',
    )
  ) {
    return false;
  }

  // The ciphertext is the expected one: 64 bytes, split after two blocks.
  const firstPlain = await s.go(
    'Decrypt (Init)',
    new DecryptRequest({
      uniqueIdentifier: identifier,
      data: ciphertext.subarray(0, 32),
      cryptographicParameters: parameters,
      ivCounterNonce: iv,
      initIndicator: true,
    }),
  );
  if (firstPlain === null) {
    return false;
  }
  if (
    !s.ensure(firstPlain.correlationValue !== null, 'no Correlation Value after Init Indicator')
  ) {
    return false;
  }
  const lastPlain = await s.go(
    'Decrypt (Final)',
    new DecryptRequest({
      uniqueIdentifier: identifier,
      data: ciphertext.subarray(32),
      cryptographicParameters: parameters,
      correlationValue: firstPlain.correlationValue,
      finalIndicator: true,
    }),
  );
  if (lastPlain === null) {
    return false;
  }
  const plaintext = Buffer.concat([orEmpty(firstPlain.data), orEmpty(lastPlain.data)]);
  return s.ensure(
    local.same(plaintext, whole),
    'the plaintext of the parts is not the plaintext of the whole',
  );
}

async function baseObjects(s: Session): Promise<void> {
  const area = Area.BASE_OBJECT;

  // [base-objects/attribute]
  // The server keeps an attribute of a vendor that it does not know, and gives it back with its
  // value.
  // It makes 2 checks: Attribute | Vendor Attribute.
  // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Attribute Reference (5.5).
  // It sends, in KMIP 2.1, for Attribute:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Attribute>
  //         <VendorIdentification type="TextString" value="kmipkit"/>
  //         <AttributeName type="TextString" value="interop-note"/>
  //         <AttributeValue type="TextString" value="set by the client"/>
  //       </Attribute>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    area,
    'Attribute',
    'a vendor attribute, set with Create and read back',
    'Create with an Attribute structure (Vendor Identification, Attribute Name, ' +
      'Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, ' +
      'name)',
    vendorAttribute,
  );
  s.also(Area.ATTRIBUTE, 'Vendor Attribute');

  // [base-objects/credential/username-and-password-in-the-request]
  // The server answers a request with a user name and a password: those of --username, if it gives
  // them.
  // KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <Authentication>
  //         <Credential>
  //           <CredentialType type="Enumeration" value="UsernameAndPassword"/>
  //           <CredentialValue>
  //             <Username type="TextString" value="kmipkit-interop-user"/>
  //             <Password type="TextString"
  //                 value="not checked by a server that trusts the certificate"/>
  //           </CredentialValue>
  //         </Credential>
  //       </Authentication>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Query"/>
  //       <RequestPayload>
  //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    area,
    'Credential',
    'Username and Password in the request header',
    'Query with a Credential (Username and Password)',
    credentialInHeader,
  );
  // [base-objects/credential/device-in-the-request-header]
  // The server answers a request whose client says which device it is.
  // KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <Authentication>
  //         <Credential>
  //           <CredentialType type="Enumeration" value="Device"/>
  //           <CredentialValue>
  //             <DeviceSerialNumber type="TextString" value="kmipkit-interop-serial"/>
  //             <Password type="TextString"
  //                 value="not checked by a server that trusts the certificate"/>
  //             <DeviceIdentifier type="TextString" value="kmipkit-interop-device"/>
  //             <NetworkIdentifier type="TextString" value="kmipkit-interop-network"/>
  //             <MachineIdentifier type="TextString" value="kmipkit-interop-machine"/>
  //             <MediaIdentifier type="TextString" value="kmipkit-interop-media"/>
  //           </CredentialValue>
  //         </Credential>
  //       </Authentication>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Query"/>
  //       <RequestPayload>
  //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    area,
    'Credential',
    'Device in the request header',
    'Query with a Credential (Device: serial number, password, device, network, ' +
      'machine and media identifiers)',
    deviceInHeader,
  );
  // [base-objects/credential/none-in-the-request-header]
  // The server answers a client that sends no Credential, and is known by its certificate alone.
  // KMIP: Authentication (9.4).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Query"/>
  //       <RequestPayload>
  //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    area,
    'Credential',
    'none in the request header',
    'Query (Server Information) without a Credential, even if --username gives one',
    noCredential,
  );

  // [base-objects/nonce]
  // With the IV that the client gives, the server encrypts as OpenSSL does: the same bytes and the
  // same tag.
  // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0 and
  // 2.1, 4.18 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(25 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="1938577695B4D3F211304F6E"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Nonce',
    'IV/Counter/Nonce given by the client',
    'Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare ' + 'with OpenSSL',
    nonceFromClient,
  );

  // [base-objects/authenticated-encryption-additional-data]
  // The additional data protects the message: OpenSSL opens it with them, and Decrypt gives the
  // data with the same ones and refuses others.
  // KMIP: Authenticated Encryption Additional Data (7.1 in 2.0, 7.3 in 2.1 and 3.0); Encrypt
  // (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <RandomIV type="Boolean" value="true"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(19 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="686561646572"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Authenticated Encryption Additional Data',
    'AES-GCM with additional data',
    'Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; ' +
      'Decrypt with the same Additional Data, then with other (must fail)',
    additionalData,
  );

  // [base-objects/correlation-value/hash-in-three-parts]
  // A hash made in three requests is that of the three parts together. The server gives a
  // Correlation Value with the first, and the others carry it.
  // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
  // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17 in
  // 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Hash (6.1.23 in
  // 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
  // It sends, in KMIP 2.1, for Correlation Value:
  //   <Operation type="Enumeration" value="Hash"/>
  //   <RequestPayload>
  //     <CryptographicParameters>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="61"/>
  //     <InitIndicator type="Boolean" value="true"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Correlation Value',
    'Hash in three parts',
    'Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash ' +
      '(Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc"',
    hashInParts,
  );
  s.also(area, 'Init Indicator');
  s.also(area, 'Final Indicator');

  // [base-objects/correlation-value/mac-in-three-parts]
  // A MAC made in three requests is the one that OpenSSL computes of the three parts together.
  // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
  // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17 in
  // 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); MAC (6.1.31 in 2.0,
  // 6.1.32 in 2.1, 6.1.38 in 3.0).
  // It sends, in KMIP 2.1, for Correlation Value:
  //   <Operation type="Enumeration" value="MAC"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="6F6E6520"/>
  //     <InitIndicator type="Boolean" value="true"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Correlation Value',
    'MAC in three parts',
    'Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); ' +
      'MAC (Correlation Value, Final Indicator); compare with OpenSSL',
    macInParts,
  );
  s.also(area, 'Init Indicator');
  s.also(area, 'Final Indicator');

  // [base-objects/correlation-value/encrypt-and-decrypt-in-parts-aes-256]
  // Data encrypted in several requests are what OpenSSL gives for all of it, and are decrypted in
  // several requests too.
  // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
  // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17 in
  // 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Encrypt (6.1.17 in
  // 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
  // It sends, in KMIP 2.1, for Correlation Value:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="CBC"/>
  //       <PaddingMethod type="Enumeration" value="PKCS5"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="1D3C5B7A99B8D7F61534537291B0CFEE"/>
  //     <InitIndicator type="Boolean" value="true"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Correlation Value',
    'Encrypt and Decrypt in parts (AES-256-CBC)',
    'Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt ' +
      '(Correlation Value, Final Indicator); the same with Decrypt; compare with ' +
      'OpenSSL',
    cipherInParts,
  );
  s.also(area, 'Init Indicator');
  s.also(area, 'Final Indicator');
}

// ---- Transparent key structures -----------------------------------------------------
/**
 * One number of a transparent key structure: its tag, and the name
 * OpenSSL gives it in a key.
 */
interface NumberField {
  tag: number;
  parameter: string;
  /** left out if the key does not have it */
  optional?: boolean;
}

// The Diffie-Hellman group of RFC 5114 section 2.3: 2048 bits with a 256-bit
// subgroup (OpenSSL's "dh_2048_256").
const RFC5114_P = Buffer.from(
  '87a8e61db4b6663cffbbd19c651959998ceef608660dd0f25d2ceed4435e3b00e00df8f1d61957d4faf7df4561b2aa3016c3d91134096faa3bf4296d830e9a7c209e0c6497517abd5a8a9d306bcf67ed91f9e6725b4758c022e0b1ef4275bf7b6c5bfc11d45f9088b941f54eb1e59bb8bc39a0bf12307f5c4fdb70c581b23f76b63acae1caa6b7902d52526735488a0ef13c6d9a51bfa4ab3ad8347796524d8ef6a167b5a41825d967e144e5140564251ccacb83e6b486f6b3ca3f7971506026c0b857f689962856ded4010abd0be621c3a3960a54e710c375f26375d7014103a4b54330c198af126116d2276e11715f693877fad7ef09cadb094ae91e1a1597',
  'hex',
);
const RFC5114_G = Buffer.from(
  '3fb32c9b73134d0b2e77506660edbd484ca7b18f21ef205407f4793a1a0ba12510dbc15077be463fff4fed4aac0bb555be3a6c1b0c6b47b1bc3773bf7e8c6f62901228f8c28cbb18a55ae31341000a650196f931c77a57f2ddf463e5e9ec144b777de62aaab8a8628ac376d282d6ed3864e67982428ebc831d14348f6f2f9193b5045af2767164e1dfc967c1fb3f2e55a4bd1bffe83b9c80d052b985d182ea0adb2a3b7313d3fe14c8484b1e052588b9b7d2bbd2df016199ecd06e1557cd0915b3353bbb64e0ec377fd028370df92b52c7891428cdc67eb6184b523d1db246c32f63078490f00ef8d647d148d47954515e2327cfef98c582664b4c0f6cc41659',
  'hex',
);
const RFC5114_Q = Buffer.from(
  '8cf83642a709a097b447997640129da299b1a47d1eb3750ba308b0fe64f5fbd3',
  'hex',
);

/**
 * A new Diffie-Hellman key of the 2048-bit group with a 256-bit subgroup
 * of RFC 5114 (one that keeps the Q of its group); null if it cannot be
 * made.
 */
function dhKey(): DhKey | null {
  return local.attempt(() => {
    const pair = createDiffieHellman(RFC5114_P, RFC5114_G);
    // Below Q, the order of the group of G.
    pair.setPrivateKey(local.small(local.big(randomBytes(40)) % local.big(RFC5114_Q)));
    const pub = pair.generateKeys();
    return { p: RFC5114_P, q: RFC5114_Q, g: RFC5114_G, pub, priv: pair.getPrivateKey() };
  });
}

/** The numbers of a Diffie-Hellman key, by the names OpenSSL gives them. */
type DhKey = Readonly<{ [name in 'p' | 'q' | 'g' | 'pub' | 'priv']: Buffer }>;

/** local.keyNumber(), and the numbers of a DH key too. */
function keyNumber(key: KeyObject | DhKey, parameter: string): Buffer | null {
  if (!('p' in key)) return local.keyNumber(key, parameter);
  return key[parameter as keyof DhKey];
}

/**
 * A Key Material structure with these numbers of `key`, as Big Integers.
 * null, with the failure recorded, if the key does not have one of them.
 */
function keyNumbers(
  s: Session,
  key: KeyObject | DhKey,
  fields: readonly NumberField[],
): Item | null {
  const material = Item.structure(Tag.KEY_MATERIAL);
  for (const numberField of fields) {
    const number = keyNumber(key, numberField.parameter);
    if (number === null) {
      if (numberField.optional) {
        continue;
      }
      local.ok(s, null);
      return null;
    }
    material.add(Item.bigInteger(numberField.tag, signedNumber(number)));
  }
  return material;
}

/**
 * Registers a key that is a transparent structure: `material` is its
 * Key Material. `tag` is that of the object (Tag.PRIVATE_KEY...).
 */
async function registerTransparent(
  s: Session,
  tag: number,
  formatType: number,
  material: Item,
  algorithm: number,
  bits: number,
  usage: number,
): Promise<string | null> {
  const item = kit.makeKey(tag, kit.makeTransparentBlock(formatType, material, algorithm, bits));
  return await kit.register(s, item, kit.keyAttributes(algorithm, bits, usage));
}

async function transparentSymmetric(s: Session): Promise<boolean> {
  const material = kit.kitBytes(40, 32);
  const structure = Item.structure(Tag.KEY_MATERIAL, Item.bytes(Tag.KEY, material));
  const identifier = await registerTransparent(
    s,
    Tag.SYMMETRIC_KEY,
    KeyFormatType.TRANSPARENT_SYMMETRIC_KEY,
    structure,
    CryptographicAlgorithm.AES,
    256,
    kit.CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const block = await kit.getBlock(s, identifier, KeyFormatType.RAW);
  if (block === null || !expectFormat(s, block, KeyFormatType.RAW)) {
    return false;
  }
  const found = kit.blockBytes(s, block);
  if (found === null || !s.ensure(local.same(found, material), 'Get returned other key material')) {
    return false;
  }
  const transparent = await kit.getBlock(s, identifier, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
  if (
    transparent === null ||
    !expectFormat(s, transparent, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
  ) {
    return false;
  }
  const got = kit.keyMaterial(transparent);
  return s.ensure(
    got !== null &&
      got.type === ItemType.STRUCTURE &&
      local.same(kit.childBytes(got, Tag.KEY), material),
    'the transparent structure holds other key material',
  );
}

const RSA_PRIVATE_FIELDS = [
  { tag: Tag.MODULUS, parameter: 'n' },
  { tag: Tag.PRIVATE_EXPONENT, parameter: 'd' },
  { tag: Tag.PUBLIC_EXPONENT, parameter: 'e' },
  { tag: Tag.P, parameter: 'rsa-factor1' },
  { tag: Tag.Q, parameter: 'rsa-factor2' },
  { tag: Tag.PRIME_EXPONENT_P, parameter: 'rsa-exponent1' },
  { tag: Tag.PRIME_EXPONENT_Q, parameter: 'rsa-exponent2' },
  { tag: Tag.CRT_COEFFICIENT, parameter: 'rsa-coefficient1' },
];

async function transparentRsaPrivate(s: Session): Promise<boolean> {
  const material = keyNumbers(s, local.rsaKey(), RSA_PRIVATE_FIELDS);
  if (material === null) {
    return false;
  }
  const identifier = await registerTransparent(
    s,
    Tag.PRIVATE_KEY,
    KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
    material,
    CryptographicAlgorithm.RSA,
    2048,
    SIGN,
  );
  if (identifier === null) {
    return false;
  }
  return (
    (await getIsKey(s, identifier, KeyFormatType.PKCS_8, 0, true, local.rsaKey())) &&
    (await getIsKey(
      s,
      identifier,
      KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
      KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
      true,
      local.rsaKey(),
    ))
  );
}

/**
 * A pair the server generates, each key got in its transparent
 * structure: both must be the same key.
 */
interface GeneratedPair {
  algorithm: number;
  bits: number;
  curve: number;
  privateFormat: number;
  publicFormat: number;
}

async function transparentGenerated(s: Session, pair: GeneratedPair): Promise<boolean> {
  const ids = await kit.createKeyPair(s, pair.algorithm, pair.bits, pair.curve, SIGN, VERIFY);
  if (ids === null) {
    return false;
  }
  const privateBlock = await kit.getBlock(s, ids[0], pair.privateFormat);
  if (privateBlock === null || !expectFormat(s, privateBlock, pair.privateFormat)) {
    return false;
  }
  const publicBlock = await kit.getBlock(s, ids[1], pair.publicFormat);
  if (publicBlock === null || !expectFormat(s, publicBlock, pair.publicFormat)) {
    return false;
  }
  const privateKey = privateOf(s, privateBlock);
  if (privateKey === null) {
    return false;
  }
  return sameKey(s, privateKey, publicOf(s, publicBlock));
}

async function transparentRsaPublic(s: Session): Promise<boolean> {
  const fields = [
    { tag: Tag.MODULUS, parameter: 'n' },
    { tag: Tag.PUBLIC_EXPONENT, parameter: 'e' },
  ];
  const material = keyNumbers(s, local.rsaKey(), fields);
  if (material === null) {
    return false;
  }
  const identifier = await registerTransparent(
    s,
    Tag.PUBLIC_KEY,
    KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
    material,
    CryptographicAlgorithm.RSA,
    2048,
    VERIFY,
  );
  if (identifier === null) {
    return false;
  }
  return (
    (await publicKeyIs(s, identifier, local.rsaKey())) &&
    (await getIsKey(
      s,
      identifier,
      KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
      KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
      false,
      local.rsaKey(),
    ))
  );
}

async function transparentEcPrivate(s: Session): Promise<boolean> {
  const key = local.ecKey(CURVE);
  const d = local.ok(s, local.keyNumber(key, 'priv'));
  if (d === null) {
    return false;
  }
  const material = Item.structure(
    Tag.KEY_MATERIAL,
    Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
    Item.bigInteger(Tag.D, signedNumber(d)),
  );
  const identifier = await registerTransparent(
    s,
    Tag.PRIVATE_KEY,
    KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
    material,
    CryptographicAlgorithm.EC,
    256,
    SIGN,
  );
  if (identifier === null) {
    return false;
  }
  return (
    (await getIsKey(s, identifier, KeyFormatType.PKCS_8, 0, true, key)) &&
    (await getIsKey(
      s,
      identifier,
      KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
      KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
      true,
      key,
    ))
  );
}

async function transparentEcPublic(s: Session): Promise<boolean> {
  const key = local.ecKey(CURVE);
  const point = local.ok(s, local.ecPoint(key));
  if (point === null) {
    return false;
  }
  const material = Item.structure(
    Tag.KEY_MATERIAL,
    Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
    Item.bytes(Tag.Q_STRING, point),
  );
  const identifier = await registerTransparent(
    s,
    Tag.PUBLIC_KEY,
    KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
    material,
    CryptographicAlgorithm.EC,
    256,
    VERIFY,
  );
  if (identifier === null) {
    return false;
  }
  return await getIsKey(
    s,
    identifier,
    KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
    KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
    false,
    key,
  );
}

/**
 * A key of four or five numbers registered in its transparent structure
 * (DSA and DH): what is registered and what Get must return.
 */
interface NumbersCase {
  /** a new DH key of the RFC 5114 group; else the DSA key of the run */
  dh: boolean;
  /** of the object */
  tag: number;
  formatType: number;
  algorithm: number;
  usage: number;
  fields: readonly NumberField[];
}

/**
 * Whether two structures hold the same numbers in these fields, whatever
 * their leading zeros. The optional ones are not compared.
 */
function sameNumbers(found: Item | null, expected: Item, fields: readonly NumberField[]): boolean {
  if (found === null || found.type !== ItemType.STRUCTURE) {
    return false;
  }
  return fields.every(
    (numberField) =>
      numberField.optional ||
      numberOf(found, numberField.tag) === numberOf(expected, numberField.tag),
  );
}

async function transparentNumbers(s: Session, kase: NumbersCase): Promise<boolean> {
  const key = local.ok(s, kase.dh ? dhKey() : local.dsaKey());
  if (key === null) {
    return false;
  }
  const material = keyNumbers(s, key, kase.fields);
  if (material === null) {
    return false;
  }
  // What Get returns is compared with a copy of what is registered.
  const expected = material.clone();
  const identifier = await registerTransparent(
    s,
    kase.tag,
    kase.formatType,
    material,
    kase.algorithm,
    2048,
    kase.usage,
  );
  if (identifier === null) {
    return false;
  }
  const got = await kit.getBlock(s, identifier, 0);
  if (got === null || !expectFormat(s, got, kase.formatType)) {
    return false;
  }
  return s.ensure(
    sameNumbers(kit.keyMaterial(got), expected, kase.fields),
    `Get returned another ${kase.dh ? 'DH' : 'DSA'} key`,
  );
}

async function transparentKeys(s: Session): Promise<void> {
  const area = Area.TRANSPARENT_KEY;

  // [transparent-keys/symmetric-key]
  // A key registered in this structure is given back in it and as its bytes.
  // It makes 2 checks: Symmetric Key | Symmetric Key: Transparent Symmetric Key.
  // KMIP: Transparent Symmetric Key (3.4 in 2.0 and 2.1, 3.5 in 3.0).
  // It sends, in KMIP 2.1, for Symmetric Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SymmetricKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <Key type="ByteString" value="(32 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </SymmetricKey>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key',
    'Register in this structure, Get in it and in Raw',
    'Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type ' +
      'Raw); Get (Key Format Type Transparent Symmetric Key)',
    transparentSymmetric,
  );
  s.also(Area.KEY_FORMAT, 'Symmetric Key: Transparent Symmetric Key');

  // [transparent-keys/rsa-private-key/register-in-this-structure-and-get]
  // A key registered with all its numbers is the same key in PKCS#8 and in this structure.
  // It makes 2 checks: RSA Private Key | RSA Private Key: Transparent RSA Private Key.
  // KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0).
  // It sends, in KMIP 2.1, for RSA Private Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Sign"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <Modulus type="BigInteger" value="(264 bytes)"/>
  //             <PrivateExponent type="BigInteger" value="(256 bytes)"/>
  //             <PublicExponent type="BigInteger" value="0000000000010001"/>
  //             <P type="BigInteger" value="(136 bytes)"/>
  //             <Q type="BigInteger" value="(136 bytes)"/>
  //             <PrimeExponentP type="BigInteger" value="(128 bytes)"/>
  //             <PrimeExponentQ type="BigInteger" value="(128 bytes)"/>
  //             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    area,
    'RSA Private Key',
    'Register in this structure and Get',
    'Register (Private Key, Transparent RSA Private Key with every field); Get ' +
      '(PKCS#8); Get (Transparent RSA Private Key)',
    transparentRsaPrivate,
  );
  s.also(Area.KEY_FORMAT, 'RSA Private Key: Transparent RSA Private Key');
  const rsaPair = {
    algorithm: CryptographicAlgorithm.RSA,
    bits: 2048,
    curve: 0,
    privateFormat: KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
    publicFormat: KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
  };
  // [transparent-keys/rsa-private-key/get-a-key-the-server-generated]
  // Both keys of a pair that the server made are given in their structures, with the same modulus.
  // It makes 2 checks: RSA Private Key | RSA Public Key.
  // KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0); Transparent RSA Public Key
  // (3.8 in 2.0 and 2.1, 3.9 in 3.0).
  // It sends, in KMIP 2.1, for RSA Private Key:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
  //   </RequestPayload>
  await s.check(
    area,
    'RSA Private Key',
    'Get a key the server generated',
    'Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get ' +
      'public (Transparent RSA Public Key); compare the moduli',
    transparentGenerated,
    rsaPair,
  );
  s.also(area, 'RSA Public Key');

  // [transparent-keys/rsa-public-key]
  // A key registered with its two numbers is the same key in X.509 and in this structure.
  // It makes 2 checks: RSA Public Key | RSA Public Key: Transparent RSA Public Key.
  // KMIP: Transparent RSA Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
  // It sends, in KMIP 2.1, for RSA Public Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PublicKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PublicKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentRSAPublicKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <Modulus type="BigInteger" value="(264 bytes)"/>
  //             <PublicExponent type="BigInteger" value="0000000000010001"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PublicKey>
  //   </RequestPayload>
  await s.check(
    area,
    'RSA Public Key',
    'Register in this structure and Get',
    'Register (Public Key, Transparent RSA Public Key); Get (X.509); Get ' +
      '(Transparent RSA Public Key)',
    transparentRsaPublic,
  );
  s.also(Area.KEY_FORMAT, 'RSA Public Key: Transparent RSA Public Key');

  // [transparent-keys/ec-private-key/register-in-this-structure-and-get]
  // A key registered with its curve and its number is the same key in PKCS#8 and in this structure.
  // It makes 2 checks: EC Private Key | EC Private Key: Transparent EC Private Key.
  // KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0).
  // It sends, in KMIP 2.1, for EC Private Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="EC"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Sign"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <RecommendedCurve type="Enumeration" value="P_256"/>
  //             <D type="BigInteger" value="(32 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    area,
    'EC Private Key',
    'Register in this structure and Get',
    'Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get ' +
      '(Transparent EC Private Key)',
    transparentEcPrivate,
  );
  s.also(Area.KEY_FORMAT, 'EC Private Key: Transparent EC Private Key');
  const ecPair = {
    algorithm: CryptographicAlgorithm.EC,
    bits: 256,
    curve: RecommendedCurve.P_256,
    privateFormat: KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
    publicFormat: KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
  };
  // [transparent-keys/ec-private-key/get-a-key-the-server-generated]
  // Both keys of a pair that the server made are given in their structures: the point of the public
  // key is that of the private one.
  // It makes 2 checks: EC Private Key | EC Public Key.
  // KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0); Transparent EC Public Key
  // (3.12 in 2.0 and 2.1, 3.13 in 3.0).
  // It sends, in KMIP 2.1, for EC Private Key:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
  //   </RequestPayload>
  await s.check(
    area,
    'EC Private Key',
    'Get a key the server generated',
    'Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get ' +
      'public (Transparent EC Public Key); compare',
    transparentGenerated,
    ecPair,
  );
  s.also(area, 'EC Public Key');

  // [transparent-keys/ec-public-key]
  // A key registered with its curve and its point is given back with the same ones.
  // It makes 2 checks: EC Public Key | EC Public Key: Transparent EC Public Key.
  // KMIP: Transparent EC Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
  // It sends, in KMIP 2.1, for EC Public Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PublicKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="EC"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PublicKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <RecommendedCurve type="Enumeration" value="P_256"/>
  //             <QString type="ByteString" value="(65 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </PublicKey>
  //   </RequestPayload>
  await s.check(
    area,
    'EC Public Key',
    'Register in this structure and Get',
    'Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); ' +
      'Get (Transparent EC Public Key)',
    transparentEcPublic,
  );
  s.also(Area.KEY_FORMAT, 'EC Public Key: Transparent EC Public Key');

  const dsaPrivate = {
    dh: false,
    tag: Tag.PRIVATE_KEY,
    formatType: KeyFormatType.TRANSPARENT_DSA_PRIVATE_KEY,
    algorithm: CryptographicAlgorithm.DSA,
    usage: SIGN,
    fields: [
      { tag: Tag.P, parameter: 'p' },
      { tag: Tag.Q, parameter: 'q' },
      { tag: Tag.G, parameter: 'g' },
      { tag: Tag.X, parameter: 'priv' },
    ],
  };
  // [transparent-keys/dsa-private-key]
  // A key registered with its numbers is given back with the same ones.
  // It makes 2 checks: DSA Private Key | DSA Private Key: Transparent DSA Private Key.
  // KMIP: Transparent DSA Private Key (3.5 in 2.0 and 2.1, 3.6 in 3.0).
  // It sends, in KMIP 2.1, for DSA Private Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Sign"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentDSAPrivateKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <P type="BigInteger" value="(264 bytes)"/>
  //             <Q type="BigInteger" value="(40 bytes)"/>
  //             <G type="BigInteger" value="(256 bytes)"/>
  //             <X type="BigInteger" value="(32 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    area,
    'DSA Private Key',
    'Register in this structure and Get',
    'Register (Private Key, Transparent DSA Private Key, 2048 bits); Get',
    transparentNumbers,
    dsaPrivate,
  );
  s.also(Area.KEY_FORMAT, 'DSA Private Key: Transparent DSA Private Key');

  const dsaPublic = {
    dh: false,
    tag: Tag.PUBLIC_KEY,
    formatType: KeyFormatType.TRANSPARENT_DSA_PUBLIC_KEY,
    algorithm: CryptographicAlgorithm.DSA,
    usage: VERIFY,
    fields: [
      { tag: Tag.P, parameter: 'p' },
      { tag: Tag.Q, parameter: 'q' },
      { tag: Tag.G, parameter: 'g' },
      { tag: Tag.Y, parameter: 'pub' },
    ],
  };
  // [transparent-keys/dsa-public-key]
  // A key registered with its numbers is given back with the same ones.
  // It makes 2 checks: DSA Public Key | DSA Public Key: Transparent DSA Public Key.
  // KMIP: Transparent DSA Public Key (3.6 in 2.0 and 2.1, 3.7 in 3.0).
  // It sends, in KMIP 2.1, for DSA Public Key:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PublicKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PublicKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentDSAPublicKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <P type="BigInteger" value="(264 bytes)"/>
  //             <Q type="BigInteger" value="(40 bytes)"/>
  //             <G type="BigInteger" value="(256 bytes)"/>
  //             <Y type="BigInteger" value="(256 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PublicKey>
  //   </RequestPayload>
  await s.check(
    area,
    'DSA Public Key',
    'Register in this structure and Get',
    'Register (Public Key, Transparent DSA Public Key, 2048 bits); Get',
    transparentNumbers,
    dsaPublic,
  );
  s.also(Area.KEY_FORMAT, 'DSA Public Key: Transparent DSA Public Key');

  // Of a DH key the format Get answers in is all that is looked at; J,
  // which is optional, is not sent.
  const dhPrivate = {
    dh: true,
    tag: Tag.PRIVATE_KEY,
    formatType: KeyFormatType.TRANSPARENT_DH_PRIVATE_KEY,
    algorithm: CryptographicAlgorithm.DH,
    usage: CryptographicUsageMask.KEY_AGREEMENT,
    fields: [
      { tag: Tag.P, parameter: 'p' },
      { tag: Tag.Q, parameter: 'q', optional: true },
      { tag: Tag.G, parameter: 'g' },
      { tag: Tag.X, parameter: 'priv' },
    ],
  };
  // [transparent-keys/dh-private-key]
  // A key registered with its numbers is given back with the same ones.
  // KMIP: Transparent DH Private Key (3.9 in 2.0 and 2.1, 3.10 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="DH"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentDHPrivateKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <P type="BigInteger" value="(264 bytes)"/>
  //             <Q type="BigInteger" value="(40 bytes)"/>
  //             <G type="BigInteger" value="(256 bytes)"/>
  //             <X type="BigInteger" value="(32 bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="DH"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    area,
    'DH Private Key',
    'Register in this structure and Get',
    'Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); ' + 'Get',
    transparentNumbers,
    dhPrivate,
  );
  const dhPublic = {
    dh: true,
    tag: Tag.PUBLIC_KEY,
    formatType: KeyFormatType.TRANSPARENT_DH_PUBLIC_KEY,
    algorithm: CryptographicAlgorithm.DH,
    usage: CryptographicUsageMask.KEY_AGREEMENT,
    fields: [
      { tag: Tag.P, parameter: 'p' },
      { tag: Tag.Q, parameter: 'q', optional: true },
      { tag: Tag.G, parameter: 'g' },
      { tag: Tag.Y, parameter: 'pub' },
    ],
  };
  // [transparent-keys/dh-public-key]
  // A key registered with its numbers is given back with the same ones.
  // KMIP: Transparent DH Public Key (3.10 in 2.0 and 2.1, 3.11 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="PublicKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="DH"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <PublicKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="TransparentDHPublicKey"/>
  //         <KeyValue>
  //           <KeyMaterial>
  //             <P type="BigInteger" value="(264 bytes)"/>
  //             <Q type="BigInteger" value="(40 bytes)"/>
  //             <G type="BigInteger" value="(256 bytes)"/>
  //             <Y type="BigInteger" value="(bytes)"/>
  //           </KeyMaterial>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="DH"/>
  //         <CryptographicLength type="Integer" value="2048"/>
  //       </KeyBlock>
  //     </PublicKey>
  //   </RequestPayload>
  await s.check(
    area,
    'DH Public Key',
    'Register in this structure and Get',
    'Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get',
    transparentNumbers,
    dhPublic,
  );
}

// ---- Key format types: symmetric keys and secrets ----------------------------------
async function rawByDefault(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, kit.CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const block = await kit.getBlock(s, identifier, 0);
  if (block === null) {
    return false;
  }
  return expectFormat(s, block, KeyFormatType.RAW);
}

async function rawAskedFor(s: Session): Promise<boolean> {
  const material = kit.kitBytes(41, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    kit.CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const block = await kit.getBlock(s, identifier, KeyFormatType.RAW);
  if (block === null || !expectFormat(s, block, KeyFormatType.RAW)) {
    return false;
  }
  const found = kit.blockBytes(s, block);
  if (found === null || !s.ensure(local.same(found, material), 'Get returned other key material')) {
    return false;
  }
  const out = await kit.export_(
    s,
    new ExportRequest({ uniqueIdentifier: identifier, keyFormatType: KeyFormatType.RAW }),
  );
  if (out === null) {
    return false;
  }
  const exported = kit.keyBytes(s, out.object);
  return s.ensure(
    exported !== null && local.same(exported, material),
    `Export returned ${kit.describe(s, out.object)}`,
  );
}

async function transparentSymmetricGenerated(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, kit.CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const raw = await kit.getBytes(s, identifier);
  if (raw === null) {
    return false;
  }
  const block = await kit.getBlock(s, identifier, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
  if (block === null || !expectFormat(s, block, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)) {
    return false;
  }
  const found = kit.blockBytes(s, block);
  if (found === null) {
    return false;
  }
  return s.ensure(local.same(found, raw), 'the transparent structure holds other key material');
}

async function opaqueAskedFor(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, kit.CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const block = await kit.getBlock(s, identifier, KeyFormatType.OPAQUE);
  if (block === null) {
    return false;
  }
  return expectFormat(s, block, KeyFormatType.OPAQUE);
}

async function secretRawByDefault(s: Session): Promise<boolean> {
  const identifier = await registerPassword(s, Buffer.from('a password'));
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.SECRET_DATA)) {
    return false;
  }
  return expectFormat(s, got.child(Tag.KEY_BLOCK), KeyFormatType.RAW);
}

async function secretOpaque(s: Session): Promise<boolean> {
  const secret = kit.kitBytes(42, 24);
  const identifier = await kit.register(s, passwordObject(KeyFormatType.OPAQUE, secret));
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null || !expectObject(s, got, Tag.SECRET_DATA)) {
    return false;
  }
  const block = got.child(Tag.KEY_BLOCK);
  s.note(`returned as ${formatName(s, formatOf(block))}`);
  const found = kit.blockBytes(s, block);
  if (found === null) {
    return false;
  }
  return s.ensure(local.same(found, secret), 'Get returned another secret');
}

async function symmetricFormats(s: Session): Promise<void> {
  const area = Area.KEY_FORMAT;

  // [key-formats/symmetric-key-raw/the-default-format-of-get]
  // Get without a format gives a symmetric key as its bytes: Raw.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key: Raw',
    'the default format of Get',
    'Create (AES-256); Get without Key Format Type',
    rawByDefault,
  );
  // [key-formats/symmetric-key-raw/get-and-export-asking-for-the-format]
  // Get and Export give the bytes that were registered when they are asked for Raw.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
  // 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="Raw"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key: Raw',
    'Get and Export asking for the format',
    'Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type ' + 'Raw)',
    rawAskedFor,
  );
  // [key-formats/symmetric-key-transparent-symmetric-key]
  // A key that the server made is the same in this structure and as its bytes.
  // It makes 2 checks: Symmetric Key: Transparent Symmetric Key | Symmetric Key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent Symmetric Key (3.4 in 2.0 and
  // 2.1, 3.5 in 3.0).
  // It sends, in KMIP 2.1, for Symmetric Key: Transparent Symmetric Key:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key: Transparent Symmetric Key',
    'Get a key the server generated',
    'Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)',
    transparentSymmetricGenerated,
  );
  s.also(Area.TRANSPARENT_KEY, 'Symmetric Key');
  // [key-formats/symmetric-key-opaque]
  // The server gives a symmetric key as Opaque when it is asked for so.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="Opaque"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Symmetric Key: Opaque',
    'Get asking for the format',
    'Create (AES-256); Get (Key Format Type Opaque)',
    opaqueAskedFor,
  );

  // [key-formats/secret-data-raw]
  // Get without a format gives a secret as its bytes: Raw.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in
  // 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Secret Data: Raw',
    'the default format of Get',
    'Register (Secret Data, Raw); Get without Key Format Type',
    secretRawByDefault,
  );
  // [key-formats/secret-data-opaque]
  // A secret registered as Opaque is given back with the same bytes.
  // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
  // 4.29 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SecretData"/>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SecretData>
  //       <SecretDataType type="Enumeration" value="Password"/>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Opaque"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(24 bytes)"/>
  //         </KeyValue>
  //       </KeyBlock>
  //     </SecretData>
  //   </RequestPayload>
  await s.check(
    area,
    'Secret Data: Opaque',
    'Register in the format and Get',
    'Register (Secret Data, Opaque key block); Get',
    secretOpaque,
  );
}

// ---- Key format types: RSA and EC keys -----------------------------------------------
/** One check of the formats of the RSA or the EC key pair of the run. */
interface FormatCase {
  row: string;
  /** the EC key pair; else the RSA one */
  ec: boolean;
  /** the private key; else the public one */
  private: boolean;
  /** the Key Format Type the check is about */
  formatType: number;
  sent?: string;
}

function localKey(kase: FormatCase): KeyObject {
  return kase.ec ? local.ecKey(CURVE) : local.rsaKey();
}

/** Registers the key pair of the case and gives the key it is about. */
async function registerCaseKey(s: Session, kase: FormatCase): Promise<string | null> {
  const pair = kase.ec ? await registerEc(s, CURVE) : await registerRsa(s);
  if (pair === null) {
    return null;
  }
  return kase.private ? pair[0] : pair[1];
}

/** Get without Key Format Type: the format is the one of the case. */
async function defaultFormat(s: Session, kase: FormatCase): Promise<boolean> {
  const identifier = await registerCaseKey(s, kase);
  return (
    identifier !== null &&
    (await getIsKey(s, identifier, 0, kase.formatType, kase.private, localKey(kase)))
  );
}

/**
 * Get and Export a key in the format of the case, checking it is the
 * local key.
 */
async function fetchInFormat(s: Session, kase: FormatCase): Promise<boolean> {
  const identifier = await registerCaseKey(s, kase);
  if (
    identifier === null ||
    !(await getIsKey(s, identifier, kase.formatType, kase.formatType, kase.private, localKey(kase)))
  ) {
    return false;
  }
  const out = await kit.export_(
    s,
    new ExportRequest({ uniqueIdentifier: identifier, keyFormatType: kase.formatType }),
  );
  if (out === null) {
    return false;
  }
  const block = kit.keyBlock(out.object);
  if (block === null) {
    return s.failWrong('Export returned no key block');
  }
  return (
    expectFormat(s, block, kase.formatType) &&
    sameKey(s, keyOf(s, block, kase.private), localKey(kase))
  );
}

/** The encodings a key is registered in. */
const Der = {
  // PKCS#1 RSAPrivateKey or SEC 1 ECPrivateKey
  TRADITIONAL: 0,
  // PrivateKeyInfo
  PKCS8: 1,
  // PKCS#1 RSAPublicKey
  PKCS1_PUBLIC: 2,
  // SubjectPublicKeyInfo
  SPKI: 3,
} as const;
type Der = (typeof Der)[keyof typeof Der];

interface RegisterCase {
  key: FormatCase;
  der: Der;
}

/**
 * Register a key in the format of the case and Get it: a private key in
 * PKCS#8, a public one in X.509.
 */
async function registerInFormat(s: Session, kase: RegisterCase): Promise<boolean> {
  const key = localKey(kase.key);
  let encoded: Buffer | null;
  if (kase.der === Der.TRADITIONAL) {
    encoded = traditionalPrivateDer(key);
  } else if (kase.der === Der.PKCS8) {
    encoded = local.privateKeyToPkcs8(key);
  } else if (kase.der === Der.PKCS1_PUBLIC) {
    encoded = pkcs1PublicDer(key);
  } else {
    encoded = local.publicKeyToDer(key);
  }
  const der = local.ok(s, encoded);
  if (der === null) {
    return false;
  }
  const algorithm = kase.key.ec ? CryptographicAlgorithm.EC : CryptographicAlgorithm.RSA;
  const bits = kase.key.ec ? 256 : 2048;
  const item = kit.makeKey(
    kase.key.private ? Tag.PRIVATE_KEY : Tag.PUBLIC_KEY,
    kit.makeKeyBlock(kase.key.formatType, der, algorithm, bits),
  );
  const identifier = await kit.register(
    s,
    item,
    kit.keyAttributes(algorithm, bits, kase.key.private ? SIGN : VERIFY),
  );
  if (identifier === null) {
    return false;
  }
  if (!kase.key.private) return await publicKeyIs(s, identifier, key);
  return await getIsKey(s, identifier, KeyFormatType.PKCS_8, KeyFormatType.PKCS_8, true, key);
}

function publicPkcs8(kase: FormatCase): boolean {
  return !kase.private && kase.formatType === KeyFormatType.PKCS_8;
}

async function fetch(s: Session, kase: FormatCase): Promise<boolean> {
  const passed = await fetchInFormat(s, kase);
  return publicPkcs8(kase) ? ofPrivateKeys(s, passed) : passed;
}

async function register(s: Session, kase: RegisterCase): Promise<boolean> {
  const passed = await registerInFormat(s, kase);
  return publicPkcs8(kase.key) ? ofPrivateKeys(s, passed) : passed;
}

/**
 * Runs the checks "Get and Export asking for the format" of a table:
 * what is sent names the format of each row. `registered` is what the
 * check registers first.
 */
async function fetchChecks(
  s: Session,
  cases: readonly FormatCase[],
  registered: string,
): Promise<void> {
  for (const kase of cases) {
    const name = valueName(Tag.KEY_FORMAT_TYPE, kase.formatType) || '?';
    const sent = `Register (${registered}); Get (Key Format Type ${name}); Export (the same)`;
    // [key-formats/get-and-export-in-the-format]
    // Get and Export give the key in the format they are asked for, and OpenSSL reads in it the key
    // that was registered.
    // It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
    // Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
    // 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //   </RequestPayload>
    await s.check(
      Area.KEY_FORMAT,
      kase.row,
      'Get and Export asking for the format',
      sent,
      fetch,
      kase,
    );
  }
}

async function registerChecks(s: Session, cases: readonly RegisterCase[]): Promise<void> {
  for (const kase of cases) {
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1191 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
    await s.check(
      Area.KEY_FORMAT,
      kase.key.row,
      'Register in the format and Get',
      kase.key.sent || '',
      register,
      kase,
    );
  }
}

async function rsaFormats(s: Session): Promise<void> {
  const area = Area.KEY_FORMAT;

  const privateDefault = {
    row: 'RSA Private Key: PKCS#1',
    ec: false,
    private: true,
    formatType: KeyFormatType.PKCS_1,
  };
  // [key-formats/default-format-of-a-generated-pair]
  // Get without a format gives a key of a pair in the one that KMIP says is the default of its
  // type.
  // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
  // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in
  // 3.0).
  // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    area,
    privateDefault.row,
    'the default format of Get',
    'Register (RSA private key, PKCS#8); Get without Key Format Type',
    defaultFormat,
    privateDefault,
  );
  const publicDefault = {
    row: 'RSA Public Key: PKCS#1',
    ec: false,
    private: false,
    formatType: KeyFormatType.PKCS_1,
  };
  // [key-formats/default-format-of-a-generated-pair]
  // Get without a format gives a key of a pair in the one that KMIP says is the default of its
  // type.
  // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
  // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in
  // 3.0).
  // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    area,
    publicDefault.row,
    'the default format of Get',
    'Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type',
    defaultFormat,
    publicDefault,
  );

  await fetchChecks(
    s,
    [
      {
        row: 'RSA Private Key: PKCS#1',
        ec: false,
        private: true,
        formatType: KeyFormatType.PKCS_1,
      },
      {
        row: 'RSA Private Key: PKCS#8',
        ec: false,
        private: true,
        formatType: KeyFormatType.PKCS_8,
      },
      {
        row: 'RSA Private Key: Transparent RSA Private Key',
        ec: false,
        private: true,
        formatType: KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
      },
    ],
    'RSA private key, PKCS#8',
  );
  await fetchChecks(
    s,
    [
      {
        row: 'RSA Public Key: PKCS#1',
        ec: false,
        private: false,
        formatType: KeyFormatType.PKCS_1,
      },
      {
        row: 'RSA Public Key: PKCS#8',
        ec: false,
        private: false,
        formatType: KeyFormatType.PKCS_8,
      },
      {
        row: 'RSA Public Key: Transparent RSA Public Key',
        ec: false,
        private: false,
        formatType: KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
      },
      { row: 'RSA Public Key: X.509', ec: false, private: false, formatType: KeyFormatType.X_509 },
    ],
    'RSA public key, SubjectPublicKeyInfo',
  );

  await registerChecks(s, [
    {
      key: {
        row: 'RSA Private Key: PKCS#1',
        ec: false,
        private: true,
        formatType: KeyFormatType.PKCS_1,
        sent: 'Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)',
      },
      der: Der.TRADITIONAL,
    },
    {
      key: {
        row: 'RSA Private Key: PKCS#8',
        ec: false,
        private: true,
        formatType: KeyFormatType.PKCS_8,
        sent: 'Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)',
      },
      der: Der.PKCS8,
    },
    {
      key: {
        row: 'RSA Public Key: PKCS#1',
        ec: false,
        private: false,
        formatType: KeyFormatType.PKCS_1,
        sent: 'Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)',
      },
      der: Der.PKCS1_PUBLIC,
    },
    {
      key: {
        row: 'RSA Public Key: PKCS#8',
        ec: false,
        private: false,
        formatType: KeyFormatType.PKCS_8,
        sent: 'Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)',
      },
      der: Der.SPKI,
    },
    {
      key: {
        row: 'RSA Public Key: X.509',
        ec: false,
        private: false,
        formatType: KeyFormatType.X_509,
        sent: 'Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)',
      },
      der: Der.SPKI,
    },
  ]);
}

/**
 * Get of the EC public key as a Transparent EC Public Key with a Key
 * Compression Type: the point must be of the kind asked for.
 */
interface CompressionCase {
  compression: number;
  pointLength: number;
  /** what a point of that kind may start with */
  firstBytes: readonly number[];
  wrong: string;
}

async function compressedPoint(s: Session, kase: CompressionCase): Promise<boolean> {
  const pair = await registerEc(s, CURVE);
  if (pair === null) {
    return false;
  }
  const got = await s.go(
    'Get',
    new GetRequest({
      uniqueIdentifier: pair[1],
      keyFormatType: KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
      keyCompressionType: kase.compression,
    }),
  );
  if (got === null) {
    return false;
  }
  const block = kit.keyBlock(got.object);
  if (block === null) {
    return s.failWrong('no key block');
  }
  const material = kit.keyMaterial(block);
  let point = null;
  if (
    material !== null &&
    material.type === ItemType.STRUCTURE &&
    formatOf(block) === KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY
  ) {
    point = kit.childBytes(material, Tag.Q_STRING);
  }
  return (
    s.ensure(
      point !== null && point.length === kase.pointLength && kase.firstBytes.includes(point[0]!),
      kase.wrong,
    ) && sameKey(s, publicOf(s, block), local.ecKey(CURVE))
  );
}

async function ecFormats(s: Session): Promise<void> {
  const area = Area.KEY_FORMAT;

  const privateDefault = {
    row: 'EC Private Key: Transparent EC Private Key',
    ec: true,
    private: true,
    formatType: KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
  };
  // [key-formats/default-format-of-a-generated-pair]
  // Get without a format gives a key of a pair in the one that KMIP says is the default of its
  // type.
  // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
  // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in
  // 3.0).
  // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    area,
    privateDefault.row,
    'the default format of Get',
    'Register (EC P-256 private key, PKCS#8); Get without Key Format Type',
    defaultFormat,
    privateDefault,
  );
  const publicDefault = {
    row: 'EC Public Key: Transparent EC Public Key',
    ec: true,
    private: false,
    formatType: KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
  };
  // [key-formats/default-format-of-a-generated-pair]
  // Get without a format gives a key of a pair in the one that KMIP says is the default of its
  // type.
  // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
  // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in
  // 3.0).
  // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    area,
    publicDefault.row,
    'the default format of Get',
    'Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format ' + 'Type',
    defaultFormat,
    publicDefault,
  );

  await fetchChecks(
    s,
    [
      {
        row: 'EC Private Key: Transparent EC Private Key',
        ec: true,
        private: true,
        formatType: KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
      },
      { row: 'EC Private Key: PKCS#8', ec: true, private: true, formatType: KeyFormatType.PKCS_8 },
      {
        row: 'EC Private Key: ECPrivateKey',
        ec: true,
        private: true,
        formatType: KeyFormatType.ECPRIVATEKEY,
      },
    ],
    'EC P-256 private key, PKCS#8',
  );
  await fetchChecks(
    s,
    [
      {
        row: 'EC Public Key: Transparent EC Public Key',
        ec: true,
        private: false,
        formatType: KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
      },
      { row: 'EC Public Key: PKCS#8', ec: true, private: false, formatType: KeyFormatType.PKCS_8 },
      { row: 'EC Public Key: X.509', ec: true, private: false, formatType: KeyFormatType.X_509 },
    ],
    'EC P-256 public key, SubjectPublicKeyInfo',
  );

  await registerChecks(s, [
    {
      key: {
        row: 'EC Private Key: PKCS#8',
        ec: true,
        private: true,
        formatType: KeyFormatType.PKCS_8,
        sent: 'Register (EC P-256 private key, PKCS#8); Get (PKCS#8)',
      },
      der: Der.PKCS8,
    },
    {
      key: {
        row: 'EC Private Key: ECPrivateKey',
        ec: true,
        private: true,
        formatType: KeyFormatType.ECPRIVATEKEY,
        sent: 'Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)',
      },
      der: Der.TRADITIONAL,
    },
    {
      key: {
        row: 'EC Public Key: PKCS#8',
        ec: true,
        private: false,
        formatType: KeyFormatType.PKCS_8,
        sent: 'Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)',
      },
      der: Der.SPKI,
    },
    {
      key: {
        row: 'EC Public Key: X.509',
        ec: true,
        private: false,
        formatType: KeyFormatType.X_509,
        sent: 'Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get ' + '(the same)',
      },
      der: Der.SPKI,
    },
  ]);

  // An uncompressed point starts with 4; a compressed one with 2 or 3,
  // which says the sign of the coordinate left out.
  const uncompressed = {
    compression: KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED,
    pointLength: 65,
    firstBytes: [4, 4],
    wrong: 'the point is not an uncompressed P-256 point',
  };
  // [key-formats/key-compression-type-ec-public-key-type]
  // The server gives the point of a public key with its two coordinates when it is asked for so.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
  // 2.1, 3.13 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
  //     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeUncompressed"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Key Compression Type: EC Public Key Type Uncompressed',
    'Get asking for it',
    'Register (EC P-256 public key); Get (Key Format Type Transparent EC Public ' +
      'Key, Key Compression Type Uncompressed)',
    compressedPoint,
    uncompressed,
  );
  const compressed = {
    compression: KeyCompressionType.EC_PUBLIC_KEY_TYPE_X9_62_COMPRESSED_PRIME,
    pointLength: 33,
    firstBytes: [2, 3],
    wrong: 'the point is not a compressed P-256 point',
  };
  // [key-formats/key-compression-type-ec-public-key-type-2]
  // The server gives the point of a public key compressed, with one coordinate, when it is asked
  // for so.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
  // 2.1, 3.13 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
  //     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeX9_62CompressedPrime"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Key Compression Type: EC Public Key Type X9.62 Compressed Prime',
    'Get asking for it',
    'Register (EC P-256 public key); Get (Key Format Type Transparent EC Public ' +
      'Key, Key Compression Type X9.62 Compressed Prime)',
    compressedPoint,
    compressed,
  );
}

// ---- Key format types: PKCS#12 and certificates --------------------------------------
const PKCS12_PASSWORD = 'kmipkit-interop-password';

/**
 * Import: a PKCS#12 archive with the EC key of the run, as a Private Key
 * with a PKCS#12 Password Link to `linked`. Gives the identifier asked for
 * and the one the server answered.
 */
async function importPkcs12(
  s: Session,
  archive: Buffer,
  linked: string,
): Promise<[string, string] | null> {
  const item = kit.makeKey(
    Tag.PRIVATE_KEY,
    kit.makeKeyBlock(KeyFormatType.PKCS_12, archive, CryptographicAlgorithm.EC, 256),
  );
  const attributes = new Attributes().addItem(
    kit.makeLinkAttribute(s, LinkType.PKCS_12_PASSWORD_LINK, linked),
  );
  const asked = s.newName();
  const answer = await s.go(
    'Import',
    new ImportRequest({
      uniqueIdentifier: asked,
      objectType: ObjectType.PRIVATE_KEY,
      attributes,
      object: item,
    }),
  );
  if (answer === null) {
    return null;
  }
  const imported = String(answer.uniqueIdentifier);
  s.track(imported);
  return [asked, imported];
}

/** The object a Link attribute points to; null if the item is not a Link. */
function linkedObject(link: Item): string | null {
  if (link.tag !== Tag.LINK) {
    return null;
  }
  return kit.childText(link, Tag.LINKED_OBJECT_IDENTIFIER);
}

async function pkcs12Import(s: Session): Promise<boolean> {
  const made = local.ok(s, local.pkcs12Archive(local.ecKey(CURVE), PKCS12_PASSWORD));
  if (made === null) {
    return false;
  }
  const secret = await registerPassword(s, Buffer.from(PKCS12_PASSWORD));
  if (secret === null) {
    return false;
  }
  const ids = await importPkcs12(s, made.archive, secret);
  if (ids === null) {
    return false;
  }
  const [newId, imported] = ids;
  // Cosmian KMS also makes a public key, which no Link of the private key
  // names: "<identifier>_pk".
  if (s.serverIs('cosmian')) {
    await trackLinked(s, `${newId}_pk`, made.certificate);
  }
  if (!(await getIsKey(s, imported, KeyFormatType.PKCS_8, 0, true, local.ecKey(CURVE)))) {
    return false;
  }
  const kinds: readonly LinkType[] = [LinkType.PKCS_12_CERTIFICATE_LINK, LinkType.CERTIFICATE_LINK];
  // In 2.x both are in Link.
  const links = await kit.attributes(s, imported, [
    ...new Set(kinds.map((k) => kit.linkTag(s, k))),
  ]);
  if (links === null) {
    return false;
  }
  s.note(`links of the private key: ${kit.itemsLine(links)}`);
  let certificate: string | null = null;
  for (const item of links) {
    const link = item.asLink();
    if (link === null || link.linkedObject === secret) {
      continue;
    }
    await trackLinked(s, link.linkedObject, made.certificate);
    if (kinds.includes(link.linkType)) {
      certificate = link.linkedObject;
    }
  }
  if (certificate === null) {
    return s.failWrong(`the private key has no link to its certificate: ${kit.itemsLine(links)}`);
  }
  const found = await getCertificate(s, certificate);
  return (
    found !== null &&
    s.ensure(
      certificateDer(found).equals(certificateDer(made.certificate)),
      'the certificate it links to is not the one of the archive',
    )
  );
}

/** Tracks an object that a Link of the imported key names, or that the server may have made by another
 * name, if it is of the archive, its certificate or
 * its public key: the server made it. Another is told, and never destroyed. */
async function trackLinked(
  s: Session,
  identifier: string,
  certificate: X509Certificate,
): Promise<void> {
  let its = false;
  const found = await kit.get(s, identifier);
  if (kit.wasGone(s)) {
    s.forgive();
    return;
  }
  if (found?.tag === Tag.CERTIFICATE) {
    const value = kit.childBytes(found, Tag.CERTIFICATE_VALUE);
    its = value !== null && certificateDer(certificate).equals(value);
  } else if (found?.tag === Tag.PUBLIC_KEY) {
    its = sameKey(s, publicOf(s, kit.keyBlock(found)), local.ecKey(CURVE));
  }
  s.forgive();
  if (its) {
    s.track(identifier);
  } else {
    s.note(`the server has ${identifier}, which is not of the archive: it is left as it was`);
  }
}

async function pkcs12ImportCosmian(s: Session): Promise<boolean> {
  const made = local.ok(s, local.pkcs12Archive(local.ecKey(CURVE), PKCS12_PASSWORD));
  if (made === null) {
    return false;
  }
  const ids = await importPkcs12(s, made.archive, PKCS12_PASSWORD);
  if (ids === null) {
    return false;
  }
  const [newId, imported] = ids;
  await trackLinked(s, `${newId}_pk`, made.certificate);
  const links = await kit.attributes(s, imported, [Tag.LINK]);
  if (links === null) {
    return false;
  }
  for (const link of links) {
    const linked = linkedObject(link);
    if (linked !== null) {
      await trackLinked(s, linked, made.certificate);
    }
  }
  return await getIsKey(s, imported, KeyFormatType.PKCS_8, 0, true, local.ecKey(CURVE));
}

async function verifyWithCertificate(s: Session): Promise<boolean> {
  const key = local.rsaKey();
  const der = local.ok(s, local.certificate(key, 'kmipkit-interop-verify'));
  if (der === null) {
    return false;
  }
  const usage = new Attributes().addMask(
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    CryptographicUsageMask.VERIFY,
  );
  const identifier = await kit.register(s, certificateObject(der), usage);
  if (identifier === null) {
    return false;
  }
  // A server may or may not have certificates activated: either is fine.
  if (!(await kit.activate(s, identifier))) {
    s.forgive();
  }
  const data = Buffer.from('verified with a certificate');
  const signature = local.ok(
    s,
    local.sign(key, HashingAlgorithm.SHA_256, local.RsaScheme.PKCS1, data),
  );
  if (signature === null) {
    return false;
  }

  function verify(data: Buffer): SignatureVerifyRequest {
    return new SignatureVerifyRequest({
      uniqueIdentifier: identifier,
      data,
      signatureData: signature,
      cryptographicParameters: kit.padded(
        CryptographicAlgorithm.RSA,
        PaddingMethod.PKCS1_V1_5,
        HashingAlgorithm.SHA_256,
      ),
    });
  }

  const verified = await s.go('Signature Verify', verify(data));
  if (verified === null) {
    return false;
  }
  const validity = verified.validityIndicator;
  // As the Rust verifier prints an optional enumeration.
  const found = validity === 0 ? 'None' : `Some(${s.enumName(Tag.VALIDITY_INDICATOR, validity)})`;
  if (!s.ensure(validity === ValidityIndicator.VALID, `a valid signature gives ${found}`)) {
    return false;
  }
  const what = 'Signature Verify of altered data';
  const altered = await s.go(what, verify(Buffer.from('something else')));
  return expectInvalid(s, what, altered !== null, altered !== null ? altered.validityIndicator : 0);
}

async function otherFormats(s: Session): Promise<void> {
  const area = Area.KEY_FORMAT;

  // [key-formats/private-key-pkcs-12]
  // From an archive whose password is in a secret of the server, it takes the key and its
  // certificate: the key has a Link to the certificate, which is that of the archive.
  // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Import"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <Link>
  //         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
  //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //       </Link>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="PKCS_12"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    area,
    'Private Key: PKCS#12',
    'Import an archive with a key and its certificate',
    'Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, ' +
      'Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of ' +
      'the certificate it links to, which must be the one of the archive',
    pkcs12Import,
  );
  // [vendor-cosmian/import-a-pkcs-12-with-its-password]
  // Cosmian KMS takes the password of an archive in the Link itself: the key can be read, and has a
  // Link to its certificate.
  // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Import"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
  //     <ObjectType type="Enumeration" value="PrivateKey"/>
  //     <Attributes>
  //       <Link>
  //         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
  //         <LinkedObjectIdentifier type="TextString" value="kmipkit-interop-password"/>
  //       </Link>
  //     </Attributes>
  //     <PrivateKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="PKCS_12"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </PrivateKey>
  //   </RequestPayload>
  await s.check(
    Area.VENDOR_COSMIAN,
    'Import: a PKCS#12 with its password in the link',
    'an EC P-256 key',
    'Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose ' +
      'Linked Object Identifier is the password itself); Get',
    pkcs12ImportCosmian,
  );

  // Verifying with the registered certificate shows the server reads the
  // key inside an X.509 certificate.
  // [key-formats/certificate-x-509]
  // A signature is verified with a certificate that was registered: Valid for its data, and not for
  // other data.
  // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Certificate (2.1 in 2.0
  // and 2.1, 2.2.1 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SignatureVerify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(27 bytes)"/>
  //     <SignatureData type="ByteString" value="(256 bytes)"/>
  //   </RequestPayload>
  await s.check(
    area,
    'Certificate: X.509',
    'Signature Verify with a registered certificate',
    'Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); ' +
      "Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's " +
      'identifier (valid, then altered data)',
    verifyWithCertificate,
  );
}

export async function run(s: Session): Promise<void> {
  await objectTypes(s);
  await baseObjects(s);
  await transparentKeys(s);
  await symmetricFormats(s);
  await rsaFormats(s);
  await ecFormats(s);
  await otherFormats(s);
}
