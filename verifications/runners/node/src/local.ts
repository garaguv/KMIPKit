// Cryptography done on this side, to compare with what the server computes: a
// round trip through the server alone does not show that both ends mean the
// same algorithm.
//
// The counterpart of verifications/runners/c/local.c and
// verifications/runners/rust/src/local.rs, function by function, with `node:crypto`
// (the OpenSSL of Node.js) and der.ts. Every function that computes something
// returns its result, or null if it could not; the caller wraps the call in
// `ok()`, which turns "it could not" into the failure of the check:
//
//     const mac = local.ok(s, local.cmac(key, data));
//     if (mac === null) return false;
//
// Ciphers are named as OpenSSL names them ("aes-256-gcm", "aes-128-cbc",
// "chacha20-poly1305", "des-ede3-cbc"...).

import type { CipherGCMTypes, KeyObject } from 'node:crypto';
import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  getHashes,
  hkdfSync,
  pbkdf2Sync,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  sign as signWith,
  verify as verifyWith,
  X509Certificate,
} from 'node:crypto';

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { HashingAlgorithm } from 'kmipkit';

import {
  bits,
  der,
  inside,
  integer,
  magnitude,
  nothing,
  octets,
  oid,
  sequence,
  set,
  tagged,
  utf8,
  values,
} from './der.ts';
import type { Session } from './harness.ts';

const NO_ERROR = 'no error was recorded';
// Why the last computation could not be done, for ok().
let lastError = NO_ERROR;

/** Why the last computation could not be done, which it forgets. */
export function whyNot(): string {
  const said = lastError;
  lastError = NO_ERROR;
  return said;
}

/** Runs a computation; null if it could not be done, which ok() then says. */
export function attempt<T>(compute: () => T): T | null {
  try {
    return compute();
  } catch (error) {
    lastError = String(error);
    return null;
  }
}

/** Turns a failure on this side into the failure of the check: returns `result`, recording why not if it is
 * null. */
export function ok<T>(s: Session, result: T | null): T | null {
  const reason = whyNot();
  if (result === null) s.failWrong(`the local OpenSSL computation failed: ${reason}`);
  return result;
}

/** Whether both are the same bytes; null is only the same as null. */
export function same(a: Uint8Array | null, b: Uint8Array | null): boolean {
  return a === null || b === null ? a === b : Buffer.compare(a, b) === 0;
}

// ---- Digests and MACs ---------------------------------------------------------

// OpenSSL's name of a KMIP hashing algorithm.
const DIGESTS = new Map<number, string>([
  [HashingAlgorithm.MD5, 'md5'],
  [HashingAlgorithm.SHA_1, 'sha1'],
  [HashingAlgorithm.SHA_224, 'sha224'],
  [HashingAlgorithm.SHA_256, 'sha256'],
  [HashingAlgorithm.SHA_384, 'sha384'],
  [HashingAlgorithm.SHA_512, 'sha512'],
  [HashingAlgorithm.SHA_512_224, 'sha512-224'],
  [HashingAlgorithm.SHA_512_256, 'sha512-256'],
  [HashingAlgorithm.SHA3_224, 'sha3-224'],
  [HashingAlgorithm.SHA3_256, 'sha3-256'],
  [HashingAlgorithm.SHA3_384, 'sha3-384'],
  [HashingAlgorithm.SHA3_512, 'sha3-512'],
  [HashingAlgorithm.RIPEMD_160, 'ripemd160'],
]);

/** The digest for a KMIP hashing algorithm; it throws if this side does not have it. */
function digestName(hashingAlgorithm: number): string {
  const name = DIGESTS.get(hashingAlgorithm);
  if (name === undefined || !getHashes().includes(name)) {
    throw new Error(`no digest for hashing algorithm ${hashingAlgorithm}`);
  }
  return name;
}

/** The digest of `data`. */
export function hashed(hashingAlgorithm: number, data: Uint8Array): Buffer | null {
  return attempt(() => createHash(digestName(hashingAlgorithm)).update(data).digest());
}

/** HMAC of `data`. */
export function hmac(hashingAlgorithm: number, key: Uint8Array, data: Uint8Array): Buffer | null {
  return attempt(() => createHmac(digestName(hashingAlgorithm), key).update(data).digest());
}

/** AES-CMAC of `data` (RFC 4493), which `node:crypto` does not have: the last block of CBC, with the last
 * block of the data changed by a key made from the key. */
export function cmac(key: Uint8Array, data: Uint8Array): Buffer | null {
  return attempt(() => {
    const cipher = `aes-${8 * key.length}`;
    const zero = Buffer.alloc(16);
    const double = (block: Buffer) => {
      const carry = block[0]! & 0x80 ? 0x87 : 0;
      const doubled = Buffer.from(
        block.map((byte, i) => (byte << 1) | (i < 15 ? block[i + 1]! >>> 7 : 0)),
      );
      doubled[15]! ^= carry;
      return doubled;
    };
    const first = double(createCipheriv(`${cipher}-ecb`, key, null).update(zero));
    const blocks = Math.max(1, Math.ceil(data.length / 16));
    const padded = Buffer.alloc(16 * blocks);
    padded.set(data);
    const whole = data.length === padded.length;
    if (!whole) padded[data.length] = 0x80;
    for (const [i, byte] of (whole ? first : double(first)).entries()) {
      padded[16 * (blocks - 1) + i]! ^= byte;
    }
    return createCipheriv(`${cipher}-cbc`, key, zero).update(padded).subarray(-16);
  });
}

// ---- Ciphers ---------------------------------------------------------------------

/** Encrypts or decrypts with a cipher that has no tag. `iv` is null if the cipher has none; `padding` is
 * PKCS#5.
 *
 * Weak on purpose where the name says so: the check of a server's 3DES-CBC (a KMIP algorithm) compares with
 * this. */
export function crypt(
  cipher: string,
  encrypt: boolean,
  key: Uint8Array,
  iv: Uint8Array | null,
  data: Uint8Array,
  padding: boolean,
): Buffer | null {
  return attempt(() => {
    const context = (encrypt ? createCipheriv : createDecipheriv)(cipher, key, iv);
    context.setAutoPadding(padding);
    return Buffer.concat([context.update(data), context.final()]);
  });
}

/** Decrypts with an AEAD cipher; null if the tag does not match. */
export function openAead(
  cipher: string,
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
): Buffer | null {
  return attempt(() => {
    const options = { authTagLength: tag.length };
    const context = createDecipheriv(cipher as CipherGCMTypes, key, iv, options);
    context.setAuthTag(tag);
    if (aad.length > 0) context.setAAD(aad, { plaintextLength: ciphertext.length });
    return Buffer.concat([context.update(ciphertext), context.final()]);
  });
}

/** Encrypts with an AEAD cipher; gives the ciphertext and a 16-byte tag. */
export function seal(
  cipher: string,
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): [Buffer, Buffer] | null {
  return attempt(() => {
    const context = createCipheriv(cipher as CipherGCMTypes, key, iv, { authTagLength: 16 });
    if (aad.length > 0) context.setAAD(aad, { plaintextLength: plaintext.length });
    const ciphertext = Buffer.concat([context.update(plaintext), context.final()]);
    return [ciphertext, context.getAuthTag()];
  });
}

/** The AES-GCM cipher for a key of this length. */
export function aesGcm(key: Uint8Array): string {
  return `aes-${8 * key.length}-gcm`;
}

function wrapping(kek: Uint8Array, padded: boolean): [string, Uint8Array, Buffer] {
  const cipher = `id-aes${8 * kek.length}-wrap${padded ? '-pad' : ''}`;
  return [cipher, kek, padded ? Buffer.from('a65959a6', 'hex') : Buffer.alloc(8, 0xa6)];
}

/** Unwraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649). */
export function aesUnwrap(kek: Uint8Array, wrapped: Uint8Array, padded: boolean): Buffer | null {
  return attempt(() => {
    const context = createDecipheriv(...wrapping(kek, padded));
    return Buffer.concat([context.update(wrapped), context.final()]);
  });
}

/** Wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649). */
export function aesWrap(kek: Uint8Array, key: Uint8Array, padded: boolean): Buffer | null {
  return attempt(() => {
    const context = createCipheriv(...wrapping(kek, padded));
    return Buffer.concat([context.update(key), context.final()]);
  });
}

// ---- Derivation -----------------------------------------------------------------

/** PBKDF2 with HMAC. */
export function pbkdf2(
  hashingAlgorithm: number,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Buffer | null {
  return attempt(() =>
    pbkdf2Sync(password, salt, iterations, length, digestName(hashingAlgorithm)),
  );
}

/** HKDF (extract and expand). */
export function hkdf(
  hashingAlgorithm: number,
  key: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Buffer | null {
  return attempt(() =>
    Buffer.from(hkdfSync(digestName(hashingAlgorithm), key, salt, info, length)),
  );
}

// ---- Keys made once for the whole run ---------------------------------------------

const runKeys = new Map<string, KeyObject>();

function runKey(name: string, make: () => KeyObject): KeyObject {
  let key = runKeys.get(name);
  if (key === undefined) {
    key = make();
    runKeys.set(name, key);
  }
  return key;
}

/** The curves a key pair of the run can be on: OpenSSL's short names. */
export const Curve = {
  P256: 'prime256v1',
  P384: 'secp384r1',
  P521: 'secp521r1',
  K256: 'secp256k1',
  P192: 'prime192v1',
  P224: 'secp224r1',
  BRAINPOOL_P256: 'brainpoolP256r1',
} as const;
export type Curve = (typeof Curve)[keyof typeof Curve];

/** The identifier of each, and the bytes of a coordinate. */
const CURVES: Readonly<{ [curve in Curve]: readonly [string, number] }> = {
  prime256v1: ['1.2.840.10045.3.1.7', 32],
  secp384r1: ['1.3.132.0.34', 48],
  secp521r1: ['1.3.132.0.35', 66],
  secp256k1: ['1.3.132.0.10', 32],
  prime192v1: ['1.2.840.10045.3.1.1', 24],
  secp224r1: ['1.3.132.0.33', 28],
  brainpoolP256r1: ['1.3.36.3.3.2.8.1.1.7', 32],
};

/** The bytes of a coordinate of an EC key: each half of a signature with it. */
export function ecCoordinate(key: KeyObject): number | undefined {
  return CURVES[key.asymmetricKeyDetails?.namedCurve as Curve]?.[1];
}

/** The RSA key pair of the run (2048 bits). */
export function rsaKey(): KeyObject {
  return runKey('rsa', () => generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey);
}

/** The EC key pair of the run on `curve`. */
export function ecKey(curve: Curve): KeyObject {
  return runKey(curve, () => generateKeyPairSync('ec', { namedCurve: curve }).privateKey);
}

/** The DSA key pair of the run (2048 bits). */
export function dsaKey(): KeyObject {
  return runKey(
    'dsa',
    () => generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 }).privateKey,
  );
}

/** The public key of a private key; a public key as it is. */
export function publicOf(key: KeyObject): KeyObject {
  return key.type === 'private' ? createPublicKey(key) : key;
}

/** The uncompressed point of an EC public key. */
export function ecPoint(key: KeyObject): Buffer | null {
  // After the byte that says how many bits of the last one do not count.
  return attempt(() => inside(spki(key), 0, 1).content.subarray(1));
}

const EC = oid('1.2.840.10045.2.1');

/** An EC public key from its curve and point; null if it cannot be made. */
export function ecPublic(curve: Curve, point: Uint8Array): KeyObject | null {
  return publicKeyFromDer(sequence(sequence(EC, oid(CURVES[curve][0])), bits(point)));
}

/** The EC private key with the secret number `d` on `curve`: OpenSSL computes the public point from it. */
export function ecPrivate(curve: Curve, d: Uint8Array): KeyObject | null {
  return attempt(() => {
    const [identifier, length] = CURVES[curve];
    const number = magnitudeOf(d);
    const padded = Buffer.concat([Buffer.alloc(length - number.length), number]);
    const key = sequence(integer(1), octets(padded), tagged(0, oid(identifier)));
    return createPrivateKey({ key, format: 'der', type: 'sec1' });
  });
}

/** An RSA public key from its modulus and exponent. */
export function rsaPublic(modulus: Uint8Array, exponent: Uint8Array): KeyObject | null {
  return publicKeyFromDer(sequence(integer(modulus), integer(exponent)), 'pkcs1');
}

/** The numbers of an RSA private key; the last five are the CRT values, or none. */
export interface RsaNumbers {
  n: Uint8Array;
  e: Uint8Array;
  d: Uint8Array;
  crt: readonly Uint8Array[] | null;
}

/** An RSA private key from its numbers, which must fit together; null if they do not. */
export function rsaPrivate(numbers: RsaNumbers): KeyObject | null {
  return attempt(() => {
    const [n, e, d] = [numbers.n, numbers.e, numbers.d].map(big) as [bigint, bigint, bigint];
    // Without the CRT values the key can still be held.
    const crt = numbers.crt?.map(big) ?? crtOf(n, e, d);
    const [p, q, dp, dq, qi] = crt as [bigint, bigint, bigint, bigint, bigint];
    const fit =
      p * q === n &&
      (d * e) % (p - 1n) === 1n &&
      (d * e) % (q - 1n) === 1n &&
      dp === d % (p - 1n) &&
      dq === d % (q - 1n) &&
      (qi * q) % p === 1n;
    if (!fit) throw new Error('the numbers of the key do not fit together');
    const key = sequence(integer(0), ...[n, e, d, ...crt].map((each) => integer(small(each))));
    return createPrivateKey({ key, format: 'der', type: 'pkcs1' });
  });
}

/** A number from its bytes, big endian. */
export function big(bytes: Uint8Array): bigint {
  return BigInt(`0x0${Buffer.from(bytes).toString('hex')}`);
}

/** The bytes of a number, big endian, as OpenSSL writes them: no sign byte, zero is empty. */
export function small(number: bigint): Buffer {
  const digits = number === 0n ? '' : number.toString(16);
  return Buffer.from(digits.padStart(2 * Math.ceil(digits.length / 2), '0'), 'hex');
}

function magnitudeOf(bytes: Uint8Array): Buffer {
  return small(big(bytes));
}

export function power(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let square = base % modulus;
  for (let left = exponent; left > 0n; left >>= 1n) {
    if (left & 1n) result = (result * square) % modulus;
    square = (square * square) % modulus;
  }
  return result;
}

function commonDivisor(a: bigint, b: bigint): bigint {
  return b === 0n ? a : commonDivisor(b, a % b);
}

/** The primes and the CRT values of an RSA key, from its exponents (NIST SP 800-56B, appendix C). */
function crtOf(n: bigint, e: bigint, d: bigint): bigint[] {
  let odd = d * e - 1n;
  while (odd > 0n && (odd & 1n) === 0n) odd >>= 1n;
  for (let base = 2n; base < 100n; base += 1n) {
    let root = power(base, odd, n);
    while (root !== 1n && root !== n - 1n) {
      const square = (root * root) % n;
      if (square === 1n) {
        const p = commonDivisor(root - 1n, n);
        const q = n / p;
        return [p, q, d % (p - 1n), d % (q - 1n), power(q, p - 2n, p)];
      }
      // A number that never gets to 1: `d` is not the inverse of `e`.
      if (power(root, odd * (1n << 64n), n) !== 1n) throw new Error('the exponents do not fit');
      root = square;
    }
  }
  throw new Error('the primes of the key were not found');
}

/** A public key from its SubjectPublicKeyInfo in DER, or its PKCS#1 RSAPublicKey. */
export function publicKeyFromDer(key: Buffer, type: 'spki' | 'pkcs1' = 'spki'): KeyObject | null {
  return attempt(() => createPublicKey({ key, format: 'der', type }));
}

/** The key in a SubjectPublicKeyInfo of the server, or the failure of the check. */
export function readPublicKey(s: Session, key: Buffer): KeyObject | null {
  const read = publicKeyFromDer(key);
  if (read === null) s.failWrong(`OpenSSL cannot read the public key: ${whyNot()}`);
  return read;
}

/** A public key in a file: PEM, or its SubjectPublicKeyInfo in DER. */
export function publicKeyFrom(file: Buffer): KeyObject | null {
  return attempt(() => createPublicKey(file)) ?? publicKeyFromDer(file);
}

/** A private key from its PKCS#8 PrivateKeyInfo in DER, not encrypted. */
export function privateKeyFromPkcs8(key: Buffer): KeyObject | null {
  return attempt(() => createPrivateKey({ key, format: 'der', type: 'pkcs8' }));
}

function spki(key: KeyObject): Buffer {
  return publicOf(key).export({ format: 'der', type: 'spki' });
}

/** The SubjectPublicKeyInfo of a key, in DER. */
export function publicKeyToDer(key: KeyObject): Buffer | null {
  return attempt(() => spki(key));
}

/** The PKCS#8 PrivateKeyInfo of a key, in DER, not encrypted. */
export function privateKeyToPkcs8(key: KeyObject): Buffer | null {
  return attempt(() => key.export({ format: 'der', type: 'pkcs8' }));
}

/** The bits of an RSA, DSA or DH key: those of its modulus or prime. */
export function keyBits(key: KeyObject): number {
  const told = key.asymmetricKeyDetails?.modulusLength;
  if (told !== undefined) return told;
  return attempt(() => big(inside(spki(key), 0, 0, 1, 0).content).toString(2).length) ?? 0;
}

const JWK: Readonly<Record<string, 'n' | 'e' | 'd' | 'p' | 'q' | 'dp' | 'dq' | 'qi'>> = {
  n: 'n',
  e: 'e',
  d: 'd',
  'rsa-factor1': 'p',
  'rsa-factor2': 'q',
  'rsa-exponent1': 'dp',
  'rsa-exponent2': 'dq',
  'rsa-coefficient1': 'qi',
};

/** The value of a number of a key, big endian, as OpenSSL writes it. `parameter` is OpenSSL's name: "n",
 * "e", "d", "rsa-factor1", "rsa-factor2", "rsa-exponent1", "rsa-exponent2", "rsa-coefficient1" (RSA); "p",
 * "q", "g", "pub", "priv" (DSA); "priv" (EC). */
export function keyNumber(key: KeyObject, parameter: string): Buffer | null {
  return attempt(() => {
    const kind = key.asymmetricKeyType;
    if (kind === 'rsa') {
      const value = key.export({ format: 'jwk' })[JWK[parameter] ?? 'kty'];
      if (JWK[parameter] !== undefined && value !== undefined)
        return Buffer.from(value, 'base64url');
    } else if (kind === 'dsa') {
      const group = ['p', 'q', 'g'].indexOf(parameter);
      if (group >= 0) return magnitude(inside(spki(key), 0, 0, 1, group));
      if (parameter === 'pub') {
        return magnitude(inside(inside(spki(key), 0, 1).content.subarray(1), 0));
      }
      const pkcs8 = key.export({ format: 'der', type: 'pkcs8' });
      return magnitude(inside(inside(pkcs8, 0, 2).content, 0));
    } else if (kind === 'ec' && parameter === 'priv') {
      return magnitudeOf(inside(key.export({ format: 'der', type: 'sec1' }), 0, 1).content);
    }
    throw new Error(`the key has no ${parameter}`);
  });
}

// ---- Signatures and RSA encryption ----------------------------------------------

/** How an RSA signature is padded. */
export const RsaScheme = {
  /** The key is not RSA. */
  NONE: 0,
  PKCS1: 1,
  PSS: 2,
} as const;
export type RsaScheme = (typeof RsaScheme)[keyof typeof RsaScheme];

/** What MGF1 makes of `seed` for `data`, and `data` under it. */
function masked(data: Buffer, seed: Buffer, digest: string): Buffer {
  const blocks: Buffer[] = [];
  for (let length = 0; length < data.length; length += blocks.at(-1)!.length) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(blocks.length);
    blocks.push(createHash(digest).update(seed).update(counter).digest());
  }
  const mask = Buffer.concat(blocks);
  return Buffer.from(data.map((byte, at) => byte ^ mask[at]!));
}

/** An RSA key that says itself what its RSASSA-PSS is: SHA-256, with a mask of SHA-1. `node:crypto` has no
 * option for a mask of another hash than the message.
 * shortcut: only that pair of hashes, when a check needs another. */
function pssWithMaskOfSha1(key: KeyObject): KeyObject {
  const parameters = sequence(
    tagged(0, sequence(oid('2.16.840.1.101.3.4.2.1'))),
    tagged(1, sequence(oid('1.2.840.113549.1.1.8'), sequence(oid('1.3.14.3.2.26')))),
    tagged(2, integer(32)),
  );
  const algorithm = sequence(oid('1.2.840.113549.1.1.10'), parameters);
  const own = key.export({ format: 'der', type: 'pkcs1' });
  return key.type === 'public'
    ? createPublicKey({ key: sequence(algorithm, bits(own)), format: 'der', type: 'spki' })
    : createPrivateKey({
        key: sequence(integer(0), algorithm, octets(own)),
        format: 'der',
        type: 'pkcs8',
      });
}

/** Whether the mask is of another hash than the message (0: the same). */
function otherMask(hashingAlgorithm: number, mask: number): boolean {
  if (mask === 0 || mask === hashingAlgorithm) return false;
  if (mask === HashingAlgorithm.SHA_1 && hashingAlgorithm === HashingAlgorithm.SHA_256) return true;
  throw new Error('a mask of SHA-1 with SHA-256 is the only other one here');
}

/** The digest, the key and the padding of a signature. No hash given: none for EdDSA, and SHA-256, what
 * OpenSSL uses by default, for the others. */
function signature(
  key: KeyObject,
  hashingAlgorithm: number,
  scheme: RsaScheme,
  saltLength: number,
) {
  const edwards = key.asymmetricKeyType === 'ed25519' || key.asymmetricKeyType === 'ed448';
  const digest = hashingAlgorithm === 0 ? 'sha256' : digestName(hashingAlgorithm);
  const padding =
    scheme === RsaScheme.PSS ? constants.RSA_PKCS1_PSS_PADDING : constants.RSA_PKCS1_PADDING;
  const rsa = key.asymmetricKeyType === 'rsa';
  return [
    edwards ? null : digest,
    { key, ...(rsa && { padding }), ...(scheme === RsaScheme.PSS && { saltLength }) },
  ] as const;
}

/** Whether `signed` is good for `data` hashed with `hashingAlgorithm` (0: none, as EdDSA wants). For ECDSA
 * the signature is DER. `mask` is the hash of the mask of PSS (0: that of the message). Null if this side
 * could not tell. */
export function verify(
  key: KeyObject,
  hashingAlgorithm: number,
  scheme: RsaScheme,
  data: Uint8Array,
  signed: Uint8Array,
  mask: number = 0,
): boolean | null {
  return attempt(() => {
    const salt = constants.RSA_PSS_SALTLEN_AUTO;
    const other = otherMask(hashingAlgorithm, mask);
    const with_ = other ? pssWithMaskOfSha1(publicOf(key)) : publicOf(key);
    const [digest, how] = signature(with_, hashingAlgorithm, scheme, salt);
    return verifyWith(digest, data, how, signed);
  });
}

/** Signs `data` hashed with `hashingAlgorithm` (0: none), with `mask` as in verify(). */
export function sign(
  key: KeyObject,
  hashingAlgorithm: number,
  scheme: RsaScheme,
  data: Uint8Array,
  mask: number = 0,
): Buffer | null {
  return attempt(() => {
    const salt = constants.RSA_PSS_SALTLEN_DIGEST;
    const with_ = otherMask(hashingAlgorithm, mask) ? pssWithMaskOfSha1(key) : key;
    const [digest, how] = signature(with_, hashingAlgorithm, scheme, salt);
    return signWith(digest, data, how);
  });
}

function rsaPadding(hashingAlgorithm: number) {
  if (hashingAlgorithm === 0) return { padding: constants.RSA_PKCS1_PADDING };
  return { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: digestName(hashingAlgorithm) };
}

/** RSA encryption with OAEP (`hashingAlgorithm` given, that of the mask too unless `mask` says another) or
 * PKCS#1 v1.5 (0). */
export function rsaEncrypt(
  key: KeyObject,
  hashingAlgorithm: number,
  data: Uint8Array,
  mask: number = 0,
) {
  return attempt(() => {
    const to = publicOf(key);
    if (!otherMask(hashingAlgorithm, mask)) {
      return publicEncrypt({ key: to, ...rsaPadding(hashingAlgorithm) }, data);
    }
    // RFC 8017, 7.1.1.
    const label = createHash(digestName(hashingAlgorithm)).digest();
    const zeros = keyBits(to) / 8 - data.length - 2 * label.length - 2;
    const block = Buffer.concat([label, Buffer.alloc(zeros), Buffer.from([1]), data]);
    const seed = randomBytes(label.length);
    const hidden = masked(block, seed, digestName(mask));
    const message = [Buffer.alloc(1), masked(seed, hidden, digestName(mask)), hidden];
    return publicEncrypt({ key: to, padding: constants.RSA_NO_PADDING }, Buffer.concat(message));
  });
}

/** RSA decryption, padded as in rsaEncrypt(). */
export function rsaDecrypt(
  key: KeyObject,
  hashingAlgorithm: number,
  data: Uint8Array,
  mask: number = 0,
) {
  return attempt(() => {
    if (!otherMask(hashingAlgorithm, mask)) {
      return privateDecrypt({ key, ...rsaPadding(hashingAlgorithm) }, data);
    }
    // RFC 8017, 7.1.2. The key is of the checks: no matter how long it takes.
    const message = privateDecrypt({ key, padding: constants.RSA_NO_PADDING }, data);
    const label = createHash(digestName(hashingAlgorithm)).digest();
    const hidden = message.subarray(1 + label.length);
    const seed = masked(message.subarray(1, 1 + label.length), hidden, digestName(mask));
    const block = masked(hidden, seed, digestName(mask));
    const start = block.findIndex((byte, at) => at >= label.length && byte !== 0);
    if (message[0] !== 0 || !block.subarray(0, label.length).equals(label) || block[start] !== 1) {
      throw new Error('it is not padded with OAEP');
    }
    return block.subarray(start + 1);
  });
}

// ---- Certificates ------------------------------------------------------------

// The attributes of a name, by their identifier: OpenSSL's long names.
const LONG_NAMES: readonly (readonly [string, string])[] = [
  ['2.5.4.6', 'countryName'],
  ['2.5.4.10', 'organizationName'],
  ['2.5.4.11', 'organizationalUnitName'],
  ['2.5.4.3', 'commonName'],
  ['2.5.4.8', 'stateOrProvinceName'],
  ['2.5.4.7', 'localityName'],
  ['1.2.840.113549.1.9.1', 'emailAddress'],
  ['2.5.4.5', 'serialNumber'],
  ['2.5.4.12', 'title'],
  ['0.9.2342.19200300.100.1.25', 'domainComponent'],
  ['2.5.4.46', 'dnQualifier'],
  ['0.9.2342.19200300.100.1.1', 'userId'],
  ['2.5.4.4', 'surname'],
  ['2.5.4.42', 'givenName'],
];

/** C=ES, O=KMIPKit interoperability, CN=<common name>. */
function subject(commonName: string): Buffer {
  const parts = [
    ['2.5.4.6', der(0x13, Buffer.from('ES'))],
    ['2.5.4.10', utf8('KMIPKit interoperability')],
    ['2.5.4.3', utf8(commonName)],
  ] as const;
  return sequence(...parts.map(([type, value]) => set(sequence(oid(type), value))));
}

/** The object identifier of Ed25519, not an address. SonarCloud S1313. */
const ED25519 = '1.3.101.112'; // NOSONAR

/** `content` and its signature with SHA-256 (EdDSA: none), as X.509 and PKCS#10 put them together. */
function signedBy(key: KeyObject, make: (algorithm: Buffer) => Buffer): Buffer {
  const algorithm = sequence(
    ...(key.asymmetricKeyType === 'rsa'
      ? [oid('1.2.840.113549.1.1.11'), nothing()]
      : [oid(key.asymmetricKeyType === 'ec' ? '1.2.840.10045.4.3.2' : ED25519)]),
  );
  const content = make(algorithm);
  const digest = key.asymmetricKeyType === 'ed25519' ? null : 'sha256';
  return sequence(content, algorithm, bits(signWith(digest, content, key)));
}

const DAY = 86_400_000;

interface Certified {
  /** Whose certificate it is. */
  readonly key: KeyObject;
  readonly signer: KeyObject;
  readonly serial: Buffer;
  readonly subject: Buffer;
  readonly issuer: Buffer;
  readonly days: number;
  readonly extensions?: readonly Buffer[];
}

/** An X.509 certificate, valid from now, DER encoded. */
function x509(of: Certified): Buffer {
  const time = (at: number) =>
    der(
      0x17,
      Buffer.from(
        `${new Date(at)
          .toISOString()
          .replaceAll(/[-:T]|\..*/g, '')
          .slice(2)}Z`,
      ),
    );
  const now = Date.now();
  return signedBy(of.signer, (algorithm) =>
    sequence(
      tagged(0, integer(2)),
      integer(of.serial),
      algorithm,
      of.issuer,
      sequence(time(now), time(now + of.days * DAY)),
      of.subject,
      spki(of.key),
      ...(of.extensions === undefined ? [] : [tagged(3, sequence(...of.extensions))]),
    ),
  );
}

/** A self-signed X.509 certificate for `key`, valid for 30 days from now, DER encoded. */
export function certificate(key: KeyObject, commonName: string): Buffer | null {
  const serial = Buffer.from('12345678', 'hex');
  const name = subject(commonName);
  return attempt(() => x509({ key, signer: key, serial, subject: name, issuer: name, days: 30 }));
}

function pem(encoded: Buffer, label: string): string {
  const lines = encoded.toString('base64').match(/.{1,64}/g) ?? [];
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`, ''].join('\n');
}

/** An extension that has to be understood. */
const critical = (type: string, value: Buffer) =>
  sequence(oid(type), der(0x01, Buffer.from([0xff])), octets(value));
/** The *Subject Alternative Name* with one name: its tag, and its bytes. */
const alternative = (tag: number, name: Buffer) => critical('2.5.29.17', sequence(der(tag, name)));

/** A certificate of this machine alone (`127.0.0.1`) and its key, in PEM: its own authority, for a server
 * and a client that this program starts. */
export function ofThisMachine(): { certificate: Buffer; key: Buffer } {
  const { privateKey: key } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const name = subject('127.0.0.1');
  const authority = critical('2.5.29.19', sequence(der(0x01, Buffer.from([0xff]))));
  const extensions = [authority, alternative(0x87, Buffer.from([127, 0, 0, 1]))];
  const serial = Buffer.from([1]);
  const made = x509({ key, signer: key, serial, subject: name, issuer: name, days: 1, extensions });
  return {
    certificate: Buffer.from(pem(made, 'CERTIFICATE')),
    key: Buffer.from(key.export({ format: 'pem', type: 'pkcs8' })),
  };
}

/** A certificate for `key`, whose private key is not here, in PEM: its authority is a key of this run. */
export function certificateFor(key: KeyObject, host: string): string {
  const made = x509({
    key,
    signer: ecKey(Curve.P256),
    serial: Buffer.from([1]),
    subject: sequence(),
    issuer: subject('kmipkit-interop authority'),
    days: 1,
    extensions: [alternative(0x82, Buffer.from(host))],
  });
  return pem(made, 'CERTIFICATE');
}

/** What a PKCS#10 certificate request for `key` signs. */
export function requestToSign(key: KeyObject, commonName: string): Buffer {
  return sequence(integer(0), subject(commonName), spki(key), tagged(0));
}

/** A PKCS#10 certificate request for `key`, DER encoded. */
export function certificateRequest(key: KeyObject, commonName: string): Buffer | null {
  return attempt(() => signedBy(key, () => requestToSign(key, commonName)));
}

/** The PEM file that has the address of the private key `identifier` of the KMS in place of the key
 * (docs/pkcs11.md). */
export function addressOf(identifier: string): string {
  const address = `pkcs11:token=default;id=${encodeURIComponent(identifier)};type=private`;
  const kind = der(0x1a, Buffer.from('PKCS#11 Provider URI v1.0'));
  return pem(sequence(kind, utf8(address)), 'PKCS#11 PROVIDER URI');
}

/** The key of the MAC of a PKCS#12 archive, from its password (RFC 7292, appendix B, for SHA-256). */
function macKey(password: string, salt: Buffer, iterations: number): Buffer {
  const fill = (bytes: Buffer) =>
    Buffer.alloc(64 * Math.ceil(bytes.length / 64), bytes.length > 0 ? bytes : 0);
  const text = Buffer.from(`${password}\0`, 'utf16le').swap16();
  let key: Buffer = Buffer.concat([Buffer.alloc(64, 3), fill(salt), fill(text)]);
  for (let i = 0; i < iterations; i += 1) key = createHash('sha256').update(key).digest();
  return key;
}

/** A PKCS#12 archive with `key` and a self-signed certificate for it, and that certificate. */
export function pkcs12Archive(
  key: KeyObject,
  password: string,
): { archive: Buffer; certificate: X509Certificate } | null {
  const issued = certificate(key, 'kmipkit-interop-pkcs12');
  if (issued === null) return null;
  return attempt(() => {
    const pkcs12 = '1.2.840.113549.1.12.10.1';
    const pkcs9 = '1.2.840.113549.1.9';
    const data = (content: Buffer) =>
      sequence(oid('1.2.840.113549.1.7.1'), tagged(0, octets(content)));
    // What ties the key to its certificate.
    const names = set(
      sequence(
        oid(`${pkcs9}.20`),
        set(der(0x1e, Buffer.from('kmipkit-interop', 'utf16le').swap16())),
      ),
      sequence(oid(`${pkcs9}.21`), set(octets(createHash('sha256').update(spki(key)).digest()))),
    );
    const encrypted = key.export({
      format: 'der',
      type: 'pkcs8',
      cipher: 'aes-256-cbc',
      passphrase: password,
    });
    const x509 = sequence(oid(`${pkcs9}.22.1`), tagged(0, octets(issued)));
    const content = sequence(
      data(sequence(sequence(oid(`${pkcs12}.3`), tagged(0, x509), names))),
      data(sequence(sequence(oid(`${pkcs12}.2`), tagged(0, encrypted), names))),
    );
    const salt = randomBytes(16);
    const iterations = 2048;
    const mac = createHmac('sha256', macKey(password, salt, iterations))
      .update(content)
      .digest();
    const digest = sequence(sequence(oid('2.16.840.1.101.3.4.2.1'), nothing()), octets(mac));
    const rounds = integer(Buffer.from([iterations >> 8, iterations & 0xff]));
    const archive = sequence(integer(3), data(content), sequence(digest, octets(salt), rounds));
    return { archive, certificate: new X509Certificate(issued) };
  });
}

/** A certificate read from DER; null if it is not one. */
export function x509FromDer(encoded: Uint8Array | null): X509Certificate | null {
  return attempt(() => new X509Certificate(encoded ?? Buffer.alloc(0)));
}

/** Whether the signature of `issued` is of the key of `issuer`. */
export function signedByKeyOf(issued: X509Certificate, issuer: X509Certificate): boolean | null {
  return attempt(() => issued.verify(issuer.publicKey));
}

/** The attributes of the subject or the issuer of a certificate, in their order. */
export function nameOf(of: X509Certificate, which: 'subject' | 'issuer'): [string, string][] {
  const names = LONG_NAMES.map(([type, name]) => [oid(type), name] as const);
  // The fields of a certificate after its version, which v1 does not have.
  const fields = values(inside(of.raw, 0, 0).content);
  const at = (which === 'issuer' ? 2 : 4) + (fields[0]!.tag === 0xa0 ? 1 : 0);
  return values(fields[at]!.content).flatMap(({ content }) =>
    values(content).map((attribute): [string, string] => {
      const [type, value] = [inside(attribute.content, 0), inside(attribute.content, 1)];
      const known = names.find(([encoded]) => encoded.equals(type.encoded));
      return [known?.[1] ?? type.encoded.toString('hex'), value.content.toString()];
    }),
  );
}

/** The same, as the Rust verifier prints it: [countryName = "ES", commonName = "..."]. */
export function nameText(of: X509Certificate, which: 'subject' | 'issuer'): string {
  const parts = nameOf(of, which).map(([type, value]) => `${type} = "${value}"`);
  return `[${parts.join(', ')}]`;
}

/** A file of verifications/fixtures/post-quantum, the keys that everybody has. */
export function postQuantum(name: string): Buffer {
  return readFileSync(resolve(import.meta.dirname, '../../../fixtures/post-quantum', name));
}

/** The fields of each `data` line of a case of tests/common/cases.txt, which is read where the repository
 * has it: this program is run from there. */
export function commonData(name: string): string[][] {
  const path = resolve(import.meta.dirname, '../../../../tests/common/cases.txt');
  const lines = readFileSync(path, 'utf8').split(/\r?\n/);
  const start = lines.indexOf(`case ${name}`) + 1;
  const end = lines.findIndex((line, index) => index >= start && line.startsWith('case '));
  const found = lines
    .slice(start, end < 0 ? undefined : end)
    .filter((line) => line.startsWith('data '))
    .map((line) => line.split(' ').slice(1));
  if (start === 0 || found.length === 0) throw new Error(`no data of ${name}`);
  return found;
}

/** The bytes a line has in hexadecimal; `-` is none. */
export function unhex(text: string): Buffer {
  return Buffer.from(text === '-' ? '' : text, 'hex');
}
