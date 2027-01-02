// Algorithms and modes: key generation, key pairs, encryption, signatures,
// MACs, hashes, key derivation and key wrapping.
//
// Wherever OpenSSL has the algorithm, the server's result is compared with
// what OpenSSL computes, in both directions.
//
// The counterpart of verifications/runners/c/checks_algorithms.c and
// verifications/runners/rust/src/checks/algorithms.rs: the same checks in the same
// order, with the same rows, variants and texts.

import {
  cryptographicParameters,
  type CryptographicParametersFields,
  Attributes,
  BlockCipherMode,
  byok,
  type Client,
  Cloud,
  Cosmian,
  CreateRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  DecryptRequest,
  DerivationMethod,
  DeriveKeyRequest,
  DigitalSignatureAlgorithm,
  EncodingOption,
  EncryptRequest,
  ExportRequest,
  GetRequest,
  HashRequest,
  HashingAlgorithm,
  ImportRequest,
  Item,
  ItemType,
  JwsKey,
  KeyFormatType,
  KeyWrapType,
  KmipError,
  LinkType,
  MacRequest,
  MacVerifyRequest,
  ObjectType,
  PaddingMethod,
  RecommendedCurve,
  SignRequest,
  SignatureVerifyRequest,
  Tag,
  ValidityIndicator,
  WrappingMethod,
} from 'kmipkit';
import type { KeyObject } from 'node:crypto';
import { integer, sequence } from '../der.ts';
import { hexadecimal, isTransportFailure, Kind } from '../harness.ts';
import * as kit from '../kit.ts';
import * as local from '../local.ts';
import * as objects from './objects.ts';
import * as operations from './operations.ts';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { CIPHER_USAGE, MAC_USAGE, WRAP_USAGE } from '../kit.ts';

const SIGN = CryptographicUsageMask.SIGN;
const VERIFY = CryptographicUsageMask.VERIFY;

// ---- Small helpers ------------------------------------------------------------
// OpenSSL's numbers for what the texts print, as the C and Rust verifiers
// print them: NIDs of curves and identifiers of key types.
const NID_X9_62_PRIME192V1 = 409;
const NID_SECP224R1 = 713;
const NID_X9_62_PRIME256V1 = 415;
const NID_SECP384R1 = 715;
const NID_SECP521R1 = 716;
const NID_SECP256K1 = 714;
const NID_BRAINPOOLP256R1 = 927;

const EVP_PKEY_RSA = 6;
const EVP_PKEY_DSA = 116;
const EVP_PKEY_DH = 28;
const EVP_PKEY_EC = 408;
const EVP_PKEY_X25519 = 1034;
const EVP_PKEY_X448 = 1035;
const EVP_PKEY_ED25519 = 1087;
const EVP_PKEY_ED448 = 1088;

// The NID of a curve, by the name `node:crypto` gives it.
const CURVE_NIDS = new Map<string | undefined, number>([
  [local.Curve.P192, NID_X9_62_PRIME192V1],
  [local.Curve.P224, NID_SECP224R1],
  [local.Curve.P256, NID_X9_62_PRIME256V1],
  [local.Curve.P384, NID_SECP384R1],
  [local.Curve.P521, NID_SECP521R1],
  [local.Curve.K256, NID_SECP256K1],
  [local.Curve.BRAINPOOL_P256, NID_BRAINPOOLP256R1],
]);

// The type of a key, by the name `node:crypto` gives it.
const KEY_TYPES = new Map<string | undefined, number>([
  ['rsa', EVP_PKEY_RSA],
  ['ec', EVP_PKEY_EC],
  ['x25519', EVP_PKEY_X25519],
  ['x448', EVP_PKEY_X448],
  ['ed25519', EVP_PKEY_ED25519],
  ['ed448', EVP_PKEY_ED448],
  ['dsa', EVP_PKEY_DSA],
  ['dh', EVP_PKEY_DH],
]);

/** OpenSSL's identifier of the type of a key (EVP_PKEY_get_base_id). */
function keyType(key: KeyObject): number {
  return KEY_TYPES.get(key.asymmetricKeyType) ?? 0;
}

/** A Validity Indicator of a response as the Rust verifier prints it. */
export function validityText(indicator: number): string {
  if (indicator === 0) {
    return 'None';
  }
  if (indicator === ValidityIndicator.VALID) {
    return 'Some(Valid)';
  }
  if (indicator === ValidityIndicator.INVALID) {
    return 'Some(Invalid)';
  }
  if (indicator === ValidityIndicator.UNKNOWN) {
    return 'Some(Unknown)';
  }
  return `Some(Unknown(0x${indicator.toString(16).padStart(8, '0')}))`;
}

/**
 * What a check does when the server may either answer Invalid or refuse:
 * `sent` is whether the request was answered. A refusal is noted, with
 * `what` naming what was verified, and the check goes on.
 */
function invalidOrRefused(s: Session, sent: boolean, indicator: number, what: string): boolean {
  if (sent) {
    return s.ensure(
      indicator === ValidityIndicator.INVALID,
      `${what} gives ${validityText(indicator)}`,
    );
  }
  if (!s.wasRefused()) {
    return false;
  }
  const reason = s.refusalReason();
  s.forgive();
  s.note(`${what} is refused with ${reason} instead of answered Invalid`);
  return true;
}

// ---- Create -------------------------------------------------------------------
interface GeneratedKey {
  row: string;
  algorithm: number;
  bits: number;
  usage: number;
}

const GENERATED_KEYS = [
  { row: 'AES-128', algorithm: CryptographicAlgorithm.AES, bits: 128, usage: CIPHER_USAGE },
  { row: 'AES-192', algorithm: CryptographicAlgorithm.AES, bits: 192, usage: CIPHER_USAGE },
  { row: 'AES-256', algorithm: CryptographicAlgorithm.AES, bits: 256, usage: CIPHER_USAGE },
  {
    row: 'AES-512 (for XTS)',
    algorithm: CryptographicAlgorithm.AES,
    bits: 512,
    usage: CIPHER_USAGE,
  },
  {
    row: 'ChaCha20-256',
    algorithm: CryptographicAlgorithm.CHACHA20,
    bits: 256,
    usage: CIPHER_USAGE,
  },
  {
    row: 'ChaCha20-Poly1305-256',
    algorithm: CryptographicAlgorithm.CHACHA20POLY1305,
    bits: 256,
    usage: CIPHER_USAGE,
  },
  { row: 'HMAC-SHA1', algorithm: CryptographicAlgorithm.HMAC_SHA1, bits: 160, usage: MAC_USAGE },
  {
    row: 'HMAC-SHA224',
    algorithm: CryptographicAlgorithm.HMAC_SHA224,
    bits: 224,
    usage: MAC_USAGE,
  },
  {
    row: 'HMAC-SHA256',
    algorithm: CryptographicAlgorithm.HMAC_SHA256,
    bits: 256,
    usage: MAC_USAGE,
  },
  {
    row: 'HMAC-SHA384',
    algorithm: CryptographicAlgorithm.HMAC_SHA384,
    bits: 384,
    usage: MAC_USAGE,
  },
  {
    row: 'HMAC-SHA512',
    algorithm: CryptographicAlgorithm.HMAC_SHA512,
    bits: 512,
    usage: MAC_USAGE,
  },
  {
    row: 'HMAC-SHA3-256',
    algorithm: CryptographicAlgorithm.HMAC_SHA3_256,
    bits: 256,
    usage: MAC_USAGE,
  },
  {
    row: 'HMAC-SHA3-512',
    algorithm: CryptographicAlgorithm.HMAC_SHA3_512,
    bits: 512,
    usage: MAC_USAGE,
  }, // The length the test cases of the standard give a three-key 3DES key
  // (SKFF-M-4-21 and the others of the kind).
  { row: '3DES-168', algorithm: CryptographicAlgorithm.TRIPLE_DES, bits: 168, usage: CIPHER_USAGE },
  {
    row: 'Camellia-256',
    algorithm: CryptographicAlgorithm.CAMELLIA,
    bits: 256,
    usage: CIPHER_USAGE,
  },
  { row: 'ARIA-256', algorithm: CryptographicAlgorithm.ARIA, bits: 256, usage: CIPHER_USAGE },
  { row: 'SM4-128', algorithm: CryptographicAlgorithm.SM4, bits: 128, usage: CIPHER_USAGE },
  { row: 'Twofish-256', algorithm: CryptographicAlgorithm.TWOFISH, bits: 256, usage: CIPHER_USAGE },
];

async function createAndGet(s: Session, wanted: GeneratedKey): Promise<boolean> {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, wanted.algorithm)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, wanted.bits)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, wanted.usage)
    .addName(s.newName(), 0);
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return false;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);

  const key = await kit.getBytes(s, identifier);
  if (
    key === null ||
    !s.ensure(
      kit.keyBits(wanted.algorithm, key.length) === wanted.bits,
      `the key has ${key.length * 8} bits`,
    )
  ) {
    return false;
  }
  const found = await kit.attributes(s, identifier, [
    Tag.CRYPTOGRAPHIC_ALGORITHM,
    Tag.CRYPTOGRAPHIC_LENGTH,
  ]);
  if (found === null) {
    return false;
  }
  const algorithm = Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, wanted.algorithm);
  const length = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, wanted.bits);
  return s.ensure(
    kit.itemsContain(found, algorithm) && kit.itemsContain(found, length),
    `the attributes are ${kit.itemsLine(found)}`,
  );
}

async function keyGeneration(s: Session): Promise<void> {
  for (const key of GENERATED_KEYS) {
    const sent =
      'Create (Symmetric Key, ' +
      `${s.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, key.algorithm)}, ${key.bits}); Get; ` +
      'Get Attributes (Cryptographic Algorithm, Cryptographic Length)';
    // [key-generation/create]
    // The server makes a key of that algorithm: Get gives as many bytes as its length says, and its
    // attributes are those that were asked for.
    // It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
    // KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
    // Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
    // It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
    // CryptographicLength, CryptographicUsageMask):
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(Area.KEY_GENERATION, key.row, 'Create and Get', sent, createAndGet, key);
  }
}

// ---- Create Key Pair ----------------------------------------------------------
/** What the public key of a generated pair must be. */
const PairKind = {
  // `expected` is the number of bits
  RSA: 0,
  // `expected` is the OpenSSL NID of the curve
  EC: 1,
  // `expected` is the OpenSSL identifier of the key type
  OTHER: 2,
  // `expected` is the number of bits
  DSA: 3,
  // the same
  DH: 4,
  // An algorithm this OpenSSL may not have: see SPKI
  SPKI: 5,
} as const;
type PairKind = (typeof PairKind)[keyof typeof PairKind];

interface KeyPair {
  row: string;
  variant: string;
  algorithm: number;
  /** The algorithm is one of a later KMIP version, to be sent as the number the server reads and not by its name. */
  byValue: boolean;
  /** 0: no Cryptographic Length */
  bits: number;
  /** 0: no Recommended Curve */
  curve: number;
  kind: PairKind;
  expected: number;
}

// How the SubjectPublicKeyInfo of a key starts, up to the key, and the bytes of
// the key: FIPS 203, 204 and 205, with the object identifiers NIST gives them.
export const SPKI = new Map<number, readonly [Buffer, number]>([
  [
    CryptographicAlgorithm.ML_KEM_512,
    [Buffer.from('30820332300B06096086480165030404010382032100', 'hex'), 800],
  ],
  [
    CryptographicAlgorithm.ML_KEM_768,
    [Buffer.from('308204B2300B0609608648016503040402038204A100', 'hex'), 1184],
  ],
  [
    CryptographicAlgorithm.ML_KEM_1024,
    [Buffer.from('30820632300B06096086480165030404030382062100', 'hex'), 1568],
  ],
  [
    CryptographicAlgorithm.ML_DSA_44,
    [Buffer.from('30820532300B06096086480165030403110382052100', 'hex'), 1312],
  ],
  [
    CryptographicAlgorithm.ML_DSA_65,
    [Buffer.from('308207B2300B0609608648016503040312038207A100', 'hex'), 1952],
  ],
  [
    CryptographicAlgorithm.ML_DSA_87,
    [Buffer.from('30820A32300B060960864801650304031303820A2100', 'hex'), 2592],
  ],
  [
    CryptographicAlgorithm.SLH_DSA_SHA2_128S,
    [Buffer.from('3030300B0609608648016503040314032100', 'hex'), 32],
  ],
]);

const BY_VALUE = "by the KMIP 3.0 value, in this version's message";

const A = CryptographicAlgorithm;
const C = RecommendedCurve;

const KEY_PAIRS = [
  {
    row: 'RSA-1024',
    variant: 'RSA',
    algorithm: A.RSA,
    byValue: false,
    bits: 1024,
    curve: 0,
    kind: PairKind.RSA,
    expected: 1024,
  },
  {
    row: 'RSA-2048',
    variant: 'RSA',
    algorithm: A.RSA,
    byValue: false,
    bits: 2048,
    curve: 0,
    kind: PairKind.RSA,
    expected: 2048,
  },
  {
    row: 'RSA-3072',
    variant: 'RSA',
    algorithm: A.RSA,
    byValue: false,
    bits: 3072,
    curve: 0,
    kind: PairKind.RSA,
    expected: 3072,
  },
  {
    row: 'RSA-4096',
    variant: 'RSA',
    algorithm: A.RSA,
    byValue: false,
    bits: 4096,
    curve: 0,
    kind: PairKind.RSA,
    expected: 4096,
  },
  {
    row: 'EC P-192',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 192,
    curve: C.P_192,
    kind: PairKind.EC,
    expected: NID_X9_62_PRIME192V1,
  },
  {
    row: 'EC P-224',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 224,
    curve: C.P_224,
    kind: PairKind.EC,
    expected: NID_SECP224R1,
  },
  {
    row: 'EC P-256',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 256,
    curve: C.P_256,
    kind: PairKind.EC,
    expected: NID_X9_62_PRIME256V1,
  },
  {
    row: 'EC P-256',
    variant: 'ECDSA',
    algorithm: A.ECDSA,
    byValue: false,
    bits: 256,
    curve: C.P_256,
    kind: PairKind.EC,
    expected: NID_X9_62_PRIME256V1,
  },
  {
    row: 'EC P-256',
    variant: 'ECDH',
    algorithm: A.ECDH,
    byValue: false,
    bits: 256,
    curve: C.P_256,
    kind: PairKind.EC,
    expected: NID_X9_62_PRIME256V1,
  },
  {
    row: 'EC P-256',
    variant: 'EC, the curve implied by the length',
    algorithm: A.EC,
    byValue: false,
    bits: 256,
    curve: 0,
    kind: PairKind.EC,
    expected: NID_X9_62_PRIME256V1,
  },
  {
    row: 'EC P-384',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 384,
    curve: C.P_384,
    kind: PairKind.EC,
    expected: NID_SECP384R1,
  },
  {
    row: 'EC P-521',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 521,
    curve: C.P_521,
    kind: PairKind.EC,
    expected: NID_SECP521R1,
  },
  {
    row: 'EC secp256k1',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 256,
    curve: C.SECP256K1,
    kind: PairKind.EC,
    expected: NID_SECP256K1,
  },
  {
    row: 'EC brainpoolP256r1',
    variant: 'EC',
    algorithm: A.EC,
    byValue: false,
    bits: 256,
    curve: C.BRAINPOOLP256R1,
    kind: PairKind.EC,
    expected: NID_BRAINPOOLP256R1,
  },
  {
    row: 'X25519',
    variant: 'ECDH with CURVE25519',
    algorithm: A.ECDH,
    byValue: false,
    bits: 256,
    curve: C.CURVE25519,
    kind: PairKind.OTHER,
    expected: EVP_PKEY_X25519,
  },
  {
    row: 'X25519',
    variant: 'EC with CURVE25519',
    algorithm: A.EC,
    byValue: false,
    bits: 256,
    curve: C.CURVE25519,
    kind: PairKind.OTHER,
    expected: EVP_PKEY_X25519,
  },
  {
    row: 'X448',
    variant: 'ECDH with CURVE448',
    algorithm: A.ECDH,
    byValue: false,
    bits: 448,
    curve: C.CURVE448,
    kind: PairKind.OTHER,
    expected: EVP_PKEY_X448,
  },
  {
    row: 'Ed25519',
    variant: 'Cryptographic Algorithm Ed25519',
    algorithm: A.ED25519,
    byValue: false,
    bits: 256,
    curve: 0,
    kind: PairKind.OTHER,
    expected: EVP_PKEY_ED25519,
  },
  {
    row: 'Ed25519',
    variant: 'Cryptographic Algorithm Ed25519 with CURVE25519',
    algorithm: A.ED25519,
    byValue: false,
    bits: 256,
    curve: C.CURVE25519,
    kind: PairKind.OTHER,
    expected: EVP_PKEY_ED25519,
  },
  {
    row: 'Ed448',
    variant: 'Cryptographic Algorithm Ed448',
    algorithm: A.ED448,
    byValue: false,
    bits: 456,
    curve: 0,
    kind: PairKind.OTHER,
    expected: EVP_PKEY_ED448,
  },
  {
    row: 'DSA-2048',
    variant: 'DSA',
    algorithm: A.DSA,
    byValue: false,
    bits: 2048,
    curve: 0,
    kind: PairKind.DSA,
    expected: 2048,
  },
  {
    row: 'DH-2048',
    variant: 'DH',
    algorithm: A.DH,
    byValue: false,
    bits: 2048,
    curve: 0,
    kind: PairKind.DH,
    expected: 2048,
  },
  {
    row: 'ML-KEM-512',
    variant: 'by name',
    algorithm: A.ML_KEM_512,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-KEM-512',
    variant: BY_VALUE,
    algorithm: A.ML_KEM_512,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-KEM-768',
    variant: 'by name',
    algorithm: A.ML_KEM_768,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-KEM-768',
    variant: BY_VALUE,
    algorithm: A.ML_KEM_768,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-KEM-1024',
    variant: 'by name',
    algorithm: A.ML_KEM_1024,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-KEM-1024',
    variant: BY_VALUE,
    algorithm: A.ML_KEM_1024,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-DSA-44',
    variant: 'by name',
    algorithm: A.ML_DSA_44,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-DSA-44',
    variant: BY_VALUE,
    algorithm: A.ML_DSA_44,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-DSA-65',
    variant: 'by name',
    algorithm: A.ML_DSA_65,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-DSA-65',
    variant: BY_VALUE,
    algorithm: A.ML_DSA_65,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-DSA-87',
    variant: 'by name',
    algorithm: A.ML_DSA_87,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'ML-DSA-87',
    variant: BY_VALUE,
    algorithm: A.ML_DSA_87,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'SLH-DSA-SHA2-128s',
    variant: 'by name',
    algorithm: A.SLH_DSA_SHA2_128S,
    byValue: false,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
  {
    row: 'SLH-DSA-SHA2-128s',
    variant: BY_VALUE,
    algorithm: A.SLH_DSA_SHA2_128S,
    byValue: true,
    bits: 0,
    curve: 0,
    kind: PairKind.SPKI,
    expected: 0,
  },
];

/** An OpenSSL key type as the Rust verifier prints it. */
function keyTypeText(kind: number): string {
  return `Id(${kind})`;
}

/**
 * The curve of a key as the Rust verifier prints it, and its NID (0,
 * NID_undef, if the key is not on a named curve).
 */
function curveText(key: KeyObject): [string, number] {
  const nid = CURVE_NIDS.get(key.asymmetricKeyDetails?.namedCurve) ?? 0;
  return [nid === 0 ? 'None' : `Some(Nid(${nid}))`, nid];
}

// How the SubjectPublicKeyInfo of a key of RFC 8410 starts, by the algorithm its
// key block says and the bytes of the key.
const RAW_SPKI: [number, number, string][] = [
  [A.ED25519, 32, '302A300506032B6570032100'],
  [A.ED448, 57, '3043300506032B6571033A00'],
  [A.ECDH, 32, '302A300506032B656E032100'],
  [A.ECDH, 56, '3042300506032B656F033900'],
];

/**
 * The SubjectPublicKeyInfo of a public key that came as its bytes: one of
 * RFC 8410 by its algorithm, since one of SLH-DSA has as many, and a
 * post-quantum one by how many there are.
 */
export function publicKeyInfo(s: Session, algorithm: number, raw: Buffer): Buffer | null {
  for (const [of, length, start] of RAW_SPKI) {
    if (of === algorithm && length === raw.length)
      return Buffer.concat([Buffer.from(start, 'hex'), raw]);
  }
  for (const [start, length] of SPKI.values()) {
    if (length === raw.length) return Buffer.concat([start, raw]);
  }
  s.failWrong(`the public key came as ${raw.length} bytes, of no known algorithm`);
  return null;
}

async function createKeyPair(s: Session, pair: KeyPair): Promise<boolean> {
  let [privateUsage, publicUsage]: readonly [number, number] = [SIGN, VERIFY];
  if (
    pair.kind === PairKind.OTHER &&
    (pair.expected === EVP_PKEY_X25519 || pair.expected === EVP_PKEY_X448)
  ) {
    [privateUsage, publicUsage] = [CryptographicUsageMask.DECRYPT, CryptographicUsageMask.ENCRYPT];
  } else if (pair.kind === PairKind.DH) {
    privateUsage = CryptographicUsageMask.KEY_AGREEMENT;
    publicUsage = CryptographicUsageMask.KEY_AGREEMENT;
  } else if (([A.ML_KEM_512, A.ML_KEM_768, A.ML_KEM_1024] as number[]).includes(pair.algorithm)) {
    [privateUsage, publicUsage] = kit.KEM_USAGE;
  }
  const made = pair.byValue
    ? await kit.createKeyPairByValue(
        s,
        pair.algorithm,
        pair.bits,
        pair.curve,
        privateUsage,
        publicUsage,
      )
    : await kit.createKeyPair(s, pair.algorithm, pair.bits, pair.curve, privateUsage, publicUsage);
  if (made === null) {
    return false;
  }
  const [private_, public_] = made;
  if (
    !(await operations.expectLink(s, private_, LinkType.PUBLIC_KEY_LINK, public_)) ||
    !(await operations.expectLink(s, public_, LinkType.PRIVATE_KEY_LINK, private_))
  ) {
    return false;
  }
  const der = await kit.publicKeyInfo(s, public_);
  if (der === null) {
    return false;
  }
  if (pair.kind === PairKind.SPKI) {
    const [start, length] = SPKI.get(pair.algorithm)!;
    return s.ensure(
      der.subarray(0, start.length).equals(start) && der.length === start.length + length,
      `the public key is not a SubjectPublicKeyInfo of ${pair.row}: ${kit.hexOf(der)}`,
    );
  }
  const key = local.readPublicKey(s, der);
  if (key === null) {
    return false;
  }
  const kind = keyType(key);
  const sized = new Map<number, number>([
    [PairKind.RSA, EVP_PKEY_RSA],
    [PairKind.DSA, EVP_PKEY_DSA],
    [PairKind.DH, EVP_PKEY_DH],
  ]);
  if (sized.has(pair.kind)) {
    const bits = local.keyBits(key);
    return s.ensure(
      kind === sized.get(pair.kind)! && bits === pair.expected,
      `the public key is ${keyTypeText(kind)} of ${bits} bits`,
    );
  }
  if (pair.kind === PairKind.EC) {
    const [curve, nid] = curveText(key);
    return s.ensure(nid === pair.expected, `the public key is ${keyTypeText(kind)} on ${curve}`);
  }
  if (pair.kind === PairKind.OTHER) {
    return s.ensure(
      kind === pair.expected,
      `the public key is ${keyTypeText(kind)}, expected ${keyTypeText(pair.expected)}`,
    );
  }
  throw new Error('compared above');
}

async function keyPairs(s: Session): Promise<void> {
  for (const pair of KEY_PAIRS) {
    const algorithm = pair.byValue
      ? hexadecimal(pair.algorithm, 8)
      : s.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, pair.algorithm);
    let sent = `Create Key Pair (Cryptographic Algorithm ${algorithm}`;
    if (pair.bits !== 0) {
      sent += `, Cryptographic Length ${pair.bits}`;
    }
    if (pair.curve !== 0) {
      sent += `, Recommended Curve ${s.enumName(Tag.RECOMMENDED_CURVE, pair.curve)}`;
    }
    sent += '); Get the public key (PKCS#8); Get Attributes (Link)';
    // [key-pairs/create]
    // The server makes a pair of that algorithm: each key has a Link to the other, and OpenSSL
    // reads the public one as a key of that algorithm, length or curve.
    // It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA | and more.
    // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain Parameters
    // (4.14 in 2.0 and 2.1, 4.16 in 3.0).
    // It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change CryptographicAlgorithm,
    // CryptographicDomainParameters, CryptographicLength, CryptographicUsageMask, Name and more):
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="1024"/>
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
    await s.check(Area.KEY_PAIR, pair.row, pair.variant, sent, createKeyPair, pair);
  }
}

// ---- Encrypt and Decrypt ------------------------------------------------------
/** A symmetric cipher to check against OpenSSL. */
interface Symmetric {
  row: string;
  variant: string;
  keyAlgorithm: number;
  keyBytes: number;
  parameters: CryptographicParametersFields;
  ivBytes: number;
  plaintextBytes: number;
  /** The OpenSSL cipher (null: none), and whether it pads. */
  local: string | null;
  padding: boolean;
  aead: boolean;
}

export const AES = CryptographicAlgorithm.AES;

function aesMode(mode: number, padding: number = 0): CryptographicParametersFields {
  return kit.modeFields(AES, mode, padding);
}

function plain(algorithm: number): CryptographicParametersFields {
  return { cryptographicAlgorithm: algorithm };
}

const M = BlockCipherMode;
const P = PaddingMethod;

// INTEROP (2026-12-08, Cosmian KMS 5.30.0)
// Change: a Block Cipher Mode value outside the standard, tried only against
//   that product (--vendor cosmian).
//   It is Cosmian.BlockCipherMode.GCM_SIV in the table below.
// Reason: KMIP has no Block Cipher Mode for AES-GCM-SIV; this is the value
//   Cosmian KMS adds for it.
// Standard: KMIP 2.1 section 11.3 (Block Cipher Mode Enumeration); values
//   from 0x80000000 are extensions.
const SYMMETRIC = [
  {
    row: 'AES-GCM',
    variant: 'AES-128',
    keyAlgorithm: AES,
    keyBytes: 16,
    parameters: aesMode(M.GCM),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'aes-128-gcm',
    padding: false,
    aead: true,
  },
  {
    row: 'AES-GCM',
    variant: 'AES-192',
    keyAlgorithm: AES,
    keyBytes: 24,
    parameters: aesMode(M.GCM),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'aes-192-gcm',
    padding: false,
    aead: true,
  },
  {
    row: 'AES-GCM',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.GCM),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'aes-256-gcm',
    padding: false,
    aead: true,
  },
  {
    row: 'AES-CBC (PKCS#5 padding)',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.CBC, P.PKCS5),
    ivBytes: 16,
    plaintextBytes: 45,
    local: 'aes-256-cbc',
    padding: true,
    aead: false,
  },
  {
    row: 'AES-CBC (PKCS#5 padding)',
    variant: 'AES-128',
    keyAlgorithm: AES,
    keyBytes: 16,
    parameters: aesMode(M.CBC, P.PKCS5),
    ivBytes: 16,
    plaintextBytes: 45,
    local: 'aes-128-cbc',
    padding: true,
    aead: false,
  },
  {
    row: 'AES-CBC (no padding)',
    variant: 'AES-256, Padding Method None',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.CBC, P.NONE),
    ivBytes: 16,
    plaintextBytes: 48,
    local: 'aes-256-cbc',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-CBC (PKCS#5 padding)',
    variant: 'AES-256, no Padding Method: the server pads (the standard gives no default)',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.CBC),
    ivBytes: 16,
    plaintextBytes: 48,
    local: 'aes-256-cbc',
    padding: true,
    aead: false,
  },
  {
    row: 'AES-ECB',
    variant: 'AES-256, Padding Method None',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.ECB, P.NONE),
    ivBytes: 0,
    plaintextBytes: 48,
    local: 'aes-256-ecb',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-ECB',
    variant: 'AES-256, PKCS5',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.ECB, P.PKCS5),
    ivBytes: 0,
    plaintextBytes: 45,
    local: 'aes-256-ecb',
    padding: true,
    aead: false,
  },
  {
    row: 'AES-CTR',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.CTR),
    ivBytes: 16,
    plaintextBytes: 45,
    local: 'aes-256-ctr',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-CFB',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.CFB),
    ivBytes: 16,
    plaintextBytes: 45,
    local: 'aes-256-cfb',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-OFB',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.OFB),
    ivBytes: 16,
    plaintextBytes: 45,
    local: 'aes-256-ofb',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-CCM',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.CCM),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'aes-256-ccm',
    padding: false,
    aead: true,
  },
  {
    row: 'AES-XTS',
    variant: 'a 512-bit key',
    keyAlgorithm: AES,
    keyBytes: 64,
    parameters: aesMode(M.XTS),
    ivBytes: 16,
    plaintextBytes: 48,
    local: 'aes-256-xts',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-XTS',
    variant: 'a 256-bit key',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.XTS),
    ivBytes: 16,
    plaintextBytes: 48,
    local: 'aes-128-xts',
    padding: false,
    aead: false,
  },
  {
    row: 'AES-GCM-SIV',
    variant: "AES-256, Cosmian's Block Cipher Mode 0x80000002",
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(Cosmian.BlockCipherMode.GCM_SIV),
    ivBytes: 12,
    plaintextBytes: 45,
    local: null,
    padding: false,
    aead: true,
  },
  {
    row: 'AES Key Wrap (RFC 3394) as a mode of Encrypt',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.NISTKEYWRAP),
    ivBytes: 0,
    plaintextBytes: 32,
    local: null,
    padding: false,
    aead: false,
  },
  {
    row: 'AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt',
    variant: 'AES-256',
    keyAlgorithm: AES,
    keyBytes: 32,
    parameters: aesMode(M.AESKEYWRAPPADDING),
    ivBytes: 0,
    plaintextBytes: 20,
    local: null,
    padding: false,
    aead: false,
  },
  {
    row: 'ChaCha20-Poly1305',
    variant: 'a ChaCha20-Poly1305 key',
    keyAlgorithm: A.CHACHA20POLY1305,
    keyBytes: 32,
    parameters: plain(A.CHACHA20POLY1305),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'chacha20-poly1305',
    padding: false,
    aead: true,
  },
  {
    row: 'ChaCha20-Poly1305',
    variant: 'a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305',
    keyAlgorithm: A.CHACHA20,
    keyBytes: 32,
    parameters: plain(A.CHACHA20POLY1305),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'chacha20-poly1305',
    padding: false,
    aead: true,
  },
  {
    row: 'ChaCha20',
    variant: 'a 12-byte nonce (RFC 8439)',
    keyAlgorithm: A.CHACHA20,
    keyBytes: 32,
    parameters: plain(A.CHACHA20),
    ivBytes: 12,
    plaintextBytes: 45,
    local: 'chacha20',
    padding: false,
    aead: false,
  },
  {
    row: 'ChaCha20',
    variant: 'an 8-byte nonce (the original ChaCha20)',
    keyAlgorithm: A.CHACHA20,
    keyBytes: 32,
    parameters: plain(A.CHACHA20),
    ivBytes: 8,
    plaintextBytes: 45,
    local: 'chacha20',
    padding: false,
    aead: false,
  },
  {
    row: '3DES-CBC',
    variant: 'a 192-bit key, PKCS5',
    keyAlgorithm: A.TRIPLE_DES,
    keyBytes: 24,
    parameters: {
      cryptographicAlgorithm: A.TRIPLE_DES,
      blockCipherMode: M.CBC,
      paddingMethod: P.PKCS5,
    },
    ivBytes: 8,
    plaintextBytes: 45,
    local: 'des-ede3-cbc',
    padding: true,
    aead: false,
  },
];

// What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the data of
// symmetric_cipher: the ciphertext and the tag, computed with OpenSSL 3.5,
// since older ones do not have it.
const GCM_SIV: readonly [Buffer, Buffer] = [
  Buffer.from(
    '8ae923e8ee2f1245621155701770e4a8ea181d1c9284ff681b79cc159b6e1028f6c692e998898c38950770254e',
    'hex',
  ),
  Buffer.from('75db0fd5e1619d831e48ed14c7245d44', 'hex'),
];

async function symmetricCipher(s: Session, cipher: Symmetric): Promise<boolean> {
  const material = kit.kitBytes(50, cipher.keyBytes);
  const identifier = await kit.registerSymmetric(s, cipher.keyAlgorithm, material, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const plaintext = kit.kitBytes(51, cipher.plaintextBytes);
  const iv = kit.kitBytes(52, cipher.ivBytes);
  const parameters = cryptographicParameters(cipher.parameters);

  const encrypted = await s.go(
    'Encrypt',
    new EncryptRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: parameters,
      data: plaintext,
      ivCounterNonce: iv.length > 0 ? iv : null,
    }),
  );
  if (encrypted === null) {
    return false;
  }
  if (encrypted.data === null) {
    return s.failWrong('no Data');
  }
  const ciphertext = encrypted.data;
  const tag = encrypted.authenticatedEncryptionTag;
  if (cipher.aead && !s.ensure(tag !== null, 'no Authenticated Encryption Tag in the response')) {
    return false;
  }
  if (
    encrypted.ivCounterNonce !== null &&
    !s.ensure(
      local.same(encrypted.ivCounterNonce, iv),
      'the response has another IV/Counter/Nonce than the request',
    )
  ) {
    return false;
  }

  // The server's ciphertext is the one OpenSSL computes.
  let expected: Buffer | null;
  let expectedTag: Buffer | null = null;
  if (cipher.local !== null && cipher.aead) {
    const sealed = local.ok(s, local.seal(cipher.local, material, iv, Buffer.alloc(0), plaintext));
    if (sealed === null) {
      return false;
    }
    [expected, expectedTag] = sealed;
  } else if (cipher.local !== null) {
    // OpenSSL's ChaCha20 takes the block counter, zero, in front of the
    // nonce.
    const counter = cipher.row === 'ChaCha20' ? 16 - iv.length : 0;
    const localIv = counter + iv.length > 0 ? Buffer.concat([Buffer.alloc(counter), iv]) : null;
    expected = local.ok(
      s,
      local.crypt(cipher.local, true, material, localIv, plaintext, cipher.padding),
    );
    if (expected === null) {
      return false;
    }
  } else if (cipher.parameters.blockCipherMode === M.NISTKEYWRAP) {
    expected = local.ok(s, local.aesWrap(material, plaintext, false));
    if (expected === null) {
      return false;
    }
  } else if (cipher.parameters.blockCipherMode === M.AESKEYWRAPPADDING) {
    expected = local.ok(s, local.aesWrap(material, plaintext, true));
    if (expected === null) {
      return false;
    }
  } else {
    [expected, expectedTag] = GCM_SIV;
  }
  if (
    !s.ensure(
      local.same(ciphertext, expected),
      `the ciphertext (${kit.hexOf(ciphertext)}) is not the one OpenSSL computes (${kit.hexOf(expected)})`,
    ) ||
    !s.ensure(
      expectedTag === null || local.same(tag, expectedTag),
      'the tag is not the one OpenSSL computes',
    )
  ) {
    return false;
  }

  // And the server decrypts it.
  const decrypted = await s.go(
    'Decrypt',
    new DecryptRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: parameters,
      data: expected,
      ivCounterNonce: iv.length > 0 ? iv : null,
      authenticatedEncryptionTag: tag,
    }),
  );
  if (decrypted === null) {
    return false;
  }
  return s.ensure(
    decrypted.data !== null && local.same(decrypted.data, plaintext),
    'Decrypt returned other data',
  );
}

async function gcmWithoutTagLength(s: Session): Promise<boolean> {
  const material = kit.kitBytes(50, 32);
  const identifier = await kit.registerSymmetric(s, AES, material, CIPHER_USAGE);
  if (identifier === null) return false;
  const plaintext = kit.kitBytes(51, 45);
  const none = Buffer.alloc(0);
  const seal = (iv: Buffer) =>
    local.ok(s, local.seal('aes-256-gcm', material, iv, none, plaintext));
  let iv = kit.kitBytes(52, 12);
  let sealed = seal(iv);
  if (sealed === null) return false;
  let [ciphertext, expected] = sealed;
  const { tagLength, ...without } = aesMode(M.GCM);
  const encrypt = (parameters: ReturnType<typeof aesMode>) =>
    s.go(
      'Encrypt',
      new EncryptRequest({
        uniqueIdentifier: identifier,
        cryptographicParameters: cryptographicParameters(parameters),
        data: plaintext,
        ivCounterNonce: iv,
      }),
    );
  // Without this, a server that has no AES-GCM would pass.
  const whole = await encrypt({ ...without, tagLength });
  if (
    whole === null ||
    !s.ensure(
      local.same(whole.data ?? none, ciphertext) &&
        local.same(whole.authenticatedEncryptionTag ?? none, expected),
      'with a Tag Length, it is not what OpenSSL computes',
    )
  ) {
    return false;
  }
  // A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
  iv = kit.kitBytes(53, 12);
  sealed = seal(iv);
  if (sealed === null) return false;
  [ciphertext, expected] = sealed;
  const encrypted = await encrypt(without);
  if (encrypted === null) {
    if (!s.wasRefused()) return false;
    s.note(`refused with ${s.refusalReason()}: KMIP 2.1 (4.16) says that it SHALL be provided`);
    s.forgive();
    return true;
  }
  const tag = encrypted.authenticatedEncryptionTag ?? none;
  s.note(`the server takes it, with a tag of ${tag.length} bytes`);
  return (
    s.ensure(
      local.same(encrypted.data ?? none, ciphertext),
      'the ciphertext is not the one OpenSSL computes',
    ) &&
    s.ensure(
      tag.length >= 4 && local.same(expected.subarray(0, tag.length), tag),
      'the tag is not the one OpenSSL computes',
    )
  );
}

async function symmetricEncryption(s: Session): Promise<void> {
  for (const cipher of SYMMETRIC) {
    // KMIP has no Block Cipher Mode for GCM-SIV.
    const area = cipher.row === 'AES-GCM-SIV' ? Area.VENDOR_COSMIAN : Area.ENCRYPTION;
    const p = cipher.parameters;
    let sent =
      `Register (${s.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, cipher.keyAlgorithm)} key ` +
      `of ${kit.keyBits(cipher.keyAlgorithm, cipher.keyBytes)} bits); Activate; ` +
      'Encrypt (';
    sent += `Cryptographic Algorithm ${s.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, p.cryptographicAlgorithm!)}`;
    if ((p.blockCipherMode ?? 0) !== 0) {
      sent += `, Block Cipher Mode ${s.enumName(Tag.BLOCK_CIPHER_MODE, p.blockCipherMode!)}`;
    }
    if ((p.paddingMethod ?? 0) !== 0) {
      sent += `, Padding Method ${s.enumName(Tag.PADDING_METHOD, p.paddingMethod!)}`;
    }
    sent +=
      `, IV/Counter/Nonce of ${cipher.ivBytes} bytes, ${cipher.plaintextBytes} bytes ` +
      "of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext";
    // [encryption/symmetric]
    // With a key that was registered, the server encrypts what OpenSSL gives with the same key, IV
    // and data, and decrypts it again.
    // It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC (PKCS#5
    // padding): AES-256 | and more.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
    // CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(45 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
    //   </RequestPayload>
    await s.check(area, cipher.row, cipher.variant, sent, symmetricCipher, cipher);
  }
  // What a server does then says something of it, and is no failure.
  // [encryption/aes-gcm]
  // With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes. Without
  // it, which KMIP says has to be given with GCM, it refuses, or gives the same ciphertext and that
  // tag, whole or its start.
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
  //     <Data type="ByteString" value="(45 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
  //   </RequestPayload>
  await s.check(
    Area.ENCRYPTION,
    'AES-GCM',
    'AES-256, without Tag Length',
    'Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length ' +
      '16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext ' +
      'and the tag are those OpenSSL computes',
    gcmWithoutTagLength,
  );
}

/**
 * Encrypts with one key and decrypts with the other, on the server.
 * `parameters` may be null.
 */
async function roundTrip(
  s: Session,
  encryptionKey: string,
  decryptionKey: string,
  parameters: Item | null,
): Promise<boolean> {
  const plaintext = kit.kitBytes(53, 32);
  const encrypted = await s.go(
    'Encrypt',
    new EncryptRequest({
      uniqueIdentifier: encryptionKey,
      cryptographicParameters: parameters,
      data: plaintext,
    }),
  );
  if (encrypted === null) {
    return false;
  }
  if (encrypted.data === null) {
    return s.failWrong('no Data');
  }
  const ciphertext = encrypted.data;
  if (!s.ensure(!local.same(ciphertext, plaintext), 'the data came back as it was sent')) {
    return false;
  }
  const iv = encrypted.ivCounterNonce;
  const tag = encrypted.authenticatedEncryptionTag;
  s.note(
    `${ciphertext.length} bytes of ciphertext for 32 of plaintext; ` +
      `IV/Counter/Nonce ${iv === null ? 'absent' : `${iv.length} bytes`}, tag ` +
      (tag === null ? 'absent' : `${tag.length} bytes`),
  );

  const decrypted = await s.go(
    'Decrypt',
    new DecryptRequest({
      uniqueIdentifier: decryptionKey,
      cryptographicParameters: parameters,
      data: ciphertext,
      ivCounterNonce: iv,
      authenticatedEncryptionTag: tag,
    }),
  );
  if (decrypted === null) {
    return false;
  }
  return s.ensure(
    decrypted.data !== null && local.same(decrypted.data, plaintext),
    'Decrypt returned other data',
  );
}

const H = HashingAlgorithm;
const RSA = CryptographicAlgorithm.RSA;

function rsaPadded(padding: number, hashing: number): CryptographicParametersFields {
  return kit.paddedFields(RSA, padding, hashing);
}

function oaep(hashing: number): CryptographicParametersFields {
  return rsaPadded(P.OAEP, hashing);
}

/** The same parameters with nothing of the mask. */
function maskless(parameters: CryptographicParametersFields): CryptographicParametersFields {
  return { ...parameters, maskGenerator: 0, maskGeneratorHashingAlgorithm: 0 };
}

/**
 * A check whose request leaves out the Mask Generator Hashing Algorithm,
 * with SHA-256 for the message. The standard says two things of it: SHA-1
 * (KMIP 2.1, 4.16), and SHA-256 in the test case CS-AC-M-2. Either is right,
 * and a note says which it is.
 */
async function withEitherMask(
  s: Session,
  body: (mask: number) => Promise<boolean>,
): Promise<boolean> {
  let mask: number = H.SHA_1;
  let passed = await body(mask);
  if (!passed) {
    const failure = s.setAside();
    if (failure?.kind !== Kind.WRONG) {
      s.putBack(failure);
      return false;
    }
    mask = H.SHA_256;
    passed = await body(mask);
  }
  if (passed) {
    s.note(
      'without a Mask Generator Hashing Algorithm this server takes ' +
        s.enumName(Tag.HASHING_ALGORITHM, mask),
    );
  }
  return passed;
}

/** A way of encrypting with RSA. */
interface RsaEncryption {
  row: string;
  variant: string;
  parameters: CryptographicParametersFields;
  /** What OpenSSL pads with: OAEP with this hash, or PKCS#1 v1.5 (0). */
  hash: number;
  /** The hash of the mask, if it is another. */
  mask?: number;
}

const RSA_ENCRYPTION = [
  { row: 'RSA-OAEP', variant: 'Hashing Algorithm SHA-1', parameters: oaep(H.SHA_1), hash: H.SHA_1 },
  {
    row: 'RSA-OAEP',
    variant: 'Hashing Algorithm SHA-256',
    parameters: oaep(H.SHA_256),
    hash: H.SHA_256,
  },
  {
    row: 'RSA-OAEP',
    variant: 'Hashing Algorithm SHA-384',
    parameters: oaep(H.SHA_384),
    hash: H.SHA_384,
  },
  {
    row: 'RSA-OAEP',
    variant: 'Hashing Algorithm SHA-512',
    parameters: oaep(H.SHA_512),
    hash: H.SHA_512,
  },
  {
    row: 'RSA PKCS#1 v1.5',
    variant: 'Padding Method PKCS1 v1.5',
    parameters: rsaPadded(P.PKCS1_V1_5, 0),
    hash: 0,
  },
];

async function rsaEncryptBothWays(s: Session, scheme: RsaEncryption): Promise<boolean> {
  const pair = await objects.registerRsa(s);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  const plaintext = kit.kitBytes(54, 32);
  const parameters = cryptographicParameters(scheme.parameters);
  const encrypted = await s.go(
    'Encrypt',
    new EncryptRequest({
      uniqueIdentifier: public_,
      cryptographicParameters: parameters,
      data: plaintext,
    }),
  );
  if (encrypted === null) {
    return false;
  }
  if (encrypted.data === null) {
    return s.failWrong('no Data');
  }
  const opened = local.rsaDecrypt(local.rsaKey(), scheme.hash, encrypted.data, scheme.mask);
  if (
    !s.ensure(
      opened !== null && local.same(opened, plaintext),
      'OpenSSL cannot decrypt what the server encrypted with these parameters',
    )
  ) {
    return false;
  }
  const ciphertext = local.ok(
    s,
    local.rsaEncrypt(local.rsaKey(), scheme.hash, plaintext, scheme.mask),
  );
  if (ciphertext === null) {
    return false;
  }
  const decrypted = await s.go(
    'Decrypt',
    new DecryptRequest({
      uniqueIdentifier: private_,
      cryptographicParameters: parameters,
      data: ciphertext,
    }),
  );
  if (decrypted === null) {
    return false;
  }
  return s.ensure(
    decrypted.data !== null && local.same(decrypted.data, plaintext),
    'Decrypt returned other data',
  );
}

async function oaepWithoutMask(s: Session): Promise<boolean> {
  const parameters = maskless(oaep(H.SHA_256));
  return await withEitherMask(s, (mask) =>
    rsaEncryptBothWays(s, { row: '', variant: '', parameters, hash: H.SHA_256, mask }),
  );
}

async function rsaHybrid(s: Session): Promise<boolean> {
  const pair = await objects.registerRsa(s);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  return await roundTrip(s, public_, private_, kit.padded(CryptographicAlgorithm.AES, 0, 0));
}

/** A key pair the server generates to encrypt with. */
interface EncryptionPair {
  variant: string;
  algorithm: number;
  curve: number;
  bits: number;
}

const ECIES_PAIRS = [
  { variant: 'P-256', algorithm: A.EC, curve: C.P_256, bits: 256 },
  { variant: 'P-384', algorithm: A.EC, curve: C.P_384, bits: 384 },
  { variant: 'P-521', algorithm: A.EC, curve: C.P_521, bits: 521 },
];

const X25519_PAIR = {
  variant: 'an X25519 pair',
  algorithm: A.ECDH,
  curve: C.CURVE25519,
  bits: 256,
};

async function pairRoundTrip(s: Session, pair: EncryptionPair): Promise<boolean> {
  const made = await kit.keyPair(
    s,
    pair.algorithm,
    pair.bits,
    pair.curve,
    CryptographicUsageMask.DECRYPT,
    CryptographicUsageMask.ENCRYPT,
  );
  if (made === null) {
    return false;
  }
  const [private_, public_] = made;
  return await roundTrip(s, public_, private_, null);
}

async function asymmetricEncryption(s: Session): Promise<void> {
  for (const scheme of RSA_ENCRYPTION) {
    // [encryption/rsa]
    // OpenSSL decrypts what the server encrypts with the public key, and the server decrypts with
    // the private one what OpenSSL encrypts.
    // It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm SHA-256 |
    // RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 | and more.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
    // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="OAEP"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.ENCRYPTION,
      scheme.row,
      scheme.variant,
      'Register an RSA-2048 pair made here; Activate; Encrypt with the public key ' +
        'and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private ' +
        'key',
      rsaEncryptBothWays,
      scheme,
    );
  }
  // [encryption/rsa-oaep]
  // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
  // the server took that one or the hash of OAEP.
  // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0 and
  // 2.1, 4.18 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="OAEP"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.ENCRYPTION,
    'RSA-OAEP',
    'SHA-256, without Mask Generator Hashing Algorithm',
    'The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256',
    oaepWithoutMask,
  );

  // KMIP does not say how data is encrypted with these keys: each product
  // has its own way.
  // [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
  // Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts with the
  // RSA one: Decrypt gives the data back.
  // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.VENDOR_COSMIAN,
    'RSA-OAEP with AES-128-GCM (hybrid)',
    'an RSA key, Cryptographic Algorithm AES',
    'Register an RSA-2048 pair; Activate; Encrypt with the public key ' +
      '(Cryptographic Algorithm AES); Decrypt with the private key',
    rsaHybrid,
  );
  for (const pair of ECIES_PAIRS) {
    // [vendor-cosmian/ecies]
    // Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not have:
    // Decrypt gives the data back.
    // It makes 3 checks: P-256 | P-384 | P-521.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0).
    // It sends, in KMIP 2.1, for P-256:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.VENDOR_COSMIAN,
      'ECIES (NIST curves)',
      pair.variant,
      'Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with ' +
        'the public key, no Cryptographic Parameters; Decrypt with the private key',
      pairRoundTrip,
      pair,
    );
  }
  // [vendor-cosmian/salsa-sealed-box-x25519]
  // Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have: Decrypt
  // gives the data back.
  // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="CreateKeyPair"/>
  //   <RequestPayload>
  //     <CommonAttributes>
  //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicDomainParameters>
  //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
  //       </CryptographicDomainParameters>
  //     </CommonAttributes>
  //     <PrivateKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-private"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Decrypt"/>
  //     </PrivateKeyAttributes>
  //     <PublicKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-public"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Encrypt"/>
  //     </PublicKeyAttributes>
  //   </RequestPayload>
  await s.check(
    Area.VENDOR_COSMIAN,
    'Salsa sealed box (X25519)',
    X25519_PAIR.variant,
    'Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with ' +
      'the public key, no Cryptographic Parameters; Decrypt with the private key',
    pairRoundTrip,
    X25519_PAIR,
  );
}

// ---- Sign and Signature Verify ------------------------------------------------
/**
 * Verifies with OpenSSL. An ECDSA signature may come as the two numbers
 * one after the other instead of as the usual DER structure. null only if
 * this side failed; else whether the signature is valid.
 */
function verifyHere(
  s: Session,
  key: KeyObject,
  hashing: number,
  scheme: local.RsaScheme,
  data: Buffer,
  signature: Buffer,
  mask: number = 0,
): boolean | null {
  if (local.verify(key, hashing, scheme, data, signature, mask)) {
    return true;
  }
  const half = signature.length / 2;
  if (key.asymmetricKeyType === 'ec' && half === local.ecCoordinate(key)) {
    const structure = sequence(
      integer(signature.subarray(0, half)),
      integer(signature.subarray(half)),
    );
    if (local.verify(key, hashing, scheme, data, structure)) {
      s.note('the ECDSA signature is r || s, not the DER structure');
      return true;
    }
  }
  return false;
}

/**
 * Says which signature scheme a signature the check did not expect is
 * valid under, if any of the usual ones.
 */
function whatItIs(s: Session, key: KeyObject, data: Buffer, signature: Buffer): string {
  const hashes = [H.SHA_1, H.SHA_256, H.SHA_384, H.SHA_512];
  const isRsa = key.asymmetricKeyType === 'rsa';
  const schemes = isRsa ? [local.RsaScheme.PKCS1, local.RsaScheme.PSS] : [local.RsaScheme.NONE];
  for (const scheme of schemes) {
    for (const hashing of hashes) {
      if (local.verify(key, hashing, scheme, data, signature)) {
        const name =
          scheme === local.RsaScheme.PKCS1
            ? 'RSA PKCS#1 v1.5 with '
            : scheme === local.RsaScheme.PSS
              ? 'RSASSA-PSS with '
              : 'ECDSA with ';
        return `it is a valid ${name}${s.enumName(Tag.HASHING_ALGORITHM, hashing)} signature`;
      }
    }
  }
  return (
    'it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 ' +
    'or SHA-512 either'
  );
}

/**
 * Signature Verify: the Validity Indicator, or null if it was not
 * answered (as `go()` says).
 */
async function signatureVerify(
  s: Session,
  step: string,
  public_: string,
  parameters: Item | null,
  data: Buffer,
  signature: Buffer,
): Promise<number | null> {
  const verified = await s.go(
    step,
    new SignatureVerifyRequest({
      uniqueIdentifier: public_,
      cryptographicParameters: parameters,
      data,
      signatureData: signature,
    }),
  );
  return verified !== null ? verified.validityIndicator : null;
}

/**
 * Signs on the server and verifies here, signs here and verifies on the
 * server, and checks that the server rejects a signature of other data.
 * `mask` is as in local.verify().
 */
async function signBothWays(
  s: Session,
  private_: string,
  public_: string,
  key: KeyObject,
  parameters: Item | null,
  hashing: number,
  scheme: local.RsaScheme,
  mask: number = 0,
): Promise<boolean> {
  const data = Buffer.from('the message both ends sign');
  const signed = await s.go(
    'Sign',
    new SignRequest({ uniqueIdentifier: private_, cryptographicParameters: parameters, data }),
  );
  if (signed === null) {
    return false;
  }
  if (signed.signatureData === null) {
    return s.failWrong('no Signature Data');
  }
  const valid = verifyHere(s, key, hashing, scheme, data, signed.signatureData, mask);
  if (valid === null) {
    return false;
  }
  if (!valid) {
    return s.failWrong(
      "OpenSSL does not accept the server's signature for these parameters; " +
        whatItIs(s, key, data, signed.signatureData),
    );
  }

  const signature = local.ok(s, local.sign(key, hashing, scheme, data, mask));
  if (signature === null) {
    return false;
  }
  let indicator = await signatureVerify(
    s,
    'Signature Verify',
    public_,
    parameters,
    data,
    signature,
  );
  if (
    indicator === null ||
    !s.ensure(
      indicator === ValidityIndicator.VALID,
      `a signature made by OpenSSL gives ${validityText(indicator)}`,
    )
  ) {
    return false;
  }
  indicator = await signatureVerify(
    s,
    'Signature Verify of other data',
    public_,
    parameters,
    Buffer.from('another message'),
    signature,
  );
  return invalidOrRefused(s, indicator !== null, indicator || 0, 'a signature of other data');
}

/**
 * Signs and verifies on the server with a key it generated; with `here`,
 * OpenSSL verifies the signature too, with the public key the server
 * returns. `parameters` may be null.
 */
export async function serverSignature(
  s: Session,
  private_: string,
  public_: string,
  parameters: Item | null,
  here: boolean,
): Promise<boolean> {
  const data = Buffer.from('the message the server signs');
  const signed = await s.go(
    'Sign',
    new SignRequest({ uniqueIdentifier: private_, cryptographicParameters: parameters, data }),
  );
  if (signed === null) {
    return false;
  }
  const signature = signed.signatureData;
  if (signature === null) {
    return s.failWrong('no Signature Data');
  }
  s.note(`a signature of ${signature.length} bytes`);
  if (here) {
    const spki = await kit.publicKeyInfo(s, public_);
    if (spki === null) {
      return false;
    }
    const key = local.ok(s, local.publicKeyFromDer(spki));
    if (key === null) {
      return false;
    }
    const valid = local.ok(s, local.verify(key, 0, local.RsaScheme.NONE, data, signature));
    if (valid === null || !s.ensure(valid, "OpenSSL does not accept the server's signature")) {
      return false;
    }
  }
  let indicator = await signatureVerify(
    s,
    'Signature Verify',
    public_,
    parameters,
    data,
    signature,
  );
  if (
    indicator === null ||
    !s.ensure(
      indicator === ValidityIndicator.VALID,
      `the server's own signature gives ${validityText(indicator)}`,
    )
  ) {
    return false;
  }
  indicator = await signatureVerify(
    s,
    'Signature Verify of other data',
    public_,
    parameters,
    Buffer.from('another message'),
    signature,
  );
  return invalidOrRefused(s, indicator !== null, indicator || 0, 'a signature of other data');
}

/** Signs and verifies the digest of a message instead of the message. */
async function digested(
  s: Session,
  private_: string,
  public_: string,
  key: KeyObject,
  parameters: Item,
  scheme: local.RsaScheme,
): Promise<boolean> {
  const data = Buffer.from('the message whose digest is signed');
  const digest = local.ok(s, local.hashed(H.SHA_256, data));
  if (digest === null) {
    return false;
  }
  const signed = await s.go(
    'Sign',
    new SignRequest({
      uniqueIdentifier: private_,
      cryptographicParameters: parameters,
      digestedData: digest,
    }),
  );
  if (signed === null) {
    return false;
  }
  if (signed.signatureData === null) {
    return s.failWrong('no Signature Data');
  }
  const valid = verifyHere(s, key, H.SHA_256, scheme, data, signed.signatureData);
  if (
    valid === null ||
    !s.ensure(valid, 'OpenSSL does not accept the signature as one of the message with that digest')
  ) {
    return false;
  }
  const signature = local.ok(s, local.sign(key, H.SHA_256, scheme, data));
  if (signature === null) {
    return false;
  }
  const verified = await s.go(
    'Signature Verify',
    new SignatureVerifyRequest({
      uniqueIdentifier: public_,
      cryptographicParameters: parameters,
      digestedData: digest,
      signatureData: signature,
    }),
  );
  if (verified === null) {
    return false;
  }
  return s.ensure(
    verified.validityIndicator === ValidityIndicator.VALID,
    `a valid signature gives ${validityText(verified.validityIndicator)}`,
  );
}

function bySignatureAlgorithm(algorithm: number): CryptographicParametersFields {
  return { digitalSignatureAlgorithm: algorithm };
}

function ecdsa(hashing: number): CryptographicParametersFields {
  return { hashingAlgorithm: hashing, cryptographicAlgorithm: A.ECDSA };
}

/**
 * A signature scheme with a key made here. `curve` is null for RSA, or
 * the curve of the EC key.
 */
interface SignatureCase {
  row: string;
  variant: string;
  curve: local.Curve | null;
  parameters: CryptographicParametersFields;
  hash: number;
  scheme: local.RsaScheme;
}

const D = DigitalSignatureAlgorithm;
const PSS = local.RsaScheme.PSS;
const PKCS1 = local.RsaScheme.PKCS1;
const NO_SCHEME = local.RsaScheme.NONE;

function paddingAndHash(padding: string): string {
  return `Padding Method ${padding} and Hashing Algorithm`;
}

const RSA_SIGNATURES = [
  {
    row: 'RSASSA-PSS, SHA-256',
    variant: paddingAndHash('PSS'),
    curve: null,
    parameters: rsaPadded(P.PSS, H.SHA_256),
    hash: H.SHA_256,
    scheme: PSS,
  },
  {
    row: 'RSASSA-PSS, SHA-256',
    variant: 'Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm',
    curve: null,
    parameters: {
      ...rsaPadded(P.PSS, H.SHA_256),
      paddingMethod: 0,
      cryptographicAlgorithm: 0,
      digitalSignatureAlgorithm: D.RSASSA_PSS,
    },
    hash: H.SHA_256,
    scheme: PSS,
  },
  {
    row: 'RSASSA-PSS, SHA-384',
    variant: paddingAndHash('PSS'),
    curve: null,
    parameters: rsaPadded(P.PSS, H.SHA_384),
    hash: H.SHA_384,
    scheme: PSS,
  },
  {
    row: 'RSASSA-PSS, SHA-512',
    variant: paddingAndHash('PSS'),
    curve: null,
    parameters: rsaPadded(P.PSS, H.SHA_512),
    hash: H.SHA_512,
    scheme: PSS,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-1',
    variant: paddingAndHash('PKCS1 v1.5'),
    curve: null,
    parameters: rsaPadded(P.PKCS1_V1_5, H.SHA_1),
    hash: H.SHA_1,
    scheme: PKCS1,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-256',
    variant: paddingAndHash('PKCS1 v1.5'),
    curve: null,
    parameters: rsaPadded(P.PKCS1_V1_5, H.SHA_256),
    hash: H.SHA_256,
    scheme: PKCS1,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-256',
    variant: 'Digital Signature Algorithm SHA-256 with RSA Encryption',
    curve: null,
    parameters: bySignatureAlgorithm(D.SHA_256_WITH_RSA_ENCRYPTION),
    hash: H.SHA_256,
    scheme: PKCS1,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-384',
    variant: paddingAndHash('PKCS1 v1.5'),
    curve: null,
    parameters: rsaPadded(P.PKCS1_V1_5, H.SHA_384),
    hash: H.SHA_384,
    scheme: PKCS1,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-384',
    variant: 'Digital Signature Algorithm SHA-384 with RSA Encryption',
    curve: null,
    parameters: bySignatureAlgorithm(D.SHA_384_WITH_RSA_ENCRYPTION),
    hash: H.SHA_384,
    scheme: PKCS1,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-512',
    variant: paddingAndHash('PKCS1 v1.5'),
    curve: null,
    parameters: rsaPadded(P.PKCS1_V1_5, H.SHA_512),
    hash: H.SHA_512,
    scheme: PKCS1,
  },
  {
    row: 'RSA PKCS#1 v1.5, SHA-512',
    variant: 'Digital Signature Algorithm SHA-512 with RSA Encryption',
    curve: null,
    parameters: bySignatureAlgorithm(D.SHA_512_WITH_RSA_ENCRYPTION),
    hash: H.SHA_512,
    scheme: PKCS1,
  },
];

const ALGORITHM_AND_HASH = 'Cryptographic Algorithm ECDSA and Hashing Algorithm';

const EC_SIGNATURES = [
  {
    row: 'ECDSA P-256, SHA-256',
    variant: ALGORITHM_AND_HASH,
    curve: local.Curve.P256,
    parameters: ecdsa(H.SHA_256),
    hash: H.SHA_256,
    scheme: NO_SCHEME,
  },
  {
    row: 'ECDSA P-256, SHA-256',
    variant: 'Digital Signature Algorithm ECDSA with SHA256',
    curve: local.Curve.P256,
    parameters: bySignatureAlgorithm(D.ECDSA_WITH_SHA256),
    hash: H.SHA_256,
    scheme: NO_SCHEME,
  }, // The Cryptographic Parameters of this one are a structure with nothing
  // inside, as in the Rust verifier.
  {
    row: 'ECDSA P-256, SHA-256',
    variant: 'no Cryptographic Parameters',
    curve: local.Curve.P256,
    parameters: {},
    hash: H.SHA_256,
    scheme: NO_SCHEME,
  },
  {
    row: 'ECDSA P-384, SHA-384',
    variant: ALGORITHM_AND_HASH,
    curve: local.Curve.P384,
    parameters: ecdsa(H.SHA_384),
    hash: H.SHA_384,
    scheme: NO_SCHEME,
  },
  {
    row: 'ECDSA P-384, SHA-384',
    variant: 'Digital Signature Algorithm ECDSA with SHA384',
    curve: local.Curve.P384,
    parameters: bySignatureAlgorithm(D.ECDSA_WITH_SHA384),
    hash: H.SHA_384,
    scheme: NO_SCHEME,
  },
  {
    row: 'ECDSA P-521, SHA-512',
    variant: ALGORITHM_AND_HASH,
    curve: local.Curve.P521,
    parameters: ecdsa(H.SHA_512),
    hash: H.SHA_512,
    scheme: NO_SCHEME,
  },
  {
    row: 'ECDSA P-521, SHA-512',
    variant: 'Digital Signature Algorithm ECDSA with SHA512',
    curve: local.Curve.P521,
    parameters: bySignatureAlgorithm(D.ECDSA_WITH_SHA512),
    hash: H.SHA_512,
    scheme: NO_SCHEME,
  },
  {
    row: 'ECDSA secp256k1, SHA-256',
    variant: ALGORITHM_AND_HASH,
    curve: local.Curve.K256,
    parameters: ecdsa(H.SHA_256),
    hash: H.SHA_256,
    scheme: NO_SCHEME,
  },
];

async function signWithLocalKey(s: Session, wanted: SignatureCase): Promise<boolean> {
  let key: KeyObject;
  let pair: [string, string] | null;
  if (wanted.curve === null) {
    pair = await objects.registerRsa(s);
    if (pair === null) {
      return false;
    }
    key = local.rsaKey();
  } else {
    pair = await objects.registerEc(s, wanted.curve);
    if (pair === null) {
      return false;
    }
    key = local.ecKey(wanted.curve);
  }
  const [private_, public_] = pair;
  return await signBothWays(
    s,
    private_,
    public_,
    key,
    cryptographicParameters(wanted.parameters),
    wanted.hash,
    wanted.scheme,
  );
}

/** A signature algorithm the server makes the keys of. */
interface ServerSigner {
  row: string;
  variant: string;
  algorithm: number;
  /** 0: no Cryptographic Length */
  bits: number;
  /** Whether OpenSSL verifies the signature too. */
  here: boolean;
  /** Whether the algorithm goes as its number, unchecked. */
  byValue: boolean;
}

async function signWithServerKey(s: Session, signer: ServerSigner): Promise<boolean> {
  const made = signer.byValue
    ? await kit.keyPairByValue(s, signer.algorithm, signer.bits, 0, SIGN, VERIFY)
    : await kit.keyPair(s, signer.algorithm, signer.bits, 0, SIGN, VERIFY);
  if (made === null) {
    return false;
  }
  const [private_, public_] = made;
  return await serverSignature(s, private_, public_, null, signer.here);
}

async function digestedRsa(s: Session): Promise<boolean> {
  const pair = await objects.registerRsa(s);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  return await digested(
    s,
    private_,
    public_,
    local.rsaKey(),
    kit.padded(CryptographicAlgorithm.RSA, P.PSS, H.SHA_256),
    PSS,
  );
}

async function digestedRsaPkcs1(s: Session): Promise<boolean> {
  const pair = await objects.registerRsa(s);
  if (pair === null) {
    return false;
  }
  const parameters = cryptographicParameters({
    ...rsaPadded(P.PKCS1_V1_5, H.SHA_256),
    digitalSignatureAlgorithm: D.SHA_256_WITH_RSA_ENCRYPTION,
  });
  return await digested(s, ...pair, local.rsaKey(), parameters, PKCS1);
}

async function digestedEc(s: Session): Promise<boolean> {
  const curve = local.Curve.P256;
  const pair = await objects.registerEc(s, curve);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  return await digested(
    s,
    private_,
    public_,
    local.ecKey(curve),
    kit.padded(CryptographicAlgorithm.ECDSA, 0, H.SHA_256),
    NO_SCHEME,
  );
}

const EDWARDS = [
  {
    row: 'Ed25519',
    variant: 'a pair the server generates',
    algorithm: A.ED25519,
    bits: 256,
    here: true,
    byValue: false,
  },
  {
    row: 'Ed448',
    variant: 'a pair the server generates',
    algorithm: A.ED448,
    bits: 456,
    here: true,
    byValue: false,
  },
];

const POST_QUANTUM = [
  {
    row: 'ML-DSA-65',
    variant: 'by name',
    algorithm: A.ML_DSA_65,
    bits: 0,
    here: false,
    byValue: false,
  },
  {
    row: 'ML-DSA-65',
    variant: BY_VALUE,
    algorithm: A.ML_DSA_65,
    bits: 0,
    here: false,
    byValue: true,
  },
  {
    row: 'SLH-DSA-SHA2-128s',
    variant: 'by name',
    algorithm: A.SLH_DSA_SHA2_128S,
    bits: 0,
    here: false,
    byValue: false,
  },
  {
    row: 'SLH-DSA-SHA2-128s',
    variant: BY_VALUE,
    algorithm: A.SLH_DSA_SHA2_128S,
    bits: 0,
    here: false,
    byValue: true,
  },
];

interface JwsSigner {
  row: string;
  name: string;
  algorithm: number;
  bits: number;
  curve: number;
}

const JWS: JwsSigner[] = [
  { row: 'JWS: RS256', name: 'RS256', algorithm: A.RSA, bits: 2048, curve: 0 },
  { row: 'JWS: PS256', name: 'PS256', algorithm: A.RSA, bits: 2048, curve: 0 },
  { row: 'JWS: ES256', name: 'ES256', algorithm: A.EC, bits: 256, curve: RecommendedCurve.P_256 },
  { row: 'JWS: EdDSA (Ed25519)', name: 'EdDSA', algorithm: A.ED25519, bits: 256, curve: 0 },
];

/** What the library itself gave, or null if it failed at `step`. */
async function ofTheLibrary<T>(
  s: Session,
  step: string,
  call: (client: Client) => Promise<T>,
): Promise<T | null> {
  const client = await s.client();
  if (client === null) return null;
  try {
    return await call(client);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (isTransportFailure(error.kind)) await s.reconnect();
    s.failStep(step, error);
    return null;
  }
}

/** The signature of a token through the library, which verifies it before it gives it. */
async function signToken(s: Session, signer: JwsSigner): Promise<boolean> {
  const { algorithm, bits, curve, name } = signer;
  const pair = await kit.keyPair(s, algorithm, bits, curve, SIGN, VERIFY);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  const key = await ofTheLibrary(s, 'Read the public key', (client) =>
    JwsKey.read(client, public_, name),
  );
  if (key === null) {
    return false;
  }
  const token = Buffer.from('eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ');
  const signed = await ofTheLibrary(s, 'Sign', (client) => key.sign(client, private_, token));
  return signed !== null;
}

async function pssWithoutMask(s: Session): Promise<boolean> {
  const parameters = cryptographicParameters(maskless(rsaPadded(P.PSS, H.SHA_256)));
  return await withEitherMask(s, async (mask) => {
    const pair = await objects.registerRsa(s);
    return (
      pair !== null &&
      (await signBothWays(s, ...pair, local.rsaKey(), parameters, H.SHA_256, PSS, mask))
    );
  });
}

async function signatures(s: Session): Promise<void> {
  for (const kase of RSA_SIGNATURES) {
    // [signatures/rsa]
    // OpenSSL verifies what the server signs with an RSA key that was registered, and the server
    // what OpenSSL signs. A signature of other data is not Valid.
    // It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
    // RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
    // RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512: Padding
    // Method PSS and Hashing Algorithm | and more.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm (in
    // the others change CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm,
    // MaskGenerator, MaskGeneratorHashingAlgorithm and more):
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(26 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.SIGNATURE,
      kase.row,
      kase.variant,
      'Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; ' +
        'sign with OpenSSL and Signature Verify; Signature Verify of other data',
      signWithLocalKey,
      kase,
    );
  }
  // [signatures/rsassa-pss-without-the-hash-of-the-mask]
  // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
  // the server took that one or the hash of the signature.
  // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
  // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="PSS"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <SaltLength type="Integer" value="32"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(26 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.SIGNATURE,
    'RSASSA-PSS, SHA-256',
    'without Mask Generator Hashing Algorithm',
    'The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256',
    pssWithoutMask,
  );
  for (const kase of EC_SIGNATURES) {
    // [signatures/ec]
    // OpenSSL verifies what the server signs with an EC key that was registered, and the server
    // what OpenSSL signs. A signature of other data is not Valid.
    // It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing Algorithm
    // | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ECDSA P-256, SHA-256:
    // no Cryptographic Parameters | ECDSA P-384, SHA-384: Cryptographic Algorithm ECDSA and Hashing
    // Algorithm | and more.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
    // Algorithm (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
    // HashingAlgorithm):
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(26 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.SIGNATURE,
      kase.row,
      kase.variant,
      'Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign ' +
        'with OpenSSL and Signature Verify; Signature Verify of other data',
      signWithLocalKey,
      kase,
    );
  }

  for (const signer of EDWARDS) {
    // [signatures/edwards-curves]
    // OpenSSL verifies the signature with the public key of a pair that the server made. The key
    // says how to sign: the request has no parameters.
    // It makes 2 checks: Ed25519 | Ed448.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1, for Ed25519:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Data type="ByteString" value="(28 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.SIGNATURE,
      signer.row,
      signer.variant,
      'Create Key Pair (the algorithm); Activate; Sign with no Cryptographic ' +
        'Parameters; Get the public key and verify with OpenSSL; Signature Verify ' +
        '(valid, then other data)',
      signWithServerKey,
      signer,
    );
  }

  // [signatures/digested-data/rsassa-pss]
  // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
  // the signature over the message.
  // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
  // 6.1.56 in 2.1, 6.1.63 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="PSS"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <SaltLength type="Integer" value="32"/>
  //       <MaskGenerator type="Enumeration" value="MGF1"/>
  //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
  //     </CryptographicParameters>
  //     <DigestedData type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.SIGNATURE,
    'Digested Data (RSASSA-PSS, SHA-256)',
    'the digest computed here',
    'Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the ' +
      'message; PSS, SHA-256); verify with OpenSSL over the message; Signature ' +
      'Verify (Digested Data)',
    digestedRsa,
  );
  // [signatures/digested-data/rsa-pkcs-1-v1-5]
  // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
  // the signature over the message.
  // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
  // 6.1.56 in 2.1, 6.1.63 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //     </CryptographicParameters>
  //     <DigestedData type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.SIGNATURE,
    'Digested Data (RSA PKCS#1 v1.5, SHA-256)',
    'the digest computed here',
    'Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; ' +
      'PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL ' +
      'over the message; Signature Verify (Digested Data)',
    digestedRsaPkcs1,
  );
  // [signatures/digested-data/ecdsa]
  // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
  // the signature over the message.
  // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
  // 6.1.56 in 2.1, 6.1.63 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
  //     </CryptographicParameters>
  //     <DigestedData type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.SIGNATURE,
    'Digested Data (ECDSA P-256, SHA-256)',
    'the digest computed here',
    'Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the ' +
      'message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature ' +
      'Verify (Digested Data)',
    digestedEc,
  );

  for (const signer of POST_QUANTUM) {
    // [signatures/post-quantum]
    // A signature of a pair that the server made is Valid for its data, and is not for other data.
    // In KMIP 2.x the algorithm has no name: a check sends the number it has in 3.0.
    // It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this version's
    // message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0 value, in this
    // version's message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0).
    // It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's message (in
    // the others change CryptographicAlgorithm, Name, NameType, NameValue):
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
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
      Area.SIGNATURE,
      signer.row,
      signer.variant,
      `Create Key Pair (${signer.row}); Activate; Sign with no Cryptographic Parameters; ` +
        'Signature Verify (valid, then other data)',
      signWithServerKey,
      signer,
    );
  }

  for (const signer of JWS) {
    // [signing-tokens/generated-pair]
    // With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of a JSON
    // Web Token of that algorithm: OpenSSL verifies it with the public key.
    // It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in
    // 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
    // CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator and
    // more):
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(39 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.TOKENS,
      signer.row,
      'a pair the server generates',
      'Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md ' +
        'gives); verify with OpenSSL the signature as JWS writes it',
      signToken,
      signer,
    );
  }
}

// ---- MAC and MAC Verify -------------------------------------------------------
/**
 * MAC Verify of the right data, and then of other data. `parameters` may
 * be null.
 */
async function macVerify(
  s: Session,
  identifier: string,
  data: Buffer,
  mac: Buffer,
  parameters: Item | null,
): Promise<boolean> {
  const verified = await s.go(
    'MAC Verify',
    new MacVerifyRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: parameters,
      data,
      macData: mac,
    }),
  );
  if (
    verified === null ||
    !s.ensure(
      verified.validityIndicator === ValidityIndicator.VALID,
      `a valid MAC gives ${validityText(verified.validityIndicator)}`,
    )
  ) {
    return false;
  }
  const answer = await s.go(
    'MAC Verify of other data',
    new MacVerifyRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: parameters,
      data: Buffer.from('other data'),
      macData: mac,
    }),
  );
  return invalidOrRefused(
    s,
    answer !== null,
    answer !== null ? answer.validityIndicator : 0,
    'the MAC of other data',
  );
}

/** MAC: the code, which the response must have. */
async function macOf(
  s: Session,
  identifier: string,
  data: Buffer,
  parameters: Item | null,
): Promise<Buffer | null> {
  const answer = await s.go(
    'MAC',
    new MacRequest({ uniqueIdentifier: identifier, cryptographicParameters: parameters, data }),
  );
  if (answer === null) {
    return null;
  }
  if (answer.macData === null) {
    s.failWrong('no MAC Data');
    return null;
  }
  return answer.macData;
}

interface HmacRow {
  row: string;
  algorithm: number;
  hash: number;
}

const HMACS = [
  { row: 'HMAC-MD5', algorithm: A.HMAC_MD5, hash: H.MD5 },
  { row: 'HMAC-SHA1', algorithm: A.HMAC_SHA1, hash: H.SHA_1 },
  { row: 'HMAC-SHA224', algorithm: A.HMAC_SHA224, hash: H.SHA_224 },
  { row: 'HMAC-SHA256', algorithm: A.HMAC_SHA256, hash: H.SHA_256 },
  { row: 'HMAC-SHA384', algorithm: A.HMAC_SHA384, hash: H.SHA_384 },
  { row: 'HMAC-SHA512', algorithm: A.HMAC_SHA512, hash: H.SHA_512 },
  { row: 'HMAC-SHA3-224', algorithm: A.HMAC_SHA3_224, hash: H.SHA3_224 },
  { row: 'HMAC-SHA3-256', algorithm: A.HMAC_SHA3_256, hash: H.SHA3_256 },
  { row: 'HMAC-SHA3-384', algorithm: A.HMAC_SHA3_384, hash: H.SHA3_384 },
  { row: 'HMAC-SHA3-512', algorithm: A.HMAC_SHA3_512, hash: H.SHA3_512 },
];

/** How the request says which HMAC it wants. */
const HmacNaming = {
  BY_ALGORITHM: 'Cryptographic Algorithm in the parameters',
  BY_KEY: "no Cryptographic Parameters: the key's algorithm",
  BY_HASH: 'Hashing Algorithm in the parameters',
} as const;
type HmacNaming = (typeof HmacNaming)[keyof typeof HmacNaming];

async function hmacBothWays(s: Session, wanted: [HmacRow, HmacNaming]): Promise<boolean> {
  const [hmac, naming] = wanted;
  let parameters: Item | null = null;
  if (naming === HmacNaming.BY_ALGORITHM) {
    parameters = kit.padded(hmac.algorithm, 0, 0);
  } else if (naming === HmacNaming.BY_HASH) {
    parameters = kit.padded(0, 0, hmac.hash);
  }
  const material = kit.kitBytes(60, 32);
  const identifier = await kit.registerSymmetric(s, hmac.algorithm, material, MAC_USAGE);
  if (identifier === null) {
    return false;
  }
  const data = Buffer.from('the data both ends authenticate');
  const mac = await macOf(s, identifier, data, parameters);
  if (mac === null) {
    return false;
  }
  const expected = local.hmac(hmac.hash, material, data);
  if (expected === null) {
    return s.failWrong('this OpenSSL does not have the hash');
  }
  if (
    !s.ensure(
      local.same(mac, expected),
      `MAC Data is ${kit.hexOf(mac)}, OpenSSL computes ${kit.hexOf(expected)}`,
    )
  ) {
    return false;
  }
  return await macVerify(s, identifier, data, expected, parameters);
}

async function cmacBothWays(s: Session, size: number): Promise<boolean> {
  const material = kit.kitBytes(61, size);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    MAC_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const data = Buffer.from('the data both ends authenticate');
  const parameters = kit.mode(CryptographicAlgorithm.AES, M.CMAC, 0);
  const mac = await macOf(s, identifier, data, parameters);
  if (mac === null) {
    return false;
  }
  const expected = local.ok(s, local.cmac(material, data));
  if (
    expected === null ||
    !s.ensure(
      local.same(mac, expected),
      `MAC Data is ${kit.hexOf(mac)}, OpenSSL computes ${kit.hexOf(expected)}`,
    )
  ) {
    return false;
  }
  return await macVerify(s, identifier, data, expected, parameters);
}

async function gmac(s: Session): Promise<boolean> {
  const material = kit.kitBytes(62, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    MAC_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const data = Buffer.from('the data both ends authenticate');
  const parameters = kit.mode(CryptographicAlgorithm.AES, M.GCM, 0);
  const mac = await macOf(s, identifier, data, parameters);
  if (
    mac === null ||
    !s.ensure(mac.length === 28, `MAC Data has ${mac.length} bytes, expected IV (12) and tag (16)`)
  ) {
    return false;
  }
  const [iv, tag] = [mac.subarray(0, 12), mac.subarray(12, 28)];
  // GMAC is GCM over no plaintext, with the data as additional data.
  const sealed = local.ok(s, local.seal('aes-256-gcm', material, iv, data, Buffer.alloc(0)));
  if (
    sealed === null ||
    !s.ensure(local.same(tag, sealed[1]), 'the tag is not the GMAC OpenSSL computes')
  ) {
    return false;
  }
  return await macVerify(s, identifier, data, mac, parameters);
}

async function macs(s: Session): Promise<void> {
  for (const hmac of HMACS) {
    for (const naming of Object.values(HmacNaming)) {
      // [macs/hmac]
      // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for
      // it and not for other data. The algorithm is said in one of three ways.
      // It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters | HMAC-MD5: no
      // Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing Algorithm in the
      // parameters | HMAC-SHA1: Cryptographic Algorithm in the parameters | and more.
      // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33
      // in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
      // It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters (in the
      // others change CryptographicAlgorithm, CryptographicParameters, HashingAlgorithm):
      //   <Operation type="Enumeration" value="MAC"/>
      //   <RequestPayload>
      //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
      //     <CryptographicParameters>
      //       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
      //     </CryptographicParameters>
      //     <Data type="ByteString" value="(31 bytes)"/>
      //   </RequestPayload>
      await s.check(
        Area.MAC,
        hmac.row,
        naming,
        'Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with ' +
          'OpenSSL; MAC Verify (valid, then other data)',
        hmacBothWays,
        [hmac, naming],
      );
    }
  }

  for (const size of [16, 24, 32]) {
    // [macs/aes-cmac]
    // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for it
    // and not for other data.
    // It makes 3 checks: AES-128 | AES-192 | AES-256.
    // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
    // 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for AES-128:
    //   <Operation type="Enumeration" value="MAC"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="CMAC"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(31 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.MAC,
      'AES-CMAC',
      `AES-${size * 8}`,
      'Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block ' +
        'Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data)',
      cmacBothWays,
      size,
    );
  }

  // [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
  // Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place for
  // it: OpenSSL computes the same tag with that IV.
  // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
  // 2.1, 6.1.39 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="MAC"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(31 bytes)"/>
  //   </RequestPayload>
  await s.check(
    // The answer of MAC has no place for an IV: where it goes is its own.
    Area.VENDOR_COSMIAN,
    'AES-GMAC, the IV before the tag',
    'AES-256',
    'Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block ' +
      'Cipher Mode GCM); check IV || tag with OpenSSL; MAC Verify (valid, then other ' +
      'data)',
    gmac,
  );
}

// ---- Hash ---------------------------------------------------------------------
const HASHES = [
  ['MD5', H.MD5],
  ['SHA-1', H.SHA_1],
  ['SHA-224', H.SHA_224],
  ['SHA-256', H.SHA_256],
  ['SHA-384', H.SHA_384],
  ['SHA-512', H.SHA_512],
  ['SHA-512/224', H.SHA_512_224],
  ['SHA-512/256', H.SHA_512_256],
  ['SHA3-224', H.SHA3_224],
  ['SHA3-256', H.SHA3_256],
  ['SHA3-384', H.SHA3_384],
  ['SHA3-512', H.SHA3_512],
  ['RIPEMD-160', H.RIPEMD_160],
] as const;

async function hashOneRequest(s: Session, algorithm: number): Promise<boolean> {
  const data = Buffer.from('The quick brown fox jumps over the lazy dog');
  const hashed = await s.go(
    'Hash',
    new HashRequest({ cryptographicParameters: kit.padded(0, 0, algorithm), data }),
  );
  if (hashed === null) {
    return false;
  }
  if (hashed.data === null) {
    return s.failWrong('no Data');
  }
  const expected = local.hashed(algorithm, data);
  if (expected === null) {
    s.note('this OpenSSL does not have the algorithm: the digest is not compared');
    return true;
  }
  return s.ensure(
    local.same(hashed.data, expected),
    `the digest is ${kit.hexOf(hashed.data)}, OpenSSL computes ` + kit.hexOf(expected),
  );
}

async function hashes(s: Session): Promise<void> {
  for (const [row, algorithm] of HASHES) {
    // [hashes/one-request]
    // The hash is the one that OpenSSL computes of the same data.
    // It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
    // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm Enumeration
    // (11.21 in 2.0 and 2.1, 11.23 in 3.0).
    // It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
    //   <Operation type="Enumeration" value="Hash"/>
    //   <RequestPayload>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="MD5"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(43 bytes)"/>
    //   </RequestPayload>
    await s.check(
      Area.HASH,
      row,
      'one request',
      'Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL',
      hashOneRequest,
      algorithm,
    );
  }
}

// ---- Derive Key ---------------------------------------------------------------
/** A Derivation Parameters structure. What is null is left out. */
function derivationParameters(
  cryptographic: CryptographicParametersFields | null,
  initializationVector: Buffer | null,
  derivationData: Buffer | null,
  salt: Buffer | null,
  iterationCount: number | null,
): Item {
  const item = Item.structure(Tag.DERIVATION_PARAMETERS);
  if (cryptographic !== null) {
    item.add(cryptographicParameters(cryptographic));
  }
  if (initializationVector !== null) {
    item.add(Item.bytes(Tag.INITIALIZATION_VECTOR, initializationVector));
  }
  if (derivationData !== null) {
    item.add(Item.bytes(Tag.DERIVATION_DATA, derivationData));
  }
  if (salt !== null) {
    item.add(Item.bytes(Tag.SALT, salt));
  }
  if (iterationCount !== null) {
    item.add(Item.integer(Tag.ITERATION_COUNT, iterationCount));
  }
  return item;
}

/** Derive Key: an AES key of `bits` bits from `base`; its bytes. */
async function derive(
  s: Session,
  base: string,
  method: number,
  parameters: Item,
  bits: number,
): Promise<Buffer | null> {
  const derived = await s.go(
    'Derive Key',
    new DeriveKeyRequest({
      objectType: ObjectType.SYMMETRIC_KEY,
      uniqueIdentifiers: [base],
      derivationMethod: method,
      derivationParameters: parameters,
      attributes: kit.keyAttributes(CryptographicAlgorithm.AES, bits, CIPHER_USAGE),
    }),
  );
  if (derived === null) {
    return null;
  }
  s.track(derived.uniqueIdentifier);
  return await kit.getBytes(s, String(derived.uniqueIdentifier));
}

/** A 256-bit AES key the check knows, allowed to derive keys. */
async function derivationBase(s: Session, material: Buffer): Promise<string | null> {
  return await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CryptographicUsageMask.DERIVE_KEY | CIPHER_USAGE,
  );
}

async function derivePbkdf2(s: Session, hashing: number): Promise<boolean> {
  // Not a credential: the input of the PBKDF2 check, known on both sides
  // so that the key the server derives can be compared. SonarCloud S2068.
  const password = Buffer.from('correct horse battery staple');
  // NOSONAR
  const base = await operations.registerPassword(s, password);
  if (base === null) {
    return false;
  }
  const salt = kit.kitBytes(70, 16);
  const parameters = derivationParameters({ hashingAlgorithm: hashing }, null, null, salt, 1000);
  const key = await derive(s, base, DerivationMethod.PBKDF2, parameters, 256);
  if (key === null) {
    return false;
  }
  const expected = local.pbkdf2(hashing, password, salt, 1000, 32);
  return s.ensure(
    expected !== null && local.same(key, expected),
    'the derived key is not what OpenSSL derives',
  );
}

async function deriveHkdf(s: Session, hashing: number): Promise<boolean> {
  const material = kit.kitBytes(71, 32);
  const base = await derivationBase(s, material);
  if (base === null) {
    return false;
  }
  const salt = kit.kitBytes(72, 16);
  const info = Buffer.from('kmipkit-interop');
  const parameters = derivationParameters({ hashingAlgorithm: hashing }, null, info, salt, null);
  const key = await derive(s, base, DerivationMethod.HKDF, parameters, 256);
  if (key === null) {
    return false;
  }
  const expected = local.ok(s, local.hkdf(hashing, material, salt, info, 32));
  if (expected === null) {
    return false;
  }
  return s.ensure(local.same(key, expected), 'the derived key is not what OpenSSL derives');
}

async function deriveHash(s: Session): Promise<boolean> {
  const material = kit.kitBytes(73, 32);
  const base = await derivationBase(s, material);
  if (base === null) {
    return false;
  }
  const parameters = derivationParameters({ hashingAlgorithm: H.SHA_256 }, null, null, null, null);
  const key = await derive(s, base, DerivationMethod.HASH, parameters, 128);
  if (key === null) {
    return false;
  }
  const expected = local.ok(s, local.hashed(H.SHA_256, material));
  if (expected === null) {
    return false;
  }
  return s.ensure(
    local.same(key, expected.subarray(0, 16)),
    'the derived key is not the truncated hash of the base key',
  );
}

async function deriveHmac(s: Session): Promise<boolean> {
  const material = kit.kitBytes(74, 32);
  const base = await derivationBase(s, material);
  if (base === null) {
    return false;
  }
  const data = Buffer.from('kmipkit-interop');
  const parameters = derivationParameters({ hashingAlgorithm: H.SHA_256 }, null, data, null, null);
  const key = await derive(s, base, DerivationMethod.HMAC, parameters, 128);
  if (key === null) {
    return false;
  }
  const expected = local.ok(s, local.hmac(H.SHA_256, material, data));
  if (expected === null) {
    return false;
  }
  return s.ensure(
    local.same(key, expected.subarray(0, 16)),
    'the derived key is not the truncated HMAC of the derivation data',
  );
}

/**
 * One side of a key agreement: the shared secret of a private key and the
 * other side's public key, and a key derived from it.
 */
async function agree(s: Session, private_: string, public_: string): Promise<Buffer | null> {
  const attributes = new Attributes()
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY);
  const derived = await s.go(
    'Derive Key',
    new DeriveKeyRequest({
      objectType: ObjectType.SECRET_DATA,
      uniqueIdentifiers: [private_, public_],
      derivationMethod: DerivationMethod.ASYMMETRIC_KEY,
      derivationParameters: derivationParameters(null, null, null, null, null),
      attributes,
    }),
  );
  if (derived === null) {
    return null;
  }
  const secret = String(derived.uniqueIdentifier);
  s.track(secret);
  if (!(await kit.activate(s, secret))) {
    return null;
  }
  // The server does not let the shared secret out (Not Extractable), so a
  // key derived from it is compared.
  const parameters = derivationParameters(
    { hashingAlgorithm: H.SHA_256 },
    null,
    Buffer.from('kmipkit-interop'),
    kit.kitBytes(78, 16),
    null,
  );
  return await derive(s, secret, DerivationMethod.HKDF, parameters, 256);
}

async function deriveByAgreement(s: Session): Promise<boolean> {
  const usage = CryptographicUsageMask.KEY_AGREEMENT | CryptographicUsageMask.DERIVE_KEY;
  const a = await kit.keyPair(s, A.ECDH, 256, C.CURVE25519, usage, usage);
  if (a === null) {
    return false;
  }
  const b = await kit.keyPair(s, A.ECDH, 256, C.CURVE25519, usage, usage);
  if (b === null) {
    return false;
  }
  const one = await agree(s, a[0], b[1]);
  if (one === null) {
    return false;
  }
  const other = await agree(s, b[0], a[1]);
  if (other === null) {
    return false;
  }
  if (
    !s.ensure(one.length === 32 && local.same(one, other), 'the two sides derive different keys')
  ) {
    return false;
  }
  const c = await kit.keyPair(s, A.ECDH, 256, C.CURVE25519, usage, usage);
  if (c === null) {
    return false;
  }
  const third = await agree(s, a[0], c[1]);
  return (
    third !== null &&
    s.ensure(!local.same(third, one), 'the key agreed with a third pair is the same')
  );
}

/**
 * The Derivation Data of AWS Signature Version 4 are three, in order: the
 * Date, the Region and the Service (KMIP 2.1, 7.12). It is HMAC with SHA-256.
 */
function awsParameters(region: string): Item {
  const parameters = derivationParameters({ hashingAlgorithm: H.SHA_256 }, null, null, null, null);
  for (const part of ['20150830', region, 'iam']) {
    parameters.add(Item.bytes(Tag.DERIVATION_DATA, Buffer.from(part)));
  }
  return parameters;
}

async function deriveOther(s: Session, method: number): Promise<boolean> {
  const material = kit.kitBytes(75, 32);
  const base = await derivationBase(s, material);
  if (base === null) {
    return false;
  }
  const [iv, data] = [kit.kitBytes(76, 16), kit.kitBytes(77, 16)];
  const cryptographic = {
    blockCipherMode: M.CBC,
    hashingAlgorithm: H.SHA_256,
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
  };
  const aws = method === DerivationMethod.AWS_SIGNATURE_VERSION_4;
  let parameters = aws
    ? awsParameters('us-east-1')
    : derivationParameters(cryptographic, iv, data, null, null);
  const key = await derive(s, base, method, parameters, 128);
  if (key === null || !s.ensure(key.length === 16, `the derived key has ${key.length} bytes`)) {
    return false;
  }
  if (method === DerivationMethod.ENCRYPT) {
    const expected = local.ok(s, local.crypt('aes-256-cbc', true, material, iv, data, false));
    return (
      expected !== null &&
      s.ensure(
        local.same(key, expected),
        'the derived key is not the Derivation Data encrypted with the base key',
      )
    );
  }
  const again = await derive(s, base, method, parameters, 128);
  if (again === null || !s.ensure(local.same(key, again), 'the same request gives another key')) {
    return false;
  }
  parameters = aws
    ? awsParameters('eu-west-1')
    : derivationParameters(cryptographic, iv, kit.kitBytes(79, 16), null, null);
  const other = await derive(s, base, method, parameters, 128);
  return (
    other !== null &&
    s.ensure(other.length === 16, `the derived key has ${other.length} bytes`) &&
    s.ensure(!local.same(key, other), 'other Derivation Data gives the same key')
  );
}

async function derivations(s: Session): Promise<void> {
  for (const [row, hashing] of [
    ['PBKDF2, SHA-1', H.SHA_1],
    ['PBKDF2, SHA-256', H.SHA_256],
    ['PBKDF2, SHA-512', H.SHA_512],
  ] as const) {
    // [derivations/pbkdf2]
    // The key derived from a password is the one that OpenSSL derives with the same salt,
    // iterations and hash.
    // It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
    //       </CryptographicParameters>
    //       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
    //       <IterationCount type="Integer" value="1000"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(
      Area.DERIVATION,
      row,
      'from Secret Data, 1000 iterations',
      'Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing ' +
        'Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL',
      derivePbkdf2,
      hashing,
    );
  }

  for (const [row, hashing] of [
    ['HKDF, SHA-256', H.SHA_256],
    ['HKDF, SHA-512', H.SHA_512],
  ] as const) {
    // [derivations/hkdf]
    // The key is the one that OpenSSL derives with the same salt and hash. The Derivation Data are
    // the `info` of HKDF.
    // It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="HKDF"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
    //       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(
      Area.DERIVATION,
      row,
      'with Salt and Derivation Data as info',
      'Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing ' +
        'Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL',
      deriveHkdf,
      hashing,
    );
  }

  // [derivations/hash-sha-256]
  // The key is the start of the hash of the base key.
  // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
  // 7.12 in 2.1, 7.13 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DeriveKey"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <DerivationMethod type="Enumeration" value="HASH"/>
  //     <DerivationParameters>
  //       <CryptographicParameters>
  //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       </CryptographicParameters>
  //     </DerivationParameters>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="128"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.DERIVATION,
    'HASH, SHA-256',
    'the hash of the base key',
    'Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; ' +
      'AES-128); Get; compare with the first 16 bytes of SHA-256 of the key',
    deriveHash,
  );
  // [derivations/hmac-sha-256]
  // The key is the start of the HMAC of the Derivation Data with the base key.
  // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
  // 7.12 in 2.1, 7.13 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DeriveKey"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <DerivationMethod type="Enumeration" value="HMAC"/>
  //     <DerivationParameters>
  //       <CryptographicParameters>
  //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       </CryptographicParameters>
  //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
  //     </DerivationParameters>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="128"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.DERIVATION,
    'HMAC, SHA-256',
    'HMAC of the Derivation Data under the base key',
    'Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, ' +
      'Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC',
    deriveHmac,
  );

  // [derivations/asymmetric-key]
  // Two pairs agree on one secret, from both sides, and another pair does not get it. It is looked
  // at in the keys derived from it, because the secret may not leave the server.
  // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
  // 7.12 in 2.1, 7.13 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="CreateKeyPair"/>
  //   <RequestPayload>
  //     <CommonAttributes>
  //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicDomainParameters>
  //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
  //       </CryptographicDomainParameters>
  //     </CommonAttributes>
  //     <PrivateKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-private"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
  //     </PrivateKeyAttributes>
  //     <PublicKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-public"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
  //     </PublicKeyAttributes>
  //   </RequestPayload>
  await s.check(
    Area.DERIVATION,
    'Asymmetric Key',
    'key agreement between two X25519 pairs, from both sides',
    'Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); ' +
      'Activate; Derive Key (Asymmetric Key; private key of one, public key of the ' +
      'other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; ' +
      'AES-256) from each secret; Get both keys; compare; the same from the first ' +
      'side with a third pair, which must give another key',
    deriveByAgreement,
  );

  for (const [row, method] of [
    ['ENCRYPT', DerivationMethod.ENCRYPT],
    ['NIST 800-108-C', DerivationMethod.NIST800_108_C],
    ['NIST 800-108-F', DerivationMethod.NIST800_108_F],
    ['NIST 800-108-DPI', DerivationMethod.NIST800_108_DPI],
    ['AWS Signature Version 4', DerivationMethod.AWS_SIGNATURE_VERSION_4],
  ] as const) {
    // The standard leaves open what the others give (the counter, the
    // label).
    const proof =
      method === DerivationMethod.ENCRYPT
        ? 'Get; compare with OpenSSL'
        : 'Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key';
    const sent =
      method === DerivationMethod.AWS_SIGNATURE_VERSION_4
        ? 'the method, SHA-256, Derivation Data: a date, a region and a service'
        : 'the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data';
    // [derivations/from-a-key]
    // The key is the one that is computed here in the same way if KMIP says enough to do it; if
    // not, the same request gives the same key, and other data another one.
    // It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and more.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode, DerivationData,
    // DerivationMethod, InitializationVector):
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <BlockCipherMode type="Enumeration" value="CBC"/>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       </CryptographicParameters>
    //       <InitializationVector type="ByteString" value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
    //       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(
      Area.DERIVATION,
      row,
      'from an AES-256 key',
      `Register (AES-256, Derive Key); Activate; Derive Key (${sent}; AES-128); ${proof}`,
      deriveOther,
      method,
    );
  }
}

// ---- Key wrapping -------------------------------------------------------------
/**
 * An Encryption Key Information or MAC/Signature Key Information
 * structure (`tag`). `parameters` may be null.
 */
function keyInformation(
  s: Session,
  tag: number,
  key: string,
  parameters: CryptographicParametersFields | null,
): Item {
  const information = Item.structure(
    tag,
    Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, key, s.version),
  );
  if (parameters !== null) {
    information.add(cryptographicParameters(parameters));
  }
  return information;
}

/**
 * A Key Wrapping Specification that encrypts with `kek`. `parameters`
 * may be null, and `encoding` 0: not given.
 */
function specification(
  s: Session,
  kek: string,
  parameters: CryptographicParametersFields | null,
  encoding: number,
): Item {
  const item = Item.structure(
    Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    keyInformation(s, Tag.ENCRYPTION_KEY_INFORMATION, kek, parameters),
  );
  if (encoding !== 0) {
    item.add(Item.enumeration(Tag.ENCODING_OPTION, encoding));
  }
  return item;
}

/**
 * The wrapped bytes of a key block, which must say how it was wrapped,
 * and its Key Wrapping Data.
 */
function wrappedBytes(s: Session, item: Item | null): [Buffer, Item] | null {
  const block = kit.keyBlock(item);
  if (block === null) {
    s.failWrong('the response has no key block');
    return null;
  }
  const data = block.child(Tag.KEY_WRAPPING_DATA);
  if (data === null) {
    s.failWrong('the key block has no Key Wrapping Data: the key came unwrapped');
    return null;
  }
  const value = block.child(Tag.KEY_VALUE);
  if (value === null || value.type !== ItemType.BYTE_STRING) {
    s.failWrong(
      'the key block has Key Wrapping Data, and a Key Value that is a structure ' +
        'instead of the wrapped bytes',
    );
    return null;
  }
  return [value.getBytes() || Buffer.alloc(0), data];
}

/**
 * Get with a Key Wrapping Specification: what comes back, its wrapped
 * bytes and its Key Wrapping Data.
 */
async function getWrapped(
  s: Session,
  key: string,
  spec: Item,
): Promise<[Item, Buffer, Item] | null> {
  const got = await s.go(
    'Get',
    new GetRequest({ uniqueIdentifier: key, keyWrappingSpecification: spec }),
  );
  if (got === null) {
    return null;
  }
  const found = wrappedBytes(s, got.object);
  if (found === null) {
    return null;
  }
  return [got.object, found[0], found[1]];
}

/**
 * Key Wrapping Data must say how the key was encoded before it was
 * wrapped: without an Encoding Option, in TTLV (2.1 §3.1, Key Wrapping
 * Data).
 */
function expectEncoding(s: Session, data: Item, expected: number): boolean {
  let said = kit.childEnumeration(data, Tag.ENCODING_OPTION);
  const none = said === 0 ? ' (it has no Encoding Option)' : '';
  said = said || EncodingOption.TTLV_ENCODING;
  return s.ensure(
    said === expected,
    `Key Wrapping Data says ${s.enumName(Tag.ENCODING_OPTION, said)}${none}, and ` +
      `the key is wrapped with ${s.enumName(Tag.ENCODING_OPTION, expected)}`,
  );
}

/** A symmetric wrapping scheme to check against OpenSSL. */
const WrapScheme = {
  KEY_WRAP: 0,
  KEY_WRAP_PADDED: 1,
  /** The IV in Key Wrapping Data, "if required by the wrapping method" (KMIP 2.1, 3.3), and the tag after
   * the ciphertext. */
  GCM: 2,
  /** The IV before the ciphertext, and nothing in Key Wrapping Data. */
  GCM_IV_INSIDE: 3,
} as const;
type WrapScheme = (typeof WrapScheme)[keyof typeof WrapScheme];

function schemeParameters(scheme: WrapScheme): CryptographicParametersFields {
  const mode =
    scheme === WrapScheme.KEY_WRAP
      ? M.NISTKEYWRAP
      : scheme === WrapScheme.KEY_WRAP_PADDED
        ? M.AESKEYWRAPPADDING
        : M.GCM;
  return aesMode(mode);
}

/**
 * Unwraps with OpenSSL what the server wrapped; `data` is its Key
 * Wrapping Data.
 */
function schemeUnwrap(
  s: Session,
  scheme: WrapScheme,
  kek: Buffer,
  wrapped: Buffer,
  data: Item,
): Buffer | null {
  let out: Buffer | null;
  if (scheme === WrapScheme.KEY_WRAP) {
    out = local.aesUnwrap(kek, wrapped, false);
    if (out === null) {
      s.failWrong('OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)');
    }
    return out;
  }
  if (scheme === WrapScheme.KEY_WRAP_PADDED) {
    out = local.aesUnwrap(kek, wrapped, true);
    if (out === null) {
      s.failWrong('OpenSSL cannot unwrap the key with AES Key Wrap with Padding (RFC 5649)');
    }
    return out;
  }
  if (scheme === WrapScheme.GCM) {
    const iv = kit.childBytes(data, Tag.IV_COUNTER_NONCE);
    if (iv === null) {
      s.failWrong('no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it');
      return null;
    }
    const body = wrapped.length > 16 ? wrapped.length - 16 : 0;
    if (!kit.isSealed(s, iv, wrapped.subarray(body))) {
      return null;
    }
    out = local.openAead(
      'aes-256-gcm',
      kek,
      iv,
      Buffer.alloc(0),
      wrapped.subarray(0, body),
      wrapped.subarray(body),
    );
    if (out === null) {
      s.failWrong('OpenSSL cannot open the wrapped key with the IV of Key Wrapping Data');
    }
    return out;
  }
  if (!s.ensure(wrapped.length > 28, 'the wrapped key is too short')) {
    return null;
  }
  out = local.openAead(
    'aes-256-gcm',
    kek,
    wrapped.subarray(0, 12),
    Buffer.alloc(0),
    wrapped.subarray(12, wrapped.length - 16),
    wrapped.subarray(-16),
  );
  if (out === null) {
    s.failWrong('OpenSSL cannot open the wrapped key as IV || ciphertext || tag');
  }
  return out;
}

/**
 * Wraps with OpenSSL, the way the server is expected to unwrap: the wrapped
 * key, and the IV that goes in Key Wrapping Data.
 */
function schemeWrap(
  s: Session,
  scheme: WrapScheme,
  kek: Buffer,
  key: Buffer,
): [Buffer, Buffer | null] | null {
  if (scheme === WrapScheme.KEY_WRAP || scheme === WrapScheme.KEY_WRAP_PADDED) {
    const wrapped = local.ok(s, local.aesWrap(kek, key, scheme === WrapScheme.KEY_WRAP_PADDED));
    return wrapped && [wrapped, null];
  }
  const iv = kit.kitBytes(80, 12);
  const sealed = local.ok(s, local.seal('aes-256-gcm', kek, iv, Buffer.alloc(0), key));
  if (sealed === null) {
    return null;
  }
  return scheme === WrapScheme.GCM
    ? [Buffer.concat(sealed), iv]
    : [Buffer.concat([iv, ...sealed]), null];
}

/**
 * Registers the key encryption key and the key to wrap, both known here:
 * (kek, its bytes, key, its bytes).
 */
async function wrappingPair(
  s: Session,
  scheme: WrapScheme,
): Promise<[string, Buffer, string, Buffer] | null> {
  // A server wraps only with Cryptographic Parameters that the wrapping key
  // has as an attribute (KMIP 2.1, 7.18): those of the scheme.
  const kekMaterial = kit.kitBytes(81, 32);
  const keyMaterial = kit.kitBytes(82, 32);
  const kek = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    kekMaterial,
    WRAP_USAGE,
    cryptographicParameters(schemeParameters(scheme)),
  );
  if (kek === null) {
    return null;
  }
  const key = await kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, CIPHER_USAGE);
  if (key === null) {
    return null;
  }
  return [kek, kekMaterial, key, keyMaterial];
}

/**
 * A Symmetric Key whose key block holds a wrapped key and says how it was
 * wrapped. `iv` is null if there is none.
 */
function wrappedKey(
  s: Session,
  kek: string,
  parameters: CryptographicParametersFields | null,
  wrapped: Buffer,
  iv: Buffer | null,
): Item {
  const data = Item.structure(
    Tag.KEY_WRAPPING_DATA,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    keyInformation(s, Tag.ENCRYPTION_KEY_INFORMATION, kek, parameters),
  );
  if (iv !== null) {
    data.add(Item.bytes(Tag.IV_COUNTER_NONCE, iv));
  }
  data.add(Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING));

  const block = Item.structure(
    Tag.KEY_BLOCK,
    Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
    Item.bytes(Tag.KEY_VALUE, wrapped),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
    Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    data,
  );
  // The Key Value of a wrapped key is the wrapped bytes themselves.
  return kit.makeKey(Tag.SYMMETRIC_KEY, block);
}

/**
 * Import of a wrapped key the server is to unwrap, and Get of the result:
 * its key bytes must be `keyMaterial`.
 */
async function importUnwrapping(s: Session, item: Item, keyMaterial: Buffer): Promise<boolean> {
  const imported = await s.go(
    'Import',
    new ImportRequest({
      uniqueIdentifier: s.newName(),
      objectType: ObjectType.SYMMETRIC_KEY,
      keyWrapType: KeyWrapType.NOT_WRAPPED,
      attributes: kit.keyAttributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE),
      object: item,
    }),
  );
  if (imported === null) {
    return false;
  }
  s.track(imported.uniqueIdentifier);
  const got = await kit.get(s, String(imported.uniqueIdentifier));
  if (got === null) {
    return false;
  }
  const found = kit.keyBytes(s, got);
  return s.ensure(
    found !== null && local.same(found, keyMaterial),
    `Get returned ${kit.describe(s, got)}`,
  );
}

/** Get with a Key Wrap Type: the object. */
async function getAs(
  s: Session,
  step: string,
  identifier: string,
  keyWrapType: number,
): Promise<Item | null> {
  const got = await s.go(step, new GetRequest({ uniqueIdentifier: identifier, keyWrapType }));
  return got !== null ? got.object : null;
}

async function getWrappedAndUnwrap(s: Session, scheme: WrapScheme): Promise<boolean> {
  const pair = await wrappingPair(s, scheme);
  if (pair === null) {
    return false;
  }
  const [kek, kekMaterial, key, keyMaterial] = pair;
  const spec = specification(s, kek, schemeParameters(scheme), EncodingOption.NO_ENCODING);
  const found = await getWrapped(s, key, spec);
  if (found === null) {
    return false;
  }
  const [_, wrapped, data] = found;
  const method = kit.childEnumeration(data, Tag.WRAPPING_METHOD);
  if (
    !s.ensure(
      method === WrappingMethod.ENCRYPT,
      `the Wrapping Method is ${s.enumName(Tag.WRAPPING_METHOD, method)}`,
    ) ||
    !expectEncoding(s, data, EncodingOption.NO_ENCODING)
  ) {
    return false;
  }
  const unwrapped = schemeUnwrap(s, scheme, kekMaterial, wrapped, data);
  if (unwrapped === null) {
    return false;
  }
  return s.ensure(
    local.same(unwrapped, keyMaterial),
    `what OpenSSL unwraps (${unwrapped.length} bytes) is not the key`,
  );
}

async function exportWrappedAndUnwrap(s: Session, scheme: WrapScheme): Promise<boolean> {
  const pair = await wrappingPair(s, scheme);
  if (pair === null) {
    return false;
  }
  const [kek, kekMaterial, key, keyMaterial] = pair;
  const request = new ExportRequest({
    uniqueIdentifier: key,
    keyWrappingSpecification: specification(
      s,
      kek,
      schemeParameters(scheme),
      EncodingOption.NO_ENCODING,
    ),
  });
  const out = await kit.export_(s, request);
  if (out === null) {
    return false;
  }
  const found = wrappedBytes(s, out.object);
  if (found === null || !expectEncoding(s, found[1], EncodingOption.NO_ENCODING)) {
    return false;
  }
  const unwrapped = schemeUnwrap(s, scheme, kekMaterial, found[0], found[1]);
  if (unwrapped === null) {
    return false;
  }
  return s.ensure(local.same(unwrapped, keyMaterial), 'what OpenSSL unwraps is not the key');
}

async function registerWrapped(s: Session, scheme: WrapScheme): Promise<boolean> {
  const kekMaterial = kit.kitBytes(83, 32);
  const kek = await kit.registerSymmetric(s, CryptographicAlgorithm.AES, kekMaterial, WRAP_USAGE);
  if (kek === null) {
    return false;
  }
  const keyMaterial = kit.kitBytes(84, 32);
  const made = schemeWrap(s, scheme, kekMaterial, keyMaterial);
  if (made === null) {
    return false;
  }
  const [wrapped, iv] = made;
  const item = wrappedKey(s, kek, schemeParameters(scheme), wrapped, iv);
  const identifier = await kit.register(
    s,
    item,
    kit.keyAttributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE),
  );
  if (identifier === null) {
    return false;
  }
  const plainObject = await getAs(s, 'Get (Not Wrapped)', identifier, KeyWrapType.NOT_WRAPPED);
  if (plainObject === null) {
    return false;
  }
  const found = kit.keyBytes(s, plainObject);
  if (
    !s.ensure(
      found !== null && local.same(found, keyMaterial),
      `Get (Not Wrapped) returned ${kit.describe(s, plainObject)}`,
    )
  ) {
    return false;
  }
  const registered = await getAs(s, 'Get (As Registered)', identifier, KeyWrapType.AS_REGISTERED);
  if (registered === null) {
    return false;
  }
  const asRegistered = wrappedBytes(s, registered);
  if (asRegistered === null) {
    return false;
  }
  return s.ensure(
    local.same(asRegistered[0], wrapped),
    'Get (As Registered) returned other bytes than the ones registered',
  );
}

async function importWrapped(s: Session, scheme: WrapScheme): Promise<boolean> {
  const kekMaterial = kit.kitBytes(85, 32);
  const kek = await kit.registerSymmetric(s, CryptographicAlgorithm.AES, kekMaterial, WRAP_USAGE);
  if (kek === null) {
    return false;
  }
  const keyMaterial = kit.kitBytes(86, 32);
  const made = schemeWrap(s, scheme, kekMaterial, keyMaterial);
  if (made === null) {
    return false;
  }
  const [wrapped, iv] = made;
  return await importUnwrapping(
    s,
    wrappedKey(s, kek, schemeParameters(scheme), wrapped, iv),
    keyMaterial,
  );
}

/** An Encoding Option of a response as the Rust verifier prints it. */
function encodingText(data: Item): string {
  const encoding = kit.childEnumeration(data, Tag.ENCODING_OPTION);
  if (encoding === 0) {
    return 'None';
  }
  if (encoding === EncodingOption.NO_ENCODING) {
    return 'Some(NoEncoding)';
  }
  if (encoding === EncodingOption.TTLV_ENCODING) {
    return 'Some(TtlvEncoding)';
  }
  return `Some(Unknown(0x${encoding.toString(16).padStart(8, '0')}))`;
}

/**
 * The unwrapped bytes must be the TTLV encoding of a Key Value with the
 * key.
 */
function expectTtlvKeyValue(s: Session, unwrapped: Buffer, keyMaterial: Buffer): boolean {
  let item: Item;
  try {
    item = Item.decode(unwrapped);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    const why = error.message !== null ? error.message : '(null)';
    return s.failWrong(`the unwrapped data (${unwrapped.length} bytes) is not TTLV: ${why}`);
  }
  if (
    !s.ensure(
      item.tag === Tag.KEY_VALUE,
      `the unwrapped TTLV is a ${s.tagLabel(item.tag)}, expected a Key Value`,
    )
  ) {
    return false;
  }
  const material = item.child(Tag.KEY_MATERIAL);
  if (material === null) {
    return s.failWrong('the Key Value has no Key Material');
  }
  s.note('the unwrapped data is a TTLV-encoded Key Value');
  if (material.type === ItemType.BYTE_STRING) {
    return s.ensure(
      local.same(material.getBytes(), keyMaterial),
      'the Key Material is not the key',
    );
  }
  const inner = material.type === ItemType.STRUCTURE ? material.child(Tag.KEY) : null;
  return s.ensure(
    inner !== null &&
      inner.type === ItemType.BYTE_STRING &&
      local.same(inner.getBytes(), keyMaterial),
    'the Key Material structure does not hold the key',
  );
}

/**
 * Get wrapped with AES Key Wrap with Padding and this Encoding Option (0:
 * none), unwrapped with OpenSSL: (the key's bytes, Key Wrapping Data, the
 * unwrapped bytes).
 */
async function getEncoded(
  s: Session,
  encoding: number,
  noteEncoding: boolean,
): Promise<[Buffer, Item, Buffer] | null> {
  const pair = await wrappingPair(s, WrapScheme.KEY_WRAP_PADDED);
  if (pair === null) {
    return null;
  }
  const [kek, kekMaterial, key, keyMaterial] = pair;
  const parameters = schemeParameters(WrapScheme.KEY_WRAP_PADDED);
  const found = await getWrapped(s, key, specification(s, kek, parameters, encoding));
  if (found === null) {
    return null;
  }
  const [_, wrapped, data] = found;
  if (noteEncoding) {
    s.note(`Encoding Option in the response: ${encodingText(data)}`);
  }
  const unwrapped = schemeUnwrap(s, WrapScheme.KEY_WRAP_PADDED, kekMaterial, wrapped, data);
  if (unwrapped === null) {
    return null;
  }
  return [keyMaterial, data, unwrapped];
}

async function ttlvEncodingAsked(s: Session): Promise<boolean> {
  const found = await getEncoded(s, EncodingOption.TTLV_ENCODING, false);
  if (found === null) {
    return false;
  }
  const [keyMaterial, data, unwrapped] = found;
  if (!expectEncoding(s, data, EncodingOption.TTLV_ENCODING)) {
    return false;
  }
  return expectTtlvKeyValue(s, unwrapped, keyMaterial);
}

async function ttlvEncodingByDefault(s: Session): Promise<boolean> {
  const found = await getEncoded(s, 0, true);
  if (found === null) {
    return false;
  }
  const [keyMaterial, data, unwrapped] = found;
  if (local.same(unwrapped, keyMaterial)) {
    if (!expectEncoding(s, data, EncodingOption.NO_ENCODING)) {
      return false;
    }
    s.note('the server chose No Encoding and said so');
    return true;
  }
  if (!expectEncoding(s, data, EncodingOption.TTLV_ENCODING)) {
    return false;
  }
  return expectTtlvKeyValue(s, unwrapped, keyMaterial);
}

/** A way of wrapping with an RSA key. */
interface RsaWrapping {
  /** Where its row is, if not with those of KMIP. */
  area?: Area;
  row: string;
  variant: string;
  parameters: CryptographicParametersFields;
}

const RSA_WRAPPING: readonly RsaWrapping[] = [
  { row: 'RSA-OAEP', variant: 'SHA-256', parameters: oaep(H.SHA_256) },
  { row: 'RSA-OAEP', variant: 'SHA-1', parameters: oaep(H.SHA_1) },
  {
    row: 'RSA PKCS#1 v1.5',
    variant: 'Padding Method PKCS1 v1.5',
    parameters: rsaPadded(P.PKCS1_V1_5, 0),
  },
  {
    area: Area.VENDOR_COSMIAN,
    row: 'Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)',
    variant: 'Padding Method None, SHA-256',
    parameters: rsaPadded(P.NONE, H.SHA_256),
  },
];

async function rsaGetWrapped(s: Session, wanted: RsaWrapping): Promise<boolean> {
  const public_ = await objects.registerRsaPublic(s, cryptographicParameters(wanted.parameters));
  if (public_ === null) {
    return false;
  }
  const keyMaterial = kit.kitBytes(87, 32);
  const key = await kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, CIPHER_USAGE);
  if (key === null) {
    return false;
  }
  const spec = specification(s, public_, wanted.parameters, EncodingOption.NO_ENCODING);
  const found = await getWrapped(s, key, spec);
  if (found === null) {
    return false;
  }
  const [, wrapped, data] = found;
  if (!expectEncoding(s, data, EncodingOption.NO_ENCODING)) {
    return false;
  }
  const hashing = wanted.parameters.hashingAlgorithm ?? 0;
  let unwrapped: Buffer | null;
  if (wanted.parameters.paddingMethod === P.NONE) {
    // RSA-OAEP of an AES key, then that key wrapping ours with RFC 5649.
    if (!s.ensure(wrapped.length > 256, `the wrapped key has only ${wrapped.length} bytes`)) {
      return false;
    }
    const aes = local.rsaDecrypt(local.rsaKey(), hashing, wrapped.subarray(0, 256));
    if (aes === null) {
      return s.failWrong('OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP');
    }
    unwrapped = local.aesUnwrap(aes, wrapped.subarray(256), true);
    if (unwrapped === null) {
      return s.failWrong('OpenSSL cannot unwrap the rest with RFC 5649');
    }
  } else {
    unwrapped = local.rsaDecrypt(local.rsaKey(), hashing, wrapped);
    if (unwrapped === null) {
      return s.failWrong('OpenSSL cannot decrypt the wrapped key with these parameters');
    }
  }
  return s.ensure(local.same(unwrapped, keyMaterial), 'what OpenSSL unwraps is not the key');
}

/** A private key wrapped through the library, which asks for the two wrappings and reads nothing:
 * OpenSSL opens them. */
async function wrappedForACloud(s: Session): Promise<boolean> {
  const pair = await objects.registerRsa(s);
  const cloud = local.ok(s, local.publicKeyToDer(local.rsaKey()));
  if (pair === null || cloud === null) {
    return false;
  }
  const wrapped = await ofTheLibrary(s, 'Wrap for a cloud', (client) =>
    byok.wrap(client, pair[0], Cloud.AWS, cloud),
  );
  if (
    wrapped === null ||
    !s.ensure(wrapped.length > 256, `the wrapped key has only ${wrapped.length} bytes`)
  ) {
    return false;
  }
  const aes = local.rsaDecrypt(local.rsaKey(), H.SHA_256, wrapped.subarray(0, 256));
  if (aes === null) {
    return s.failWrong('OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP');
  }
  const unwrapped = local.aesUnwrap(aes, wrapped.subarray(256), true);
  if (unwrapped === null) {
    return s.failWrong('OpenSSL cannot unwrap the rest with RFC 5649');
  }
  // Its bytes may be others: PKCS#8 has more than one way to write a key.
  const rsa = CryptographicAlgorithm.RSA;
  const key = objects.privateOf(s, kit.makeKeyBlock(KeyFormatType.PKCS_8, unwrapped, rsa, 2048));
  const own = local.publicKeyToDer(local.rsaKey());
  return (
    key !== null &&
    own !== null &&
    s.ensure(
      local.same(local.publicKeyToDer(key) ?? Buffer.alloc(0), own),
      'what OpenSSL unwraps is not the key',
    )
  );
}

async function rsaRegisterWrapped(s: Session): Promise<boolean> {
  const pair = await objects.registerRsa(s);
  if (pair === null) {
    return false;
  }
  const [private_, _] = pair;
  const keyMaterial = kit.kitBytes(88, 32);
  const wrapped = local.ok(s, local.rsaEncrypt(local.rsaKey(), H.SHA_256, keyMaterial));
  if (wrapped === null) {
    return false;
  }
  const item = wrappedKey(s, private_, oaep(H.SHA_256), wrapped, null);
  const identifier = await kit.register(
    s,
    item,
    kit.keyAttributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE),
  );
  if (identifier === null) {
    return false;
  }
  const plainObject = await getAs(s, 'Get (Not Wrapped)', identifier, KeyWrapType.NOT_WRAPPED);
  if (plainObject === null) {
    return false;
  }
  const found = kit.keyBytes(s, plainObject);
  return s.ensure(
    found !== null && local.same(found, keyMaterial),
    `Get (Not Wrapped) returned ${kit.describe(s, plainObject)}`,
  );
}

/** Adds to `parent` a copy of the item `tag` of `source`, if it has one. */
function copyChild(parent: Item, source: Item | null, tag: number): void {
  const child = source !== null ? source.child(tag) : null;
  if (child !== null) {
    parent.add(child);
  }
}

/** A key pair the server generates to wrap with. */
interface WrappingPairRow {
  row: string;
  variant: string;
  algorithm: number;
  curve: number;
}

async function wrapWithPair(s: Session, wanted: WrappingPairRow): Promise<boolean> {
  const made = await kit.keyPair(
    s,
    wanted.algorithm,
    256,
    wanted.curve,
    CryptographicUsageMask.DECRYPT | CryptographicUsageMask.UNWRAP_KEY,
    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY,
  );
  if (made === null) {
    return false;
  }
  const [private_, public_] = made;
  const keyMaterial = kit.kitBytes(89, 32);
  const key = await kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, CIPHER_USAGE);
  if (key === null) {
    return false;
  }
  const spec = specification(s, public_, null, EncodingOption.NO_ENCODING);
  const found = await getWrapped(s, key, spec);
  if (found === null) {
    return false;
  }
  const [item, wrapped, data] = found;
  if (
    !expectEncoding(s, data, EncodingOption.NO_ENCODING) ||
    !s.ensure(!local.same(wrapped, keyMaterial), 'the key came back unwrapped')
  ) {
    return false;
  }
  // The block as it came, with the private key named as the one that
  // unwraps it.
  const newData = Item.structure(Tag.KEY_WRAPPING_DATA);
  copyChild(newData, data, Tag.WRAPPING_METHOD);
  newData.add(keyInformation(s, Tag.ENCRYPTION_KEY_INFORMATION, private_, null));
  copyChild(newData, data, Tag.MAC_SIGNATURE_KEY_INFORMATION);
  copyChild(newData, data, Tag.MAC_SIGNATURE);
  copyChild(newData, data, Tag.IV_COUNTER_NONCE);
  copyChild(newData, data, Tag.ENCODING_OPTION);
  const block = kit.keyBlock(item);
  const newBlock = Item.structure(Tag.KEY_BLOCK);
  copyChild(newBlock, block, Tag.KEY_FORMAT_TYPE);
  copyChild(newBlock, block, Tag.KEY_COMPRESSION_TYPE);
  copyChild(newBlock, block, Tag.KEY_VALUE);
  copyChild(newBlock, block, Tag.CRYPTOGRAPHIC_ALGORITHM);
  copyChild(newBlock, block, Tag.CRYPTOGRAPHIC_LENGTH);
  newBlock.add(newData);
  const again = kit.makeKey(Tag.SYMMETRIC_KEY, newBlock);
  return await importUnwrapping(s, again, keyMaterial);
}

async function getWithMac(s: Session): Promise<boolean> {
  const [macMaterial, keyMaterial] = [kit.kitBytes(90, 32), kit.kitBytes(91, 32)];
  const parameters = plain(CryptographicAlgorithm.HMAC_SHA256);
  const macKey = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.HMAC_SHA256,
    macMaterial,
    MAC_USAGE,
    cryptographicParameters(parameters),
  );
  if (macKey === null) {
    return false;
  }
  const key = await kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, CIPHER_USAGE);
  if (key === null) {
    return false;
  }
  const spec = Item.structure(
    Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.MAC_SIGN),
    keyInformation(s, Tag.MAC_SIGNATURE_KEY_INFORMATION, macKey, parameters),
    Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
  );
  const got = await s.go(
    'Get',
    new GetRequest({ uniqueIdentifier: key, keyWrappingSpecification: spec }),
  );
  if (got === null) {
    return false;
  }
  const block = kit.keyBlock(got.object);
  if (block === null) {
    return s.failWrong('no key block');
  }
  const data = block.child(Tag.KEY_WRAPPING_DATA);
  if (data === null) {
    return s.failWrong('the key block has no Key Wrapping Data');
  }
  const method = kit.childEnumeration(data, Tag.WRAPPING_METHOD);
  const information = data.child(Tag.MAC_SIGNATURE_KEY_INFORMATION);
  if (
    !s.ensure(
      method === WrappingMethod.MAC_SIGN,
      `the Wrapping Method is ${s.enumName(Tag.WRAPPING_METHOD, method)}`,
    ) ||
    !s.ensure(
      information !== null && kit.childText(information, Tag.UNIQUE_IDENTIFIER) === macKey,
      'Key Wrapping Data does not name the MAC key',
    )
  ) {
    return false;
  }
  // Nothing is encrypted: the key is there, as it is.
  const value = block.child(Tag.KEY_VALUE);
  let found: Buffer | null;
  if (value !== null && value.type === ItemType.BYTE_STRING) {
    found = value.getBytes();
  } else {
    found = kit.blockBytes(s, block);
    if (found === null) {
      return false;
    }
  }
  const expected = local.hmac(H.SHA_256, macMaterial, keyMaterial);
  return (
    s.ensure(local.same(found, keyMaterial), 'Get returned other key material') &&
    s.ensure(
      local.same(kit.childBytes(data, Tag.MAC_SIGNATURE), expected),
      'the MAC/Signature is not the HMAC-SHA256 of the key',
    )
  );
}

async function wrapping(s: Session): Promise<void> {
  for (const [area, row, scheme] of [
    [Area.WRAPPING, 'AES Key Wrap (RFC 3394)', WrapScheme.KEY_WRAP],
    [Area.WRAPPING, 'AES Key Wrap with Padding (RFC 5649)', WrapScheme.KEY_WRAP_PADDED],
    [Area.WRAPPING, 'AES-GCM', WrapScheme.GCM],
    [
      Area.VENDOR_COSMIAN,
      'Key wrapping: AES-GCM, the IV inside the wrapped key',
      WrapScheme.GCM_IV_INSIDE,
    ],
  ] as const) {
    // [wrapping/aes-get]
    // OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
    // It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping Specification |
    // AES Key Wrap with Padding (RFC 5649) | and more.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
    // TagLength):
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    await s.check(
      area,
      row,
      'Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL',
      'Register a wrapping key (with the parameters as its Cryptographic Parameters) ' +
        'and a key (AES-256); Activate; Get (Key Wrapping ' +
        'Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with ' +
        'OpenSSL',
      getWrappedAndUnwrap,
      scheme,
    );
    if (scheme === WrapScheme.KEY_WRAP) {
      s.also(Area.BASE_OBJECT, 'Key Wrapping Data');
      s.also(Area.BASE_OBJECT, 'Key Wrapping Specification');
    }
    // [wrapping/aes-export]
    // OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the key.
    // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) | AES-GCM |
    // Key wrapping: AES-GCM, the IV inside the wrapped key.
    // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
    // TagLength):
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    await s.check(
      area,
      row,
      'Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL',
      'Register a wrapping key (with the parameters as its Cryptographic Parameters) ' +
        'and a key (AES-256); Activate; Export (Key Wrapping ' +
        'Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with ' +
        'OpenSSL',
      exportWrappedAndUnwrap,
      scheme,
    );
    // [wrapping/aes-register]
    // The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for it not
    // wrapped, and the wrapped ones if it is asked for it as it was registered.
    // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) | AES-GCM |
    // Key wrapping: AES-GCM, the IV inside the wrapped key.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3); Get
    // (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
    // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
    // IVCounterNonce, KeyValue, TagLength):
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
    //         <KeyValue type="ByteString" value="(40 bytes)"/>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //         <KeyWrappingData>
    //           <WrappingMethod type="Enumeration" value="Encrypt"/>
    //           <EncryptionKeyInformation>
    //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //             <CryptographicParameters>
    //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
    //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //             </CryptographicParameters>
    //           </EncryptionKeyInformation>
    //           <EncodingOption type="Enumeration" value="NoEncoding"/>
    //         </KeyWrappingData>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    await s.check(
      area,
      row,
      'Register a key wrapped with OpenSSL; Get it unwrapped and as registered',
      'Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the ' +
        'wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No ' +
        'Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered)',
      registerWrapped,
      scheme,
    );
    // [wrapping/aes-import]
    // Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its bytes.
    // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) | AES-GCM |
    // Key wrapping: AES-GCM, the IV inside the wrapped key.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
    // IVCounterNonce, KeyValue, TagLength):
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <KeyWrapType type="Enumeration" value="NotWrapped"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue type="ByteString" value="(40 bytes)"/>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //         <KeyWrappingData>
    //           <WrappingMethod type="Enumeration" value="Encrypt"/>
    //           <EncryptionKeyInformation>
    //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //             <CryptographicParameters>
    //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
    //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //             </CryptographicParameters>
    //           </EncryptionKeyInformation>
    //           <EncodingOption type="Enumeration" value="NoEncoding"/>
    //         </KeyWrappingData>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    await s.check(
      area,
      row,
      'Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)',
      'Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not ' +
        'Wrapped; the wrapped key block); Get',
      importWrapped,
      scheme,
    );
  }

  // [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
  // What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read and has
  // the bytes of the key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18
  // in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyWrappingSpecification>
  //       <WrappingMethod type="Enumeration" value="Encrypt"/>
  //       <EncryptionKeyInformation>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //         <CryptographicParameters>
  //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         </CryptographicParameters>
  //       </EncryptionKeyInformation>
  //       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
  //     </KeyWrappingSpecification>
  //   </RequestPayload>
  await s.check(
    Area.WRAPPING,
    'Encoding Option: TTLV Encoding',
    'Get wrapped, Encoding Option TTLV Encoding',
    'Register a wrapping key (with the parameters as its Cryptographic Parameters) ' +
      'and a key; Activate; Get (Key Wrapping Specification: ' +
      'Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; ' +
      'decode the TTLV',
    ttlvEncodingAsked,
  );
  // [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
  // With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole Key
  // Value.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18
  // in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyWrappingSpecification>
  //       <WrappingMethod type="Enumeration" value="Encrypt"/>
  //       <EncryptionKeyInformation>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //         <CryptographicParameters>
  //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         </CryptographicParameters>
  //       </EncryptionKeyInformation>
  //     </KeyWrappingSpecification>
  //   </RequestPayload>
  await s.check(
    Area.WRAPPING,
    'Encoding Option: TTLV Encoding',
    "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
    'Register a wrapping key (with the parameters as its Cryptographic Parameters) ' +
      'and a key; Activate; Get (Key Wrapping Specification: ' +
      'Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; ' +
      'decode the TTLV',
    ttlvEncodingByDefault,
  );

  for (const rsaWrapping of RSA_WRAPPING) {
    // [wrapping/rsa-get]
    // OpenSSL decrypts with the private key what Get gives wrapped with the public one, and has the
    // bytes of the key.
    // It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP: Get
    // wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1
    // v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped
    // (Padding Method None, SHA-256); unwrap with OpenSSL.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in the
    // others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <PaddingMethod type="Enumeration" value="OAEP"/>
    //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //           <MaskGenerator type="Enumeration" value="MGF1"/>
    //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    await s.check(
      rsaWrapping.area ?? Area.WRAPPING,
      rsaWrapping.row,
      `Get wrapped (${rsaWrapping.variant}); unwrap with OpenSSL`,
      'Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) ' +
        'and an AES-256 key; Activate; Get ' +
        '(Key Wrapping Specification: Encrypt, the RSA key, the parameters, No ' +
        'Encoding); unwrap with OpenSSL',
      rsaGetWrapped,
      rsaWrapping,
    );
  }
  // [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
  // A private key goes out as the clouds take it: wrapped by a new AES key, and that one by an RSA
  // key. OpenSSL opens both, and has the key.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18
  // in 2.1, 7.19 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyFormatType type="Enumeration" value="PKCS_8"/>
  //     <KeyWrappingSpecification>
  //       <WrappingMethod type="Enumeration" value="Encrypt"/>
  //       <EncryptionKeyInformation>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //         <CryptographicParameters>
  //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         </CryptographicParameters>
  //       </EncryptionKeyInformation>
  //       <EncodingOption type="Enumeration" value="NoEncoding"/>
  //     </KeyWrappingSpecification>
  //   </RequestPayload>
  await s.check(
    Area.WRAPPING,
    'Wrapped for a cloud (RSA-OAEP, then RFC 5649)',
    'a private key, PKCS#8; unwrap with OpenSSL',
    'Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 ' +
      'key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES ' +
      'Key Wrap with Padding); unwrap both with OpenSSL',
    wrappedForACloud,
  );
  // [wrapping/rsa-oaep]
  // The server unwraps with its private key what OpenSSL wrapped with the public one: Get gives the
  // bytes of the key.
  // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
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
  //         <KeyValue type="ByteString" value="(bytes)"/>
  //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //         <KeyWrappingData>
  //           <WrappingMethod type="Enumeration" value="Encrypt"/>
  //           <EncryptionKeyInformation>
  //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //             <CryptographicParameters>
  //               <PaddingMethod type="Enumeration" value="OAEP"/>
  //               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //               <MaskGenerator type="Enumeration" value="MGF1"/>
  //               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
  //             </CryptographicParameters>
  //           </EncryptionKeyInformation>
  //           <EncodingOption type="Enumeration" value="NoEncoding"/>
  //         </KeyWrappingData>
  //       </KeyBlock>
  //     </SymmetricKey>
  //   </RequestPayload>
  await s.check(
    Area.WRAPPING,
    'RSA-OAEP',
    'Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped',
    'Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, ' +
      'SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private ' +
      'key); Get (Key Wrap Type Not Wrapped)',
    rsaRegisterWrapped,
  );

  for (const pair of [
    { row: 'ECIES (NIST curves)', variant: 'P-256', algorithm: A.EC, curve: C.P_256 },
    { row: 'Salsa sealed box (X25519)', variant: 'X25519', algorithm: A.ECDH, curve: C.CURVE25519 },
  ]) {
    // [vendor-cosmian/wrapped-with-a-public-key]
    // Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does not have,
    // and unwraps it with the private one: the key is the same.
    // It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import it back
    // with the private key | Salsa sealed box (X25519): Get wrapped with a X25519 public key;
    // Import it back with the private key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in 2.1,
    // 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in 3.0).
    // It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key; Import
    // it back with the private key:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    await s.check(
      Area.VENDOR_COSMIAN,
      pair.row,
      `Get wrapped with a ${pair.variant} public key; Import it back with the ` + 'private key',
      'Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping ' +
        'Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type ' +
        'Not Wrapped; the wrapped block naming the private key); Get',
      wrapWithPair,
      pair,
    );
  }

  // [wrapping/wrapping-method-mac-sign]
  // Get gives the key with a MAC over it, which is the one that OpenSSL computes.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18
  // in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyWrappingSpecification>
  //       <WrappingMethod type="Enumeration" value="MACSign"/>
  //       <MACSignatureKeyInformation>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //         <CryptographicParameters>
  //           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
  //         </CryptographicParameters>
  //       </MACSignatureKeyInformation>
  //       <EncodingOption type="Enumeration" value="NoEncoding"/>
  //     </KeyWrappingSpecification>
  //   </RequestPayload>
  await s.check(
    Area.WRAPPING,
    'Wrapping Method: MAC/sign',
    'Get with a MAC over the key',
    'Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) ' +
      'and an AES-256 key; Activate; Get (Key Wrapping ' +
      'Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare ' +
      'the key and the MAC with OpenSSL',
    getWithMac,
  );
}

export async function run(s: Session): Promise<void> {
  await keyGeneration(s);
  await keyPairs(s);
  await symmetricEncryption(s);
  await asymmetricEncryption(s);
  await signatures(s);
  await macs(s);
  await hashes(s);
  await derivations(s);
  await wrapping(s);
}
