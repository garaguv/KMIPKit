// The structures of KMIP a program builds most, from named fields.
//
// Each function gives one structure of the specification as the `Item` the
// requests take, built by the library as the Rust API builds it. Every other
// structure is built with `Item.structure` and the items inside it: these are
// a shorter way to the same items, not the only one. An enumeration takes any
// number, a vendor's too: the library sends it as it is. A field of KMIP 3.0
// makes a request of an older version fail when it is sent.

import type {
  BlockCipherMode,
  CertificateType,
  CryptographicAlgorithm,
  DigitalSignatureAlgorithm,
  HashingAlgorithm,
  KemAlgorithm,
  KeyFormatType,
  KeyRoleType,
  MaskGenerator,
  PaddingMethod,
  RecommendedCurve,
  RevocationReasonCode,
  SecretDataType,
} from './constants.ts';
import { Tag } from './constants.ts';
import { withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import type { Pointer } from './native.ts';
import { lib } from './native.ts';
import { bytes, fields, flag, number, snake, text } from './values.ts';

function enumeration(value: unknown, what: string): number {
  return number(value ?? 0, 'uint32_t', what);
}

/** The item the library made, or an error if it refused the fields. */
function made(handle: Pointer | null, what: string): Item {
  if (handle === null) throw new RangeError(`the ${what} could not be made from the fields given`);
  return Item.own(handle);
}

/** A *Name* of type *Uninterpreted Text String*: the attribute *Add Attribute* and *Modify
 * Attribute* take, and a list of attributes. It is a structure in KMIP 2.x and a Text String in
 * 3.0: the connection writes the form of its version. `Attributes.addName` adds one to a list. */
export function name(value: string): Item {
  const given = text(value, 'the name');
  return withArena((arena) => made(lib().kmip_item_name(arena.text(given)), 'Name'));
}

/** A *Revocation Reason*, what *Revoke* takes: its code and, if given, a *Revocation Message*. */
export function revocationReason(code: RevocationReasonCode, message?: string | null): Item {
  const of = enumeration(code, 'revocationReason: code');
  if (of === 0) throw new RangeError('revocationReason: code is a RevocationReasonCode, not 0');
  const said = message == null ? null : text(message, 'revocationReason: message');
  return withArena((arena) =>
    made(
      lib().kmip_item_revocation_reason(of, said === null ? null : arena.text(said)),
      'Revocation Reason',
    ),
  );
}

/** The fields of *Cryptographic Domain Parameters*. */
export interface CryptographicDomainParametersFields {
  /** The curve of an elliptic curve key. */
  recommendedCurve?: RecommendedCurve | undefined;
  /** The length of Q in bits, of a DSA or a DH key. */
  qlength?: number | undefined;
}
const DOMAIN_FIELDS: ReadonlySet<string> = new Set(['recommendedCurve', 'qlength']);

/** *Cryptographic Domain Parameters*, what *Create Key Pair* takes for an elliptic curve or a DSA
 * or DH key, as an attribute of the common attributes (`Attributes.addItem`). */
export function cryptographicDomainParameters(given: CryptographicDomainParametersFields): Item {
  const what = 'cryptographicDomainParameters';
  const of = fields(given, DOMAIN_FIELDS, what);
  const curve = enumeration(of.recommendedCurve, `${what}: recommendedCurve`);
  const length = number(of.qlength ?? 0, 'int32_t', `${what}: qlength`);
  if (of.qlength === 0) {
    // For C it is one not given.
    const said = Item.structure(Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS, Item.integer(Tag.QLENGTH, 0));
    return curve === 0 ? said : said.add(Item.enumeration(Tag.RECOMMENDED_CURVE, curve));
  }
  return made(
    lib().kmip_item_cryptographic_domain_parameters(curve, length),
    'Cryptographic Domain Parameters',
  );
}

/** The fields of *Cryptographic Parameters*: every one is optional. */
export interface CryptographicParametersFields {
  /** *Block Cipher Mode*. */
  blockCipherMode?: BlockCipherMode | undefined;
  /** *Padding Method*. */
  paddingMethod?: PaddingMethod | undefined;
  /** *Hashing Algorithm*. */
  hashingAlgorithm?: HashingAlgorithm | undefined;
  /** *Key Role Type*. */
  keyRoleType?: KeyRoleType | undefined;
  /** *Digital Signature Algorithm*. */
  digitalSignatureAlgorithm?: DigitalSignatureAlgorithm | undefined;
  /** *Cryptographic Algorithm*. */
  cryptographicAlgorithm?: CryptographicAlgorithm | undefined;
  /** *Random IV*: whether the server generates the IV. */
  randomIv?: boolean | undefined;
  /** *IV Length*, in bits. */
  ivLength?: number | undefined;
  /** *Tag Length*, in bytes, for authenticated encryption. */
  tagLength?: number | undefined;
  /** *Fixed Field Length*, in bits. */
  fixedFieldLength?: number | undefined;
  /** *Invocation Field Length*, in bits. */
  invocationFieldLength?: number | undefined;
  /** *Counter Length*, in bits. */
  counterLength?: number | undefined;
  /** *Initial Counter Value*. */
  initialCounterValue?: number | undefined;
  /** *Salt Length*, in bytes. */
  saltLength?: number | undefined;
  /** *Mask Generator*; MGF1 if absent. */
  maskGenerator?: MaskGenerator | undefined;
  /** *Mask Generator Hashing Algorithm*; SHA-1 if absent. */
  maskGeneratorHashingAlgorithm?: HashingAlgorithm | undefined;
  /** *P Source*: the encoding input P of OAEP. */
  pSource?: Uint8Array | undefined;
  /** *Trailer Field* of PSS. */
  trailerField?: number | undefined;
  /** *KEM Algorithm*. KMIP 3.0. */
  kemAlgorithm?: KemAlgorithm | undefined;
  /** *Deterministic*. KMIP 3.0. */
  deterministic?: boolean | undefined;
  /** *Context String*. KMIP 3.0. */
  contextString?: Uint8Array | undefined;
  /** *Input Key Material*. KMIP 3.0. */
  inputKeyMaterial?: Uint8Array | undefined;
  /** *Internal*. KMIP 3.0. */
  internal?: boolean | undefined;
  /** *External Mu*, for ML-DSA. KMIP 3.0. */
  externalMu?: boolean | undefined;
  /** *Random*. KMIP 3.0. */
  random?: Uint8Array | undefined;
}

// How each field crosses: an enumeration (0 is absent), a whole number or a
// Boolean behind a pointer (null is absent), bytes (null is absent).
type Crossing = 'enumeration' | 'i' | 'b' | 'bytes';
const PARAMETERS: Readonly<Record<string, Crossing>> = {
  blockCipherMode: 'enumeration',
  paddingMethod: 'enumeration',
  hashingAlgorithm: 'enumeration',
  keyRoleType: 'enumeration',
  digitalSignatureAlgorithm: 'enumeration',
  cryptographicAlgorithm: 'enumeration',
  maskGenerator: 'enumeration',
  maskGeneratorHashingAlgorithm: 'enumeration',
  kemAlgorithm: 'enumeration',
  ivLength: 'i',
  tagLength: 'i',
  fixedFieldLength: 'i',
  invocationFieldLength: 'i',
  counterLength: 'i',
  initialCounterValue: 'i',
  saltLength: 'i',
  trailerField: 'i',
  randomIv: 'b',
  deterministic: 'b',
  internal: 'b',
  externalMu: 'b',
  pSource: 'bytes',
  contextString: 'bytes',
  inputKeyMaterial: 'bytes',
  random: 'bytes',
} satisfies Record<keyof CryptographicParametersFields, Crossing>;
const PARAMETER_FIELDS: ReadonlySet<string> = new Set(Object.keys(PARAMETERS));

/** *Cryptographic Parameters*: how a key is used by *Encrypt*, *Sign*, *MAC* and the other
 * operations that take them (`cryptographicParameters`), and an attribute. */
export function cryptographicParameters(given: CryptographicParametersFields): Item {
  const of = fields(given, PARAMETER_FIELDS, 'cryptographicParameters');
  return withArena((arena) => {
    const c = arena.struct(ffi.kmip_cryptographic_parameters);
    for (const [name, value] of Object.entries(of)) {
      if (value === undefined || value === null) continue;
      const what = `cryptographicParameters: ${name}`;
      const kind = PARAMETERS[name]!;
      const field = snake(name);
      if (kind === 'enumeration') {
        c.set(field as 'padding_method', enumeration(value, what));
      } else if (kind === 'i') {
        const cell = arena.cell('i').set('value', number(value, 'int32_t', what));
        c.set(field as 'iv_length', cell.address);
      } else if (kind === 'b') {
        const cell = arena.cell('b').set('value', flag(value, what));
        c.set(field as 'random_iv', cell.address);
      } else {
        const data = bytes(value, what);
        c.get(field as 'p_source')
          .set('data', arena.bytes(data))
          .set('len', data.length);
      }
    }
    return made(lib().kmip_item_cryptographic_parameters(c.address), 'Cryptographic Parameters');
  });
}

/** The fields of a *Key Block* in the clear, not wrapped. */
export interface KeyBlockFields {
  /** The format of the key material: `KeyFormatType.RAW`, `OPAQUE`, `PKCS_8`, `X_509`... */
  keyFormatType: KeyFormatType;
  /** The key. The copies made of it are erased. */
  keyMaterial: Uint8Array;
  /** Its algorithm. */
  cryptographicAlgorithm?: CryptographicAlgorithm | undefined;
  /** Its length in bits. */
  cryptographicLength?: number | undefined;
}
const KEY_BLOCK_FIELDS: ReadonlySet<string> = new Set([
  'keyFormatType',
  'keyMaterial',
  'cryptographicAlgorithm',
  'cryptographicLength',
]);

/** A new *Key Block*, which is of the caller. */
function keyBlockHandle(given: KeyBlockFields): Pointer {
  const of = fields(given, KEY_BLOCK_FIELDS, 'a key block');
  const format = enumeration(of.keyFormatType, 'keyBlock: keyFormatType');
  if (format === 0) throw new RangeError('keyBlock: keyFormatType is a KeyFormatType, not 0');
  const algorithm = enumeration(of.cryptographicAlgorithm, 'keyBlock: cryptographicAlgorithm');
  const length = number(of.cryptographicLength ?? 0, 'int32_t', 'keyBlock: cryptographicLength');
  const material = bytes(of.keyMaterial, 'keyBlock: keyMaterial');
  const handle = withArena((arena) =>
    lib().kmip_item_key_block(format, arena.bytes(material), material.length, algorithm, length),
  );
  if (handle === null) {
    throw new RangeError('the Key Block could not be made from the fields given');
  }
  // For C it is one not given.
  if (of.cryptographicLength === 0) {
    lib().kmip_item_add(handle, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 0).copied());
  }
  return handle;
}

/** A *Key Block* in the clear, not wrapped: what the objects below hold. */
export function keyBlock(given: KeyBlockFields): Item {
  return Item.own(keyBlockHandle(given));
}

/** A *Symmetric Key*: what *Register* takes for a key the program has
 * (`client.register(symmetricKey({...}))`, which reads its *Object Type* from it). */
export function symmetricKey(given: KeyBlockFields): Item {
  return made(lib().kmip_item_symmetric_key(keyBlockHandle(given)), 'Symmetric Key');
}

/** A *Private Key*, for *Register*: its key block is usually in `KeyFormatType.PKCS_8`. */
export function privateKey(given: KeyBlockFields): Item {
  return made(lib().kmip_item_private_key(keyBlockHandle(given)), 'Private Key');
}

/** A *Public Key*, for *Register*: its key block is usually in `KeyFormatType.X_509`
 * (SubjectPublicKeyInfo). */
export function publicKey(given: KeyBlockFields): Item {
  return made(lib().kmip_item_public_key(keyBlockHandle(given)), 'Public Key');
}

/** A *Secret Data* of type `secretDataType` (`SecretDataType.PASSWORD`...), for *Register*: its key
 * block is usually in `KeyFormatType.OPAQUE`. */
export function secretData(secretDataType: SecretDataType, given: KeyBlockFields): Item {
  const type = enumeration(secretDataType, 'secretData: secretDataType');
  if (type === 0) throw new RangeError('secretData: secretDataType is a SecretDataType, not 0');
  return made(lib().kmip_item_secret_data(type, keyBlockHandle(given)), 'Secret Data');
}

/** A *Certificate* of type `certificateType` (`CertificateType.X_509`...) with its value (DER for
 * X.509), for *Register*. */
export function certificate(certificateType: CertificateType, value: Uint8Array): Item {
  const type = enumeration(certificateType, 'certificate: certificateType');
  if (type === 0) throw new RangeError('certificate: certificateType is a CertificateType, not 0');
  const data = bytes(value, 'certificate: value');
  return withArena((arena) =>
    made(lib().kmip_item_certificate(type, arena.bytes(data), data.length), 'Certificate'),
  );
}
