// What the shortcuts of the Rust client fill, for the generated methods of
// `operations.ts` (docs/shortcuts.md and docs/node/shortcuts.md).
//
// `client.createAesKey(256, KeyPurpose.ENCRYPT, { name: 'k', usage })` is Rust's
// `client.create_aes_key(256, KeyPurpose::Encrypt)?.name("k")`: a *Create* of a
// *Symmetric Key* whose attributes are, in this order, *Cryptographic
// Algorithm*, *Cryptographic Length*, *Name*, *Cryptographic Usage Mask*, and
// then those of the `attributes` given.

import { Attributes } from './attributes.ts';
import {
  CertificateRequestType,
  DerivationMethod,
  KeyWrapType,
  ObjectType,
  Tag,
} from './constants.ts';
import { identifier, idPointer, keepingNow } from './convert.ts';
import type { Identifier } from './core.ts';
import { Item, withBuffer } from './item.ts';
import type { VendorAttributeName } from './item.ts';
import { attempt, withArena } from './errors.ts';
import type { ManagedObject } from './named.ts';
import { objectTypeOf } from './named.ts';
import { lib } from './native.ts';
import { bytes, flag, kindOf, list, number, text } from './values.ts';

/** The attributes of a request: those of `start`, if there are, and those the shortcut adds, first,
 * then a copy of `given`. `given`
 * itself, unchanged, if the shortcut adds none. */
export function attributes(
  given: Attributes | null | undefined,
  add: {
    name?: string | null | undefined;
    usage?: number | null | undefined;
    active?: boolean | null | undefined;
  },
  start?: Attributes,
): Attributes | null | undefined {
  const { name } = add;
  let { usage } = add;
  let active = flag(add.active ?? false, 'active');
  const none = name == null && usage == null && !active;
  if (none && start === undefined) return given;
  if (given != null && !(given instanceof Attributes)) {
    throw new TypeError(`attributes are Attributes, not ${kindOf(given)}`);
  }
  let made = start ?? new Attributes();
  // An object has only one of these: that of `given` is the last one said.
  const ofProgram = given?.has(Tag.CRYPTOGRAPHIC_USAGE_MASK) ?? false;
  if (ofProgram) usage = null;
  if (ofProgram || usage != null) {
    made = withoutUsage(made);
  }
  if (given?.has(Tag.ACTIVATION_DATE)) active = false;
  if (name != null) made.addName(name);
  if (usage != null) made.addUsage(usage);
  if (active) made.addActive();
  if (given != null) made.addCopies(given);
  return made;
}

function withoutUsage(all: Attributes): Attributes {
  const made = new Attributes();
  for (const each of all) if (each.tag !== Tag.CRYPTOGRAPHIC_USAGE_MASK) made.addItem(each);
  return made;
}

type Rest = Parameters<typeof attributes>[1];

/** The attributes of a new key of a kind, which the library fills, with the rest as `attributes`
 * adds it. */
export function key(
  kind: 'aes_key' | 'symmetric_key' | 'hmac_key',
  values: readonly number[],
  given: Attributes | null | undefined,
  rest: Rest,
): Attributes | null | undefined {
  const made = new Attributes();
  const [one = 0, two = 0, three = 0] = values.map((value, at) =>
    at === 0 && kind !== 'aes_key' ? enumerated(value) : whole(value),
  );
  withArena((arena) => {
    attempt(arena, (error) =>
      kind === 'hmac_key'
        ? lib().kmip_create_request_set_hmac_key(null, made.handle, one, two, error)
        : kind === 'aes_key'
          ? lib().kmip_create_request_set_aes_key(null, made.handle, one, two, error)
          : lib().kmip_create_request_set_symmetric_key(null, made.handle, one, two, three, error),
    );
  });
  return attributes(given, rest, made);
}

/** The same of a new pair of a kind: one of its three lists, the common one (0), that of the private
 * key (1) or that of the public one (2). */
export function pair(
  kind: 'rsa' | 'ec' | 'algorithm' | 'algorithm_of',
  values: readonly number[],
  which: 0 | 1 | 2,
  given: Attributes | null | undefined,
  rest: Rest & { common?: Attributes | null | undefined },
): Attributes | null | undefined {
  const lists = [new Attributes(), new Attributes(), new Attributes()] as const;
  const to = [null, lists[0].handle, lists[1].handle, lists[2].handle] as const;
  const [one = 0, two = 0, three = 0] = values.map((value, at) =>
    at === 0 && kind !== 'rsa' ? enumerated(value) : whole(value),
  );
  withArena((arena) => {
    attempt(arena, (error) => {
      switch (kind) {
        case 'rsa':
          return lib().kmip_create_key_pair_request_set_rsa(...to, one, two, error);
        case 'ec':
          return lib().kmip_create_key_pair_request_set_ec(...to, one, two, error);
        case 'algorithm':
          return lib().kmip_create_key_pair_request_set_algorithm(...to, one, two, three, error);
        case 'algorithm_of':
          return lib().kmip_create_key_pair_request_set_algorithm_of(...to, one, error);
      }
    });
  });
  // A usage of both keys takes the place of that of the purpose, which would win over it.
  const own = rest.common?.has(Tag.CRYPTOGRAPHIC_USAGE_MASK)
    ? withoutUsage(lists[which])
    : lists[which];
  const made = attributes(given, rest, own);
  return made?.length === 0 ? null : made;
}

/** What a file has, for `registered`: one of these, and what it is for. */
type FromFile = {
  usage: number;
  algorithm?: number;
  key?: Uint8Array;
  privateKey?: Uint8Array;
  passphrase?: string | null | undefined;
  publicKey?: Uint8Array;
  certificate?: Uint8Array;
  seed?: Uint8Array;
};

/** The fields of a *Register* of what a file has, which the library reads. */
export function registered(
  file: FromFile,
  given: Attributes | null | undefined,
  rest: Rest,
): { objectType: number; attributes: Attributes | null | undefined; object: Item } {
  const what = file.certificate === undefined ? 'a key' : 'a certificate';
  const data = bytes(
    file.key ?? file.seed ?? file.privateKey ?? file.publicKey ?? file.certificate,
    what,
  );
  const usage = number(file.usage, 'uint32_t', 'the usage');
  const algorithm = file.algorithm === undefined ? 0 : enumerated(file.algorithm);
  const made = new Attributes();
  const object = withArena((arena) => {
    const list = made.handle;
    const out = arena.cell('p');
    const [at, length] = [arena.bytes(data), data.length];
    const secret =
      file.passphrase == null ? null : arena.text(text(file.passphrase, 'the passphrase'));
    attempt(arena, (error) => {
      const c = lib();
      if (file.privateKey !== undefined) {
        return c.kmip_register_request_set_private_key(
          null,
          list,
          out.address,
          at,
          length,
          usage,
          secret,
          error,
        );
      }
      if (file.publicKey !== undefined) {
        return c.kmip_register_request_set_public_key(
          null,
          list,
          out.address,
          at,
          length,
          usage,
          error,
        );
      }
      if (file.certificate !== undefined) {
        return c.kmip_register_request_set_certificate(
          null,
          list,
          out.address,
          at,
          length,
          usage,
          error,
        );
      }
      const place = out.address;
      return file.seed === undefined
        ? c.kmip_register_request_set_symmetric_key(
            null,
            list,
            place,
            algorithm,
            at,
            length,
            usage,
            error,
          )
        : c.kmip_register_request_set_private_key_seed(
            null,
            list,
            place,
            algorithm,
            at,
            length,
            usage,
            error,
          );
    });
    return Item.own(out.get('value'));
  });
  return { objectType: object.objectType()!, attributes: attributes(given, rest, made), object };
}

/** A value of an enumeration, which may be of a vendor. */
function enumerated(value: number): number {
  return number(value, 'uint32_t', 'an enumeration');
}

/** A length, or a value of an enumeration that only KMIP has. */
function whole(value: number): number {
  return number(value, 'int32_t', 'a length or an enumeration');
}

/** The identifier a shortcut was given. Without one a server takes the object an earlier request of the
 * batch left: that has to be asked for. `instead` is what the call may give in its place. */
export function given<T>(identifier: T, instead?: unknown): T {
  if (identifier == null && instead == null) {
    throw new TypeError(
      `the identifier is ${String(identifier)}: for the object of an earlier request of the batch, ` +
        'write Id.placeholder()',
    );
  }
  return identifier;
}

/** The data a shortcut was given; without it, the call has to say why: a digest in its place, or a part
 * of a longer operation. */
export function givenData<T>(data: T, ...instead: readonly unknown[]): T {
  if (data == null && instead.every((other) => other == null)) {
    throw new TypeError(
      `the data is ${String(data)}: for none, write an empty Uint8Array; null is for a call with ` +
        'a digest or with a part of a longer operation (finalIndicator)',
    );
  }
  return data;
}

/** The name of one key of a pair (0: the private key, 1: the public key) from
 * `name: [private, public]`. */
export function nameOf(
  name: readonly [string, string] | null | undefined,
  key: 0 | 1,
): string | null {
  if (name == null) return null;
  if (!Array.isArray(name) || name.length !== 2) {
    throw new TypeError(
      'a key pair is two objects, and in KMIP a name is of one only: give [private, public], ' +
        `not ${kindOf(name)}: name: ['signing', 'verifying']`,
    );
  }
  return name[key];
}

/** The usage mask of one key of a pair (0: the private key, 1: the public key) from
 * `usage: [private, public]`. */
export function usageOf(
  usage: readonly [number, number] | null | undefined,
  key: 0 | 1,
): number | null {
  if (usage == null) return null;
  if (!Array.isArray(usage) || usage.length !== 2) {
    throw new TypeError(
      `the usage of a key pair is [private, public], not ${kindOf(usage)}: ` +
        'usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY]',
    );
  }
  return usage[key];
}

/** The *Object Type* of *Register*: `given`, or that of the managed object `object`, as Rust's
 * `client.register(object)` reads it. */
export function objectType(
  given: number | null | undefined,
  object: Item | ManagedObject | null | undefined,
): number | null | undefined {
  if (given || object === null || object === undefined) return given;
  if (!(object instanceof Item)) return objectTypeOf(object);
  const found = object.objectType();
  if (found === null) {
    throw new RangeError(
      `${object.toString()} is not a managed object (a Symmetric Key, a Certificate...): give its ` +
        'objectType',
    );
  }
  return found;
}

/** An *Attribute Reference*: `attribute` itself if it is an item, or, if it is a tag (`Tag.STATE`),
 * the reference to the attribute of that tag, a standard one or a vendor's. The name of a vendor
 * attribute, `['example', 'tier']`, is the reference to that one. */
export function reference(
  attribute: Item | number | VendorAttributeName | null | undefined,
): Item | null | undefined {
  if (attribute == null || attribute instanceof Item) return attribute;
  return Item.attributeReference(attribute);
}

/** The *Attribute Reference* of each of `given`, as `reference`. */
export function references(
  given: readonly (Item | number | VendorAttributeName)[] | null | undefined,
): readonly Item[] | null | undefined {
  if (given == null) return given;
  return list(given, 'attributeReferences').map((each) => {
    const made = reference(each as Item | number | VendorAttributeName);
    if (made == null) {
      throw new TypeError('an attribute reference is an Item, a tag or a pair, not null');
    }
    return made;
  });
}

/** What an AES key is derived from, and how. */
type Derived = {
  from: Identifier;
  length: number;
  purpose: number;
  salt?: Uint8Array | null | undefined;
  info?: Uint8Array | null | undefined;
  /** Of a password only: null is the default. */
  iterations?: number | null | undefined;
  hash?: number | null | undefined;
};

/** The fields of a *Derive Key*, which the library makes: with PBKDF2 if it has `iterations`. */
export function derived(how: Derived, given: Attributes | null | undefined, rest: Rest) {
  identifier(how.from, 'the object to derive from');
  const [length, purpose] = [whole(how.length), whole(how.purpose)];
  const salt = bytes(how.salt ?? new Uint8Array(0), 'the salt');
  const info = bytes(how.info ?? new Uint8Array(0), 'the information');
  const hash = how.hash == null ? 0 : number(how.hash, 'uint32_t', 'the hash');
  const password = 'iterations' in how;
  // What is not given is 0 in C, and a 0 that is given is too few.
  const iterations = how.iterations == null ? 0 : whole(how.iterations) || -1;
  const made = new Attributes();
  const parameters = withArena((arena) => {
    const out = arena.cell('p');
    const salted = [arena.bytes(salt), salt.length] as const;
    const first = [null, made.handle, out.address, null, length, purpose, ...salted] as const;
    attempt(arena, (error) =>
      !password
        ? lib().kmip_derive_key_request_set_aes_hkdf(
            ...first,
            arena.bytes(info),
            info.length,
            hash,
            error,
          )
        : lib().kmip_derive_key_request_set_aes_pbkdf2(...first, iterations, hash, error),
    );
    return Item.own(out.get('value'));
  });
  return {
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: [how.from],
    derivationMethod: password ? DerivationMethod.PBKDF2 : DerivationMethod.HKDF,
    derivationParameters: parameters,
    attributes: attributes(given, rest, made),
  };
}

/** A key that came wrapped. */
type Wrapped = {
  algorithm: number;
  length: number;
  wrapped: Uint8Array;
  wrappingKey: Identifier;
  usage: number;
  how?: number | null | undefined;
};

/** The number of a `WrapMode`: 0, with padding, if it is not said. */
export const modeOf = (how: number | null | undefined) =>
  number(how ?? 0, 'uint32_t', 'how it is wrapped');

/** The fields of a *Register* of a key that came wrapped, which the library makes. */
export function wrapped(key: Wrapped, given: Attributes | null | undefined, rest: Rest) {
  const data = bytes(key.wrapped, 'the wrapped key');
  const usage = number(key.usage, 'uint32_t', 'the usage');
  const [algorithm, length] = [enumerated(key.algorithm), whole(key.length)];
  const how = modeOf(key.how);
  const made = new Attributes();
  const object = keepingNow((keep) => {
    const out = keep.cell('p');
    const wrapping = idPointer(key.wrappingKey, keep, 'wrappingKey');
    attempt(keep, (error) =>
      lib().kmip_register_request_set_wrapped_key(
        null,
        made.handle,
        out.address,
        algorithm,
        length,
        keep.bytes(data),
        data.length,
        wrapping,
        usage,
        how,
        error,
      ),
    );
    return Item.own(out.get('value'));
  });
  return { objectType: object.objectType()!, attributes: attributes(given, rest, made), object };
}

/** The fields of the *Import* of the same key, with its identifier. The server unwraps it before it
 * stores it, so that it can be used there. */
export function imported(
  uniqueIdentifier: Identifier,
  key: Wrapped,
  given: Attributes | null | undefined,
  rest: Rest,
) {
  identifier(uniqueIdentifier, 'uniqueIdentifier');
  return { uniqueIdentifier, keyWrapType: KeyWrapType.NOT_WRAPPED, ...wrapped(key, given, rest) };
}

/** The fields of the *Import* of a private key by its seed, with its identifier. */
export function importedSeed(
  uniqueIdentifier: Identifier,
  key: FromFile,
  given: Attributes | null | undefined,
  rest: Rest,
) {
  identifier(uniqueIdentifier, 'uniqueIdentifier');
  return { uniqueIdentifier, ...registered(key, given, rest) };
}

/** The fields of the *Certify* of a certificate request, which the library reads. */
export function csr(file: Uint8Array, given: Attributes | null | undefined, rest: Rest) {
  const data = bytes(file, 'a certificate request');
  const der = withBuffer((out, arena) => {
    attempt(arena, (error) =>
      lib().kmip_certify_request_set_csr(null, out, arena.bytes(data), data.length, error),
    );
  });
  return {
    certificateRequestType: CertificateRequestType.PKCS_10,
    certificateRequestValue: der,
    attributes: attributes(given, rest),
  };
}
