// What the shortcuts of the Rust client fill, for the generated methods of
// `operations.ts` (docs/shortcuts.md and docs/node/shortcuts.md).
//
// `client.createAesKey(256, { name: 'k', usage })` is Rust's
// `client.create_aes_key(256).name("k").usage(...)`: a *Create* of a
// *Symmetric Key* whose attributes are, in this order, *Cryptographic
// Algorithm*, *Cryptographic Length*, *Name*, *Cryptographic Usage Mask*, and
// then those of the `attributes` given.

import { Attributes } from './attributes.ts';
import { Tag } from './constants.ts';
import { Item, tagOf, vendorNameOf } from './item.ts';
import type { VendorAttributeName } from './item.ts';
import { lib } from './native.ts';
import { kindOf, list } from './values.ts';

/** The attributes of a request: those the shortcut adds, first, then a copy of `given`. `given`
 * itself, unchanged, if the shortcut adds none. */
export function attributes(
  given: Attributes | null | undefined,
  add: {
    algorithm?: number | null | undefined;
    length?: number | null | undefined;
    name?: string | null | undefined;
    usage?: number | null | undefined;
  },
): Attributes | null | undefined {
  const { algorithm, length, name, usage } = add;
  if (algorithm == null && length == null && name == null && usage == null) return given;
  if (given != null && !(given instanceof Attributes)) {
    throw new TypeError(`attributes are Attributes, not ${kindOf(given)}`);
  }
  const made = new Attributes();
  if (algorithm != null) made.addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
  if (length != null) made.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length);
  if (name != null) made.addName(name);
  if (usage != null) made.addUsage(usage);
  if (given != null) made.addCopies(given);
  return made;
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
  object: Item | null | undefined,
): number | null | undefined {
  if (given || !(object instanceof Item)) return given;
  const found = lib().kmip_item_object_type(object.handle);
  if (found === 0) {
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
  if (typeof attribute === 'object') {
    const [vendor, name] = vendorNameOf(attribute);
    return Item.structure(
      Tag.ATTRIBUTE_REFERENCE,
      Item.text(Tag.VENDOR_IDENTIFICATION, vendor),
      Item.text(Tag.ATTRIBUTE_NAME, name),
    );
  }
  const tag = tagOf(attribute);
  const made = lib().kmip_item_attribute_reference(tag);
  if (made === null) throw new RangeError(`0x${tag.toString(16)} is not a tag`);
  return Item.own(made);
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
