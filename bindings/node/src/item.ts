// Items: any structure or value of a KMIP message.
//
// A field of a request that is a structure (*Cryptographic Parameters*, a
// *Key Wrapping Specification*, an object to register) is an `Item`, built
// with its tag and the items inside it; what a response holds as a structure
// (a key, a certificate) is an `Item` too. This is what makes the binding
// complete: there is nothing in the protocol that cannot be written this way.

import { inspect } from 'node:util';

import {
  Encoding,
  EnumerationNames,
  ExtensionNames,
  IdKind,
  ItemType,
  JsonDateTimes,
  JsonNumbers,
  MaskNames,
  StructureTypes,
  Tag,
  TagNames,
  TextReading,
  XmlNamespace,
} from './constants.ts';
import type { LinkType, ObjectType, Version } from './constants.ts';
import { Id } from './core.ts';
import type { Settings } from './core.ts';
import { attempt, constantName, withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import { Owned } from './life.ts';
import type { Arena, Pointer, Struct } from './native.ts';
import {
  addon,
  lib,
  library,
  LibraryError,
  readBytes,
  readNumbers,
  readSized,
  readText,
  readValue,
} from './native.ts';
import { bytes, fields, flag, kindOf, list, long, number, snake, text } from './values.ts';

/** `value` as a tag. @internal */
export function tagOf(value: unknown): number {
  return number(value, 'uint32_t', 'the tag');
}

/** A text the library gives away, read and freed. */
export function takeText(at: Pointer | null): string | null {
  if (at === null) return null;
  try {
    return readText(at);
  } finally {
    lib().kmip_string_free(at);
  }
}

/** The bytes of a `kmip_buffer` the library filled, copied; its own are erased and freed. */
export function takeBuffer(buffer: Struct<typeof ffi.kmip_buffer>): Buffer {
  try {
    return readBytes(buffer.get('data'), buffer.get('len')) ?? Buffer.alloc(0);
  } finally {
    lib().kmip_buffer_free(buffer.address);
  }
}

/** The bytes the library leaves in the `kmip_buffer` that `fill` is given. */
export function withBuffer(fill: (buffer: Pointer, arena: Arena) => void): Buffer {
  return withArena((arena) => {
    const buffer = arena.struct(ffi.kmip_buffer);
    fill(buffer.address, arena);
    return takeBuffer(buffer);
  });
}

/** The limits `Item.decode` reads within: 0, or left out, is the default of each. */
export interface DecodeLimits {
  /** The most bytes read, in the three encodings. Default: 16 MiB. */
  maxMessageSize?: number | undefined;
  /** The deepest nesting. Default: 64 levels; at most 128, more is taken as 128. */
  maxDepth?: number | undefined;
  /** The most items, counting each structure and each field. Default: 262,144, or one for each 64
   * bytes of `maxMessageSize` if that is more. From 1.6.0 on. */
  maxMessageItems?: number | undefined;
}

const DECODE_LIMITS: ReadonlySet<string> = new Set([
  'maxMessageSize',
  'maxDepth',
  'maxMessageItems',
]);

/** How names are written and read in JSON and XML, besides those of the specification. */
export interface Naming {
  /** The products (`vendorProduct`) whose names are understood when reading. */
  vendors?: readonly string[] | undefined;
  /** Whether their items are written by name instead of in hexadecimal. */
  vendorNames?: boolean | undefined;
  /** Whether the values of KMIP's enumerations are written in hexadecimal instead of by name. */
  hexadecimalEnumerations?: boolean | undefined;
  /** Whether KMIP's tags are written in hexadecimal instead of by name. */
  hexadecimalTags?: boolean | undefined;
  /** Whether masks are written as their numbers instead of the names of their bits. */
  maskNumbers?: boolean | undefined;
  /** JSON only: whether Integer, Long Integer, Interval, Date-Time Extended and Boolean values are
   * written as hexadecimal strings instead of JSON numbers and booleans. */
  hexadecimalNumbers?: boolean | undefined;
  /** JSON only: whether Date-Time values are written in hexadecimal instead of ISO 8601 text. */
  hexadecimalDateTimes?: boolean | undefined;
  /** Whether structures are written with their type. */
  structureTypes?: boolean | undefined;
  /** XML only: whether the root element is in KMIP's namespace. */
  xmlNamespace?: boolean | undefined;
  /** Whether reading accepts only the forms the KMIP Profiles define, instead of also a name that
   * differs from KMIP's only in underscores or in upper and lower case and a hexadecimal number
   * with fewer digits than its width. */
  strictReading?: boolean | undefined;
}

/** How a client with `settings` writes and reads JSON and XML, the standard for what they do not say:
 * for an item (`Item.encode`) or a listener (`ListenerOptions.naming`) that should do as the client
 * does. `vendors` are the products whose names are understood (`Naming.vendors`), which are not in the
 * settings. From 1.6.0 on.
 *
 *     const names = settingsNaming(await client.settings(), ['Cosmian KMS']);
 */
export function settingsNaming(settings: Settings, vendors: readonly string[] = []): Naming {
  return {
    vendors,
    vendorNames: settings.extensionNames === ExtensionNames.BY_NAME,
    hexadecimalEnumerations: settings.enumerationNames === EnumerationNames.HEXADECIMAL,
    hexadecimalTags: settings.tagNames === TagNames.HEXADECIMAL,
    maskNumbers: settings.maskNames === MaskNames.NUMBER,
    hexadecimalNumbers: settings.jsonNumbers === JsonNumbers.HEXADECIMAL,
    hexadecimalDateTimes: settings.jsonDateTimes === JsonDateTimes.HEXADECIMAL,
    structureTypes: settings.structureTypes === StructureTypes.WRITTEN,
    xmlNamespace: settings.xmlNamespace === XmlNamespace.WRITTEN,
    strictReading: settings.textReading === TextReading.STRICT,
  };
}

const NAMING_FLAGS = [
  'vendorNames',
  'hexadecimalEnumerations',
  'hexadecimalTags',
  'maskNumbers',
  'hexadecimalNumbers',
  'hexadecimalDateTimes',
  'structureTypes',
  'xmlNamespace',
  'strictReading',
] as const;
const NAMING_FIELDS: ReadonlySet<string> = new Set(['vendors', ...NAMING_FLAGS]);

/** A `kmip_naming`. @internal */
export function namingToC(naming: Naming, arena: Arena): Pointer {
  const given = fields(naming, NAMING_FIELDS, 'Naming');
  const c = arena.struct(ffi.kmip_naming);
  if (given.vendors !== undefined) {
    const vendors = list(given.vendors, 'Naming.vendors');
    const texts = vendors.map((each) => arena.text(text(each, 'a name of Naming.vendors')));
    if (texts.length > 0) c.get('vendors').set('items', arena.array('p', texts));
    c.get('vendors').set('count', texts.length);
  }
  for (const name of NAMING_FLAGS) {
    const value = given[name];
    if (value !== undefined) {
      c.set(snake(name) as 'vendor_names', flag(value, `Naming.${name}`));
    }
  }
  return c.address;
}

/** What `Item.value` gives, by the type of the item. */
export type ItemValue = number | bigint | boolean | string | Buffer | Item[] | null;

/**
 * The name of a vendor attribute: its *Vendor Identification* and its *Attribute Name*,
 * `['example', 'tier']`. The names of a product are constants of it
 * (`Cosmian.Attribute.REQUESTED_VALIDITY_DAYS`).
 */
export type VendorAttributeName = readonly [vendorIdentification: string, attributeName: string];

/**
 * The value of a vendor attribute: a text, a number (an Integer: a whole one of 32 bits), a
 * boolean, a `Date` (a Date Time, of whole seconds), bytes, or, for any other type, an item with
 * the tag `Tag.ATTRIBUTE_VALUE`: `Item.longInteger(Tag.ATTRIBUTE_VALUE, 2n ** 40n)`.
 */
export type VendorAttributeValue = string | number | boolean | Date | Uint8Array | Item;

/** The two texts of the name of a vendor attribute. @internal */
export function vendorNameOf(name: VendorAttributeName): [string, string] {
  if (!Array.isArray(name) || name.length !== 2) {
    throw new TypeError(
      'the name of a vendor attribute is a pair, the Vendor Identification and the Attribute Name',
    );
  }
  return [text(name[0], 'a Vendor Identification'), text(name[1], 'an Attribute Name')];
}

function vendorValueOf(value: VendorAttributeValue): Item {
  const tag = Tag.ATTRIBUTE_VALUE;
  if (value instanceof Item) {
    if (value.tag === tag) return value;
    throw new RangeError(
      'an item that is the value of a vendor attribute has the tag Tag.ATTRIBUTE_VALUE',
    );
  }
  if (typeof value === 'string') return Item.text(tag, value);
  if (typeof value === 'boolean') return Item.boolean(tag, value);
  if (typeof value === 'number') return Item.integer(tag, value);
  if (value instanceof Date) return Item.dateTime(tag, Math.floor(value.getTime() / 1000));
  if (value instanceof Uint8Array) return Item.bytes(tag, value);
  throw new TypeError(
    'the value of a vendor attribute is a string, a number, a boolean, a Date, a Uint8Array or ' +
      `an Item, not ${kindOf(value)}`,
  );
}

/**
 * An item of a KMIP message: a value with its tag, or a structure of items.
 * Built with the static methods (`Item.structure`, `Item.integer`...) and read
 * with the properties and the `get` methods.
 *
 * What is read from another item (`item.at(0)`, `child`, `find`, iterating) is
 * a copy of that part of it: changing the copy does not change the item, and
 * changing the item does not change the copy.
 *
 * It is memory of the library, freed (its secrets erased) when it is no longer
 * used: some time after. `dispose()`, or `using item = ...`, does it at once.
 */
export class Item {
  readonly #owned: Owned;
  /** About how many bytes it takes in the library, as the collector was told. */
  readonly #kept = { bytes: 0 };

  private constructor(handle: Pointer) {
    const kept = this.#kept; // What frees it must not refer to it.
    this.#owned = new Owned(
      this,
      handle,
      (freed) => {
        lib().kmip_item_free(freed);
        addon().kept(-kept.bytes);
      },
      'item',
    );
    // An item of many bytes is a small object of JavaScript, which would collect it too late.
    kept.bytes = lib().kmip_item_memory(handle);
    addon().kept(kept.bytes);
  }

  /** The item of a handle the caller gives away. @internal */
  static own(handle: Pointer | null, what = 'item'): Item {
    if (handle === null) throw new RangeError(`the ${what} could not be made`);
    return new Item(handle);
  }

  /** A copy of an item that belongs to something else. @internal */
  static copyOf(handle: Pointer | null): Item | null {
    return handle === null ? null : Item.own(lib().kmip_item_clone(handle));
  }

  /** @internal */
  get handle(): Pointer {
    return this.#owned.handle;
  }

  /** A copy in the library, for the caller to give away. @internal */
  copied(): Pointer | null {
    return lib().kmip_item_clone(this.handle);
  }

  /** Frees its memory now, and erases what is secret in it: it cannot be used any more. */
  dispose(): void {
    this.#owned.dispose();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }

  // ---- Building ----------------------------------------------------------

  /** A structure with copies of `children`, in their order. */
  static structure(tag: number, ...children: Item[]): Item {
    return Item.own(lib().kmip_item_structure(tagOf(tag)), 'structure').add(...children);
  }

  /** An Integer. */
  static integer(tag: number, value: number): Item {
    return Item.own(lib().kmip_item_integer(tagOf(tag), number(value, 'int32_t', 'an Integer')));
  }

  /** A Long Integer. */
  static longInteger(tag: number, value: number | bigint): Item {
    const given = long(value, 'int64_t', 'a Long Integer');
    return Item.own(lib().kmip_item_long_integer(tagOf(tag), given));
  }

  /** A Big Integer: the bytes of its two's complement, big endian, or a `bigint`. */
  static bigInteger(tag: number, value: Uint8Array | bigint): Item {
    const given = typeof value === 'bigint' ? twosComplement(value) : bytes(value, 'a Big Integer');
    return withArena((arena) =>
      Item.own(lib().kmip_item_big_integer(tagOf(tag), arena.bytes(given), given.length)),
    );
  }

  /** An Enumeration. */
  static enumeration(tag: number, value: number): Item {
    const given = number(value, 'uint32_t', 'an Enumeration');
    return Item.own(lib().kmip_item_enumeration(tagOf(tag), given));
  }

  /** A Boolean. */
  static boolean(tag: number, value: boolean): Item {
    return Item.own(lib().kmip_item_boolean(tagOf(tag), flag(value, 'a Boolean')));
  }

  /** A Text String. */
  static text(tag: number, value: string): Item {
    return Item.#ofText('kmip_item_text', ItemType.TEXT_STRING, tag, value, 'a Text String');
  }

  /** A Byte String. */
  static bytes(tag: number, value: Uint8Array): Item {
    const given = bytes(value, 'a Byte String');
    return withArena((arena) =>
      Item.own(lib().kmip_item_bytes(tagOf(tag), arena.bytes(given), given.length)),
    );
  }

  /** A Date Time, in seconds since 1970-01-01 UTC. */
  static dateTime(tag: number, seconds: number | bigint): Item {
    const given = long(seconds, 'int64_t', 'a Date Time');
    return Item.own(lib().kmip_item_date_time(tagOf(tag), given));
  }

  /** An Interval, in seconds. */
  static interval(tag: number, seconds: number): Item {
    const given = number(seconds, 'uint32_t', 'an Interval');
    return Item.own(lib().kmip_item_interval(tagOf(tag), given));
  }

  /** A Date Time Extended, in microseconds since 1970-01-01 UTC. */
  static dateTimeExtended(tag: number, microseconds: number | bigint): Item {
    const given = long(microseconds, 'int64_t', 'a Date Time Extended');
    return Item.own(lib().kmip_item_date_time_extended(tagOf(tag), given));
  }

  /** An Identifier (KMIP 3.0). */
  static identifier(tag: number, value: string): Item {
    return Item.#ofText('kmip_item_identifier', ItemType.IDENTIFIER, tag, value, 'an Identifier');
  }

  /** The identifier of an object inside a structure built by hand, in the type the KMIP `version`
   * gives it (`client.version`): a Text String in 2.x, an Identifier from 3.0. */
  static uniqueIdentifier(tag: number, value: string, version: number): Item {
    const of = number(version, 'uint32_t', 'the version');
    const given = text(value, 'a Unique Identifier');
    return withArena((arena) =>
      Item.own(lib().kmip_item_unique_identifier(tagOf(tag), arena.text(given), of)),
    );
  }

  /** An Integer that is a bit mask (`CryptographicUsageMask`...). */
  static mask(tag: number, bits: number): Item {
    return Item.own(lib().kmip_item_mask(tagOf(tag), number(bits, 'uint32_t', 'a mask')));
  }

  /** A Reference (KMIP 3.0). */
  static reference(tag: number, value: string): Item {
    return Item.#ofText('kmip_item_reference', ItemType.REFERENCE, tag, value, 'a Reference');
  }

  /** A Name Reference (KMIP 3.0). */
  static nameReference(tag: number, value: string): Item {
    return Item.#ofText(
      'kmip_item_name_reference',
      ItemType.NAME_REFERENCE,
      tag,
      value,
      'a Name Reference',
    );
  }

  static #ofText(
    make:
      | 'kmip_item_text'
      | 'kmip_item_identifier'
      | 'kmip_item_reference'
      | 'kmip_item_name_reference',
    type: number,
    tag: number,
    value: string,
    what: string,
  ): Item {
    if (typeof value === 'string' && value.includes('\0')) {
      // C text would end there; an item that was read can have it.
      text(value.replaceAll('\0', ''), what);
      const utf8 = Buffer.from(value);
      return withArena((arena) =>
        Item.own(lib().kmip_item_text_of(tagOf(tag), type, arena.bytes(utf8), utf8.length)),
      );
    }
    const given = text(value, what);
    return withArena((arena) => Item.own(lib()[make](tagOf(tag), arena.text(given))));
  }

  /** A *Protocol Version*: what the `protocolVersions` of a Discover Versions request hold.
   * `version` is a `Version`, or any number 256 * major + minor. */
  static protocolVersion(version: Version): Item {
    const given = number(version, 'uint16_t', 'the version');
    return Item.structure(
      Tag.PROTOCOL_VERSION,
      Item.integer(Tag.PROTOCOL_VERSION_MAJOR, given >> 8),
      Item.integer(Tag.PROTOCOL_VERSION_MINOR, given & 0xff),
    );
  }

  /** An *Attribute Reference* to an attribute, by its tag (`Tag.STATE`...), of KMIP or of a vendor,
   * or, for a vendor attribute, by its name (`['example', 'tier']`): what *Adjust Attribute* and
   * *Delete Attribute* take. From 1.5.0 on. */
  static attributeReference(attribute: number | VendorAttributeName): Item {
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

  /** A vendor attribute, by its name and its value: the item that *Add Attribute*, *Set Attribute*
   * and *Modify Attribute* take.
   *
   *     Item.vendorAttribute(['example', 'tier'], 'gold')
   *
   * What the value may be: `VendorAttributeValue`. */
  static vendorAttribute(name: VendorAttributeName, value: VendorAttributeValue): Item {
    const [vendor, attribute] = vendorNameOf(name);
    return Item.structure(
      Tag.ATTRIBUTE,
      Item.text(Tag.VENDOR_IDENTIFICATION, vendor),
      Item.text(Tag.ATTRIBUTE_NAME, attribute),
      vendorValueOf(value),
    );
  }

  /** A link to the object `linkedObject` as an attribute of KMIP `version`: a *Link* of type
   * `linkType` in 2.0 and 2.1, and in 3.0, which has an attribute for each kind of link, the one
   * of that kind (*Replacement Object Link*...). From 1.6.0 on it takes an `Id` too: in 3.0,
   * `Id.reference(...)` or, with `Id.byName(...)`, the *Name* of the object. A `RangeError` for a type
   * 3.0 does not have, or a kind of identifier that `version` does not have. */
  static link(linkType: LinkType, linkedObject: string | Id, version: Version): Item {
    const type = number(linkType, 'uint32_t', 'the link type');
    const linked =
      linkedObject instanceof Id
        ? linkedObject
        : new Id(IdKind.TEXT, text(linkedObject, 'the linked object'));
    const of = number(version, 'uint32_t', 'the version');
    const made = withArena((arena) => {
      const id = arena.struct(ffi.kmip_id).set('kind', linked.kind).set('number', linked.number);
      if (linked.text !== null) id.set('text', arena.text(linked.text));
      return lib().kmip_item_link_to(type, id.address, of);
    });
    if (made === null) {
      throw new RangeError(
        `no attribute is a link of type 0x${type.toString(16)} in KMIP ${of >> 8}.${of & 0xff}`,
      );
    }
    return Item.own(made);
  }

  /** The tag of the attribute a link of `linkType` is in KMIP `version`: `Tag.LINK` in 2.0 and
   * 2.1, and in 3.0 the one of its kind. What `Attributes.get` looks for, and what Get Attributes
   * takes to ask for the links (in 2.x every *Link*: keep those of the type with `asLink`). 0 for
   * a type 3.0 does not have. */
  static linkTag(linkType: LinkType, version: Version): Tag {
    return lib().kmip_link_tag(
      number(linkType, 'uint32_t', 'the link type'),
      number(version, 'uint32_t', 'the version'),
    );
  }

  /** Reads an item from TTLV, or from the text of JSON or XML in UTF-8: TTLV of any size, and JSON
   * and XML up to 16 MiB, nested up to 64 levels.
   *
   * For data the program does not trust, `limits` says the most bytes read, in the three encodings,
   * the deepest nesting (at most 128) and the most items: what is beyond one fails with
   * `InvalidArgument`, as anything else that cannot be read. One left out, or 0, is its default: 16
   * MiB, 64 levels, 262,144 items. */
  static decode(
    data: Uint8Array,
    encoding: Encoding = Encoding.TTLV,
    naming?: Naming,
    limits?: DecodeLimits,
  ): Item {
    const given = bytes(data, 'the data');
    const as = number(encoding, 'uint32_t', 'the encoding');
    const within = fields(limits, DECODE_LIMITS, 'DecodeLimits');
    const size = number(within.maxMessageSize ?? 0, 'size_t', 'maxMessageSize');
    const depth = number(within.maxDepth ?? 0, 'size_t', 'maxDepth');
    const items = number(within.maxMessageItems ?? 0, 'size_t', 'maxMessageItems');
    return withArena((arena) => {
      const out = arena.cell('p');
      // First: what the program's object does may change the data.
      const names = naming === undefined ? null : namingToC(naming, arena);
      const at = arena.bytes(given);
      attempt(arena, (error) => {
        if (limits) {
          return lib().kmip_item_decode_within(
            as,
            at,
            given.length,
            names,
            size,
            depth,
            items,
            out.address,
            error,
          );
        }
        return names === null
          ? lib().kmip_item_decode(as, at, given.length, out.address, error)
          : lib().kmip_item_decode_naming(as, at, given.length, names, out.address, error);
      });
      return Item.own(out.get('value'));
    });
  }

  /** Adds copies of `children` at the end of this structure; returns it, so that calls can be
   * chained. */
  add(...children: Item[]): this {
    for (const child of children) {
      if (!(child instanceof Item)) {
        throw new TypeError(`a structure holds items, not ${kindOf(child)}`);
      }
      if (!lib().kmip_item_add(this.handle, child.copied())) {
        const why = 'it is not a structure, or the item is nested too deep';
        throw new RangeError(`cannot add to ${inspect(this)}: ${why}`);
      }
      const more = child.#kept.bytes;
      this.#kept.bytes += more;
      addon().kept(more);
    }
    return this;
  }

  /** A copy, which can be changed apart. */
  clone(): Item {
    return Item.own(this.copied());
  }

  // ---- Reading -----------------------------------------------------------

  /** Its tag (a `Tag`, or a vendor's). */
  get tag(): Tag {
    return lib().kmip_item_tag(this.handle);
  }

  /** Its type: Structure, Integer, Text String... */
  get type(): ItemType {
    return lib().kmip_item_type(this.handle);
  }

  /** How many items a structure has; 0 if it is not one. */
  get length(): number {
    return lib().kmip_item_count(this.handle);
  }

  /** A copy of the item at `index` of this structure, from the end if it is negative; undefined if
   * there is none. */
  at(index: number): Item | undefined {
    const at = number(index, 'int32_t', 'an index');
    const from = at < 0 ? at + this.length : at;
    if (from < 0 || from >= this.length) return undefined;
    return Item.copyOf(lib().kmip_item_at(this.handle, from)) ?? undefined;
  }

  *[Symbol.iterator](): IterableIterator<Item> {
    for (let index = 0; index < this.length; index += 1) yield this.at(index)!;
  }

  /** A copy of the first item of this structure with tag `tag`, or null. */
  child(tag: number): Item | null {
    return Item.copyOf(lib().kmip_item_child(this.handle, tagOf(tag)));
  }

  /** The items of this structure with tag `tag`. */
  children(tag: number): Item[] {
    return copiesOf(tag, this.length, (index) => lib().kmip_item_at(this.handle, index));
  }

  /** A copy of the first item with tag `tag` inside this one, at any depth, or null. */
  find(tag: number): Item | null {
    return Item.copyOf(lib().kmip_item_find(this.handle, tagOf(tag)));
  }

  /** This attribute as a link, whichever version it came in: its type (`LinkType`) and the
   * identifier of the object it points to. Null for any other attribute, and for the links only
   * 3.0 has (*Group Link*, *Credential Link*...). */
  asLink(): { linkType: LinkType; linkedObject: string } | null {
    const linkType = lib().kmip_item_link_type(this.handle);
    if (linkType === 0) return null;
    const linkedObject = takeText(lib().kmip_item_copy_linked_object(this.handle));
    return linkedObject === null ? null : { linkType, linkedObject };
  }

  /** The identifier of the object that this attribute, a link, points to: a string, or an `Id` for a
   * kind that is not a text, which tells the *Name* of the object (KMIP 3.0) from its identifier.
   * Null for what is not a link to `asLink`. From 1.6.0 on. */
  linkedId(): string | Id | null {
    return withArena((arena) => {
      const id = arena.struct(ffi.kmip_id);
      if (!lib().kmip_item_copy_linked_id(this.handle, id.address)) return null;
      const linked = takeText(id.get('text'));
      const kind = id.get('kind');
      return kind === IdKind.TEXT ? linked : new Id(kind, linked, id.get('number'));
    });
  }

  /** The *Object Type* of this item as a managed object (a *Symmetric Key*, a *Certificate*...), read
   * from its tag; null if it is not one. From 1.6.0 on. */
  objectType(): ObjectType | null {
    return lib().kmip_item_object_type(this.handle) || null;
  }

  /** The value of an Integer, or null if it is not one. */
  getInteger(): number | null {
    return this.#read('i', (at) => lib().kmip_item_get_integer(this.handle, at));
  }

  /** The value of a Long Integer, or null. */
  getLongInteger(): bigint | null {
    return this.#read('l', (at) => lib().kmip_item_get_long_integer(this.handle, at));
  }

  /** The value of an Enumeration, or null. */
  getEnumeration(): number | null {
    return this.#read('u', (at) => lib().kmip_item_get_enumeration(this.handle, at));
  }

  /** The value of a Boolean, or null. */
  getBoolean(): boolean | null {
    return this.#read('b', (at) => lib().kmip_item_get_boolean(this.handle, at));
  }

  /** The value of a Date Time (seconds) or a Date Time Extended (microseconds), or null. */
  getDateTime(): bigint | null {
    return this.#read('l', (at) => lib().kmip_item_get_date_time(this.handle, at));
  }

  /** The value of an Interval, in seconds, or null. */
  getInterval(): number | null {
    return this.#read('u', (at) => lib().kmip_item_get_interval(this.handle, at));
  }

  #read(kind: 'i' | 'u', get: (at: Pointer) => boolean): number | null;
  #read(kind: 'l', get: (at: Pointer) => boolean): bigint | null;
  #read(kind: 'b', get: (at: Pointer) => boolean): boolean | null;
  #read(kind: 'i' | 'u' | 'l' | 'b', get: (at: Pointer) => boolean): unknown {
    return withArena((arena) => {
      const out = arena.cell(kind);
      return get(out.address) ? out.get('value') : null;
    });
  }

  /** The text of a Text String, Identifier, Reference or Name Reference, or null. */
  getText(): string | null {
    return readValue(lib().kmip_item_get_text(this.handle))?.toString('utf8') ?? null;
  }

  /** The bytes of a Byte String or Big Integer, or null. */
  getBytes(): Buffer | null {
    return readValue(lib().kmip_item_get_bytes(this.handle));
  }

  /** The version a *Protocol Version* says (one of the `protocolVersions` of a Discover Versions
   * response): `versionName` writes it. Null if the item is not one. */
  getProtocolVersion(): Version | null {
    return this.#read('u', (at) => lib().kmip_item_get_protocol_version(this.handle, at));
  }

  /** The value, whatever the type: a `number` (Integer, Enumeration, Interval), a `bigint` (Long
   * Integer, Date Time), a `boolean`, a `string`, a `Buffer` (Byte String, Big Integer), or for a
   * structure the list of its items. */
  get value(): ItemValue {
    if (this.type === ItemType.STRUCTURE) return [...this];
    return (
      this.getInteger() ??
      this.getLongInteger() ??
      this.getEnumeration() ??
      this.getBoolean() ??
      this.getDateTime() ??
      this.getInterval() ??
      this.getText() ??
      this.getBytes()
    );
  }

  /** The item as text for a person: names instead of numbers, one item per line (a line break in a
   * text is written `\n`). What may be a secret is hidden: every Byte String and Big Integer, what
   * a credential holds but for who it is for, and the texts and numbers that stand where a secret
   * goes.
   *
   * With `naming`, what is of the products in its `vendors` is written by its name instead of its
   * number; nothing else of it is looked at. A product the library
   * does not know is a `TypeError`. */
  describe(naming?: Naming): string {
    if (naming === undefined) return takeText(lib().kmip_item_describe(this.handle)) ?? '';
    return withArena((arena) => {
      const names = namingToC(naming, arena);
      const described = takeText(lib().kmip_item_describe_naming(this.handle, names));
      if (described === null) {
        throw new TypeError('Naming.vendors: the library knows no product called so');
      }
      return described;
    });
  }

  /** The item in TTLV, or the text of JSON or XML in UTF-8. */
  encode(encoding: Encoding = Encoding.TTLV, naming?: Naming): Buffer {
    const as = number(encoding, 'uint32_t', 'the encoding');
    return withBuffer((out, arena) => {
      // Before the handle is read: the getters of `naming` may dispose of this.
      const names = naming === undefined ? null : namingToC(naming, arena);
      attempt(arena, (error) =>
        names === null
          ? lib().kmip_item_encode(this.handle, as, out, error)
          : lib().kmip_item_encode_naming(this.handle, as, names, out, error),
      );
    });
  }

  /**
   * The key (or secret) of an object as bytes: what is inside the *Key Material* of a Symmetric
   * Key, a Secret Data, a key in PKCS #8... as long as it is not wrapped. `version` is the one of
   * the client that got it (`client.version`).
   *
   * An object with no key in bytes is an `InvalidArgument`, whose message says why and whose hint
   * what to read instead: a wrapped key, a key in a transparent format (a structure of fields), a
   * credential; a Certificate, a Certificate Request or an Opaque Object, whose bytes are their
   * *Certificate Value*, *Certificate Request Value* or *Opaque Data Value*
   * (`child(Tag.CERTIFICATE_VALUE)`).
   */
  keyBytes(version: Version): Buffer {
    const of = number(version, 'uint32_t', 'the version');
    return withBuffer((out, arena) => {
      attempt(arena, (error) => lib().kmip_object_key_bytes(this.handle, of, out, error));
    });
  }

  /**
   * The DER of a managed object, the `object` of a `GetResponse` for example: that of an X.509
   * certificate, of a PKCS#10 request, of a public key (SubjectPublicKeyInfo) or of a private one
   * (PKCS#8, not encrypted), which is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC
   * Private Key*.
   *
   * Another object, one that is wrapped, or a format that is not read here is a
   * `ConfigurationError`: a *Get* with the `keyFormatType` PKCS_8 or X_509 may give it.
   */
  toDer(): Buffer {
    return withBuffer((out, arena) => {
      attempt(arena, (error) => lib().kmip_item_to_der(this.handle, out, error));
    });
  }

  /** The same as `toDer` in PEM: the text of a `.pem` file. */
  toPem(): string {
    return withBuffer((out, arena) => {
      attempt(arena, (error) => lib().kmip_item_to_pem(this.handle, out, error));
    }).toString('ascii');
  }

  /** Whether `other` is the same: the tag, the type and the value, and those of all that is inside,
   * in the same order. A Big Integer is its bytes: `01` is not `00 01`, though TTLV may write both
   * alike. */
  equals(other: Item): boolean {
    return other instanceof Item && lib().kmip_item_equal(this.handle, other.handle);
  }

  /** The item with its value, as people read it: `<Item State=PreActive>`. Tags and values by the
   * names KMIP gives them in JSON and XML; a Byte String or a Big Integer (a key, a digest) only
   * by its size, and a password never. */
  toString(): string {
    return `<Item ${shown(this)}>`;
  }

  /** The same: not the item, which may hold a secret. `encode(Encoding.JSON)` writes it. */
  toJSON(): string {
    return this.toString();
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

/** Copies of those of `count` items, which `at` lends, that have the tag `tag`, and of no other: a copy
 * may have a key. @internal */
export function copiesOf(
  tag: number,
  count: number,
  at: (index: number) => Pointer | null,
): Item[] {
  const found: Item[] = [];
  for (let index = 0; index < count; index += 1) {
    const lent = at(index);
    if (lent !== null && lib().kmip_item_tag(lent) === tag) found.push(Item.copyOf(lent)!);
  }
  return found;
}

/** A `bigint` as the bytes of its two's complement, big endian. */
function twosComplement(value: bigint): Buffer {
  const magnitude = value < 0n ? -value - 1n : value;
  const length = Math.floor(magnitude.toString(2).length / 8) + 1;
  const written = BigInt.asUintN(length * 8, value).toString(16);
  return Buffer.from(written.padStart(length * 2, '0'), 'hex');
}

/** One item as `Name=value`: a text in quotes, a mask by the names of its bits, a structure as its
 * fields in braces. What is hidden is said by `describe`, which hides what may be secret.
 * @internal */
export function shown(item: Item): string {
  if (item.type === ItemType.STRUCTURE) {
    // A Name of KMIP 2.x is its text.
    const first = item.tag === Tag.NAME ? item.at(0) : undefined;
    const text = first?.tag === Tag.NAME_VALUE ? first.getText() : null;
    first?.dispose();
    return text === null ? inBraces(item.describe()) : `Name=${inspect(text)}`;
  }
  const [head, value] = line(item.describe().split('\n', 1)[0]!);
  const said = value === '(hidden)' ? null : item.getText();
  if (said !== null) return `${head}=${inspect(said)}`;
  const bits = item.getInteger();
  const mask = bits === null ? null : maskDescribe(item.tag, bits >>> 0);
  return `${head}=${mask ? mask.replaceAll(' | ', '|') : (value ?? '')}`;
}

/** What `describe` writes, on one line: `Name=value`, or a structure as `Name={...}`. It has all that
 * is needed, so nothing of the item is copied: a structure has no value, and what is inside it is
 * after it, with two spaces more. @internal */
export function inBraces(described: string): string {
  const all: string[] = [];
  let levels = 0; // The structures that are open.
  let between = '';
  let end = '';
  for (const each of described.replace(/\n$/, '').split('\n')) {
    if (each.startsWith('... (')) {
      end = ` ${each}`; // It was cut here.
      break;
    }
    const level = each.search(/[^ ]/) / 2;
    if (level < levels) {
      all.push('}'.repeat(levels - level));
      between = ', ';
    }
    const [name, value] = line(each);
    all.push(`${between}${name}=${value ?? '{'}`);
    levels = value === undefined ? level + 1 : level;
    between = value === undefined ? '' : ', ';
  }
  return `${all.join('')}${'}'.repeat(levels)}${end}`;
}

/** The name and the value in a line of `describe`; a structure has no value. */
function line(of: string): [string, string | undefined] {
  const at = of.indexOf(': ');
  return at < 0 ? [of.trimStart(), undefined] : [of.slice(0, at).trimStart(), of.slice(at + 2)];
}

// ---------------------------------------------------------------------------
// What the library knows of KMIP
// ---------------------------------------------------------------------------

/** The name of `value` in a table of constants: `enumName(State, 2)` is `'ACTIVE'`; undefined if
 * the table does not have it. */
export function enumName(table: Readonly<Record<string, number>>, value: number) {
  return constantName(table, value);
}

/** A version of KMIP as people write it: `'2.1'` for `Version.V2_1`. */
export function versionName(version: Version): string {
  const given = number(version, 'uint16_t', 'the version');
  return `${given >> 8}.${given & 0xff}`;
}

/** The name of a tag in the specification (`'Unique Identifier'`), or null if the standard does not
 * define it. */
export function tagName(tag: number): string | null {
  return readText(lib().kmip_tag_name(tagOf(tag)));
}

/** The name the specification gives to a value of the enumeration the tag holds (`'Active'` for
 * `Tag.STATE` and `State.ACTIVE`), or to one bit of the mask it holds; null if it does not define
 * it. */
export function valueName(tag: number, value: number): string | null {
  const given = number(value, 'uint32_t', 'the value');
  return readText(lib().kmip_value_name(tagOf(tag), given));
}

/** The name of a tag in JSON and XML (`'UniqueIdentifier'`), or null if the standard does not define
 * it. From 1.6.0 on. */
export function tagWireName(tag: number): string | null {
  return readText(lib().kmip_tag_wire_name(tagOf(tag)));
}

/** The name in JSON and XML of a value of the enumeration the tag holds (`'SymmetricKey'`), or of one
 * bit of the mask it holds; null as `valueName`. Those of a *PKCS#11 Function* and a *PKCS#11 Return
 * Code* are read in a message, and the library writes their number. From 1.6.0 on. */
export function valueWireName(tag: number, value: number): string | null {
  const given = number(value, 'uint32_t', 'the value');
  return readText(lib().kmip_value_wire_name(tagOf(tag), given));
}

/** The tags of KMIP 2.0, 2.1 and 3.0, in the order of their numbers; `tagInVersion` says which
 * versions have each. From 1.6.0 on. */
export function allTags(): number[] {
  return Array.from({ length: lib().kmip_tag_count() }, (_, at) => lib().kmip_tag_at(at));
}

/** The values of the enumeration the tag holds, or the bits of the mask it holds, in KMIP 2.0, 2.1 and
 * 3.0 together, in the order of their numbers (`valueInVersion` says which versions have each); none if
 * it holds neither. From 1.6.0 on. */
export function valuesOf(tag: number): number[] {
  const of = tagOf(tag);
  return withArena((arena) => {
    const value = arena.cell('u');
    return Array.from({ length: lib().kmip_value_count(of) }, (_, at) => {
      lib().kmip_value_at(of, at, value.address);
      return value.get('value');
    });
  });
}

/** The tag with a name, as a program reads it from a configuration: the one of the specification
 * (`'Unique Identifier'`) or the one of JSON and XML (`'UniqueIdentifier'`), written as they are; null
 * if the standard has none called so. For those of a vendor, `vendorTag`. From 1.6.0 on. */
export function tagFromName(name: string): number | null {
  const given = text(name, 'the name of a tag');
  return withArena((arena) => lib().kmip_tag_from_name(arena.text(given)) || null);
}

/** The value of the enumeration the tag holds, or the bit of the mask it holds, with a name: the one
 * of the specification (`'SHA-256'`, for `Tag.HASHING_ALGORITHM`) or the one of JSON and XML
 * (`'SHA_256'`), written as they are; null if the tag holds neither or the standard has no value called
 * so. For those of a vendor, `vendorValue`. From 1.6.0 on. */
export function valueFromName(tag: number, name: string): number | null {
  const given = text(name, 'the name of a value');
  return withArena((arena) => {
    const value = arena.cell('u');
    const found = lib().kmip_value_from_name(tagOf(tag), arena.text(given), value.address);
    return found ? value.get('value') : null;
  });
}

/** Whether the specification of `version` defines that value of the enumeration the tag holds, or that
 * bit of the mask it holds. False for a value that the standard does not define, which says nothing of
 * one of a vendor. From 1.6.0 on. */
export function valueInVersion(tag: number, value: number, version: Version): boolean {
  const given = number(value, 'uint32_t', 'the value');
  const of = number(version, 'uint32_t', 'the version');
  return lib().kmip_value_in_version(tagOf(tag), given, of);
}

/** The bits of a mask by their names, joined with `' | '`; null if the tag does not hold a mask. */
export function maskDescribe(tag: number, bits: number): string | null {
  const given = number(bits, 'uint32_t', 'the mask');
  return takeText(lib().kmip_mask_describe(tagOf(tag), given));
}

/** Whether the specification of `version` defines the tag. */
export function tagInVersion(tag: number, version: Version): boolean {
  const given = number(version, 'uint32_t', 'the version');
  return lib().kmip_tag_in_version(tagOf(tag), given);
}

/** The name of a status (`'TIMEOUT'`), or null if the number is not one. */
export function statusName(status: number): string | null {
  return readText(lib().kmip_status_name(number(status, 'uint32_t', 'the status')));
}

/** The version of the C library (`'1.6.1'`), for information: which release of `kmipkit_c` was
 * loaded. Whether the package can use it is `abiVersion()`. */
export function libraryVersion(): string {
  return readText(lib().kmip_library_version())!;
}

/** The OpenSSL the C library runs with, as OpenSSL names itself (`'OpenSSL 3.5.4 30 Sep 2025'`):
 * whether a vulnerability of OpenSSL reaches the program is a question of this version, and not of
 * `process.versions.openssl`, which is the one Node.js has for itself. */
export function opensslVersion(): string {
  return readText(lib().kmip_openssl_version())!;
}

/**
 * Whether OpenSSL's FIPS module is in use by the library, and which (`fipsState()`): facts that
 * OpenSSL gives. It does not say that the program complies with FIPS 140, which no program can know
 * of itself: a certificate is of one version of a module, on the platforms it was tested on
 * (docs/fips.md).
 */
export interface FipsState {
  /** Whether what the library asks of OpenSSL goes to the FIPS module: both `fipsByDefault` and
   * `providerLoaded`. */
  inUse: boolean;
  /** The OpenSSL that this is about (`opensslVersion()`). Its version is not that of the module. */
  opensslVersion: string;
  /** Whether the default properties of OpenSSL ask for `fips=yes`. */
  fipsByDefault: boolean;
  /** Whether a provider with the name `fips` is loaded and active. */
  providerLoaded: boolean;
  /** The name that provider gives itself (`'OpenSSL FIPS Provider'`). Null if it is not loaded, or
   * does not say. */
  providerName: string | null;
  /** The version that provider gives itself (`'3.5.9'`), the one to look for in a certificate. Null
   * if it is not loaded, or does not say. */
  providerVersion: string | null;
}

/** Whether OpenSSL's FIPS module is in use by the C library, and which: to write it in a log when a
 * program starts, to refuse to start without it, or to show it to an auditor. It is about the
 * OpenSSL of the library, not the one Node.js has for itself (`crypto.getFips()`), and it is read
 * each time. From 1.5.0 on. */
export function fipsState(): FipsState {
  return withArena((arena) => {
    const [byDefault, loaded] = [arena.cell('b'), arena.cell('b')];
    const [name, version] = [arena.cell('p'), arena.cell('p')];
    const inUse = lib().kmip_copy_fips_state(
      byDefault.address,
      loaded.address,
      name.address,
      version.address,
    );
    return {
      inUse,
      opensslVersion: opensslVersion(),
      fipsByDefault: byDefault.get('value'),
      providerLoaded: loaded.get('value'),
      providerName: takeText(name.get('value')),
      providerVersion: takeText(version.get('value')),
    };
  });
}

/** The binary interface of the C library that was loaded: the one the package was generated for, or
 * the library would have been refused. */
export function abiVersion(): number {
  return lib().kmip_abi_version();
}

/** The file the C library was loaded from. */
export function libraryPath(): string {
  return library().path;
}

/** The full name of a product the library has the extensions of (`'Cosmian KMS'` for `'cosmian'`),
 * or null. */
export function vendorProduct(name: string): string | null {
  const given = text(name, 'the name of a product');
  return withArena((arena) => readText(lib().kmip_vendor_product(arena.text(given))));
}

/** Loads what a vendor's product adds to KMIP from the file at `path`, a `vendor.yaml`
 * (vendors/README.md in the repository), for the rest of the process: for a product the library does
 * not have. Gives the name of the product, which from then on goes wherever the library takes one
 * (`Vendor`, `Naming.vendors`, `vendorTag`).
 *
 * The same table loaded again is the one loaded first. The file is refused with `InvalidArgument`,
 * whose message says all that is wrong, each with its line and key, if it is not in the format, if
 * it uses a number or a name KMIP does not leave to vendors, if it says something else than the
 * table the library has of that product, or once the process has loaded 256. Its `attributes` are
 * checked and not kept: a vendor attribute is asked for with its two texts. From 1.5.0 on. */
export function loadVendor(path: string): string {
  const given = text(path, 'path');
  return loadedVendor((arena, out, error) =>
    lib().kmip_vendor_load_file(arena.text(given), out, error),
  );
}

/** Loads what a vendor's product adds to KMIP from the text of a `vendor.yaml`, as `loadVendor` does
 * from a file. From 1.5.0 on. */
export function loadVendorText(source: string): string {
  const given = text(source, 'text');
  return loadedVendor((arena, out, error) =>
    lib().kmip_vendor_load_text(arena.text(given), out, error),
  );
}

/** Checks the text of a `vendor.yaml` without loading it, as the command `kmipkit vendor check` does: an
 * `InvalidArgument`, whose `problems` are all that is wrong, if it is refused. It is stricter than
 * `loadVendorText` in one thing: the file has to be in the format of now, and one of KMIPKit 1.5.0,
 * without `format`, is refused. It is not compared with the table the library has of that product. From
 * 1.6.0 on. */
export function validateVendor(source: string): void {
  const given = text(source, 'text');
  withArena((arena) => {
    attempt(arena, (error) => lib().kmip_vendor_validate(arena.text(given), error));
  });
}

function loadedVendor(load: (arena: Arena, out: Pointer, error: Pointer) => number): string {
  return withArena((arena) => {
    const product = arena.cell('p');
    attempt(arena, (error) => load(arena, product.address, error));
    return readText(product.get('value'))!;
  });
}

/** The products the library has the extensions of. */
export function vendorProducts(): string[] {
  const count = lib().kmip_vendor_product_count();
  return Array.from({ length: count }, (_, index) =>
    readText(lib().kmip_vendor_product_at(index))!,
  );
}

/** One tag, or one enumeration value, that a vendor's product adds to KMIP (`vendorTags`,
 * `vendorValues`). */
export interface VendorEntry {
  /** The number of the tag, or of the value. */
  value: number;
  /** A name for people: `'Certificate Attributes'`. */
  name: string;
  /** The name the product uses in JSON and XML, or null if it is always written in hexadecimal,
   * because the product's name is one KMIP gives to something else. */
  wireName: string | null;
  /** The type of a tag's value (`ItemType`); null for an enumeration value. */
  itemType: number | null;
  /** The name of the enumeration in the specification; null for a tag. */
  enumeration: string | null;
  /** The standard tags whose values are of that enumeration; empty for a tag, and for an
   * enumeration of the vendor's own, which has the name of its tag. */
  tags: number[];
  /** The first version of the product known to have it. */
  since: string;
  /** Whether the product introduced it in `since`; if not, that is the oldest version checked. */
  introduced: boolean;
  /** The last version that has it, or null while it is still there. */
  until: string | null;
}

function vendorEntry(at: Pointer): VendorEntry {
  const c = readSized(ffi.kmip_vendor_entry, at);
  return {
    value: c.get('value'),
    name: readText(c.get('name'))!,
    wireName: readText(c.get('wire_name')),
    itemType: c.get('item_type') || null,
    enumeration: readText(c.get('enumeration')),
    tags: readNumbers(c.get('tags')),
    since: readText(c.get('since'))!,
    introduced: c.get('introduced'),
    until: readText(c.get('until')),
  };
}

/** Every tag a vendor's product adds to KMIP; empty if the product is not known. */
export function vendorTags(product: string): VendorEntry[] {
  const given = text(product, 'the name of a product');
  return withArena((arena) => {
    const of = arena.text(given);
    return Array.from({ length: lib().kmip_vendor_tag_count(of) }, (_, index) =>
      vendorEntry(lib().kmip_vendor_tag_at(of, index)!),
    );
  });
}

/** Every value a vendor's product adds to the enumerations of KMIP; empty if the product is not
 * known. */
export function vendorValues(product: string): VendorEntry[] {
  const given = text(product, 'the name of a product');
  return withArena((arena) => {
    const of = arena.text(given);
    return Array.from({ length: lib().kmip_vendor_value_count(of) }, (_, index) =>
      vendorEntry(lib().kmip_vendor_value_at(of, index)!),
    );
  });
}

/** The number of a vendor's tag from the name of its product and the name the vendor writes it with
 * in JSON and XML; 0 if either is not known. */
export function vendorTag(product: string, name: string): number {
  const of = text(product, 'the name of a product');
  const given = text(name, 'the name of a tag');
  return withArena((arena) => lib().kmip_vendor_tag(arena.text(of), arena.text(given)));
}

/** The number of a value a vendor adds to the enumeration of the tag `tag`, of KMIP or of the
 * vendor; 0 if it is not known. */
export function vendorValue(product: string, tag: number, name: string): number {
  const of = text(product, 'the name of a product');
  const given = text(name, 'the name of a value');
  return withArena((arena) =>
    lib().kmip_vendor_value(arena.text(of), tagOf(tag), arena.text(given)),
  );
}

export { LibraryError };
