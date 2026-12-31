// The attributes of an object: what Create, Register, Locate... take.

import { inspect } from 'node:util';

import { attempt, withArena } from './errors.ts';
import { Tag } from './constants.ts';
import type { CryptographicUsageMask, NameType, ProtectionLevel } from './constants.ts';
import { copiesOf, Item, shown, tagOf, takeText, vendorNameOf } from './item.ts';
import type { VendorAttributeName, VendorAttributeValue } from './item.ts';
import { Owned } from './life.ts';
import type { AttributeSource } from './named.ts';
import { attributeSource } from './named.ts';
import type { Pointer } from './native.ts';
import { lib } from './native.ts';
import { StandardAttributes } from './standard_attributes.ts';
import { bytes, flag, kindOf, long, number, text } from './values.ts';

/**
 * A list of attributes; each method that adds one returns the list:
 *
 *     new Attributes()
 *       .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
 *       .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
 *       .addName('payments');
 *
 * It is memory of the library, freed some time after it is no longer used;
 * `dispose()`, or `using`, frees it at once.
 */
export class Attributes extends StandardAttributes {
  readonly #owned: Owned;
  /** The indexes of what `addRaw` added: a copy of the list keeps them so. */
  readonly #asTheyAre = new Set<number>();

  /** An empty list, or one with copies of `items` (added with `addItem`); a structure is given as it
   * is, by its name in `types`: `new Attributes({ name: {...} })`. */
  constructor(...items: (Item | AttributeSource)[]) {
    super();
    const handle = lib().kmip_attributes_new();
    if (handle === null) throw new Error('no memory for a list of attributes');
    this.#owned = new Owned(
      this,
      handle,
      (freed) => {
        lib().kmip_attributes_free(freed);
      },
      'list of attributes',
    );
    for (const item of items) this.addItem(attributeSource.item(item));
  }

  /** A copy of a list that belongs to something else (a response). @internal */
  static copyOf(handle: Pointer | null): Attributes | null {
    if (handle === null) return null;
    const made = new Attributes();
    const count = lib().kmip_attributes_count(handle);
    for (let index = 0; index < count; index += 1) {
      const copy = lib().kmip_item_clone(lib().kmip_attributes_at(handle, index));
      if (!lib().kmip_attributes_add_item(made.handle, copy)) {
        throw new Error('an attribute of the response could not be copied');
      }
    }
    return made;
  }

  /** @internal */
  get handle(): Pointer {
    return this.#owned.handle;
  }

  /** Frees its memory now: it cannot be used any more. */
  dispose(): void {
    this.#owned.dispose();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }

  #added(tag: number, added: boolean, why = 'is not a tag'): this {
    if (!added) throw new RangeError(`0x${tag.toString(16).padStart(6, '0')} ${why}`);
    return this;
  }

  /** An attribute whose value is an Integer (*Cryptographic Length*...; for a bit mask,
   * `addMask`). */
  addInteger(tag: number, value: number): this {
    const given = number(value, 'int32_t', 'an Integer');
    return this.#added(tag, lib().kmip_attributes_add_integer(this.handle, tagOf(tag), given));
  }

  /** An attribute whose value is a bit mask (*Cryptographic Usage Mask* with
   * `CryptographicUsageMask`...). */
  addMask(tag: number, bits: number): this {
    const given = number(bits, 'uint32_t', 'a mask');
    return this.#added(tag, lib().kmip_attributes_add_mask(this.handle, tagOf(tag), given));
  }

  /** The attribute *Cryptographic Usage Mask*: what the object may be used for,
   * `CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT` for example. */
  addUsage(bits: CryptographicUsageMask): this {
    const given = number(bits, 'uint32_t', 'a usage mask');
    const tag = Tag.CRYPTOGRAPHIC_USAGE_MASK;
    return this.#added(tag, lib().kmip_attributes_add_usage(this.handle, given));
  }

  /** Adds an *Activation Date* that has passed (one hour ago), which makes the new object *Active*,
   * ready to use, in the one request that makes it, without an *Activate*. Of a pair, in the common
   * attributes.
   *
   * The answer does not have the state. If a server does not take the date as one that has passed, the
   * object is there and is *Pre-Active*: its attribute *State* says so, and `client.activate` activates
   * it.
   * A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is
   * made then, and the program asks again without it and sends an Activate. */
  addActive(): this {
    return this.#added(Tag.ACTIVATION_DATE, lib().kmip_attributes_add_active(this.handle));
  }

  /** Says for how many years, 1 to 136, what the object protects has to be safe, and how well
   * (`ProtectionLevel`), also against a quantum computer: the attributes *Protection Period*,
   * *Protection Level* and *Quantum Safe*, in the place of those that are in the list. Of a pair, in
   * the common attributes. Another number of years is an `InvalidRequest`. A year is of 365.25 days.
   *
   * KMIP does not say what the server does with them: it may refuse the key, which is its error as it
   * came, keep what it was told, or drop it. `client.getProtection` says what it kept.
   *
   * The *NIST Security Category* of KMIP 3.0 is not among them: it is a fact of the algorithm, which
   * the server may set. A program that has to say it writes
   * `addInteger(Tag.NIST_SECURITY_CATEGORY, 5)`.
   *
   * Rust: `.protected_for(years, level)`. From 2.0.0 on. */
  addProtection(years: number, level: ProtectionLevel): this {
    const forYears = number(years, 'int32_t', 'the years');
    const of = number(level, 'uint32_t', 'the level');
    withArena((arena) => {
      attempt(arena, (error) =>
        lib().kmip_attributes_add_protection(this.handle, forYears, of, error),
      );
    });
    return this;
  }

  /** An attribute whose value is a Long Integer. */
  addLongInteger(tag: number, value: number | bigint): this {
    const given = long(value, 'int64_t', 'a Long Integer');
    return this.#added(tag, lib().kmip_attributes_add_long_integer(this.handle, tagOf(tag), given));
  }

  /** An attribute whose value is an Enumeration (*Cryptographic Algorithm*, *Object Type*,
   * *State*...). */
  addEnumeration(tag: number, value: number): this {
    const given = number(value, 'uint32_t', 'an Enumeration');
    return this.#added(tag, lib().kmip_attributes_add_enumeration(this.handle, tagOf(tag), given));
  }

  /** An attribute whose value is a Boolean (*Sensitive*, *Extractable*...). */
  addBoolean(tag: number, value: boolean): this {
    const given = flag(value, 'a Boolean');
    return this.#added(tag, lib().kmip_attributes_add_boolean(this.handle, tagOf(tag), given));
  }

  /** An attribute whose value is a Text String (*Object Group*...). */
  addText(tag: number, value: string): this {
    const given = text(value, 'a Text String');
    return withArena((arena) =>
      this.#added(tag, lib().kmip_attributes_add_text(this.handle, tagOf(tag), arena.text(given))),
    );
  }

  /** An attribute whose value is a Byte String. */
  addBytes(tag: number, value: Uint8Array): this {
    const given = bytes(value, 'a Byte String');
    return withArena((arena) =>
      this.#added(
        tag,
        lib().kmip_attributes_add_bytes(this.handle, tagOf(tag), arena.bytes(given), given.length),
      ),
    );
  }

  /** An attribute whose value is a Date Time, in seconds since 1970-01-01 UTC (*Activation
   * Date*...). */
  addDateTime(tag: number, seconds: number | bigint): this {
    const given = long(seconds, 'int64_t', 'a Date Time');
    return this.#added(tag, lib().kmip_attributes_add_date_time(this.handle, tagOf(tag), given));
  }

  /** An attribute whose value is an Interval, in seconds. */
  addInterval(tag: number, seconds: number): this {
    const given = number(seconds, 'uint32_t', 'an Interval');
    return this.#added(tag, lib().kmip_attributes_add_interval(this.handle, tagOf(tag), given));
  }

  /** The attribute *Name*: the text and its type (*Uninterpreted Text String* if it is not
   * given). */
  addName(name: string, nameType: NameType = 0): this {
    const given = text(name, 'a Name');
    const type = number(nameType, 'uint32_t', 'the name type');
    return withArena((arena) =>
      this.#added(Tag.NAME, lib().kmip_attributes_add_name(this.handle, arena.text(given), type)),
    );
  }

  /** An attribute that is any item (a copy of it): a structure (*Cryptographic Parameters*, *Link*,
   * a vendor's attribute...) or a value built with `Item`. */
  addItem(item: Item): this {
    const given = itemOf(item);
    const added = lib().kmip_attributes_add_item(this.handle, given.copied());
    return this.#added(given.tag, added, 'is nested too deep');
  }

  /** A vendor attribute, by its name and its value:
   *
   *     new Attributes().addVendorAttribute(['example', 'tier'], 'gold');
   *     new Attributes().addVendorAttribute(Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 365);
   *
   * What the value may be: `VendorAttributeValue`. */
  addVendorAttribute(name: VendorAttributeName, value: VendorAttributeValue): this {
    return this.addItem(Item.vendorAttribute(name, value));
  }

  /** The value of the first vendor attribute with this name that has one, or null if none has:
   * `attributes.vendorAttribute(['example', 'tier'])?.value`. Both parts of the name are compared
   * exactly. */
  vendorAttribute(name: VendorAttributeName): Item | null {
    const [vendor, attribute] = vendorNameOf(name);
    for (const item of this.getAll(Tag.ATTRIBUTE)) {
      if (
        item.child(Tag.VENDOR_IDENTIFICATION)?.getText() === vendor &&
        item.child(Tag.ATTRIBUTE_NAME)?.getText() === attribute
      ) {
        const value = item.child(Tag.ATTRIBUTE_VALUE);
        if (value !== null) return value;
      }
    }
    return null;
  }

  /** An attribute sent as it is (a copy of it): the library does not check it against the
   * specification as it does every other. For what a server accepts and KMIP does not say, and for
   * testing servers. */
  addRaw(item: Item): this {
    const given = itemOf(item);
    const added = lib().kmip_attributes_add_raw(this.handle, given.copied());
    this.#added(given.tag, added, 'is nested too deep');
    this.#asTheyAre.add(this.length - 1);
    return this;
  }

  /** Adds a copy of every attribute of `other`, in its order; what it has as it is (`addRaw`) stays
   * so. @internal */
  addCopies(other: Attributes): this {
    let index = 0;
    for (const item of [...other]) {
      if (other.#asTheyAre.has(index)) this.addRaw(item);
      else this.addItem(item);
      item.dispose();
      index += 1;
    }
    return this;
  }

  /** A copy, which can be changed apart. */
  clone(): Attributes {
    return new Attributes().addCopies(this);
  }

  /** How many there are. */
  get length(): number {
    return lib().kmip_attributes_count(this.handle);
  }

  /** A copy of the attribute at `index`, from the end if it is negative; undefined if there is
   * none. */
  at(index: number): Item | undefined {
    const at = number(index, 'int32_t', 'an index');
    const from = at < 0 ? at + this.length : at;
    if (from < 0 || from >= this.length) return undefined;
    return Item.copyOf(lib().kmip_attributes_at(this.handle, from)) ?? undefined;
  }

  *[Symbol.iterator](): IterableIterator<Item> {
    for (let index = 0; index < this.length; index += 1) yield this.at(index)!;
  }

  /** A copy of the first attribute with tag `tag`, or null. */
  get(tag: number): Item | null {
    return Item.copyOf(lib().kmip_attributes_get(this.handle, tagOf(tag)));
  }

  /** A copy of every attribute with tag `tag`. */
  getAll(tag: number): Item[] {
    return copiesOf(tag, this.length, (index) => lib().kmip_attributes_at(this.handle, index));
  }

  /** Whether there is an attribute with tag `tag`. */
  has(tag: number): boolean {
    return lib().kmip_attributes_get(this.handle, tagOf(tag)) !== null;
  }

  /** The text of the first attribute *Name*, or null. */
  get name(): string | null {
    return takeText(lib().kmip_attributes_copy_name(this.handle));
  }

  /** The attributes with their values, as people read them: `<Attributes Name='k',
   * State=PreActive>`. What may be secret is hidden, as `Item` hides it. */
  override toString(): string {
    const all = Array.from(this, (item) => {
      const said = shown(item);
      item.dispose();
      return said;
    }).join(', ');
    return all === '' ? '<Attributes>' : `<Attributes ${all}>`;
  }

  /** The same: `encode(Encoding.JSON)` of each item writes it. */
  toJSON(): string {
    return this.toString();
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

function itemOf(item: unknown): Item {
  if (!(item instanceof Item)) throw new TypeError(`an attribute is an Item, not ${kindOf(item)}`);
  return item;
}
