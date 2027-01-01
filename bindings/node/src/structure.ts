// How the structures of KMIP of `types.ts` become items and are read from one.
//
// A structure is a plain object. The library writes it and reads it
// (`kmip_type_to_item` and `kmip_type_from_item`), as for every language: here
// its fields are only moved, as those of a request are.

import { inspect } from 'node:util';

import type { Attributes } from './attributes.ts';
import type { Id } from './core.ts';
import { fieldFromC, fieldToC, type Keep, keepingNow, loose } from './convert.ts';
import { attempt, InvalidArgument } from './errors.ts';
import { Item } from './item.ts';
import type { Layout, Pointer, Struct } from './native.ts';
import { lib, readStruct } from './native.ts';
import { fields, kindOf, list } from './values.ts';

type Leaf = Item | Attributes | Id | Uint8Array;

type Optional<T> = {
  [K in keyof T]-?: null extends T[K] ? K : T[K] extends readonly unknown[] ? K : never;
}[keyof T];

/** What is given to make a `T`: what may be absent can be left out, any `Uint8Array` is taken for a
 * `Buffer`, and a number for a `bigint`. */
export type Given<T> = T extends Uint8Array
  ? Uint8Array
  : T extends bigint
    ? number | bigint
    : T extends Leaf
      ? T
      : T extends readonly (infer E)[]
        ? readonly Given<E>[]
        : T extends object
          ? { readonly [K in Exclude<keyof T, Optional<T>>]: Given<T[K]> } & {
              readonly [K in Optional<T>]?: Given<T[K]> | null | undefined;
            }
          : T;

/** A structure of KMIP: how one becomes an item, and is read from one. */
export interface Structure<T> {
  /** The item of `given`, for a request, a list of attributes or another item. Throws
   * `InvalidArgument` if a required field is absent, or `InvalidRequest` if the fields cannot go
   * together; and a `TypeError` for a name that is not one of its fields. */
  toItem(given: Given<T>): Item;
  /** What an item says. Throws `InvalidArgument`, naming it, if it is another structure, lacks a
   * required field or has one this one has no place for. */
  fromItem(item: Item): T;
}

/** A field: its name here and in C, its kind (that of `convert.ts`, or `nested` and `nested_list`),
 * whether it may be secret, and the structure that is inside. */
export type StructureField = readonly [
  name: string,
  field: string,
  kind: string,
  secret?: boolean,
  inside?: Described,
];

/** What the module knows of a structure. */
export class Described {
  readonly #name: string;
  readonly #type: number;
  readonly #layout: Layout;
  readonly #fields: readonly StructureField[];
  readonly #known: ReadonlySet<string>;

  constructor(name: string, type: number, layout: Layout, known: readonly StructureField[]) {
    this.#name = name;
    this.#type = type;
    this.#layout = layout;
    this.#fields = known;
    this.#known = new Set(known.map(([field]) => field));
  }

  toItem(given: object): Item {
    return keepingNow((keep) => {
      const c = this.#toC(given, keep, this.#name);
      const out = keep.cell('p');
      attempt(keep, (error) => lib().kmip_type_to_item(this.#type, c, out.address, error));
      return Item.own(out.get('value'));
    });
  }

  fromItem(item: Item): object {
    if (!(item instanceof Item)) throw new TypeError(`${this.#name} is read from an Item`);
    return keepingNow((keep) => {
      const c = keep.struct(this.#layout);
      attempt(keep, (error) =>
        lib().kmip_type_from_item(this.#type, item.handle, c.address, error),
      );
      try {
        return this.#fromC(c);
      } finally {
        lib().kmip_type_free(this.#type, c.address);
      }
    });
  }

  #toC(given: unknown, keep: Keep, what: string): Pointer {
    const of = fields(given as Record<string, unknown>, this.#known, what);
    const c = loose(keep.struct(this.#layout));
    for (const [name, field, kind, , inside] of this.#fields) {
      const value = of[name];
      const where = `${what}.${name}`;
      if (value === undefined || value === null) {
        // A number that is always there, and 0 would say something nobody said.
        if (kind.startsWith('value:')) throw new InvalidArgument(`${where}: is required`);
        continue;
      }
      if (kind === 'nested') {
        c.set(field, inside!.#toC(value, keep, where));
      } else if (kind === 'nested_list') {
        const each = list(value, where).map((one) => inside!.#toC(one, keep, where));
        loose(c.get(field) as Struct<Layout>)
          .set('items', keep.array('p', each))
          .set('count', each.length);
      } else {
        fieldToC(c, field, kind, value, keep, where);
      }
    }
    return c.address;
  }

  #fromC(struct: Struct<Layout>): object {
    const c = loose(struct);
    const values: Record<string, unknown> = {};
    const secrets: string[] = [];
    for (const [name, field, kind, secret, inside] of this.#fields) {
      if (kind === 'nested') {
        const at = c.get(field) as Pointer | null;
        values[name] = at === null ? null : inside!.#at(at);
      } else if (kind === 'nested_list') {
        values[name] = pointersOf(c.get(field) as Struct<Layout>).map((at) => inside!.#at(at));
      } else {
        const value = fieldFromC(c, field, kind);
        // An enumeration that is absent is 0 in C, and a list, no list.
        if (kind === 'optional_enumeration') values[name] = value === 0 ? null : value;
        else if (LISTS.has(kind)) values[name] = value ?? [];
        else values[name] = value;
      }
      // Absent too: the program may give it later.
      if (secret) secrets.push(name);
    }
    return secrets.length > 0 ? hiding(values, secrets) : values;
  }

  #at(at: Pointer): object {
    return this.#fromC(readStruct(this.#layout, at));
  }
}

const LISTS: ReadonlySet<string> = new Set([
  'ids',
  'bytes_list',
  'secrets',
  'texts',
  'items',
  'enumerations',
]);

/** The addresses in a list of pointers. */
function pointersOf(c: Struct<Layout>): Pointer[] {
  const from = loose(c);
  const at = from.get('items') as Pointer | null;
  const pointers: Pointer[] = [];
  for (let index = 0; at !== null && index < (from.get('count') as number); index++) {
    const one = readStruct({ size: 8, fields: { value: [0, 'p'] } }, at + BigInt(index * 8));
    pointers.push(loose(one).get('value') as Pointer);
  }
  return pointers;
}

/** `values`, whose secrets `console.log` and `JSON.stringify` do not show. */
function hiding(values: Record<string, unknown>, secrets: readonly string[]): object {
  const shown = () => {
    const all = { ...values };
    for (const name of secrets) if ((all[name] ?? null) !== null) all[name] = '<redacted>';
    return all;
  };
  return Object.defineProperties(values, {
    toJSON: { value: shown },
    [inspect.custom]: { value: shown },
  });
}

/** The structure `name`, number `type` of the ABI, typed. */
export function structure<T>(
  name: string,
  type: number,
  layout: Layout,
  known: readonly StructureField[],
): Structure<T> & Described {
  return new Described(name, type, layout, known) as unknown as Structure<T> & Described;
}

/** `given`, the fields of a request, with the item of each structure of `known` that was given by its
 * own fields, a plain object. The same `given` if there is none. */
export function structured(
  given: object,
  known: Record<string, { toItem(given: never): Item }>,
): object {
  if (typeof given !== 'object' || given === null) return given;
  const made: Record<string, unknown> = {};
  for (const [name, structure] of Object.entries(known)) {
    const byFields = (value: unknown) => kindOf(value) === 'an object';
    const value = (given as Record<string, unknown>)[name];
    if (byFields(value)) made[name] = structure.toItem(value as never);
    else if (Array.isArray(value) && value.some(byFields)) {
      made[name] = (value as unknown[]).map((each) =>
        byFields(each) ? structure.toItem(each as never) : each,
      );
    }
  }
  return Object.keys(made).length === 0 ? given : { ...given, ...made };
}
