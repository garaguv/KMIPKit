// The values of the lists of samples that Rust writes (crates/kmipkit-ffi/tests/types.txt and
// operations.txt), as the values of this package.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// It names the C library.
import './server.ts';
import { Attributes, Encoding, Item, types } from '../src/index.ts';

interface Sample {
  fields: [name: string, kind: string, value: string][];
  ttlv: string;
}

export const samples = new Map<string, Sample>();
{
  const file = new URL('../../../crates/kmipkit-ffi/tests/types.txt', import.meta.url);
  let last: Sample = { fields: [], ttlv: '' };
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
    if (line === '' || line.startsWith('#')) continue;
    if (line.startsWith('[')) {
      last = { fields: [], ttlv: '' };
      samples.set(line.slice(1, -1), last);
    } else if (line.startsWith('= ')) {
      last.ttlv = line.slice(2).toLowerCase();
    } else {
      const [, name, kind, value] = /^(\S+) (\S+) ?(.*)$/.exec(line)!;
      last.fields.push([name!, kind!, value!]);
    }
  }
}

export const decode = (hex: string) => Item.decode(Buffer.from(hex, 'hex'));
export const hexOf = (item: Item) => Buffer.from(item.encode(Encoding.TTLV)).toString('hex');

/** The structure `UsageLimits` of `types`, whatever its type. */
export function structureOf(name: string): types.Structure<object> {
  const found = (types as unknown as Record<string, types.Structure<object>>)[
    name[0]!.toLowerCase() + name.slice(1)
  ];
  assert.ok(found, `no types.${name}`);
  return found;
}

export function valueOf(kind: string, value: string): unknown {
  const each = () => (value === '' ? [] : value.split('|'));
  switch (kind) {
    case 'text':
    case 'id':
      return value;
    case 'texts':
    case 'ids':
      return each();
    case 'bytes':
    case 'data':
      return Buffer.from(value, 'hex');
    case 'bytes_list':
      return each().map((one) => Buffer.from(one, 'hex'));
    case 'boolean':
      return value === 'true';
    case 'number':
      return Number(value);
    case 'numbers':
      return each().map(Number);
    case 'item':
    case 'attribute':
    case 'object':
      return decode(value);
    case 'items':
      return each().map(decode);
    case 'attributes': {
      const attributes = new Attributes();
      for (const one of each()) attributes.addItem(decode(one));
      return attributes;
    }
    case 'nested':
      return build(value);
    case 'nested_list':
      return each().map(build);
    default:
      throw new Error(`no value of the kind ${kind}`);
  }
}

/** `key_format_type` as `keyFormatType`. */
export const camel = (name: string) =>
  name.replace(/_([a-z0-9])/g, (_, letter: string) => letter.toUpperCase());

export function build(name: string): object {
  const { fields } = samples.get(name)!;
  return Object.fromEntries(
    fields.map(([field, kind, value]) => [camel(field), valueOf(kind, value)]),
  );
}

/** What was read, as what was given is: without what is absent, and a bigint as a number. */
export function plain(value: unknown): unknown {
  if (typeof value === 'bigint') return Number(value);
  if (value instanceof Item) return hexOf(value);
  if (value instanceof Attributes) return [...value].map(hexOf);
  if (Buffer.isBuffer(value)) return value.toString('hex');
  if (Array.isArray(value)) return value.map(plain);
  if (typeof value !== 'object' || value === null) return value;
  const said = Object.entries(value).map(([name, one]) => [name, plain(one)] as const);
  return Object.fromEntries(
    said.filter(([, one]) => one !== null && !(Array.isArray(one) && one.length === 0)),
  );
}
