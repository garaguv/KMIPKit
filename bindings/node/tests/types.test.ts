// The structures of KMIP as plain objects (`types`): every one is built from
// crates/kmipkit-ffi/tests/types.txt, compared with the bytes Rust writes and read back.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { inspect } from 'node:util';

// It names the C library.
import './server.ts';
import {
  Attributes,
  BlockCipherMode,
  EncodingOption,
  Encoding,
  InvalidArgument,
  Item,
  Tag,
  WrappingMethod,
  types,
} from '../src/index.ts';

interface Sample {
  fields: [name: string, kind: string, value: string][];
  ttlv: string;
}

const samples = new Map<string, Sample>();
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

const decode = (hex: string) => Item.decode(Buffer.from(hex, 'hex'));
const hexOf = (item: Item) => Buffer.from(item.encode(Encoding.TTLV)).toString('hex');

/** The structure `UsageLimits` of `types`, whatever its type. */
function structureOf(name: string): types.Structure<object> {
  const found = (types as unknown as Record<string, types.Structure<object>>)[
    name[0]!.toLowerCase() + name.slice(1)
  ];
  assert.ok(found, `no types.${name}`);
  return found;
}

function valueOf(kind: string, value: string): unknown {
  const each = () => (value === '' ? [] : value.split('|'));
  switch (kind) {
    case 'text':
    case 'id':
      return value;
    case 'texts':
    case 'ids':
      return each();
    case 'bytes':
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

function build(name: string): object {
  const { fields } = samples.get(name)!;
  return Object.fromEntries(
    fields.map(([field, kind, value]) => [
      field.replace(/_([a-z0-9])/g, (_, letter: string) => letter.toUpperCase()),
      valueOf(kind, value),
    ]),
  );
}

/** What was read, as what was given is: without what is absent, and a bigint as a number. */
function plain(value: unknown): unknown {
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

test('every structure is written as Rust does, and read back', () => {
  assert.ok(samples.size > 150);
  for (const [name, { ttlv }] of samples) {
    const [type] = name.split(' ');
    if (type === 'ProtocolVersion') continue; // A Version, which is not one of them.
    const of = structureOf(type!);
    const given = build(name);
    const item = of.toItem(given);
    assert.equal(hexOf(item), ttlv, name);
    const read = of.fromItem(item);
    assert.deepEqual(plain(read), plain(given), name);
    assert.equal(hexOf(of.toItem(read)), ttlv, name);
  }
});

test('a wrapping specification, one structure inside another', () => {
  const item = types.keyWrappingSpecification.toItem({
    wrappingMethod: WrappingMethod.ENCRYPT,
    encryptionKeyInformation: {
      uniqueIdentifier: 'wrapping',
      cryptographicParameters: { blockCipherMode: BlockCipherMode.NISTKEYWRAP },
    },
    encodingOption: EncodingOption.NO_ENCODING,
  });
  const read = types.keyWrappingSpecification.fromItem(item);
  assert.equal(read.encryptionKeyInformation?.uniqueIdentifier, 'wrapping');
  assert.equal(
    read.encryptionKeyInformation.cryptographicParameters?.blockCipherMode,
    BlockCipherMode.NISTKEYWRAP,
  );
  assert.equal(read.macSignatureKeyInformation, null);
  assert.deepEqual(read.attributeNames, []);
});

test('what has no place is an error that names it', () => {
  // A value of no version of KMIP is its number.
  const item = types.usageLimits.toItem({ total: 100, unit: 0x80000001 });
  assert.equal(types.usageLimits.fromItem(item).unit, 0x80000001);
  assert.equal(types.usageLimits.fromItem(item).total, 100n);
  const refused = (body: () => unknown, says: RegExp) => {
    assert.throws(body, (error) => error instanceof InvalidArgument && says.test(error.message));
  };
  item.add(Item.integer(0x540001, 7));
  refused(() => types.usageLimits.fromItem(item), /540001/);
  refused(() => types.usageLimits.fromItem(Item.structure(Tag.USAGE_LIMITS)), /Usage Limits Total/);
  refused(() => types.usageLimits.fromItem(Item.structure(Tag.NAME)), /Name/);
  const said = (wrong: Item) => {
    try {
      types.usageLimits.fromItem(wrong);
    } catch (error) {
      if (error instanceof InvalidArgument) return error.values;
    }
    return assert.fail('it was read');
  };
  const [extra, less] = [said(item), said(Item.structure(Tag.USAGE_LIMITS))];
  assert.deepEqual([extra?.missing, extra?.unexpected], [false, true]);
  assert.deepEqual([less?.missing, less?.unexpected], [true, false]);
  assert.equal(less?.tag, Tag.USAGE_LIMITS_TOTAL);
  refused(() => types.keyInformation.toItem({} as types.Given<types.KeyInformation>), /required/);
  assert.throws(
    () => types.usageLimits.toItem({ total: 1, units: 1 } as never),
    /usageLimits has no field units/,
  );
  assert.throws(
    () =>
      types.keyWrappingSpecification.toItem({
        wrappingMethod: WrappingMethod.ENCRYPT,
        encryptionKeyInformation: { uniqueIdentifier: 7 as never },
      }),
    /keyWrappingSpecification\.encryptionKeyInformation\.uniqueIdentifier/,
  );
});

test('the secrets of what was read are not shown', () => {
  const item = types.credentialUsernameAndPassword.toItem({ username: 'ana', password: 'hunter2' });
  const read = types.credentialUsernameAndPassword.fromItem(item);
  assert.equal(read.password, 'hunter2');
  for (const text of [inspect(read), inspect({ read }), JSON.stringify(read)]) {
    assert.match(text, /ana/);
    assert.doesNotMatch(text, /hunter2/);
  }
});

test('a secret given to what was read without it is not shown', () => {
  const item = types.credentialUsernameAndPassword.toItem({ username: 'ana' });
  const read = types.credentialUsernameAndPassword.fromItem(item);
  assert.match(inspect(read), /password: null/);
  assert.equal((JSON.parse(JSON.stringify(read)) as typeof read).password, null);
  Object.assign(read, { password: 'hunter2' });
  for (const text of [inspect(read), inspect({ read }), JSON.stringify(read)]) {
    assert.match(text, /ana/);
    assert.doesNotMatch(text, /hunter2/);
  }
});
