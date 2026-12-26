// The attributes of KMIP by their names (`addActivationDate`, `activationDate`...): each is added
// from crates/kmipkit-ffi/tests/attributes.txt, compared with the bytes Rust writes and read back.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

// It names the C library.
import './server.ts';
import { Attributes, InvalidArgument, Item, Tag, types } from '../src/index.ts';

const lines = readFileSync(
  new URL('../../../crates/kmipkit-ffi/tests/attributes.txt', import.meta.url),
  'utf8',
)
  .split(/\r?\n/)
  .filter((line) => line !== '' && !line.startsWith('#'))
  .map((line) => line.split('\t') as [string, string, string, string, string]);

const lower = (name: string) => name[0]!.toLowerCase() + name.slice(1);

function valueOf(kind: string, value: string, ttlv: string): unknown {
  switch (kind) {
    case 'text':
      return value;
    case 'boolean':
      return value === 'true';
    case 'bytes':
      return Buffer.from(value, 'hex');
    case 'date':
    case 'long':
      return BigInt(value);
    case 'structure': {
      const all = types as unknown as Record<string, types.Structure<object>>;
      // `Digest full`: the type, and which of its samples.
      return all[lower(value.split(' ')[0]!)]!.fromItem(Item.decode(Buffer.from(ttlv, 'hex')));
    }
    default:
      return Number(value);
  }
}

test('every attribute is added by its name and read back', () => {
  assert.equal(lines.length, 122);
  for (const [name, , kind, text, ttlv] of lines) {
    if (name === 'Name') continue; // What it reads is its text, and has tests of its own.
    const attributes = new Attributes();
    const by = attributes as unknown as Record<string, unknown>;
    assert.equal(by[lower(name)], null, name);
    const value = valueOf(kind, text, ttlv);
    const add = by[`add${name}`] as (value: unknown) => Attributes;
    assert.equal(add.call(attributes, value), attributes, name);
    assert.equal(attributes.length, 1);
    assert.equal(attributes.at(0)!.encode().toString('hex').toUpperCase(), ttlv, name);
    assert.deepEqual(by[lower(name)], value, name);
  }
});

test('the first is read, and one of another type is not', () => {
  const attributes = new Attributes()
    .addComment('one')
    .addComment('two')
    .addText(Tag.ACTIVATION_DATE, 'soon');
  assert.equal(attributes.comment, 'one');
  assert.equal(attributes.getAll(Tag.COMMENT).length, 2);
  assert.equal(attributes.activationDate, null);
  assert.equal(attributes.get(Tag.ACTIVATION_DATE)!.getText(), 'soon');
});

test('a structure that cannot be read is an error that names it', () => {
  const attributes = new Attributes().addItem(Item.structure(Tag.DIGEST));
  assert.throws(
    () => attributes.digest,
    (error) => error instanceof InvalidArgument && /Hashing Algorithm/.test(error.message),
  );
  assert.throws(() => attributes.addUsageLimits({ total: 1 } as never));
  assert.equal(attributes.length, 1);
});

test('a mask is read with the bits it was given', () => {
  for (const bits of [0, 0x7fffffff, 0x80000000, 0x80000001, 0xffffffff]) {
    const mask = bits;
    const given = new Attributes().addCryptographicUsageMask(mask).addProtectionStorageMask(bits);
    assert.equal(given.cryptographicUsageMask, bits);
    assert.equal(given.protectionStorageMask, bits);
    const again = new Attributes().addCryptographicUsageMask(given.cryptographicUsageMask);
    assert.equal(again.cryptographicUsageMask, bits);
  }
  assert.equal(new Attributes().cryptographicUsageMask, null);
});
