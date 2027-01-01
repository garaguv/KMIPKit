// The hints and the names of C, in Node: every hint the library can give (the
// golden file of the C library) reads with the names a program writes.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { ROOT } from './server.ts';
import * as k from '../src/index.ts';
import * as ffi from '../src/ffi.ts';
import { hintInNode, inNode } from '../src/errors.ts';
import { NAMES } from '../src/names.ts';
import { AcceptedConnection, Incoming } from '../src/serve.ts';
import { camel } from '../src/values.ts';

const HINTS = readFileSync(join(ROOT, 'crates/kmipkit-ffi/tests/hints.txt'), 'utf8')
  .split('\n')
  .filter((line) => line.trim() !== '' && !line.startsWith('#'));

/** The fields of the structures of C, by their names here: of the options, a call and the payloads. */
const FIELDS = new Set(
  Object.values(ffi as Readonly<Record<string, unknown>>).flatMap((each) =>
    typeof each === 'object' && each !== null && 'fields' in each
      ? Object.keys(each.fields as object).map(camel)
      : [],
  ),
);
const ERROR_FIELDS = new Set(Object.getOwnPropertyNames(new k.KmipError('made here')));
const MEMBERS: Readonly<Record<string, ReadonlySet<string>>> = {
  Options: new Set([...FIELDS, 'profile', 'trace', 'requestHook', 'retry']),
  Call: FIELDS,
  Batch: new Set([...FIELDS, ...Object.getOwnPropertyNames(k.Batch.prototype)]),
  ListenerOptions: FIELDS,
  Attributes: new Set(Object.getOwnPropertyNames(k.Attributes.prototype)),
  KmipError: ERROR_FIELDS,
  AcceptedConnection: new Set(Object.getOwnPropertyNames(AcceptedConnection.prototype)),
  Incoming: new Set(Object.getOwnPropertyNames(Incoming.prototype)),
};

function has(owner: string, member: string): boolean {
  if (MEMBERS[owner]?.has(member)) return true;
  const found = (k as unknown as Record<string, unknown>)[owner];
  if (typeof found === 'object' && found !== null) return member in found;
  if (typeof found !== 'function') return false;
  for (let of = found.prototype as object | null; of !== null;) {
    if (member in of) return true;
    of = Object.getPrototypeOf(of) as object | null;
  }
  return member in found || FIELDS.has(member);
}

/** What in a hint a program could not follow. */
function leaks(hint: string): string[] {
  const found = ['kmip_', 'KMIP_', '::'].filter((raw) => hint.includes(raw));
  for (const [, span] of hint.matchAll(/`([^`]+)`/g)) {
    const code = span!.replace(/"[^"]*"|'[^']*'/g, '""');
    if (/\b[a-z]+_[a-z]/.test(code)) found.push(`${span!}: a name of C`);
    if (/\w = /.test(code)) found.push(`${span!}: not a field of JavaScript`);
    for (const [, owner, member] of code.matchAll(/(?<![\w.])([A-Za-z]\w*)\.([A-Za-z]\w*)/g)) {
      if (!has(owner!, member!)) found.push(`${span!}: ${owner!} has no ${member!}`);
    }
  }
  return found;
}

test('every hint of the library reads in Node', () => {
  assert.ok(HINTS.length > 20);
  const found = HINTS.flatMap((hint) => leaks(hintInNode(hint)));
  assert.deepEqual([...new Set(found)], []);
});

test('the check finds what it looks for', () => {
  for (const wrong of [
    '`kmip_options`',
    '`ClientBuilder::https`',
    '`tag_names`',
    '`Options.hots`',
  ]) {
    assert.notDeepEqual(leaks(wrong), [], wrong);
  }
  assert.equal(
    hintInNode('build with `mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options`, not `"a_b"`'),
    'build with `maskNames: MaskNames.NUMBER` in `Options`, not `"a_b"`',
  );
  // KMIP_DATA_ is the prefix of two enumerations.
  assert.equal(
    inNode('not one of KMIP_DATA_*; `KMIP_DATA_OUTPUT_OF`, `KMIP_DATA_DECRYPT`'),
    'not one of DataKind.*; `DataKind.OUTPUT_OF`, `Data.DECRYPT`',
  );
});

test('a text longer than any of the library stays as it is', () => {
  const longest = '`mask_names` of kmip_locate'.padEnd(4096);
  assert.equal(inNode(longest).trimEnd(), '`mask_names` of Client.locate');
  assert.equal(hintInNode(longest).trimEnd(), '`maskNames` of Client.locate');
  assert.equal(inNode(`${longest} `), `${longest} `);
  assert.equal(hintInNode(`${longest} `), `${longest} `);
});

/** The members of the interfaces and classes of the package that are not in `k`: types. */
const TYPES = new Map(
  [
    ...['envelope', 'probe', 'serve', 'options', 'core', 'profiles', 'client', 'item', 'errors'],
    ...['types', 'purge', 'rotate'],
  ]
    .map((name) => readFileSync(join(import.meta.dirname, `../src/${name}.ts`), 'utf8'))
    .flatMap((source) =>
      [...source.matchAll(/^export (?:interface|class) (\w+)[^]*?\n\}/gm)].map(([body, name]) => [
        name!,
        new Set(
          [...body.matchAll(/^ {2}(?:readonly |get |async )?(\w+)[?]?[:(]/gm)].map(([, m]) => m!),
        ),
      ]),
    ),
);

test('every name of the table exists', () => {
  for (const alias of ['RequestHook', 'Trace', 'Verdict']) TYPES.set(alias, new Set());
  TYPES.set('AbortController', new Set(['abort']));
  const missing = Object.entries(NAMES).filter(([, name]) => {
    // `DataKind.*` is any member of `DataKind`.
    const [owner, member] = name
      .replace('.*', '')
      .replace(/^types\./, '')
      .split('.') as [string, string | undefined];
    if (name.startsWith('types.') && member === undefined) return !(owner in k.types);
    if (TYPES.has(owner) && (member === undefined || TYPES.get(owner)!.has(member))) return false;
    if (member === undefined) return !(owner in k);
    return !(owner in k || TYPES.has(owner)) || !has(owner, member);
  });
  assert.deepEqual(missing, []);
});
