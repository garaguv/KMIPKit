// The guide (docs/node/agility.md and the README) against the package, with the tools of the core's.

import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import {
  alike,
  compileFragments,
  keep,
  lostCommands,
  pages,
  read,
  shown,
} from '../../node/tests/docs.ts';
import { GIVEN } from '../../node/tests/given.ts';
import * as agility from '../src/index.ts';
import { folder, keys, runExample, Server } from './helpers.ts';

const PAGES = pages('docs/node/agility.md', 'bindings/node-agility/README.md');
const PAGE = read(PAGES[0]!);

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

test('the fragments compile', () => {
  const { count, problems } = compileFragments(PAGES, import.meta.dirname, GIVEN);
  assert.ok(count >= 2, String(count));
  assert.deepEqual(problems, []);
});

test('the examples shown are the examples', () => {
  const { count, problems } = keep(PAGES, 'node-example', shown);
  assert.ok(count >= 20, String(count));
  assert.deepEqual(problems, []);
});

test('the commands name files that exist', () => {
  assert.deepEqual(lostCommands(PAGES, ['bindings/node-agility']), []);
});

test('the outputs shown are what the examples print', async () => {
  const where = folder();
  const [signing, trusted] = keys(where, 'policies');
  const files = [join(where, 'signing.pem'), join(where, 'trusted.pem')] as const;
  writeFileSync(files[0], signing, { mode: 0o600 });
  writeFileSync(files[1], trusted);
  const printed = new Map<string, string>();
  for (const name of ['policy-tag', 'policy-async', 'policy-from-kmip', 'policy-targeting']) {
    printed.set(name, await runExample(server, name));
  }
  printed.set('policy-signed', await runExample(server, 'policy-signed', [...files]));
  const { count, problems } = keep(
    PAGES,
    'node-output',
    (name) => printed.get(name),
    (said, now) => alike(said) === alike(now),
  );
  assert.equal(count, printed.size);
  assert.deepEqual(problems, []);
});

test('the page names everything the package has', () => {
  const source = read(join(import.meta.dirname, '../src/index.ts'));
  const types = [...source.matchAll(/export type \{([^}]*)\}/g)].flatMap(([, names]) =>
    names!.split(',').map((name) => name.trim()),
  );
  const names = [...Object.keys(agility), ...types, ...Object.keys(agility.AgilityStatus)];
  const missing = names.filter((name) => !new RegExp(`\\b${name}\\b`).test(PAGE));
  assert.deepEqual(missing.filter(Boolean), []);
});
