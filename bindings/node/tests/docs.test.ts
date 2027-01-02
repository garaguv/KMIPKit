// The guide (docs/node.md, docs/node/ and the READMEs) against the package: docs/node/internals.md
// says what is checked. `docs.ts` has the tools.

import assert from 'node:assert/strict';
import { basename, join } from 'node:path';
import { after, before, test } from 'node:test';

import * as k from '../src/index.ts';
import { alike, compileFragments, keep, lostCommands, pages, read, shown } from './docs.ts';
import { environment, run } from './examples.ts';
import { GIVEN } from './given.ts';
import { ROOT, Server } from './server.ts';

const PACKAGE = join(import.meta.dirname, '..');
const GUIDE = pages('docs/node.md', 'docs/node/*.md').filter(
  (page) => basename(page) !== 'agility.md', // the tests of kmipkit-agility read it
);
const PAGES = [
  ...GUIDE,
  ...pages(
    'docs/node/operations/**/*.md',
    'bindings/node/README.md',
    'bindings/node/examples/README.md',
    'verifications/runners/node/README.md',
  ),
];
const TEXT = PAGES.map(read).join('\n');

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

test('the fragments compile', () => {
  const { count, problems } = compileFragments(PAGES, join(PACKAGE, 'tests'), GIVEN);
  assert.ok(count > 200, `only ${String(count)} fragments were found`);
  assert.deepEqual(problems, []);
});

test('the programs shown are those of the repository', () => {
  const { count, problems } = keep(PAGES, 'node-example', shown);
  assert.ok(count > 10, String(count));
  assert.deepEqual(problems, []);
});

test('the commands name files that exist', () => {
  assert.deepEqual(lostCommands(PAGES, ['bindings/node', 'bindings/node/examples']), []);
});

// The words of the system differ elsewhere (connection refused, a file that is not there).
test(
  'the outputs shown are what the programs print',
  { skip: process.platform !== 'linux' },
  async () => {
    const env = {
      ...environment(server, server.tls),
      GUIDE_FOLDER: server.folder,
      GUIDE_PORTS: JSON.stringify({ https: server.https, unreadable: server.unreadable }),
    };
    const printed = new Map<string, string>();
    for (const name of ['quickstart', 'batch', 'reencrypt']) {
      printed.set(name, await run(`examples/${name}.ts`, env));
    }
    for (const part of (await run('tests/guide.ts', env)).split(/^== /m).slice(1)) {
      const [name, ...lines] = part.split('\n');
      printed.set(`guide#${name!}`, lines.join('\n'));
    }
    const { count, problems } = keep(
      PAGES,
      'node-output',
      (name) => printed.get(name),
      // Under TLS 1.3, what comes first is what the system says: the server's word or its end.
      (said, now) =>
        alike(said) === alike(now) ||
        (/^ConnectionFailure: .*closed the con/.test(said) && now.includes('certificate required')),
    );
    assert.ok(count > 25, String(count));
    assert.deepEqual(problems, []);
  },
);

test('the guide has every name of the package', () => {
  const types = [
    ...read(join(PACKAGE, 'src/index.ts')).matchAll(/export type \{([^}]*)\}/g),
  ].flatMap(([, names]) => names!.split(',').map((name) => name.trim()));
  const names = [
    ...Object.keys(k),
    ...types,
    ...Object.keys(k.probe),
    ...Object.keys(k.byok),
    ...Object.keys(k.tape),
    ...Object.keys(k.transfer),
  ].filter(
    // The classes and functions of the operations have a page each.
    (name) => name !== '' && !/(Request|Response)$/.test(name),
  );
  // What a class or a method of the package uses, and no program names.
  const known = new Set(['Request', 'Response', 'ResponseValues', 'ItemValue', 'TlsDetail']);
  const missing = names.filter(
    (name) => !known.has(name) && !new RegExp(`\\b${name}\\b`).test(TEXT),
  );
  assert.deepEqual(missing, []);
});

test('the guide has every value of the numbers of the library', () => {
  const tables = {
    Status: k.Status,
    Version: k.Version,
    Encoding: k.Encoding,
    TlsVersion: k.TlsVersion,
    Connection: k.Connection,
    EnumerationNames: k.EnumerationNames,
    ExtensionNames: k.ExtensionNames,
    TagNames: k.TagNames,
    MaskNames: k.MaskNames,
    JsonNumbers: k.JsonNumbers,
    JsonDateTimes: k.JsonDateTimes,
    StructureTypes: k.StructureTypes,
    XmlNamespace: k.XmlNamespace,
    TextReading: k.TextReading,
    UnreadableAttributes: k.UnreadableAttributes,
    IdentifierCheck: k.IdentifierCheck,
    Negotiation: k.Negotiation,
    EventKind: k.EventKind,
    ServeEnd: k.ServeEnd,
    IdKind: k.IdKind,
    DataKind: k.DataKind,
  };
  const rows = read(join(ROOT, 'docs/node/requests.md')).split('\n');
  const missing = Object.entries(tables).flatMap(([name, table]) => {
    const row = rows.find(
      (line) => line.startsWith('|') && line.split('|')[1]!.includes(`\`${name}\``),
    );
    return Object.keys(table)
      .filter((member) => !(row ?? '').includes(`\`${member}\``))
      .map((member) => `${name}.${member}`);
  });
  assert.deepEqual(missing, []);
});

test('the page of the errors has every error with its kind', () => {
  const page = read(join(ROOT, 'docs/node/errors.md'));
  for (const [name, value] of Object.entries(k)) {
    if (typeof value !== 'function' || !(value.prototype instanceof k.KmipError)) continue;
    if (name === 'KmipServerError' || name === 'KmipLibraryError') continue;
    const made = new (value as new (message: string) => k.KmipError)('made by the test');
    const kind = k.statusName(made.kind)!;
    assert.ok(page.includes(`| \`${name}\` | \`${kind}\` |`), `${name} with ${kind}`);
  }
});

test('every operation is in the list', () => {
  const list = read(join(ROOT, 'docs/node/operations.md'));
  const said = k.REQUESTS.size;
  const missing = [...k.REQUESTS.values()].filter((request) => {
    const method = request.name.replace(/Request$/, '');
    const name = method[0]!.toLowerCase() + method.slice(1);
    return (
      !list.includes(`\`client.${name}\``) &&
      !read(join(ROOT, 'docs/node/server-requests.md')).includes(request.name)
    );
  });
  assert.ok(said > 60, String(said));
  assert.deepEqual(
    missing.map((request) => request.name),
    [],
  );
});
