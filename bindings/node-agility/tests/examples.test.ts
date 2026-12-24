// The examples run against the test server, each in a process of its own as a reader would run it,
// from the root of the repository. They print what those of the other languages print.

import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { folder, keys, runExample, Server } from './helpers.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** The lines the example `name` prints. */
const run = async (name: string, args: string[] = [], port = server.tls) =>
  (await runExample(server, name, args, port)).trimEnd().split(/\r?\n/);

/** Whether each line is as its pattern, a text or an expression, and there is no other. */
function printed(lines: string[], ...patterns: (string | RegExp)[]): void {
  assert.equal(lines.length, patterns.length, lines.join('\n'));
  for (const [index, pattern] of patterns.entries()) {
    if (typeof pattern === 'string') assert.equal(lines[index], pattern);
    else assert.match(lines[index]!, pattern);
  }
}

const MADE = /^made \S+ as the recipe payments-dek says$/;
const NEW_VERSION = /^refused, as the new version says: .*ChaCha20/;

test('policy', async () => {
  printed(await run('policy'), MADE, /^refused, as the policy says: .*no-des/);
});

test('policy-rollout', async () => {
  const refused =
    'Cryptographic Length 128 is not allowed (allowed: at least 256): ' +
    '128-bit keys are being retired';
  const lines = await run('policy-rollout');
  printed(
    lines,
    `policy strict, rule aes-256: refused (would be, once enforced): ${refused}`,
    /^warn mode: made /,
    `policy strict, rule aes-256: refused: ${refused}`,
    /^enforced: refused: /,
    'policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged',
    /^policy relaxed: made /,
  );
  assert.ok(lines[3]!.endsWith(`policy "strict", rule "aes-256": ${refused}`));
});

test('policy-signed', async () => {
  const where = folder();
  const [signing, trusted] = keys(where, 'policies');
  const files = [join(where, 'signing.pem'), join(where, 'trusted.pem')] as const;
  writeFileSync(files[0], signing, { mode: 0o600 });
  writeFileSync(files[1], trusted);
  printed(
    await run('policy-signed', [...files]),
    /^made \S+ as the signed recipe says$/,
    /^the store says: .*signature/,
    'AES-128 is still refused',
    'the store says of the new signed version: APPLIED',
    /^the store says of the older signed version: .*serial 1 is not above 2/,
  );
});

test('store', async () => {
  const applied = 'the store put a new version of payments in force';
  const invalid = /^the store says of payments: /;
  printed(await run('store'), applied, MADE, applied, NEW_VERSION, invalid, MADE);
});

test('policy-async', async () => {
  printed(await run('policy-async'), MADE, /^refused: .*no-des/);
});

test('policy-tag', async () => {
  const lines = await run('policy-tag');
  // The server is shared by the tests: other keys may have the mark.
  printed(
    lines,
    /^policy "payments", version [0-9a-f]{16}, serial 1$/,
    /^\S+ was made under \{.*"recipe":"payments-dek"/,
    /^a Locate by it finds [1-9]\d* key\(s\), \S+ among them: true$/,
  );
  const version = /version (\S+),/.exec(lines[0]!)![1]!;
  assert.ok(lines[1]!.includes(`"version":"${version}"`));
});

test('policy-from-kmip', async () => {
  printed(
    await run('policy-from-kmip'),
    /^the store read the policy from the object /,
    MADE,
    'the store says of the policy: APPLIED',
    NEW_VERSION,
  );
});

test('policy-targeting', async () => {
  printed(
    await run('policy-targeting'),
    'given: payments',
    /^the store: orders APPLIED: fingerprint orders-/,
    'given: orders, payments',
    'the store: orders WITHDRAWN: no longer given; no longer applied',
    'given: payments',
  );
});

test('policy-deprecate', async () => {
  const lines = await run('policy-deprecate');
  printed(
    [...lines.slice(0, 5), ...lines.slice(-2)],
    MADE,
    /payments\.yaml: deprecated$/,
    'the store: payments DEPRECATED',
    /^refused: .*payments-dek/,
    'what the server knows:',
    'the store: payments APPLIED',
    /^made \S+ again$/,
  );
  assert.match(lines.join('\n'), /"state": "deprecated"/);
});

test('policy-check', async () => {
  // The test server does not say what it is: no recipe is a yes.
  const lines = await run('policy-check');
  const recipes = (indent: string) => [
    new RegExp(`^${indent}"next-dek": unknown, "`),
    new RegExp(`^${indent}"next-legacy": `),
    new RegExp(`^${indent}"next-signing": no, `),
  ];
  printed(
    lines,
    ...recipes(''),
    '"client": checked',
    '  "main": KMIP 2.1',
    ...recipes(' {4}'),
    '  "backup": KMIP 2.1',
    ...recipes(' {4}'),
  );
});

test('policy-rotate', async () => {
  const lines = await run('policy-rotate');
  const key = 'Active: made under "in force", allowed today, due: false';
  printed(
    // The order of the keys is the server's.
    [...lines.slice(0, 5), ...lines.slice(5, -1).toSorted(), lines.at(-1)!],
    'rotated because it was due: false',
    'rotated: the new key is Active, the old one Active',
    'the name leads to the new key: true',
    'the old order is read: true',
    'every page was read: true',
    `the new key, ${key}`,
    `the old key, ${key}`,
    'the CBOM is CycloneDX 1.6: true',
  );
});

test('policy-migrate', async () => {
  const [first, last] = [
    ['migrated, with 0 problems', 'there is nothing more to migrate: true'],
    [
      'the letter is read with the new key: true',
      'the two signatures: valid, valid',
      'with one altered, refused: invalid, valid',
      'if one is enough: invalid, valid',
    ],
  ];
  printed(await run('policy-migrate', [], server.identity[2]), ...first, ...last);
  const needs = 'the server needs the plaintext to come to the program';
  printed(await run('policy-migrate', [], server.forgetsOutput), ...first, needs, ...last);
});

test('certificate-expiry', async () => {
  const port = await server.certificates();
  printed(
    await run('certificate-expiry', [], port),
    /^expires: 'fake-3', 'CN=web\.example\.com, O=Example', at 20/,
    /^not known: 'fake-5': /,
  );
  printed(await run('certificate-expiry', ['fake-3'], port), "renewed: 'fake-6' replaces 'fake-3'");
  printed(await run('certificate-expiry', [], port), /^not known: /);
});

test('kms-cbom', async () => {
  const written = (await run('kms-cbom', [], await server.certificates())).join('\n');
  assert.match(written, /"specVersion": "1\.6"/);
  assert.match(written, /"assetType": "certificate"/);
  assert.match(written, /"name": "web-key"/);
});

test('central', async () => {
  const lines = await run('central');
  printed(
    lines.slice(0, 5),
    /^the central server listens on 127\.0\.0\.1:\d+$/,
    /^made \S+ as the recipe says$/,
    // None if its own thread, which reads the folder every second, was first.
    /^the server pushed [01] new version\(s\)$/,
    NEW_VERSION,
    'what the server knows:',
  );
  assert.match(lines.join('\n'), /"payments"/);
});
