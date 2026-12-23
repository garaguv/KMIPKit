import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { Profile } from '../src/index.ts';
import { environment, run, runListener } from './examples.ts';
import { ROOT, Server } from './server.ts';

const ACME = 2;
let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** Each example, the port of the server that has what it needs, and what it prints. */
const PRINTED: [string, (server: Server) => number, string[]][] = [
  ['quickstart', (s) => s.tls, ['connected, speaking KMIP ', 'read it back: 32 bytes of key']],
  ['connect', (s) => s.tls, ['connected to localhost, speaking KMIP ', 'TLS: TLSv1.3, ']],
  ['key-lifecycle', (s) => s.tls, ['found by name: ', 'state: Active', 'rotated: ']],
  ['encrypt', (s) => s.identity[ACME]!, ['decrypted: the invoice of March', 'refused (']],
  ['batch', (s) => s.tls, ['returned its 32 bytes', 'destroy: done', 'after destroy: refused (']],
  ['pool', (s) => s.tls, ['80 messages encrypted by 8 workers over 3 connections in ']],
  ['async-pool', (s) => s.tls, ['80 messages encrypted by 8 tasks over 3 connections in ']],
  [
    'reencrypt',
    (s) => s.tls,
    ['the plaintext came back: false', 'opens it: the payroll of December'],
  ],
  [
    'diagnostics',
    (s) => s.tls,
    ['--- what would be sent ---', '--- not valid in KMIP ', 'the server refused; code: '],
  ],
  [
    'request-hook',
    (s) => s.tls,
    ['the request carries the group ', 'refused: ', 'keys are not allowed, only AES'],
  ],
  [
    'telemetry',
    (s) => s.tls,
    [
      'failed as expected: ',
      'metric rpc.client.call.duration',
      'metric kmip.client.connection.max',
    ],
  ],
  [
    'envelope',
    (s) => s.identity[ACME]!,
    [
      'under the KMS key created here',
      'opened: ES91 2100 0418 4502 0005 1332',
      'with another context: INTEGRITY',
      'rewrapFiles: 2 rewrapped, 0 failed',
      'again: 0 rewrapped, 2 already done',
    ],
  ],
  [
    'field-encryption',
    (s) => s.identity[ACME]!,
    ['stored: ', 'read: ES91 2100 0418 4502 0005 1332'],
  ],
];

for (const [name, port, wanted] of PRINTED) {
  test(`the example ${name}`, async () => {
    const env = environment(server, port(server));
    // The test server adds an attribute that is not as KMIP defines it, as Cosmian KMS does.
    if (name === 'key-lifecycle') env['KMIP_PROFILE'] = 'Cosmian KMS 5.30.0';
    const printed = await run(`examples/${name}.ts`, env);
    for (const each of wanted) assert.ok(printed.includes(each), `${each} is not in: ${printed}`);
    assert.deepEqual(await server.tell('stored', 'stored'), [0], 'it leaves objects behind');
  });
}

test('the example profiles talks to two servers', async () => {
  const printed = await run('examples/profiles.ts', {
    ...environment(server, server.tls),
    KMIP_PROFILE_PORT: String(server.https),
    KMIP_PROFILE_HTTPS: '1',
  });
  assert.match(printed, /^the standard:\n.*\n {2}created a key of 256 bits.*\nCosmian KMS 5.30.0/);
});

test('the example listener answers a server', async () => {
  const printed = await runListener(server);
  assert.match(printed, /^listening on .*\nconnection from .*\nput: key-1 \(New, /);
  assert.match(printed, /notify: key-1 \(1 attributes changed, 1 deleted\)\n.*ended: CLOSED\n$/);
});

test('the example probe measures a server', async () => {
  const [tls, https] = await server.tell('probe cosmian', 'probe');
  const folder = mkdtempSync(join(tmpdir(), 'kmipkit-node-probe-'));
  try {
    const env = { ...environment(server, tls!), KMIP_HTTPS_PORT: String(https) };
    const printed = await run('examples/probe.ts', env, { cwd: folder });
    for (const each of ['Cosmian KMS 5.30.0', 'and destroyed it\n']) {
      assert.ok(printed.includes(each), printed);
    }
    Profile.validate(readFileSync(join(folder, 'profile.yaml'), 'utf8'));
    assert.ok(!existsSync(join(folder, 'kmipkit-probe.ledger')));
  } finally {
    rmSync(folder, { recursive: true });
  }
});

test('the example post-quantum', async (t) => {
  const [port] = await server.tell('post-quantum', 'post-quantum');
  if (port === 0) {
    t.skip('the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)');
    return;
  }
  const page = readFileSync(join(ROOT, 'docs/post-quantum.md'), 'utf8').replaceAll('\r\n', '\n');
  const shown = page.split('<!-- output: post_quantum -->\n```text\n')[1]!.split('```')[0];
  assert.equal(await run('examples/post-quantum.ts', environment(server, port!)), shown);
  assert.deepEqual(await server.tell('post-quantum', 'post-quantum'), [port, 0]);
});
