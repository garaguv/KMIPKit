import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import {
  Client,
  Item,
  KeyFormatType,
  Profile,
  secretData,
  SecretDataType,
  Tag,
} from '../src/index.ts';
import { environment, run, runListener } from './examples.ts';
import { closing, ROOT, Server } from './server.ts';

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
  [
    'config-secret',
    (s) => s.tls,
    ['a password of 13 characters', 'the program would not start: the KMS has 0 objects'],
  ],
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
      'with suite 2: 29 bytes open too',
      'with another context: INTEGRITY',
      '100 values sealed and opened with 2 calls to the KMS',
      'rewrapFiles: 2 rewrapped, 0 failed',
      'again: 0 rewrapped, 2 already done',
    ],
  ],
  ['field-encryption', (s) => s.identity[ACME]!, ['stored: ', 'found: ES9121000418450200051332']],
];

/** What `page` of docs/ says that the example `name` prints, in every language. */
function output(page: string, name: string): string {
  const text = readFileSync(join(ROOT, 'docs', page), 'utf8').replaceAll('\r\n', '\n');
  return text.split(`<!-- output: ${name} -->\n\`\`\`text\n`)[1]!.split('```')[0]!;
}

for (const [name, port, wanted] of PRINTED) {
  test(`the example ${name}`, async () => {
    const env = environment(server, port(server));
    // The test server adds an attribute that is not as KMIP defines it, as Cosmian KMS does.
    if (name === 'key-lifecycle' || name === 'config-secret')
      env['KMIP_PROFILE'] = 'Cosmian KMS 5.30.0';
    const printed = await run(`examples/${name}.ts`, env);
    for (const each of wanted) assert.ok(printed.includes(each), `${each} is not in: ${printed}`);
    assert.deepEqual(await server.tell('stored', 'stored'), [0], 'it leaves objects behind');
  });
}

test('a profile without a version is not cut', async () => {
  const env = { ...environment(server, server.tls), KMIP_PROFILE: 'Cosmian' };
  for (const name of ['quickstart', 'connect', 'encrypt', 'profiles']) {
    await assert.rejects(run(`examples/${name}.ts`, env), (error: Error) => {
      assert.match(String(error), /"Cosmian"/);
      return true;
    });
  }
});

test('the secret to copy refuses an empty one, what is not text and a state it cannot read', async () => {
  const env = { ...environment(server, server.tls), KMIP_PROFILE: 'Cosmian KMS 5.30.0' };
  Object.assign(process.env, env);
  // The example runs when it is imported, and gives its function.
  const { secret } = await import('../examples/config-secret.ts');
  const profile = Profile.find('Cosmian KMS', '5.30.0');
  const client = closing(await Client.connect(server.options({ profile })));
  for (const [value, refused] of [
    [Buffer.alloc(0), /it is empty/],
    [Buffer.of(0xff), /it is not text in UTF-8/],
  ] as const) {
    const password = secretData(SecretDataType.PASSWORD, {
      keyFormatType: KeyFormatType.OPAQUE,
      keyMaterial: value,
    });
    const { uniqueIdentifier } = await client.register(password);
    await assert.rejects(secret(client as never, String(uniqueIdentifier)), refused);
    await client.destroy(uniqueIdentifier);
  }
  const unread = {
    getAttributes: () => Promise.resolve({ unreadAttributes: [Item.text(Tag.STATE, 'Active')] }),
  };
  await assert.rejects(secret(unread as never, 'id'), /its state cannot be read/);
  // The first alone, and how many there are.
  const alone = {
    locate: () => Promise.resolve({ uniqueIdentifiers: ['one'], locatedItems: 2 }),
  };
  await assert.rejects(secret(alone as never, 'name=two'), /the KMS has 2 objects with that name/);
});

test('the example profiles talks to two servers', async () => {
  const printed = await run('examples/profiles.ts', {
    ...environment(server, server.tls),
    KMIP_PROFILE_PORT: String(server.https),
    KMIP_PROFILE_HTTPS: '1',
  });
  assert.match(printed, /^the standard:\n.*\n {2}created a key of 256 bits.*\nCosmian KMS 5.30.0/);
});

test('the example listener refuses an empty name of the servers, and does not take any', async () => {
  const env = {
    KMIP_LISTEN: '127.0.0.1:0',
    KMIP_CERT: server.file('server.pem'),
    KMIP_KEY: server.file('server.key'),
    KMIP_CA: server.file('ca.pem'),
    KMIP_SERVER_NAME: '',
  };
  await assert.rejects(run('examples/listener.ts', env), /a server name of the listener is empty/);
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

test('the example jwt prints what docs/jwt.md shows', async () => {
  const [port, before] = await server.signing();
  assert.equal(await run('examples/jwt.ts', environment(server, port)), output('jwt.md', 'jwt'));
  assert.deepEqual(await server.signing(), [port, before], 'it leaves objects behind');
});

test('the example signing-key', async () => {
  const [port, before] = await server.signing();
  const printed = await run('examples/signing-key.ts', environment(server, port));
  assert.match(printed, /^-----BEGIN PUBLIC KEY-----\n/);
  assert.match(printed, /\nnode:crypto verifies it: true\n$/);
  assert.deepEqual(await server.signing(), [port, before], 'it leaves objects behind');
});

test('the example byok', async () => {
  const env = environment(server, await server.wraps('well'));
  env['WRAPPING_KEY'] = server.file('wrapping-key.pem');
  assert.equal(await run('examples/byok.ts', env), 'wrote 384 bytes for AWS KMS\n');
  assert.equal(readFileSync(server.file('EncryptedKeyMaterial.bin')).length, 384);
});

test('the example tape', async () => {
  const printed = await run('examples/tape.ts', environment(server, server.tls));
  assert.match(printed, /\nfound the key of the tape: 256 bits\n$/);
});

test('the example transfer', async () => {
  const [from, to] = await server.transfer('import');
  const printed = await run('examples/transfer.ts', {
    ...environment(server, from),
    KMIP_TARGET_PORT: String(to),
    KMIP_WRAPPING_KEY: 'kek-source',
    KMIP_TARGET_WRAPPING_KEY: 'kek-target',
  });
  assert.ok(printed.includes('1 would move') && printed.includes('1 moved'), printed);
  assert.equal(await server.holds(to), 1);
});

test('the example post-quantum', async (t) => {
  const [port] = await server.tell('post-quantum', 'post-quantum');
  if (port === 0) {
    t.skip('the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)');
    return;
  }
  const shown = output('post-quantum.md', 'post_quantum');
  assert.equal(await run('examples/post-quantum.ts', environment(server, port!)), shown);
  assert.deepEqual(await server.tell('post-quantum', 'post-quantum'), [port, 0]);
});
