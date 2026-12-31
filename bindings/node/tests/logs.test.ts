// Which side an error comes from, and the library's logs.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

import { closing, Server } from './server.ts';
import type { LogLine } from '../src/index.ts';
import * as kmipkit from '../src/index.ts';

const { Client, KeyPurpose, Origin, Status } = kmipkit;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

test('two classes tell the origins apart', async () => {
  const client = closing(await Client.connect(server.options()));
  await assert.rejects(client.get('no-such-object'), (error) => {
    assert.ok(error instanceof kmipkit.KmipServerError);
    assert.ok(!(error instanceof kmipkit.KmipLibraryError));
    assert.equal(error.origin, Origin.SERVER);
    assert.equal(error.kind, Status.SERVER);
    assert.equal(error.resultReason, kmipkit.ResultReason.ITEM_NOT_FOUND);
    assert.equal(
      error.message,
      'KMIP server: Get refused (Item Not Found): "no object no-such-object"',
    );
    assert.match(error.hint!, /`Client\.locate`/);
    assert.match(error.stack!, /logs\.test\.ts/);
    return true;
  });
  await assert.rejects(Client.connect(server.options({ port: 1 })), (error) => {
    assert.ok(error instanceof kmipkit.ConnectionFailure);
    assert.ok(error instanceof kmipkit.KmipLibraryError);
    assert.equal(error.origin, Origin.LIBRARY);
    assert.match(error.message, /^KMIPKit: could not connect to localhost:1/);
    assert.ok(!error.message.includes('os error'));
    assert.match(error.detail!, /os error/);
    return true;
  });
});

test('an error made by hand does not contradict itself', () => {
  assert.equal(new kmipkit.KmipError('made here').kind, Status.INVALID_ARGUMENT);
  assert.equal(new kmipkit.KmipError('made here', { kind: Status.SERVER }).origin, Origin.SERVER);
  assert.equal(new kmipkit.TimeoutFailure('made here').kind, Status.TIMEOUT);
  assert.equal(new kmipkit.KmipServerError('made here').origin, Origin.SERVER);
  assert.throws(
    () => new kmipkit.ServerError('made here', { kind: Status.TIMEOUT }),
    /TIMEOUT is an error of the library/,
  );
  assert.throws(
    () => new kmipkit.TimeoutFailure('made here', { kind: Status.SERVER }),
    /SERVER is an error of the server/,
  );
});

test('the logs are off until turned on, and carry no secret', async () => {
  const PASSWORD = 'correct horse battery';
  const PLAINTEXT = Buffer.from('the plaintext of the test');
  const given = server.options({ username: 'logs', password: PASSWORD });
  const lines: LogLine[] = [];
  const cycle = async (client: kmipkit.Client | kmipkit.AsyncPool) => {
    const usage = kmipkit.CryptographicUsageMask.ENCRYPT | kmipkit.CryptographicUsageMask.DECRYPT;
    const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT, { usage });
    await client.activate(uniqueIdentifier);
    await client.encrypt(uniqueIdentifier, PLAINTEXT).catch(() => undefined);
    const { object } = await client.get(uniqueIdentifier);
    await assert.rejects(client.get('no-such-object'));
    return object.keyBytes(client.version);
  };
  assert.equal(kmipkit.loggingLevel(), null);
  kmipkit.enableLogging('trace', (line) => lines.push(line));
  assert.equal(kmipkit.loggingLevel(), 'trace');
  const pool = closing(await kmipkit.AsyncPool.connect(given, 2));
  const keys = await Promise.all([1, 2, 3, 4].map(() => cycle(pool)));
  const refusals = () =>
    lines.filter(({ level, text }) => level === 'error' && text.includes('Get refused'));
  while (refusals().length < 4 || pool.inFlight > 0) await sleep(5);
  // Lines are told in their order: with one of what follows, `lines` has all of its own.
  const next: LogLine[] = [];
  kmipkit.enableLogging('info', (line) => next.push(line));
  await cycle(pool);
  while (next.length === 0) await sleep(5);
  assert.ok(lines.every(({ target }) => /^kmipkit::\w+/.test(target)));
  assert.ok(lines.every(({ text }) => text.startsWith('conn=')));
  for (const level of ['error', 'info', 'debug', 'trace']) {
    assert.ok(
      lines.some((line) => line.level === level),
      `no line of ${level}`,
    );
  }
  assert.equal(refusals().length, 4);
  assert.match(refusals()[0]!.text, /; hint: .*`Client\.locate`/);
  const text = lines.map((line) => line.text).join('\n');
  for (const secret of [...keys, Buffer.from(PASSWORD), PLAINTEXT]) {
    assert.ok(!text.includes(secret.toString('latin1')));
    assert.ok(!text.toLowerCase().includes(secret.toString('hex')));
    assert.ok(!text.includes(secret.toString('base64').replace(/=+$/, '')));
  }
  kmipkit.disableLogging();
  assert.equal(kmipkit.loggingLevel(), null);
  // The answers of this one come after every line there was.
  await cycle(pool);
  assert.ok(next.every(({ level }) => level !== 'debug' && level !== 'trace'));
  const said = lines.length + next.length;
  await cycle(pool);
  assert.equal(lines.length + next.length, said);
});

test('what is not a level is refused, and a function that throws harms nothing', async () => {
  for (const wrong of ['loud', 'off', 3, null]) {
    assert.throws(() => kmipkit.enableLogging(wrong as never), RangeError);
  }
  assert.throws(() => kmipkit.enableLogging('info', 'log' as never), TypeError);
  assert.equal(kmipkit.loggingLevel(), null);
  const warned = new Promise<Error>((done) => process.once('warning', done));
  kmipkit.enableLogging('trace', () => {
    kmipkit.disableLogging();
    throw new Error('mine');
  });
  const client = closing(await Client.connect(server.options()));
  await client.discoverVersions();
  assert.match((await warned).message, /the function of the logs failed: .*mine/);
  assert.equal(kmipkit.loggingLevel(), null);
});

test('the environment turns them on, and the process ends with them on', () => {
  const index = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  const run = (environment: Record<string, string>) =>
    execFileSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const { Client, loggingLevel, enableLogging } = await import('${index}');
         console.log(loggingLevel());
         try { await Client.connect({ host: 'localhost', port: 1 }); }
         catch (error) { console.log(error.name); }
         enableLogging('trace');`,
      ],
      { env: { ...process.env, ...environment }, encoding: 'utf8', stdio: 'pipe' },
    );
  assert.equal(run({}), 'null\nConnectionFailure\n');
  const folder = mkdtempSync(join(tmpdir(), 'kmipkit-logs-'));
  try {
    const file = join(folder, 'kmipkit.log');
    assert.equal(
      run({ KMIPKIT_LOG: 'error', KMIPKIT_LOG_FILE: file }),
      'error\nConnectionFailure\n',
    );
    assert.match(readFileSync(file, 'utf8'), /KMIPKit: could not connect to localhost:1/);
  } finally {
    rmSync(folder, { recursive: true });
  }
});
