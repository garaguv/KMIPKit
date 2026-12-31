// The blind index (docs/blind-index.md): the vectors every language checks, and its key.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { rows } from './cases.ts';
import { closing, ROOT, Server } from './server.ts';
import {
  BlindIndex,
  Client,
  ConfigurationError,
  CryptographicUsageMask,
  Envelope,
  Integrity,
  KeyPurpose,
  StateError,
} from '../src/index.ts';

const CONTEXT = Buffer.from('t.c');
let server: Server;
let client: Client;
before(async () => {
  server = await Server.start();
  client = await Client.connect(server.options({ port: server.identity[2]! }));
});
after(async () => {
  await client.close();
  await server.stop();
});

async function kmsKey(): Promise<string> {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT, { usage });
  await client.activate(uniqueIdentifier);
  return String(uniqueIdentifier);
}

const unhex = (digits: string) => Buffer.from(digits === '-' ? '' : digits, 'hex');

test('common_blind_index_vectors', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  let key: Buffer = Buffer.alloc(0);
  let checked = 0;
  const lines = readFileSync(join(ROOT, 'docs/blind-index/vectors.txt'), 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const [what, ...words] = line.split(' ');
    if (what === 'key') {
      key = await envelope.seal(client, unhex(words[0]!), Buffer.from('kmipkit blind index key 1'));
    } else if (what !== '#' && what !== '') {
      const value = unhex(words[1]!);
      const index = await BlindIndex.open(envelope, client, key, unhex(words[0]!));
      assert.equal(index.fingerprint(value), words[2], line);
      if (what === 'text') assert.equal(index.fingerprint(value.toString()), words[2], line);
      index.dispose();
      checked += 1;
    }
  }
  assert.equal(checked, 15);
});

test('common_made_by_an_older_version', async () => {
  const [port] = await server.tell('envelope', 'envelope');
  const kms = closing(await Client.connect(server.options({ port: port! })));
  const envelope = closing(new Envelope('vector-kms-key'));
  for (const [kind, ...words] of rows('made_by_an_older_version')) {
    const [column, value, made] = words.slice(0, 3).map(unhex) as [Buffer, Buffer, Buffer];
    if (kind === 'value') {
      assert.deepEqual(await envelope.open(kms, made, column), value);
      continue;
    }
    const said = async (opening: Promise<BlindIndex>) => {
      const index = await opening;
      const fingerprint = index.fingerprint(value);
      index.dispose();
      return fingerprint;
    };
    assert.equal(await said(BlindIndex.open(envelope, kms, made, column)), words[3]);
    const bound = said(BlindIndex.openBound(envelope, kms, made, column));
    if (kind === 'any') await assert.rejects(bound, Integrity);
    else assert.equal(await bound, words[3]);
  }
});

test('common_blind_index_key_of_a_column', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  const [iban, email] = [Buffer.from('customers.iban'), Buffer.from('customers.email')];
  /** The fingerprint of `a`, taking any key and only one of the column; null if it is not of it. */
  const made = async (key: Uint8Array, column: Buffer) => {
    const found: (string | null)[] = [];
    for (const opening of ['open', 'openBound'] as const) {
      try {
        const index = await BlindIndex[opening](envelope, client, key, column);
        found.push(index.fingerprint('a'));
        index.dispose();
      } catch (error) {
        assert.ok(error instanceof Integrity, String(error));
        found.push(null);
      }
    }
    return found;
  };
  const ofIban = await BlindIndex.newKey(envelope, client, iban);
  const [any, bound] = await made(ofIban, iban);
  assert.ok(any);
  assert.equal(bound, any);
  assert.deepEqual(await made(ofIban, email), [null, null]);
  const ofAny = await BlindIndex.newKeyForAnyColumn(envelope, client);
  const [shared, refused] = await made(ofAny, iban);
  assert.ok(shared);
  assert.equal(refused, null);
  const [before] = await made(ofAny, email);
  assert.ok(before);
  const ofEmail = await BlindIndex.bindKey(envelope, client, ofAny, email);
  assert.deepEqual(await made(ofEmail, email), [before, before]);
  assert.deepEqual(await made(ofEmail, iban), [null, null]);
  const none = Buffer.alloc(0);
  await assert.rejects(BlindIndex.newKey(envelope, client, none), ConfigurationError);
  // As JavaScript lets a program write it.
  const nothing = undefined as unknown as Uint8Array;
  await assert.rejects(BlindIndex.newKey(envelope, client, nothing), /newKeyForAnyColumn/);
  await assert.rejects(BlindIndex.bindKey(envelope, client, ofAny, none), ConfigurationError);
  await assert.rejects(BlindIndex.openBound(envelope, client, ofIban, none), ConfigurationError);
  for (const [context, opens, fingerprint] of rows('blind_index_key_of_a_column')) {
    const sealed = await envelope.seal(client, Buffer.alloc(32, 7), unhex(context!));
    assert.deepEqual(await made(sealed, iban), [
      opens === '-' ? null : fingerprint,
      opens === 'bound' ? fingerprint : null,
    ]);
  }
});

test('the context of a new key is the one that was given, although its buffer grows', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  const buffer = new ArrayBuffer(CONTEXT.length, { maxByteLength: 1 << 16 });
  const context = new Uint8Array(buffer); // As long as the buffer is.
  context.set(CONTEXT);
  // Both at once: the second waits for the client.
  const keys = [0, 1].map(() => BlindIndex.newKey(envelope, client, context));
  buffer.resize(1 << 16);
  for (const key of await Promise.all(keys)) {
    (await BlindIndex.openBound(envelope, client, key, CONTEXT)).dispose();
  }
});

test('a new key outlives its KMS key, and what is no key does not open', async () => {
  const [old, rotated] = [await kmsKey(), await kmsKey()];
  const [first, second] = [closing(new Envelope(old)), closing(new Envelope(rotated))];
  const key = await BlindIndex.newKeyForAnyColumn(first, client);
  const index = await BlindIndex.open(first, client, key, CONTEXT);
  const made = index.fingerprint('a value');
  assert.match(made, /^[0-9a-f]{64}$/);
  assert.equal(index.fingerprint(null), null);
  assert.throws(() => index.fingerprint(7 as never), TypeError);
  assert.throws(() => index.fingerprint('\ud800'), RangeError);
  index.dispose();
  index.dispose();
  assert.throws(() => index.fingerprint('a value'), StateError);

  const moved = await BlindIndex.open(
    second,
    client,
    await first.rewrap(client, key, rotated),
    CONTEXT,
  );
  assert.equal(moved.fingerprint('a value'), made);
  moved.dispose();
  const other = await first.seal(client, Buffer.alloc(32), CONTEXT);
  await assert.rejects(BlindIndex.open(first, client, other, CONTEXT), Integrity);
});
