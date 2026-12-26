// The blind index (docs/blind-index.md): the vectors every language checks, and its key.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { closing, ROOT, Server } from './server.ts';
import {
  BlindIndex,
  Client,
  CryptographicUsageMask,
  Envelope,
  Integrity,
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
  const { uniqueIdentifier } = await client.createAesKey(256, { usage });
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

test('a new key outlives its KMS key, and what is no key does not open', async () => {
  const [old, rotated] = [await kmsKey(), await kmsKey()];
  const [first, second] = [closing(new Envelope(old)), closing(new Envelope(rotated))];
  const key = await BlindIndex.newKey(first, client);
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
