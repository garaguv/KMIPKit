// A key wrapped for a cloud (docs/byok.md), by a server that wraps for real.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';

import { closing, Server } from './server.ts';
import {
  byok,
  Client,
  Cloud,
  ConfigurationError,
  InvalidArgument,
  InvalidResponse,
  KeyPurpose,
  KmipError,
  ResultReason,
  ServerError,
} from '../src/index.ts';

const KEK_ID = 'https://v.vault.azure.net/keys/kek/1';
let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** A client of the server of `port`, a key of it, and the public key of the cloud. */
async function connected(port: number): Promise<[client: Client, key: string, wrapping: Buffer]> {
  const client = closing(await Client.connect(server.options({ port })));
  const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT);
  return [client, String(uniqueIdentifier), readFileSync(server.file('wrapping-key.pem'))];
}

test('each cloud opens the key', async () => {
  const port = await server.wraps('well');
  const [client, key, wrapping] = await connected(port);
  for (const [name, cloud] of Object.entries(Cloud)) {
    const kekId = cloud === Cloud.AZURE ? KEK_ID : null;
    const wrapped = await byok.wrap(client, key, cloud, wrapping, kekId);
    const asked = `opens ${String(port)} ${name.toLowerCase()} ${key} ${wrapped.toString('hex')}`;
    assert.equal(await server.say(asked, 'opens'), 'yes 1');
  }
  await assert.rejects(byok.wrap(client, key, Cloud.AZURE, wrapping), InvalidArgument);
  await assert.rejects(byok.wrap(client, key, Cloud.AWS, wrapping, KEK_ID), InvalidArgument);
  await assert.rejects(
    byok.wrap(client, key, Cloud.GOOGLE, Buffer.from([1])),
    (error) => error instanceof ConfigurationError && /not a public key/.test(error.message),
  );
});

test('a KMS that does not wrap says what it lacks', async () => {
  for (const [how, kind, hint] of [
    ['only-with-aes', ServerError, 'RSA public key'],
    ['in-clear', InvalidResponse, 'the key is not given'],
  ] as const) {
    const [client, key, wrapping] = await connected(await server.wraps(how));
    await assert.rejects(byok.wrap(client, key, Cloud.AWS, wrapping), (error) => {
      assert.ok(error instanceof KmipError && error instanceof kind);
      assert.ok(error.hint?.includes(hint), String(error.hint));
      if (kind === ServerError) {
        assert.equal(error.resultReason, ResultReason.CRYPTOGRAPHIC_FAILURE);
      }
      return true;
    });
  }
});
