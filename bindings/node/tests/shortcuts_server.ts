// The servers of the common tests of the shortcuts (common_shortcuts.test.ts,
// common_post_quantum.test.ts): `shortcuts` of the test server.

import assert from 'node:assert/strict';
import { after, before } from 'node:test';

import * as k from '../src/index.ts';
import { closing, Server } from './server.ts';

const { Version } = k;

export let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** A client and an asynchronous pool of a new server, which does what `words` say. */
export async function on(words: string, more: Partial<k.Options> = {}) {
  const [port] = await server.tell(`shortcuts ${words}`, 'shortcuts');
  const version = words.includes('3.0') || words === 'post-quantum' ? Version.V3_0 : Version.V2_1;
  const options = server.options({ port: port!, version, ...more });
  const client = closing(await k.Client.connect(options));
  const pool = closing(await k.AsyncPool.connect(options, 1));
  return { client, both: [client, pool] as const };
}

type Kind = abstract new (...given: never[]) => Error;

export async function refused(call: () => Promise<unknown>, kind: Kind, words: string) {
  await assert.rejects(call, (error: unknown) => {
    assert.ok(error instanceof kind, String(error));
    assert.ok(error.message.includes(words.replaceAll('_', ' ')), error.message);
    return true;
  });
}
