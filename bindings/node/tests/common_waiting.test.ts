// The common tests (common_cases.test.ts) of the calls of several requests: waiting for a deferred
// answer, and what is left when one stops half way.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';

import {
  AsynchronousIndicator,
  AsyncPool,
  byok,
  CancelledError,
  Client,
  Cloud,
  CreateResponse,
  KeyPurpose,
  KmipError,
  LocateRequest,
  ObjectType,
  Operation,
  Pending,
  PollResponse,
  Pool,
  Version,
  type WaitOptions,
} from '../src/index.ts';
import { sendOnce } from '../src/internal.ts';
import { rows, unhex } from './cases.ts';
import { closing, Server } from './server.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** The options for a new server that fails as `script` says. */
async function to(script: string) {
  const [port] = await server.tell(`script ${script}`, 'script');
  return server.options({ port: port!, version: Version.V2_1 });
}

const everyMs = 5;

/** The value of a key asked for that the server answers later. */
async function asked(client: Client): Promise<Buffer> {
  const pending: unknown = await client
    .createAesKey(256, KeyPurpose.ENCRYPT, {
      call: { asynchronous: AsynchronousIndicator.OPTIONAL },
    })
    .catch((thrown: unknown) => thrown);
  assert.ok(pending instanceof Pending);
  return pending.correlationValue;
}

const polls = async (port: number | undefined) =>
  (await server.tell(`sent ${String(port)} Poll`, 'sent'))[0]!;

/** What waiting ends in with a client, a pool and an asynchronous pool, each with a server of its own,
 * and how many *Poll*s that server was sent. */
async function waited(script: string, upToMs: number) {
  const ends: [end: unknown, polls: number][] = [];
  for (const way of [Client, Pool, AsyncPool]) {
    const options = await to(script);
    const retry = { attempts: 2, delayMs: 0, also: [Operation.POLL] };
    const client = closing(await Client.connect({ ...options, retry }));
    const waiter = way === Client ? client : closing(await way.connect({ ...options, retry }, 1));
    const value = await asked(client);
    const end = await waiter.waitFor(value, { upToMs, everyMs }).catch((thrown: unknown) => thrown);
    ends.push([end, await polls(options.port)]);
  }
  return ends;
}

test('common_wait_gives_the_answer', async () => {
  for (const [script, sent] of rows('wait_gives_the_answer')) {
    for (const [polled, count] of await waited(script!, 5000)) {
      assert.ok(polled instanceof PollResponse);
      assert.ok(CreateResponse.fromPoll(polled, Version.V2_1).uniqueIdentifier);
      assert.equal(count, Number(sent));
    }
  }
});

test('common_wait_ends_with_the_value', async () => {
  for (const [script, value] of rows('wait_ends_with_the_value')) {
    let ends = await waited(script!, 500);
    // A machine that stops while the last Poll is under way makes it one whose answer may be lost:
    // tried again, five times at most.
    for (let tries = 0; tries < 4 && !ends.every(([end]) => end instanceof Pending); tries += 1) {
      ends = await waited(script!, 500);
    }
    for (const [error] of ends) {
      assert.ok(error instanceof Pending);
      assert.deepEqual(error.correlationValue, unhex(value!));
    }
  }
});

test('common_wait_says_a_lost_answer', async () => {
  for (const [script, value, sent] of rows('wait_says_a_lost_answer')) {
    for (const [error, count] of await waited(script!, 5000)) {
      assert.ok(error instanceof KmipError && error.values);
      assert.deepEqual(error.correlationValue, unhex(value!));
      assert.equal(count, Number(sent));
      const { interrupted, during, mayRepeat, done, left } = error.values;
      assert.deepEqual([interrupted, during, mayRepeat], [true, Operation.POLL, false]);
      assert.deepEqual(done, [{ operation: Operation.POLL, object: null, sure: false }]);
      assert.deepEqual(left, []);
    }
  }
});

test('common_wait_of_zero', async () => {
  for (const [script, said] of rows('wait_of_zero')) {
    for (const [end, count] of await waited(script!, 0)) {
      assert.ok(said === 'answer' ? end instanceof PollResponse : end instanceof Pending);
      assert.equal(count, 1);
    }
  }
  const options = await to('Create:Defers:0');
  const client = closing(await Client.connect(options));
  for (const wrong of [{ upToMs: 1, everyMs: 0 }, { upToMs: 1, silenceMs: 0 }, {} as WaitOptions]) {
    await assert.rejects(client.waitFor(Buffer.from([1]), wrong), RangeError);
  }
  await assert.rejects(client.waitFor(Buffer.from([1]), { upToMs: -1 }), Pending);
  assert.equal(await polls(options.port), 0);
});

test('common_wait_stopped_keeps_the_value', async () => {
  for (const [script, value] of rows('wait_stopped_keeps_the_value')) {
    const options = await to(script!);
    const client = closing(await Client.connect(options));
    const pool = closing(await Pool.connect(options, 1));
    const told = await asked(client);
    for (const waiter of [client, pool, closing(await AsyncPool.connect(options, 1))]) {
      const began = performance.now();
      const wait = { upToMs: null, silenceMs: null, everyMs };
      const error: unknown = await waiter
        .waitFor(told, { ...wait, signal: AbortSignal.timeout(30) })
        .catch((thrown: unknown) => thrown);
      assert.ok(performance.now() - began < 5000);
      assert.ok(error instanceof CancelledError);
      if (!(waiter instanceof AsyncPool)) assert.deepEqual(error.correlationValue, unhex(value!));
      await assert.rejects(waiter.waitFor(told, { upToMs: 0 }), Pending);
    }
  }
});

test('common_interrupted_says_what_is_left', async () => {
  for (const [script, during, said] of rows('interrupted_says_what_is_left')) {
    const client = closing(await Client.connect(await to(script!)));
    const wrapping = readFileSync(server.file('wrapping-key.pem'));
    const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT);
    const error: unknown = await byok
      .wrap(client, uniqueIdentifier, Cloud.AWS, wrapping)
      .catch((thrown: unknown) => thrown);
    assert.ok(error instanceof KmipError && error.values);
    const { values } = error;
    assert.deepEqual([values.interrupted, values.mayRepeat, values.done], [true, false, []]);
    assert.equal(values.during, Number(during));
    assert.equal(values.left.length, 1);
    const left = values.left[0]!;
    assert.deepEqual([left.sure, left.object !== null], [said === 'yes', said === 'yes']);
    assert.equal(left.objectType, ObjectType.PUBLIC_KEY);
    assert.match(left.name!, /^kmipkit-byok-/);
    assert.notEqual(left.why, '');
  }
});

test('what is marked as once is not sent again', async () => {
  const options = await to('Locate:LostAfter,Locate:LostAfter,Locate:LostAfter');
  const sent = async () => (await server.tell(`sent ${String(options.port)} Locate`, 'sent'))[0];
  const pool = closing(
    await AsyncPool.connect({ ...options, retry: { attempts: 2, delayMs: 0 } }, 1),
  );
  await assert.rejects(pool.send(new LocateRequest(), sendOnce({})), KmipError);
  const batch = pool.batch(sendOnce({}));
  batch.locate();
  await assert.rejects(batch.send(), KmipError);
  assert.equal(await sent(), 2);
  await pool.locate();
  assert.equal(await sent(), 4);
});
