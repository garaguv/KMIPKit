// One connection of an `AsyncPool` kept for several requests, and what the
// program encodes itself.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { setImmediate as turn, setTimeout as sleep } from 'node:timers/promises';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';

import { closing, Server } from './server.ts';
import * as k from '../src/index.ts';

const { AsyncPool, Client, Item, Operation, Tag, Version } = k;
const QUERY = new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
const REFUSES: k.RequestHook = () => ({ refuse: 'nothing leaves' });

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** The pool has all its connections: each can be had again. */
async function allBack(pool: k.AsyncPool): Promise<void> {
  for (let i = 0; i < 3000 && pool.inFlight > 0; i += 1) await sleep(10);
  const clients = await Promise.all(Array.from({ length: pool.size }, () => pool.acquire()));
  await Promise.all(clients.map((client) => client.close()));
}

test('one connection for several requests', async () => {
  const traced: k.Event[] = [];
  const pool = await AsyncPool.connect(server.options({ poolWaitMs: 50 }), 1);
  const client = await pool.acquire();
  assert.ok(client instanceof k.AsyncClient);
  assert.equal(client.size, 1);
  assert.equal(client.version, pool.version);
  client.setTrace((event) => traced.push(event));
  const answers = await Promise.all([
    client.send(QUERY),
    client.query({ queryFunctions: QUERY.queryFunctions }),
  ]);
  for (const { operations } of answers) assert.ok(operations!.length > 0);
  const batch = client.batch();
  const asked = batch.add(QUERY);
  assert.ok((await client.sendBatch(batch)).get(asked).operations!.length > 0);

  // The only connection is taken, for the pool and for the client.
  await assert.rejects(pool.acquire(), k.PoolTimeout);
  await assert.rejects(client.acquire(), k.InvalidArgument);
  await client.close();
  await client.close();
  await assert.rejects(client.send(QUERY), k.StateError);
  await sleep(50);
  const before = traced.length;
  assert.ok(before > 0);
  await pool.send(QUERY);
  await sleep(50);
  assert.equal(traced.length, before);
  await allBack(pool);

  // Closing the pool closes those it lent, and what is in flight ends.
  const last = await pool.acquire();
  const underWay = last.send(QUERY);
  await pool.close();
  assert.ok((await underWay).operations!.length > 0);
  await assert.rejects(last.send(QUERY), k.StateError);
  await assert.rejects(pool.acquire(), k.StateError);
});

test('what is changed on it is its own', async () => {
  const pool = closing(await AsyncPool.connect(server.options(), 1));
  pool.setRequestHook(REFUSES);
  const client = await pool.acquire();
  // It starts with what the pool has, which the pool may let go.
  pool.setRequestHook(null);
  await assert.rejects(client.send(QUERY), k.Refused);
  client.setRequestHook(null);
  await client.send(QUERY);
  client.setRequestHook(REFUSES);
  await assert.rejects(client.send(QUERY), k.Refused);
  await client.close();
  await pool.send(QUERY);
});

function collector(): () => void {
  setFlagsFromString('--expose-gc');
  return runInNewContext('gc') as () => void;
}

/** Gives the pool a trace that nothing else refers to. */
function givesTrace(pool: k.AsyncPool): WeakRef<k.Trace> {
  const events: k.Event[] = [];
  const trace: k.Trace = (event) => events.push(event);
  pool.setTrace(trace);
  return new WeakRef(trace);
}

test('it has the trace of when it was lent, and keeps no later one', async () => {
  const pool = closing(await AsyncPool.connect(server.options(), 1));
  const one = await pool.acquire();
  const waiting = pool.acquire();
  const seen: k.Event[] = [];
  pool.setTrace((event) => seen.push(event));
  await one.close();
  const client = await waiting;
  const replaced = Array.from({ length: 20 }, () => givesTrace(pool));
  pool.setTrace(null);
  const gc = collector();
  for (let i = 0; i < 200 && replaced.some((each) => each.deref() !== undefined); i += 1) {
    await sleep(10);
    gc();
  }
  assert.ok(replaced.every((each) => each.deref() === undefined));
  await sleep(50);
  seen.length = 0;
  await client.send(QUERY);
  await sleep(50);
  assert.ok(seen.length > 0);
  await client.close();
});

/** What was cancelled before any of it was sent. */
const UNSENT = { name: 'CancelledError', nothingWasSent: true };

test('one nobody waits for goes back', { timeout: 60_000 }, async () => {
  const pool = closing(await AsyncPool.connect(server.options(), 2));
  await assert.rejects(pool.acquire({ signal: AbortSignal.abort() }), UNSENT);
  for (let i = 0; i < 200; i += 1) {
    const stop = new AbortController();
    const asked = pool.acquire({ signal: stop.signal });
    for (let j = 0; j < i % 7; j += 1) await turn();
    stop.abort();
    await asked.then(
      (client) => client.close(),
      (error: unknown) => assert.ok(error instanceof k.CancelledError && error.nothingWasSent),
    );
  }
  await allBack(pool);

  // While it waits for one that is not free.
  const taken = [await pool.acquire(), await pool.acquire()];
  await assert.rejects(pool.acquire({ signal: AbortSignal.timeout(20) }), UNSENT);
  await Promise.all(taken.map((client) => client.close()));
  await allBack(pool);

  // One that was got and lost.
  await (async () => {
    await pool.acquire();
  })();
  const gc = collector();
  for (let i = 0; i < 100 && pool.idle < 2; i += 1) {
    await sleep(10);
    gc();
  }
  assert.equal(pool.idle, 2);
  await allBack(pool);
});

test('one asked for as its pool closes', async () => {
  const pool = await AsyncPool.connect(server.options(), 1);
  const taken = await pool.acquire();
  const waiting = pool.acquire();
  const refused = assert.rejects(waiting, k.StateError);
  await pool.close();
  await refused;
  await assert.rejects(taken.send(QUERY), k.StateError);
});

test('closed by a function the library calls', { timeout: 30_000 }, async () => {
  const pool = closing(await AsyncPool.connect(server.options(), 1));
  const client = await pool.acquire();
  let closed: Promise<void> | undefined;
  client.setTrace(() => {
    closed ??= client.close();
  });
  await client.send(QUERY);
  await sleep(50);
  await closed!;
  await assert.rejects(client.send(QUERY), k.StateError);

  // Its hook has the thread of the pool, which cannot wait for the pool either.
  const other = await pool.acquire();
  const failed: unknown[] = [];
  other.setRequestHook(async () => {
    for (const each of [() => other.close(), () => pool.close(), () => pool.send(QUERY)]) {
      await each().catch((error: unknown) => failed.push(error));
    }
    return 'send';
  });
  await other.send(QUERY);
  assert.equal(failed.length, 3);
  for (const error of failed) assert.equal((error as k.StateError).code, 'ERR_KMIP_REENTRANT');
  await other.close();
  await allBack(pool);
});

const message = Item.structure(
  Tag.REQUEST_MESSAGE,
  Item.structure(
    Tag.REQUEST_HEADER,
    Item.structure(
      Tag.PROTOCOL_VERSION,
      Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2),
      Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1),
    ),
    Item.integer(Tag.BATCH_COUNT, 1),
  ),
  Item.structure(
    Tag.BATCH_ITEM,
    Item.enumeration(Tag.OPERATION, Operation.QUERY),
    Item.structure(Tag.REQUEST_PAYLOAD),
  ),
).encode();

test('a message already encoded', async () => {
  const client = closing(await Client.connect(server.options()));
  const pool = closing(await AsyncPool.connect(server.options(), 1));
  for (const each of [client, pool]) {
    for (const call of [null, { exchangeTimeoutMs: 30_000 }]) {
      const answer = await each.exchange(message, call);
      assert.equal(Item.decode(answer).tag, Tag.RESPONSE_MESSAGE);
    }
    // What the program does to it after the call changes nothing, also if it waits its turn.
    const buffer = new ArrayBuffer(message.length, { maxByteLength: 4096 });
    const view = new Uint8Array(buffer);
    view.set(message);
    const [, answer] = await Promise.all([
      each.send(QUERY),
      each.exchange(view),
      Promise.resolve(buffer.resize(8)),
    ]);
    assert.equal(Item.decode(answer).tag, Tag.RESPONSE_MESSAGE);
    await assert.rejects(each.exchange(message, { clientCorrelationValue: 'a' }), k.InvalidRequest);
    await assert.rejects(each.exchange('no' as never), TypeError);
    await each.setRequestHook(REFUSES);
    await assert.rejects(each.exchange(message), k.Refused);
  }
  await assert.rejects(pool.exchange(message, { signal: AbortSignal.abort() }), UNSENT);
});

test('a payload of the program for an operation of KMIP', async () => {
  const versions = (answer: k.Item) => assert.ok(answer.child(Tag.PROTOCOL_VERSION) !== null);
  const options = server.options({ version: Version.V2_1 });
  const client = closing(await Client.connect(options));
  const pool = closing(await AsyncPool.connect(options, 1));
  for (const each of [client, pool]) {
    versions(await each.sendOperation(Operation.DISCOVER_VERSIONS));
    const batch = each.batch();
    const asked = batch.addOperation(Operation.DISCOVER_VERSIONS);
    // One the version of the connection does not have.
    assert.throws(
      () => batch.addOperation(Operation.DEACTIVATE),
      (error) => error instanceof k.InvalidRequest && error.nothingWasSent,
    );
    versions((await each.sendBatch(batch)).get(asked));
  }
});

test('the payload of every answer of a batch, when asked', async () => {
  const client = closing(await Client.connect(server.options()));
  const pool = closing(await AsyncPool.connect(server.options(), 1));
  for (const each of [client, pool]) {
    const batch = each.batch({ keepPayloads: true });
    const asked = batch.discoverVersions();
    const results = await each.sendBatch(batch);
    assert.ok(results.get(asked).protocolVersions!.length > 0);
    assert.ok(results.payload(asked).child(Tag.PROTOCOL_VERSION) !== null);
  }
});
