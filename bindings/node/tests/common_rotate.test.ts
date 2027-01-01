// The common tests (common_cases.test.ts) of rotating a key or a pair in one call.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import {
  AsyncPool,
  CancelledError,
  Client,
  type ErrorValues,
  Id,
  Item,
  KeyPurpose,
  KmipError,
  ObjectType,
  RecommendedCurve,
  Refused,
  State,
  Tag,
  Version,
} from '../src/index.ts';
import { rows } from './cases.ts';
import { closing, Server } from './server.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** A server of its own for each way: with a client, and with an asynchronous pool. */
async function ways(script: string) {
  const all = [];
  for (const asynchronous of [false, true]) {
    const [port] = await server.tell(`script ${script}`, 'script');
    const version = script.startsWith('rotates-3.0') ? Version.V3_0 : Version.V2_1;
    const options = server.options({ port: port!, version });
    const client = closing(await Client.connect(options));
    const by = asynchronous ? closing(await AsyncPool.connect(options, 1)) : client;
    const key = async (active = true) =>
      (await client.createAesKey(256, KeyPurpose.ENCRYPT, { name: 'rotated', active }))
        .uniqueIdentifier;
    const pair = async () =>
      client.createEcKeyPair(RecommendedCurve.P_256, KeyPurpose.SIGN, {
        name: ['rotated', 'rotated-public'],
        active: true,
      });
    const sent = async (operation = 'ReKey') =>
      (await server.tell(`sent ${String(port)} ${operation}`, 'sent'))[0];
    /** The key that a line rotates, or the private one of its pair, and how. */
    const oldOf = async () =>
      script.includes('ReKeyKeyPair')
        ? ([(await pair()).privateKeyUniqueIdentifier, 'ReKeyKeyPair'] as const)
        : ([await key(), 'ReKey'] as const);
    all.push({ client, by, key, pair, sent, oldOf });
  }
  return all;
}

const sure = (is: boolean) => (is ? 'yes' : 'no');
const said = (done: ErrorValues['done']) =>
  done.map((one) => `${String(one.operation)}:${sure(one.sure)}`).join(',');

/** What is left is the new key, or both of a pair, with the names of the old ones. */
const areLeft = (left: ErrorValues['left'], operation: string) => {
  const pair = [
    [ObjectType.PRIVATE_KEY, 'rotated'],
    [ObjectType.PUBLIC_KEY, 'rotated-public'],
  ];
  const key = [[ObjectType.SYMMETRIC_KEY, 'rotated']];
  const found = left.map((one) => [one.objectType, one.name]);
  assert.deepEqual(found, operation === 'ReKey' ? key : pair);
};

test('common_rotate_key_takes_the_place_of_the_old', async () => {
  for (const [script] of rows('rotate_key_takes_the_place_of_the_old')) {
    for (const { by, key } of await ways(script!)) {
      const old = await key();
      const first = await by.rotateKey(old);
      assert.equal(String(first.replaced), String(old));
      assert.notEqual(String(first.uniqueIdentifier), String(old));
      const second = await by.rotateKey(Id.byName('rotated'));
      assert.equal(String(second.replaced), String(first.uniqueIdentifier));
      for (const rotated of [first, second]) {
        assert.deepEqual(rotated.problems, []);
        assert.deepEqual([rotated.state, rotated.replacedState], [State.ACTIVE, State.ACTIVE]);
        assert.deepEqual([rotated.publicKey, rotated.replacedPublicKey], [null, null]);
      }
    }
  }
});

test('common_rotate_key_of_a_pair', async () => {
  for (const [script] of rows('rotate_key_of_a_pair')) {
    for (const { by, pair } of await ways(script!)) {
      const made = await pair();
      const old = [made.privateKeyUniqueIdentifier, made.publicKeyUniqueIdentifier].map(String);
      const rotated = await by.rotateKey(made.privateKeyUniqueIdentifier);
      assert.deepEqual(rotated.problems, []);
      assert.deepEqual([rotated.replaced, rotated.replacedPublicKey].map(String), old);
      const all = [rotated.uniqueIdentifier, rotated.publicKey].map(String).concat(old);
      assert.equal(new Set(all).size, 4);
      assert.deepEqual(
        [rotated.state, rotated.publicState, rotated.replacedState, rotated.replacedPublicState],
        [State.ACTIVE, State.ACTIVE, State.ACTIVE, State.ACTIVE],
      );
    }
  }
});

test('common_rotate_key_says_the_problems', async () => {
  for (const [script, kinds, state] of rows('rotate_key_says_the_problems')) {
    for (const { by, key } of await ways(script!)) {
      const old = await key();
      const rotated = await by.rotateKey(old);
      assert.equal(rotated.problems.map((one) => String(one.kind)).join(',') || '-', kinds, script);
      assert.equal(String(rotated.state ?? '-'), state, script);
      for (const { message } of rotated.problems) {
        const ids = [old, rotated.uniqueIdentifier].map(String);
        assert.ok(
          ids.some((id) => message.includes(id)),
          message,
        );
      }
    }
  }
});

test('common_rotate_key_refused_before', async () => {
  for (const [what, words] of rows('rotate_key_refused_before')) {
    for (const { client, by, key, pair, sent } of await ways('rotates')) {
      let old: string | Id = Id.byName('nothing');
      if (what === 'pre-active') old = await key(false);
      if (what === 'stopped') {
        old = await key();
        await client.addAttribute(old, Item.dateTime(Tag.PROTECT_STOP_DATE, 1));
      }
      if (what === 'public') old = (await pair()).publicKeyUniqueIdentifier;
      if (what === 'several') {
        await key();
        await key();
        old = Id.byName('rotated');
      }
      let [said, before] = [words!.replaceAll('_', ' '), 0];
      if (what === 'replaced') {
        old = await key();
        [said, before] = [`${said} ${String((await by.rotateKey(old)).uniqueIdentifier)}`, 1];
      }
      const error: unknown = await by.rotateKey(old).catch((thrown: unknown) => thrown);
      assert.ok(error instanceof Refused, String(error));
      assert.ok(error.message.includes(said), error.message);
      assert.ok(!error.values?.interrupted);
      assert.equal(await sent(), before);
    }
  }
});

test('common_rotate_key_without_an_answer', async () => {
  for (const [script, during, done, isSure, known] of rows('rotate_key_without_an_answer')) {
    for (const { by, oldOf, sent } of await ways(script!)) {
      const [old, operation] = await oldOf();
      const error: unknown = await by.rotateKey(old).catch((thrown: unknown) => thrown);
      assert.ok(error instanceof KmipError && error.values);
      const { values } = error;
      assert.deepEqual([values.interrupted, values.mayRepeat], [true, false]);
      assert.equal(values.during, Number(during));
      assert.equal(said(values.done), done);
      assert.equal(String(values.done[0]!.object), String(old));
      areLeft(values.left, operation);
      for (const left of values.left) {
        assert.deepEqual([sure(left.sure), sure(left.object !== null)], [isSure, known]);
      }
      assert.equal(await sent(operation), 1);
    }
  }
});

test('common_rotate_key_cancelled_says_what_was_done', async () => {
  for (const [script, done] of rows('rotate_key_cancelled_says_what_was_done')) {
    const [, asynchronous] = await ways(script!);
    const { by, oldOf, sent } = asynchronous!;
    const [old, operation] = await oldOf();
    const stop = new AbortController();
    const ended = (by as AsyncPool)
      .rotateKey(old, { signal: stop.signal })
      .catch((thrown: unknown) => thrown);
    for (let left = 1000; (await sent(operation)) !== 1 && left > 0; left--) await sleep(5);
    stop.abort();
    const error: unknown = await ended;
    assert.ok(error instanceof CancelledError && error.values);
    assert.doesNotMatch(error.message, /before it was sent/);
    assert.equal(said(error.values.done), done);
    areLeft(error.values.left, operation);
    assert.ok(error.values.left.every((left) => !left.sure));
  }
});
