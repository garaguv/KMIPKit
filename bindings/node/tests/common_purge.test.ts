// The common tests (common_cases.test.ts) of destroying an object and all trace of it: a plan, and a
// purge that does what it says.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import {
  AsyncPool,
  CancelledError,
  Client,
  InvalidRequest,
  KmipError,
  Operation,
  PlanChanged,
  type PurgePlan,
  revocationReason,
  RevocationReasonCode,
  State,
  types,
  Version,
} from '../src/index.ts';
import { rows } from './cases.ts';
import { closing, Server } from './server.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** A key named `purged`, *Active*, on a server of its own for each way: with a client, and with an
 * asynchronous pool. */
async function ways(script: string) {
  const all = [];
  for (const asynchronous of [false, true]) {
    const [port] = await server.tell(`script ${script}`, 'script');
    const options = server.options({ port: port!, version: Version.V3_0 });
    const client = closing(await Client.connect(options));
    const { uniqueIdentifier: key } = await client.createAesKey(256, { name: 'purged' });
    await client.activate(key);
    const by = asynchronous ? closing(await AsyncPool.connect(options, 1)) : client;
    // A plan changes nothing.
    const state = async () => (await client.planPurge(key)).state;
    all.push({ client, key, by, state });
  }
  return all;
}

const numbers = (steps: readonly number[]) => steps.map(String).join(',');

test('common_purge_does_what_the_plan_says', async () => {
  for (const [script, steps] of rows('purge_does_what_the_plan_says')) {
    for (const { key, by, state } of await ways(script!)) {
      const plan = await by.planPurge(key);
      assert.deepEqual([plan.kmipVersion, plan.state], ['3.0', State.ACTIVE]);
      assert.deepEqual(plan.names, ['purged']);
      assert.ok(String(plan).includes(String(key)));
      assert.equal(numbers(plan.steps), steps);
      assert.equal(await state(), State.ACTIVE);
      const purged = await by.purge(plan);
      assert.ok(purged.confirmed);
      assert.deepEqual(purged.uniqueIdentifier, key);
      assert.equal(numbers(purged.done.map((done) => done.operation)), steps);
      for (const done of purged.done) assert.deepEqual([done.sure, done.object], [true, key]);
      await assert.rejects(state(), KmipError);
    }
  }
});

test('common_purge_refuses_a_changed_object', async () => {
  for (const [script, steps] of rows('purge_refuses_a_changed_object')) {
    for (const { client, key, by, state } of await ways(script!)) {
      const old = await by.planPurge(key);
      await client.deactivate({ uniqueIdentifier: key });
      await assert.rejects(by.purge(old), PlanChanged);
      assert.equal(await state(), State.DEACTIVATED);
      const plan = await by.planPurge(key);
      assert.equal(numbers(plan.steps), steps);
      assert.ok((await by.purge(plan)).confirmed);
      await assert.rejects(by.purge(plan), PlanChanged);
    }
  }
});

test('common_purge_of_a_key_with_a_new_name_refused', async () => {
  for (const [script] of rows('purge_of_a_key_with_a_new_name_refused')) {
    for (const { client, key, by, state } of await ways(script!)) {
      const plan = await by.planPurge(key);
      await client.addAttribute(key, types.name.toItem({ value: 'in-use-again', nameType: 1 }));
      await assert.rejects(by.purge(plan), (error) => {
        assert.ok(error instanceof PlanChanged);
        assert.match(error.message, /in-use-again/);
        return true;
      });
      assert.equal(await state(), State.ACTIVE);
    }
  }
});

test('common_purge_says_what_was_done', async () => {
  for (const [script, during, done] of rows('purge_says_what_was_done')) {
    for (const { key, by } of await ways(script!)) {
      const plan = await by.planPurge(key);
      const error: unknown = await by.purge(plan).catch((thrown: unknown) => thrown);
      assert.ok(error instanceof KmipError && error.values);
      const { values } = error;
      assert.deepEqual([values.interrupted, values.mayRepeat, values.left], [true, false, []]);
      assert.equal(values.during, Number(during));
      const said = values.done.map((one) => `${String(one.operation)}:${one.sure ? 'yes' : 'no'}`);
      assert.equal(said.join(',') || '-', done, script);
      const begins = values.step?.startsWith('the object is destroyed; its record stays');
      assert.equal(begins, script!.includes('Obliterate:Refuses'));
    }
  }
});

test('common_purge_refused_by_an_older_version', async () => {
  const options = server.options({ version: Version.V2_1 });
  for (const by of [await Client.connect(options), await AsyncPool.connect(options, 1)]) {
    const error: unknown = await closing(by)
      .planPurge('none')
      .catch((thrown: unknown) => thrown);
    assert.ok(error instanceof InvalidRequest && error.nothingWasSent);
    assert.match(error.message, /Obliterate/);
    assert.match(error.hint!, /`Client.retire`/);
  }
});

test('a purge that is cancelled says what was done', async () => {
  const [, asynchronous] = await ways('3.0,Destroy:Holds');
  const { key, by } = asynchronous!;
  const plan = await by.planPurge(key, revocationReason(RevocationReasonCode.KEY_COMPROMISE));
  assert.equal(plan.steps[0], Operation.REVOKE);
  const signal = AbortSignal.timeout(250);
  const error: unknown = await (by as AsyncPool)
    .purge(plan, { signal })
    .catch((thrown: unknown) => thrown);
  assert.ok(error instanceof CancelledError && error.values);
  assert.doesNotMatch(error.message, /before it was sent/);
  const done = error.values.done.map((one) => [one.operation, one.sure]);
  assert.deepEqual(done, [
    [Operation.REVOKE, true],
    [Operation.DESTROY, false],
  ]);
  await assert.rejects(by.purge('a plan' as unknown as PurgePlan), TypeError);
});
