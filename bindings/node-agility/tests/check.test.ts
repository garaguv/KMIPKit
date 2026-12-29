// What a KMS can do of a policy: asked by the program, by a central server and through its state
// folder.

import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { AsyncPool, Client, Item, QueryRequest, Refused, Tag, Version } from 'kmipkit';

import type { AnswerJson } from '../src/checks.ts';
import { answersOf } from '../src/checks.ts';
import type { KmsReport } from '../src/index.ts';
import {
  AgilityError,
  AgilityStatus,
  CentralServer,
  checkWithServer,
  Policy,
  Source,
  Store,
  Mode,
} from '../src/index.ts';
import { lib } from '../src/library.ts';
import { closing, connection, failed, folder, options, Server, until } from './helpers.ts';

const ASKED = `\
format: 1
name: asked
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
`;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** The test server does not say what it is: AES is not known, and KMIP 2.1 does not have
 * ML-DSA-65. */
function checkReport(report: KmsReport | null | undefined): void {
  assert.ok(report);
  assert.deepEqual([report.version, report.measured], [Version.V2_1, null]);
  assert.deepEqual(
    report.recipes.map(({ recipe, can }) => [recipe, can]),
    [
      ['dek', 'unknown'],
      ['signing', 'no'],
    ],
  );
  assert.ok(report.recipes.every(({ why }) => why !== ''));
}

test('whether the KMS of a client can make the keys', async () => {
  const client = closing(await Client.connect(options(server)));
  const policy = Policy.fromYaml(ASKED);
  checkReport(await policy.check(client));
  // It is sent with what the call says.
  checkReport(await policy.check(client, { clientCorrelationValue: 'a check' }));
  await assert.rejects(policy.check(client, { nope: 1 } as object), /has no field nope/);
  // The request passes the hook of the client, and its error is the client's.
  await client.setRequestHook(() => ({ refuse: 'not now' }));
  await assert.rejects(policy.check(client), (error) => {
    assert.ok(error instanceof Refused);
    assert.match(error.message, /not now/);
    return true;
  });

  // A policy disposed of meanwhile is checked to the end; one disposed of before sends nothing.
  let sent = 0;
  await client.setRequestHook(() => {
    sent += 1;
    policy.dispose();
    return 'send';
  });
  checkReport(await policy.check(client));
  await assert.rejects(policy.check(client), /the policy is closed/);
  assert.equal(sent, 1);
});

test('the answer of a Query the program sent itself says the same', async (t) => {
  const pool = closing(await AsyncPool.connect(options(server), 1));
  const client = closing(await Client.connect(options(server)));
  const policy = Policy.fromYaml(ASKED);
  const answer = await pool.sendRaw(new QueryRequest({ queryFunctions: Policy.CHECK_ASKS }));
  const report = policy.checkAnswer(answer, pool.version);
  checkReport(report);
  assert.deepEqual(report, await policy.check(client));
  // The version is that of the call.
  assert.equal(policy.checkAnswer(answer, Version.V3_0).version, Version.V3_0);
  assert.throws(
    () => policy.checkAnswer(Item.text(Tag.NAME_VALUE, 'x'), Version.V2_1),
    AgilityError,
  );
  // Nor does the program's own `encode` have the policy freed under the call.
  const own = answer.clone();
  own.encode = () => {
    policy.dispose();
    return answer.encode();
  };
  const freed = t.mock.method(lib(), 'kmip_agility_policy_free');
  const { kmip_agility_policy_report: read } = lib();
  t.mock.method(lib(), 'kmip_agility_policy_report', (...given: Parameters<typeof read>) => {
    assert.equal(freed.mock.callCount(), 0);
    return read(...given);
  });
  checkReport(policy.checkAnswer(own, Version.V2_1));
  await until(() => freed.mock.callCount() === 1);
  assert.throws(() => policy.checkAnswer(answer, Version.V2_1), /the policy is closed/);
});

test('a central server asks the programs, and so does its state folder', async () => {
  const where = folder();
  writeFileSync(join(where, 'payments.yaml'), 'format: 1\nname: payments\n');
  writeFileSync(
    join(where, 'clients.yaml'),
    'format: 1\nclients:\n  - cn: client\n    policies: [payments]\n',
  );
  const central = closing(
    await CentralServer.start({
      folder: where,
      certificateFile: server.file('server.pem'),
      keyFile: server.file('server.key'),
      caFile: server.file('ca.pem'),
      address: '127.0.0.1:0',
    }),
  );
  const store = closing(new Store(Source.central(connection(server, central.port))));
  await store.guard(Mode.ENFORCE);
  // The program listens a moment after its first guard is made.
  await until(async () => {
    const [answer] = await central.check(ASKED, 'client', 10_000);
    if (answer?.outcome.state === 'not connected') return false;
    assert.deepEqual([answer?.outcome.state, answer?.hasTrouble], ['no connections', false]);
    return true;
  });

  await store.checkWith('main', connection(server, server.tls));
  await store.checkWith('gone', connection(server, 1)); // Nothing listens there.
  const state = join(where, '.state');
  for (const answers of [
    await central.check(ASKED, 'cli*', 10_000),
    await checkWithServer(state, ASKED, '*', 10_000),
  ]) {
    assert.equal(answers.length, 1);
    const [answer] = answers;
    assert.ok(answer?.cn === 'client' && answer.connection && answer.hasTrouble);
    assert.equal(answer.outcome.state, 'checked');
    const [main, missing] = answer.outcome.connections;
    assert.deepEqual([main?.name, main?.error], ['main', null]);
    checkReport(main?.report);
    assert.deepEqual(missing, {
      name: 'gone',
      report: null,
      error: 'could not connect, or the connection was lost',
    });
  }
  // A function gives the connection of each check: the host, and whether there is one.
  const secret = 'hunter2';
  const turns = [
    () => connection(server, 1),
    () => connection(server, server.tls),
    () => {
      throw new Error(secret);
    },
  ];
  let running = 0;
  let ended = 0;
  await store.checkWith('gone', async () => {
    const turn = turns.shift();
    if (turn !== undefined) return turn();
    running += 1;
    await new Promise((resolve) => setTimeout(resolve, 500));
    ended += 1;
    return connection(server, server.tls);
  });
  for (const error of [
    'could not connect, or the connection was lost',
    null,
    // Not what the program says of it: that is its own.
    "the connection's settings are not valid",
  ]) {
    const [answer] = await central.check(ASKED, 'client', 10_000);
    assert.equal(answer?.outcome.state, 'checked');
    assert.equal(answer.outcome.connections[1]?.error, error);
    assert.ok(!JSON.stringify(answer).includes(secret));
  }
  // Replaced while it runs: that waits, and it is called no more.
  await central.check(ASKED, 'client', 100);
  await until(() => running === 1);
  assert.equal(ended, 0);
  await store.checkWith('gone', connection(server, 1));
  assert.deepEqual([running, ended], [1, 1]);

  assert.deepEqual(await central.check(ASKED, 'nobody', 0), []);
  // More than an hour is an hour.
  assert.deepEqual(await central.check(ASKED, 'nobody', 60 * 86_400_000), []);

  const invalid = await failed(
    () => central.check('format: 2\n', '*', 10_000),
    AgilityStatus.INVALID_POLICY,
  );
  assert.equal(invalid.line, 1);
  await failed(() => checkWithServer(state, 'format: 2\n', '*', 2_000), AgilityStatus.FAILED);
  // What cannot cross is refused before C is called.
  await assert.rejects(central.check(ASKED, '*', -1), RangeError);
  await assert.rejects(checkWithServer(state, ASKED, '*', NaN), RangeError);
  await assert.rejects(central.check(ASKED, '*\0', 1), /zero byte/);
  await assert.rejects(store.checkWith('main\0', connection(server, 1)), /zero byte/);
});

const SILENT = {
  vendor: null,
  server: null,
  product: null,
  server_version: null,
  measured: null,
};

const answer = (state: string, more: object = {}): AnswerJson => ({
  cn: state,
  connection: null,
  trouble: true,
  outcome: { state, ...more },
});

test('what a newer library answers is not lost', () => {
  const recipes = [{ recipe: 'dek', can: 'maybe', why: 'who knows' }];
  const connections = [{ name: 'main', kmip: '4.1', recipes, ...SILENT }];
  const [asleep, checked] = answersOf([answer('asleep'), answer('checked', { connections })]);
  assert.deepEqual([asleep?.outcome.state, asleep?.hasTrouble], ['other', true]);
  const report = checked?.outcome.connections[0]?.report;
  assert.equal(report?.version, 0x401);
  assert.deepEqual(report.recipes, [{ recipe: 'dek', can: 'unknown', why: 'who knows' }]);
});

test('every word of the library is known', () => {
  // Those of `crates/kmipkit-agility/src/check.rs`.
  const states = [
    'no connections',
    'invalid',
    'unsupported',
    'not connected',
    'no answer',
    'failed',
  ];
  for (const { cn, outcome } of answersOf(states.map((state) => answer(state, { why: 'w' })))) {
    assert.deepEqual([outcome.state, outcome.why], [cn, 'w']);
  }
  const report = {
    name: 'main',
    kmip: '3.0',
    vendor: 'v',
    server: 's',
    product: 'p',
    server_version: '1',
    measured: { product: 'm', version: '2' },
    recipes: ['yes', 'no', 'unknown'].map((can) => ({ recipe: can, can, why: 'w' })),
  };
  const said = answer('checked', { connections: [report] });
  const [full] = answersOf([said]);
  // Each has its own JSON: the report, without the name of the connection.
  assert.deepEqual(JSON.parse(full!.json), said);
  const { name: _, ...alone } = report;
  assert.deepEqual(JSON.parse(full!.outcome.connections[0]!.report!.json), alone);
  assert.deepEqual(full?.outcome.connections[0]?.report, {
    vendorIdentification: 'v',
    serverName: 's',
    productName: 'p',
    serverVersion: '1',
    version: Version.V3_0,
    measured: { product: 'm', version: '2' },
    recipes: report.recipes,
  });
});
