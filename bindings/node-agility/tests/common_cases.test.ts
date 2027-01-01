// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same
// name in every language (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.

import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import type { LogLine } from 'kmipkit';
import {
  AsyncPool,
  BlockCipherMode,
  Client,
  CreateRequest,
  cryptographicParameters,
  disableLogging,
  enableLogging,
  GetAttributesRequest,
  Item,
  KmipError,
  loadVendor,
  LocateRequest,
  ObjectType,
  Profile,
  Refused,
  ReKeyRequest,
  Status,
  Tag,
  Version,
} from 'kmipkit';

import { rows, unhex } from '../../node/tests/cases.ts';
import type { CentralOptions } from '../src/index.ts';
import * as agility from '../src/index.ts';
import {
  AgilityError,
  AgilityStatus,
  CentralServer,
  CentralStatus,
  certificates,
  certificatesSteps,
  encryptedOf,
  Guard,
  Inventory,
  inventory,
  inventorySteps,
  Mode,
  Policy,
  SigningKey,
  Source,
  Store,
  TrustedKey,
  validate,
} from '../src/index.ts';
import {
  aes,
  alone,
  closing,
  connected,
  connection,
  failed,
  folder,
  keys,
  make,
  Operation,
  options,
  ROOT,
  Server,
  until,
  byHand,
  write,
} from './helpers.ts';

const policy = (days = '90') => `\
format: 1
name: orders
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: ${days} days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
`;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

test('common_agility_inventory_as_it_is_now', async () => {
  const { guard, client } = await connected(server, policy());
  await make(guard, client, 'dek', 'node-common-inventory');
  const inventory = await guard.inventory(client);
  for (const [name, written] of rows('agility_inventory_as_it_is_now')) {
    const key = { ...inventory.keys[0]!, names: [unhex(name!).toString()] };
    const lines = new Inventory([key], true).csv().trimEnd().split(/\r?\n/);
    assert.equal(lines.length, 2);
    assert.ok(lines[1]!.includes(unhex(written!).toString()), lines[1]);
  }
});

test('common_agility_reports_as_json', () => {
  for (const [version, yaml, payload, document] of rows('agility_reports_as_json')) {
    const read = Policy.fromYaml(unhex(yaml!).toString());
    const answer = Item.decode(unhex(payload!));
    const report = read.checkAnswer(answer, version === '2.1' ? Version.V2_1 : Version.V3_0);
    assert.deepEqual(JSON.parse(report.json), JSON.parse(unhex(document!).toString()));
  }
});

test('common_agility_status_that_needs_a_person', async () => {
  for (const [said, json] of rows('agility_status_that_needs_a_person')) {
    const status = unhex(json!).toString();
    if (said === 'refused') {
      await failed(() => CentralStatus.of(status), AgilityStatus.INVALID_ARGUMENT);
    } else {
      assert.equal(String(CentralStatus.of(status).hasTrouble), said, status);
    }
  }
});

test('common_agility_empty_list_of_signers', async () => {
  const policies = folder();
  writeFileSync(join(policies, 'orders.yaml'), 'format: 1\nname: orders\n');
  const empty = { name: 'RangeError', message: /is empty/ };
  assert.throws(() => new Store(Source.folder(policies), { signedBy: [] }), empty);
  const files = { certificateFile: 'server.pem', keyFile: 'server.key', caFile: 'ca.pem' };
  await assert.rejects(CentralServer.start({ folder: policies, ...files, signedBy: [] }), empty);
  await assert.rejects(validate(policies, { keys: [] }), empty);

  const store = closing(new Store(Source.folder(policies)));
  const guard = await store.guard(Mode.ENFORCE);
  assert.deepEqual(
    guard.policies().map(({ name }) => name),
    ['orders'],
  );
});

test('common_agility_values_of_a_rule', () => {
  for (const [said, yaml] of rows('agility_values_of_a_rule')) {
    const read = () => Policy.fromYaml(unhex(yaml!).toString());
    if (said === 'taken') read().dispose();
    else assert.throws(read, { status: AgilityStatus.INVALID_POLICY });
  }
});

test('common_agility_interval_of_a_recipe', () => {
  for (const [days, seconds] of rows('agility_interval_of_a_recipe')) {
    const read = Policy.fromYaml(policy(days));
    assert.equal(String(read.recipe('dek')!.rotateEverySeconds), seconds);
    read.dispose();
  }
});

test('common_agility_page_of_size_zero', async () => {
  const { guard, client } = await connected(server, policy());
  const made = await make(guard, client, 'dek', 'node-common-page');
  const { keys } = await guard.inventory(client, 0);
  assert.ok(keys.some(({ uniqueIdentifier }) => uniqueIdentifier === made));
});

test('common_agility_later_request_refused', async () => {
  const { guard, client } = await connected(server, policy());
  const name = 'node-common-refused';
  const made = await make(guard, client, 'dek', name);
  for (const only of [Operation.RE_KEY, null]) {
    await client.setRequestHook((message) =>
      only === null || message.find(Tag.OPERATION)?.getEnumeration() === only
        ? { refuse: 'not now' }
        : 'send',
    );
    await assert.rejects(guard.rotate(client, 'dek', name), (error) => {
      assert.ok(error instanceof Refused);
      assert.match(error.message, /not now/);
      assert.equal(error.nothingWasSent, only === null);
      return true;
    });
  }
  await client.setRequestHook(guard.hook);
  assert.equal(await guard.key(client, name), made);
});

test('common_agility_listener_with_times_of_zero', async () => {
  const where = folder();
  writeFileSync(join(where, 'orders.yaml'), policy());
  const clients = 'format: 1\nclients:\n  - cn: client\n    policies: [orders]\n';
  writeFileSync(join(where, 'clients.yaml'), clients);
  const central = closing(
    await CentralServer.start({
      folder: where,
      certificateFile: server.file('server.pem'),
      keyFile: server.file('server.key'),
      caFile: server.file('ca.pem'),
      address: '127.0.0.1:0',
      timeoutMs: 0,
      messageTimeoutMs: 0,
      acceptTimeoutMs: 0,
    }),
  );
  const store = closing(new Store(Source.central(connection(server, central.port))));
  const guard = await store.guard(Mode.ENFORCE);
  assert.equal(guard.policies().length, 1);
  await store.close();
});

test('common_agility_inventory_ends_in_time', async () => {
  const endless = await connected(server, policy(), await server.another('endless'));
  const options = { timeLimitMs: 100 };
  for (const read of [
    () => inventory(endless.client, 500, options),
    () => endless.guard.inventory(endless.client, 500, options),
    () => certificates(endless.client, 0, options),
  ]) {
    await assert.rejects(read, (error) => {
      assert.ok(error instanceof AgilityError);
      assert.equal(error.status, Status.INVALID_RESPONSE);
      assert.match(error.message, /the time limit of 100ms/);
      return true;
    });
  }
  const { guard, client } = await connected(server, policy());
  for (const timeLimitMs of [undefined, null, 0, -1]) {
    assert.ok((await inventory(client, 500, { timeLimitMs })).complete);
    assert.ok((await guard.inventory(client, 500, { timeLimitMs })).complete);
  }
  // The options of the program's other calls, as before there was a time limit.
  const shared = { signal: new AbortController().signal, trace: true };
  assert.ok((await inventory(client, 500, shared)).complete);
  assert.ok((await guard.inventory(client, 500, shared)).complete);
});

test('common_agility_listener_that_throws', async () => {
  const rule = '{rule: only-aes-256, field: Cryptographic Length, allow: [256]}';
  const read = Policy.fromYaml(`format: 1\nname: orders\nrules:\n  - ${rule}\n`);
  const guard = new Guard(read, Mode.WARN);
  read.dispose();
  let told = 0;
  guard.onFinding(() => {
    told += 1;
    throw new Error('the listener fails');
  });
  const client = closing(await Client.connect(options(server, { requestHook: guard.hook })));
  assert.ok((await client.send(aes(128))).uniqueIdentifier);
  assert.equal(told, 1);
});

test('common_agility_cancelled_rotation_keeps_the_new_key', async () => {
  const { guard, client } = await connected(server, policy());
  await make(guard, client, 'dek', 'node-common-cancelled');
  const stop = new AbortController();
  const requestHook: typeof guard.hook = (message) => {
    const sent = message.find(Tag.OPERATION)!.getEnumeration();
    if (sent === Operation.RE_KEY) stop.abort(new Error('the program stops'));
    return guard.decide(message);
  };
  const pool = closing(await AsyncPool.connect(options(server, { requestHook }), 1));
  const { signal } = stop;
  const rotated = await guard.rotate(pool, 'dek', 'node-common-cancelled', null, { signal });
  assert.ok(signal.aborted);
  assert.equal(rotated.created.uniqueIdentifier, await guard.key(client, 'node-common-cancelled'));
  assert.ok(rotated.problems.length > 0);
});

test('common_agility_policy_signed_by_an_older_version', () => {
  for (const [key, signed] of rows('agility_policy_signed_by_an_older_version')) {
    const trusted = new TrustedKey(unhex(key!).toString());
    const policy = Policy.fromSignedYaml(unhex(signed!).toString(), [trusted]);
    assert.equal(policy.name, 'payments');
  }
});

test('common_agility_serials_of_each_key', async () => {
  const where = folder();
  const pairs = { one: keys(where, 'one'), two: keys(where, 'two') };
  const [policies, serials] = [join(where, 'policies'), join(where, 'serials.json')];
  mkdirSync(policies);
  const taken = async (trusted: string, signer: string, serial: string): Promise<boolean> => {
    const signing = new SigningKey(pairs[signer as 'one' | 'two'][0]);
    const signed = signing.sign(`format: 1\nname: orders\nserial: ${serial}\n`);
    writeFileSync(join(policies, 'orders.yaml'), signed);
    const both = [new TrustedKey(pairs.one[1]), new TrustedKey(pairs.two[1])];
    const signedBy = trusted === 'both' ? both : both.slice(1);
    const store = closing(
      new Store(Source.folder(policies), { signedBy, rememberSerials: serials }),
    );
    try {
      (await store.guard(Mode.ENFORCE)).dispose();
      return true;
    } catch (refused) {
      assert.match(String(refused), /older than the version/);
      return false;
    }
  };
  assert.ok(await taken('both', 'two', '2'));
  assert.ok(await taken('both', 'one', '9'));
  for (const [trusted, signer, serial, said] of rows('agility_serials_of_each_key')) {
    const row = [trusted, signer, serial].join(' ');
    assert.equal(await taken(trusted!, signer!, serial!), said === 'taken', row);
  }
});

test('common_agility_task_a_request_at_a_time', async () => {
  const name = 'node-common-steps';
  const { guard, client } = await connected(server, policy(), server.identity[2]);
  const { version } = client;
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    tagLength: 16,
    randomIv: true,
  });
  const old = await make(guard, client, 'dek', name);
  const kept = encryptedOf(
    await client.encrypt(old, Buffer.from('a text'), { cryptographicParameters: gcm }),
    { cryptographicParameters: gcm },
  );
  const steps = guard.rotateSteps(version, 'dek', name);
  assert.throws(() => steps.answer(gcm), /no request to answer/);
  const [first] = await steps.next();
  await assert.rejects(steps.next(), /as many answers/);
  await assert.rejects(steps.result(), /has not ended/);
  steps.answer(await client.sendRaw(first!.request));
  const rotated = await byHand(steps, client);
  const newer = await guard.key(client, name);
  assert.deepEqual([rotated.problems, rotated.created.uniqueIdentifier], [[], newer]);
  assert.notEqual(newer, old);

  const again = await byHand(
    guard.reencryptSteps(version, 'dek', name, kept, { cryptographicParameters: gcm }),
    client,
  );
  assert.deepEqual([again?.uniqueIdentifier, again?.data.length], [newer, kept.data.length]);

  const listing = inventorySteps(version);
  let [asked] = await listing.next();
  while (!(asked!.request instanceof GetAttributesRequest)) {
    listing.answer(await client.sendRaw(asked!.request));
    [asked] = await listing.next();
  }
  listing.fail(new Error('not today'));
  const listed = await byHand(listing, client);
  assert.ok(listed.complete);
  assert.deepEqual(
    listed.keys.map(({ error }) => error).filter((error) => error !== null),
    ['not today'],
  );

  const failed = guard.rotateSteps(version, 'dek', name);
  assert.equal((await failed.next()).length, 1);
  const why = new Error('not today');
  failed.fail(why);
  assert.deepEqual(await failed.next(), []);
  await assert.rejects(failed.result(), (error) => error === why);

  const closed = guard.rotateSteps(version, 'dek', name);
  await closed.next();
  await closed.close();
  assert.deepEqual(await closed.next(), []);
  await assert.rejects(closed.result(), { name: 'CancelledError' });
  assert.equal(await guard.key(client, name), newer);

  // What needs no guard, and what a task gives when there is nothing to do.
  assert.ok((await byHand(inventorySteps(version), client)).complete);
  assert.ok((await byHand(certificatesSteps(version, 0), client)).complete);
  assert.equal(await byHand(guard.migrateSteps(version, 'dek', name), client), null);
  assert.equal(await byHand(guard.rotateIfDueSteps(version, 'dek', name), client), null);
  const { keys } = await byHand(guard.inventorySteps(version), client);
  const its = keys.filter(({ uniqueIdentifier }) => uniqueIdentifier === newer);
  assert.deepEqual(
    its.map(({ recipe }) => recipe),
    ['dek'],
  );

  const other = new Guard(Policy.fromYaml('format: 1\nname: orders\n'), Mode.ENFORCE);
  const begun = other.keySteps(version, name);
  other.dispose();
  assert.equal(await byHand(begun, client), newer);
});

test('common_agility_key_or_create_finds', async () => {
  const name = 'node-common-finds';
  const { guard, client } = await connected(server, policy());
  const found = { key: await make(guard, client, 'dek', name), created: false, left: [] };
  const pool = closing(await AsyncPool.connect(options(server), 1));
  assert.deepEqual(await guard.keyOrCreate(client, 'dek', name), found);
  assert.deepEqual(await guard.keyOrCreate(pool, 'dek', name), found);
  const steps = guard.keyOrCreateSteps(client.version, 'dek', name);
  assert.deepEqual(await byHand(steps, client), found);
});

test('common_agility_key_or_create_makes', async () => {
  const name = 'node-common-makes';
  const { guard, client } = await connected(server, policy());
  const made = await guard.keyOrCreate(client, 'dek', name);
  assert.deepEqual([made.created, made.left], [true, []]);
  // By its name an Active one is found.
  assert.equal(await guard.key(client, name), made.key);
  assert.deepEqual(await guard.keyOrCreate(client, 'dek', name), { ...made, created: false });
});

test('common_agility_key_or_create_several', async () => {
  const name = 'node-common-several';
  const { guard, client } = await connected(server, policy(), server.forgetsOutput);
  const both = [await make(guard, client, 'dek', name), await make(guard, client, 'dek', name)];
  const why = await failed(() => guard.keyOrCreate(client, 'dek', name), AgilityStatus.SEVERAL);
  assert.deepEqual(why.several.map(String).sort(), both.map(String).sort());
  assert.deepEqual(why.left, []);
});

test('common_agility_key_or_create_during_a_migration', async () => {
  const name = 'node-common-half';
  const { guard, client } = await connected(server, policy());
  const waits = await make(guard, client, 'dek', name + agility.MIGRATING_SUFFIX);
  const why = await failed(() => guard.keyOrCreate(client, 'dek', name), AgilityStatus.UNFINISHED);
  assert.deepEqual([why.unfinished?.named, why.unfinished?.waiting], [null, [waits]]);
  await failed(() => guard.key(client, name), AgilityStatus.NOT_FOUND);
});

test('common_agility_key_or_create_stopped', async () => {
  const name = 'node-common-stopped';
  const { guard, client } = await connected(server, policy());
  const steps = guard.keyOrCreateSteps(client.version, 'dek', name);
  for (let made = false; !made;) {
    const [asked] = await steps.next();
    made = asked!.request instanceof CreateRequest;
    assert.equal(asked!.sendOnce, made);
    steps.answer(await client.sendRaw(asked!.request));
  }
  assert.equal((await steps.next()).length, 1);
  await steps.close();
  const why = await failed(() => steps.result(), AgilityStatus.INTERRUPTED);
  assert.deepEqual([why.mayRepeat, why.left.length], [true, 1]);
  const [left] = why.left as [(typeof why.left)[0]];
  assert.deepEqual([left.sure, left.name], [true, name]);
  const found = { key: left.object, created: false, left: [] };
  assert.deepEqual(await guard.keyOrCreate(client, 'dek', name), found);
});

test('common_agility_key_or_create_at_once', async () => {
  const name = 'node-common-at-once';
  for (const [names] of rows('agility_key_or_create_at_once')) {
    const port = names === 'once' ? undefined : server.forgetsOutput;
    const { guard, client } = await connected(server, policy(), port);
    const both = [1, 2].map(() => guard.keyOrCreateSteps(client.version, 'dek', name));
    const going = new Set(both);
    while (going.size > 0) {
      for (const steps of going) {
        const [asked] = await steps.next();
        if (asked === undefined) {
          going.delete(steps);
          continue;
        }
        try {
          steps.answer(await client.sendRaw(asked.request));
        } catch (error) {
          steps.fail(error); // The name that the other gave first.
        }
      }
    }
    if (names === 'once') {
      const [one, other] = [await both[0]!.result(), await both[1]!.result()];
      assert.deepEqual(one, { key: other.key, created: !other.created, left: [] });
      assert.deepEqual(other.left, []);
      continue;
    }
    const failures: AgilityError[] = [];
    for (const steps of both) {
      failures.push(await failed(() => steps.result(), AgilityStatus.SEVERAL));
    }
    const made = failures.map((why) => String(why.left[0]!.object)).sort();
    assert.notEqual(made[0], made[1]);
    for (const why of failures) {
      assert.deepEqual(why.several.map(String).sort(), made);
      assert.deepEqual([why.left.length, why.left[0]!.sure], [1, true]);
    }
  }
});

test('common_agility_key_or_create_after_a_lost_answer', async () => {
  const name = 'node-common-lost';
  for (const row of rows('agility_key_or_create_after_a_lost_answer')) {
    const [script, said, during, sure, again] = row;
    const [port] = await server.tell(`script ${script!}`, 'script');
    const { guard } = await connected(server, policy(), port);
    const retry = { attempts: 2, also: [Operation.CREATE] };
    const pool = closing(await AsyncPool.connect(options(server, { port: port!, retry }), 1));
    const task = guard.keyOrCreate(pool, 'dek', name);
    if (said === 'found') {
      const { created, left } = await task;
      assert.equal(left.length, 1);
      const [{ object, name: its, sure: isSure }] = left as [(typeof left)[0]];
      assert.deepEqual([created, object, its, isSure], [false, null, name, false]);
    } else if (said === 'refused') {
      await assert.rejects(task, { kind: Status.SERVER });
    } else {
      const why = await failed(() => task, AgilityStatus.INTERRUPTED);
      assert.deepEqual([why.during, why.mayRepeat], [Number(during), again === 'yes']);
      assert.equal(why.left.length, 1);
      const [left] = why.left as [(typeof why.left)[0]];
      assert.deepEqual([left.sure, left.object !== null], [sure === 'yes', sure === 'yes']);
      assert.deepEqual([left.name, left.objectType], [name, ObjectType.SYMMETRIC_KEY]);
      assert.ok(why.cause instanceof KmipError && why.cause.isConnectionFailure);
    }
    assert.deepEqual(await server.tell(`sent ${String(port)} Create`, 'sent'), [1]);
  }
});

test('common_agility_new_key_is_asked_for_once', async () => {
  const name = 'node-common-once';
  const ctr = cryptographicParameters({ blockCipherMode: BlockCipherMode.CTR, randomIv: true });
  const also = [Operation.RE_KEY, Operation.DECRYPT, Operation.ENCRYPT];
  for (const [script, operation] of rows('agility_new_key_is_asked_for_once')) {
    const [port] = await server.tell(`script ${script!}`, 'script');
    const { guard, client } = await connected(server, policy(), port);
    const old = String(await make(guard, client, 'dek', name));
    const given = options(server, { port: port!, retry: { attempts: 2, also } });
    const pool = closing(await AsyncPool.connect(given, 1));
    const rotated = guard.rotate(pool, 'dek', name);
    if (operation === 'ReKey') {
      await assert.rejects(rotated, KmipError);
    } else {
      await rotated;
      const kept = {
        uniqueIdentifier: old,
        data: Buffer.from('a text'),
        ivCounterNonce: Buffer.alloc(16),
        authenticatedEncryptionTag: null,
        authenticatedEncryptionAdditionalData: null,
        cryptographicParameters: ctr,
      };
      const oldKeys = [{ uniqueIdentifier: old, cryptographicParameters: ctr }];
      const again = guard.reencrypt(pool, 'dek', name, kept, {
        cryptographicParameters: ctr,
        oldKeys,
      });
      await assert.rejects(again, KmipError);
    }
    const [sent] = await server.tell(`sent ${String(port)} ${operation!}`, 'sent');
    assert.equal(sent, 1);
  }
});

test('common_agility_step_that_is_sent_once', async () => {
  const name = 'node-common-sent-once';
  const { guard, client } = await connected(server, policy());
  await make(guard, client, 'dek', name);
  const steps = guard.rotateSteps(client.version, 'dek', name);
  let rekeys = 0;
  for (let asked; (asked = (await steps.next())[0]) !== undefined;) {
    const { request, sendOnce } = asked;
    const reads = request instanceof LocateRequest || request instanceof GetAttributesRequest;
    assert.equal(sendOnce, !reads);
    if (request instanceof ReKeyRequest) rekeys++;
    steps.answer(await client.sendRaw(request));
  }
  assert.equal(rekeys, 1);
});

test('common_agility_old_keys_of_a_reencryption', async () => {
  const name = 'node-common-old-keys';
  const { guard, client } = await connected(server, policy(), server.identity[2]);
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    tagLength: 16,
    randomIv: true,
  });
  const ctr = cryptographicParameters({ blockCipherMode: BlockCipherMode.CTR, randomIv: true });
  const old = await make(guard, client, 'dek', name);
  const other = String(await make(guard, client, 'dek', 'node-common-another'));
  const more = { cryptographicParameters: gcm };
  const kept = encryptedOf(await client.encrypt(old, Buffer.from('a text'), more), more);
  guard.setPolicy(Policy.fromYaml(policy().replace('256', '192')));
  assert.ok(await guard.migrate(client, 'dek', name));
  const lists = {
    none: [],
    its: [{ uniqueIdentifier: kept.uniqueIdentifier, cryptographicParameters: gcm }],
    other: [{ uniqueIdentifier: other, cryptographicParameters: gcm }],
  };
  for (const row of rows('agility_old_keys_of_a_reencryption')) {
    const [key, its, listed, said] = row;
    const data = {
      ...kept,
      ...(key === 'other' ? { uniqueIdentifier: other } : {}),
      ...(its === 'ctr' ? { cryptographicParameters: ctr, authenticatedEncryptionTag: null } : {}),
      ...(its === 'cut'
        ? { authenticatedEncryptionTag: kept.authenticatedEncryptionTag!.subarray(0, 12) }
        : {}),
    };
    const oldKeys = lists[listed as keyof typeof lists];
    const again = () => guard.reencrypt(client, 'dek', name, data, { ...more, oldKeys });
    if (said === 'done') assert.ok(await again(), row.join(' '));
    else await failed(again, AgilityStatus.REFUSED);
  }
});

/** A central server that gives the policy payments, of `where`, to the program "client". */
async function central(where: string, more: Partial<CentralOptions> = {}): Promise<CentralServer> {
  await put(where, 1);
  writeFileSync(
    join(where, 'clients.yaml'),
    'format: 1\nclients:\n  - cn: client\n    policies: [payments]\n',
  );
  return closing(
    await CentralServer.start({
      folder: where,
      certificateFile: server.file('server.pem'),
      keyFile: server.file('server.key'),
      caFile: server.file('ca.pem'),
      address: '127.0.0.1:0',
      ...more,
    }),
  );
}

const put = (where: string, serial: number): Promise<void> =>
  write(where, `format: 1\nname: payments\nserial: ${String(serial)}\n`);

const serialOf = (guard: Guard): bigint => {
  const policies = guard.policies();
  const serial = policies[0]?.serial ?? 0n;
  for (const each of policies) each.dispose();
  return serial;
};

test('common_agility_central_that_looks_at_who_comes', async () => {
  const [none, withClient] = [server.file('ca.crl'), server.file('revoked.crl')];
  const elsewhere = 'kms.example.com';
  const cases: [Partial<CentralOptions>, boolean][] = [
    [{ crlFile: none, serverNames: [elsewhere, 'client'], allowCommonName: true }, true],
    [{ serverNames: ['client'] }, false],
    [{ serverNames: [elsewhere] }, false],
    [{ crlFile: withClient }, false],
    [{ crlPem: readFileSync(none) }, true],
    [{ crlPem: readFileSync(withClient) }, false],
    [{ caFile: null, caFiles: [server.file('ca.pem')], crlFiles: [none] }, true],
    [{ caFile: null, caFiles: [server.file('ca.pem')], crlFiles: [withClient] }, false],
    [{ maxMessageItems: 2 }, false],
  ];
  for (const [settings, letIn] of cases) {
    const started = await central(folder(), settings);
    const store = closing(new Store(Source.central(connection(server, started.port))));
    if (letIn) assert.equal(serialOf(await store.guard(Mode.ENFORCE)), 1n);
    else await failed(() => store.guard(Mode.ENFORCE), AgilityStatus.UNAVAILABLE);
    await store.close();
    await started.close();
  }
});

test('common_agility_vendor_of_the_program', () => {
  const vendor = { options: { host: 'kms.example.com', vendors: ['Acme KMS'] } };
  const profile = {
    host: 'kms.example.com',
    certificateFile: 'client.pem',
    keyFile: 'client.key',
    profile: ['Common KMS', '1.0.0'] as const,
  };
  assert.throws(() => Source.central(vendor), /Acme KMS/);
  assert.throws(() => Source.central(profile), /Common KMS/);
  loadVendor(join(ROOT, 'vendors/example.yaml'));
  Profile.loadText(
    'format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n',
  );
  Source.central(vendor).dispose();
  Source.central(profile).dispose();

  const said = alone(
    `const { Item, Profile, Tag, Version } = await import('kmipkit');
     const policy = agility.Policy.fromYaml('format: 1\\nname: orders\\n');
     Profile.loadText('format: 1\\nproduct: Cosmian KMS\\nidentifies:\\n  vendor_identification: acme\\n  version_from: server_version\\n' +
       'versions: [9.9.9]\\nsource: by hand\\nsettings: []\\n');
     const answer = Item.structure(Tag.RESPONSE_PAYLOAD, Item.text(Tag.VENDOR_IDENTIFICATION, 'acme'));
     console.log(policy.checkAnswer(answer, Version.V2_1).measured?.product);`,
  );
  assert.equal(said, 'Cosmian KMS');
});

test('common_agility_log_of_the_program', async () => {
  const where = folder();
  writeFileSync(join(where, 'broken.yaml'), 'format: 1\nname: broken\nrules: 7\n');
  const told: LogLine[] = [];
  const broken = () =>
    told.filter(
      ({ level, target, text }) =>
        level === 'warn' && target === 'kmipkit::agility' && text.includes('broken.yaml'),
    );
  enableLogging('warn', (line) => {
    told.push(line);
  });
  await (await central(where)).close();
  await until(() => broken().length > 0);
  disableLogging();
  told.length = 0;
  await (await central(where)).close();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(told, []);
});

test('common_agility_store_with_a_client_of_the_program', async () => {
  const where = folder();
  const started = await central(where, { everyMs: 50 });
  const plain = options(server, { port: started.port });
  let [gets, asked] = [0, 0];
  const both = options(server, {
    port: started.port,
    trace: ({ operation }) => {
      if (operation === 'Get') gets += 1;
    },
    requestHook: () => {
      asked += 1;
      return 'send';
    },
  });
  let serial = 1;
  // A function that gives a client, and the options themselves.
  for (const given of [async () => ({ client: await Client.connect(both) }), { options: both }]) {
    [gets, asked] = [0, 0];
    const store = closing(new Store(Source.central(given)));
    const guard = await store.guard(Mode.ENFORCE);
    assert.equal(serialOf(guard), BigInt(serial));
    await until(() => gets === 1);
    assert.ok(asked > 1);
    await until(async () => (await started.clients()).some(({ listening }) => listening));
    serial += 1;
    await put(where, serial);
    await until(() => serialOf(guard) === BigInt(serial));
    await store.close();
  }

  for (const refuses of [false, true]) {
    const over = async () => {
      const under = await Client.connect(plain);
      // A transport of the program: another client carries its messages.
      const through = {
        exchange: (request: Buffer) => under.exchange(request),
        close: () => under.close(),
      };
      const client = await Client.over(through, under.version);
      await client.setRequestHook((message) =>
        refuses && message.child(Tag.BATCH_ITEM)?.child(Tag.OPERATION)?.value === Operation.GET
          ? { refuse: 'no Get today' }
          : 'send',
      );
      return { client };
    };
    const store = closing(new Store(Source.kmip(over, ['payments'])));
    if (refuses) await assert.rejects(store.guard(Mode.ENFORCE), /no Get today/);
    else assert.equal(serialOf(await store.guard(Mode.ENFORCE)), 3n);
    await store.close();
  }

  // To the program it is closed; and one that is closed is not taken.
  const kept = await Client.connect(plain);
  const store = closing(new Store(Source.kmip(() => ({ client: kept }), ['payments'])));
  const guard = await store.guard(Mode.ENFORCE);
  assert.ok(kept.closed);
  await kept.close();
  await store.refresh();
  assert.equal(serialOf(guard), 3n);
  await store.close();
  const none = closing(new Store(Source.kmip(() => ({ client: kept }), ['payments'])));
  await assert.rejects(none.guard(Mode.ENFORCE), /closed/);
  // @ts-expect-error: a client is for a function.
  assert.throws(() => Source.central({ client: kept }), TypeError);
});

test('common_agility_defaults_by_name', () => {
  const values: Record<string, string | number> = {
    every: agility.DEFAULT_EVERY_MS,
    ping: agility.DEFAULT_PING_MS,
    handshakes: agility.DEFAULT_HANDSHAKES,
    handshakes_per_address: agility.DEFAULT_HANDSHAKES_PER_ADDRESS,
    handshake_timeout: agility.DEFAULT_HANDSHAKE_TIMEOUT_MS,
    max_connections: agility.DEFAULT_MAX_CONNECTIONS,
    max_connections_per_client: agility.DEFAULT_MAX_CONNECTIONS_PER_CLIENT,
    max_message_size: agility.DEFAULT_MAX_MESSAGE_SIZE,
    reconnect_shortest: agility.DEFAULT_RECONNECT_MS[0],
    reconnect_longest: agility.DEFAULT_RECONNECT_MS[1],
    shortest_interval: agility.SHORTEST_INTERVAL_MS,
    clients_file: agility.CLIENTS_FILE,
    state_folder: agility.STATE_FOLDER,
    status_file: agility.STATUS_FILE,
  };
  const written = Object.entries(values).map(([name, value]) => [name, String(value)]);
  assert.deepEqual(written, rows('agility_defaults_by_name'));
});
