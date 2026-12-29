// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same
// name in every language (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import {
  AsyncPool,
  BlockCipherMode,
  Client,
  cryptographicParameters,
  GetAttributesRequest,
  Item,
  Refused,
  Status,
  Tag,
  Version,
} from 'kmipkit';

import { rows, unhex } from '../../node/tests/cases.ts';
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
  type Steps,
  Store,
  TrustedKey,
  validate,
} from '../src/index.ts';
import {
  aes,
  closing,
  connected,
  connection,
  failed,
  folder,
  keys,
  make,
  Operation,
  options,
  Server,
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

/** Does the task to its end with `client`. */
async function byHand<T>(steps: Steps<T>, client: Client): Promise<T> {
  for (let asked = await steps.next(); asked.length > 0; asked = await steps.next()) {
    if (asked.length === 1) {
      try {
        steps.answer(await client.sendRaw(asked[0]!.request));
      } catch (error) {
        steps.fail(error); // The server may have to refuse it.
      }
      continue;
    }
    const batch = client.batch();
    const receipts = asked.map(({ request, ephemeral }) => {
      const receipt = batch.add(request);
      if (ephemeral) batch.ephemeral(receipt);
      return receipt;
    });
    const results = await client.sendBatch(batch);
    for (const receipt of receipts) steps.answer(results.get(receipt));
  }
  return await steps.result();
}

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
