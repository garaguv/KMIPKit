// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same
// name in every language (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.

import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { AsyncPool, Client, Tag } from 'kmipkit';

import { rows, unhex } from '../../node/tests/cases.ts';
import {
  AgilityStatus,
  CentralServer,
  CentralStatus,
  Guard,
  Inventory,
  Mode,
  Policy,
  Source,
  Store,
} from '../src/index.ts';
import {
  aes,
  closing,
  connected,
  connection,
  failed,
  folder,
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
