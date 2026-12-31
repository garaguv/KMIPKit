// Keys by name, their rotation and the inventory: what is asked, what fails, and that no failure
// after the *Re-key* loses the new key.

import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { after, before, test } from 'node:test';

import type { Identifier, Request, Response } from 'kmipkit';
import {
  BlockCipherMode,
  Client,
  CryptographicAlgorithm,
  cryptographicParameters,
  DecryptRequest,
  EncryptRequest,
  EventKind,
  Id,
  Item,
  KmipError,
  LocateRequest,
  ObjectType,
  Operation,
  SignRequest,
  State,
  Tag,
  Version,
} from 'kmipkit';
import { addon, Arena, withArena } from 'kmipkit/internal';

import * as ffi from '../src/ffi.ts';
import { made, ownedText } from '../src/held.ts';
import type { Rotated } from '../src/index.ts';
import {
  AgilityError,
  AgilityStatus,
  certificates,
  encryptedOf,
  Guard,
  Inventory,
  Policy,
  renewCertificate,
  Mode,
} from '../src/index.ts';
import { lib } from '../src/library.ts';
import { encryptedFromC, encryptedToC, signatureFromC, signatureToC } from '../src/migration.ts';
import { exchange, inventoryOf, requestOf, rotatedOf } from '../src/rotation.ts';
import {
  Between,
  closing,
  connected,
  count,
  failed,
  make,
  options,
  Server,
  withoutLength,
} from './helpers.ts';

const POLICY = `\
format: 1
name: orders
serial: 1
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  short:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
`;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

const ago = (seconds: number): number => Math.floor(Date.now() / 1000) - seconds;

test('a key is rotated, and found by its name', async () => {
  const { guard, client } = await connected(server, POLICY);
  const old = await make(guard, client, 'dek', 'node-orders');
  assert.equal(await guard.key(client, 'node-orders'), old);
  assert.equal(await guard.rotateIfDue(client, 'dek', 'node-orders'), null);

  const rotated = await guard.rotate(client, 'dek', 'node-orders');
  const { uniqueIdentifier, publicKey } = rotated.created;
  assert.notEqual(uniqueIdentifier, old);
  assert.equal(rotated.replaced.uniqueIdentifier, old);
  assert.deepEqual([rotated.state, rotated.replacedState], [State.ACTIVE, State.ACTIVE]);
  assert.deepEqual([rotated.publicState, publicKey, rotated.problems], [null, null, []]);
  assert.equal(await guard.key(client, 'node-orders'), uniqueIdentifier);

  // Old enough, it is due.
  await client.setAttribute(uniqueIdentifier, Item.dateTime(Tag.INITIAL_DATE, ago(100 * 86_400)));
  const due = await guard.rotateIfDue(client, 'dek', 'node-orders');
  assert.equal(due?.replaced.uniqueIdentifier, uniqueIdentifier);

  // With an Offset the name leads to no Active key until it passes.
  const later = await guard.rotate(client, 'dek', 'node-orders', 3600);
  assert.deepEqual([later.state, later.problems], [State.PRE_ACTIVE, []]);
  const waits = await failed(() => guard.key(client, 'node-orders'), AgilityStatus.NOT_FOUND);
  assert.ok(waits.message.includes(String(later.created.uniqueIdentifier)));
  for (const wrong of [-1, 2 ** 32]) {
    await assert.rejects(guard.rotate(client, 'dek', 'node-orders', wrong), RangeError);
  }
});

test('a pair is rotated whole, and marked again', async () => {
  const { guard, client } = await connected(server, POLICY, server.identity[2]);
  await make(guard, client, 'signing', 'node-signer');
  // Another version in force: the mark of both new keys is modified.
  guard.setPolicy(Policy.fromYaml(POLICY.replace('serial: 1', 'serial: 2')));
  const watched = new Between(client);
  const rotated = await guard.rotate(watched.client, 'signing', 'node-signer');
  assert.deepEqual(rotated.problems, []);
  assert.equal(count(watched.sent, Operation.RE_KEY_KEY_PAIR), 1);
  assert.equal(count(watched.sent, Operation.MODIFY_ATTRIBUTE), 2);
  assert.deepEqual(
    [rotated.state, rotated.publicState, rotated.replacedState, rotated.replacedPublicState],
    [State.ACTIVE, State.ACTIVE, State.ACTIVE, State.ACTIVE],
  );
  const { publicKey } = rotated.created;
  assert.ok(publicKey !== null && publicKey !== rotated.replaced.publicKey);
  assert.equal(await guard.key(client, 'node-signer-public'), publicKey);
  const { keys } = await guard.inventory(client);
  const mark = (identifier: Identifier) =>
    keys.find((key) => key.uniqueIdentifier === identifier)?.madeUnder;
  assert.equal(mark(publicKey), 'in force');
  assert.equal(mark(rotated.replaced.uniqueIdentifier), 'other');
});

test('each kind of error', async () => {
  // A server which takes a name twice.
  const { guard, client } = await connected(server, POLICY, server.forgetsOutput);
  await failed(() => guard.key(client, 'node-nobody'), AgilityStatus.NOT_FOUND);
  await make(guard, client, 'dek', 'node-twice');
  await make(guard, client, 'dek', 'node-twice');
  await failed(() => guard.key(client, 'node-twice'), AgilityStatus.SEVERAL);
  const key = await make(guard, client, 'short', 'node-errors');
  const rotate = (recipe: string, through: Client = client) =>
    guard.rotate(through, recipe, 'node-errors');
  await failed(() => rotate('dek'), AgilityStatus.NOT_AS_RECIPE);
  await failed(() => rotate('nothing'), AgilityStatus.REFUSED);
  const hides = new Between(client, undefined, withoutLength);
  await failed(() => rotate('short', hides.client), AgilityStatus.NOT_KNOWN);
  await client.setAttribute(key, Item.dateTime(Tag.PROTECT_STOP_DATE, ago(60)));
  await failed(() => rotate('short'), AgilityStatus.EXPIRED);
  assert.equal(count(hides.sent, Operation.RE_KEY), 0);
});

/** Of the program, not of the library. */
class Stopped extends Error {}

class Unsayable extends Stopped {
  override get message(): string {
    throw new Error('it has no text');
  }

  override set message(_: string) {
    // `Error` sets it.
  }
}

test('no failure after the re-key loses the new key', async () => {
  const { guard, client } = await connected(server, POLICY);
  let [first, second] = [0, 0];
  for (let number = 0; number < 100; number += 1) {
    const name = `node-stopped-${String(number)}`;
    await make(guard, client, 'dek', name);
    const through = new Between(client, () => {
      if (through.sent.length >= number) {
        throw number % 2 === 1 ? new Unsayable() : new Stopped('the program stopped');
      }
    });
    let rotated: Rotated;
    try {
      rotated = await guard.rotate(through.client, 'dek', name);
    } catch (error) {
      // The program's own error, not a copy.
      assert.ok(error instanceof Stopped);
      assert.equal(count(through.sent, Operation.RE_KEY), 0);
      first += 1;
      continue;
    }
    assert.ok(rotated.created.uniqueIdentifier);
    const [problem] = rotated.problems;
    if (problem === undefined) break;
    second += 1;
    assert.equal(problem.kind, 'unread');
    assert.match(problem.message, number % 2 === 1 ? /without a text/ : /the program stopped/);
  }
  assert.ok(first >= 2 && second >= 2, `${String(first)} ${String(second)}`);
});

test('what the program closes under way does not lose the new key', async () => {
  /** A rotation during which `act` runs, right after the Re-key. */
  const rotate = async (
    name: string,
    act: (guard: Guard, client: Client) => unknown,
  ): Promise<Rotated> => {
    const { guard, client } = await connected(server, POLICY);
    await make(guard, client, 'dek', name);
    const through = new Between(client, undefined, async (payload) => {
      if (through.sent.at(-1) === Operation.RE_KEY) await act(guard, client);
      return payload;
    });
    return await guard.rotate(through.client, 'dek', name);
  };
  // The guard: what is under way has its own.
  const guarded = await rotate('node-guard', (guard) => {
    guard.dispose();
  });
  assert.ok(guarded.created.uniqueIdentifier);
  const closed = await rotate('node-client', (_, client) => client.close());
  assert.equal(closed.state, null);
  assert.match(closed.problems[0]!.message, /closed/);
  const refused = await rotate('node-hook', (_, client) =>
    client.setRequestHook(() => ({ refuse: 'no more' })),
  );
  assert.match(refused.problems[0]!.message, /no more/);
});

test('the inventory', async () => {
  const { guard, client } = await connected(server, POLICY);
  const mine = await make(guard, client, 'dek', 'node-inventory');
  const whole = await guard.inventory(client);
  assert.ok(whole.complete);
  const find = ({ keys }: Inventory) => keys.find((key) => key.uniqueIdentifier === mine)!;
  const { policies, ...key } = find(whole);
  assert.deepEqual(key, {
    uniqueIdentifier: mine,
    objectType: ObjectType.SYMMETRIC_KEY,
    names: ['node-inventory'],
    state: State.ACTIVE,
    algorithm: CryptographicAlgorithm.AES,
    length: 256,
    madeUnder: 'in force',
    recipe: 'dek',
    today: { rules: 'allowed', policy: null, rule: null, why: null },
    due: false,
    error: null,
    quantumSafe: true,
  });
  assert.deepEqual(
    policies.map(({ name, serial }) => [name, serial]),
    [['orders', 1n]],
  );
  assert.ok(whole.csv().startsWith('unique_identifier,object_type,names,'));
  assert.ok(whole.csv().includes(',node-inventory,Active,AES,256,yes,'));
  assert.ok(whole.cbom().includes('"specVersion": "1.6"'));
  assert.ok(whole.cbom().includes(`"bom-ref": "key:${String(mine)}"`));
  // What is written is the keys there are now: those of a server as it said them, and what a program
  // left out or changed.
  const [asCsv, asCbom] = [1, 2].map((form) =>
    ownedText(
      made((arena, out, error) =>
        lib().kmip_agility_inventory_export(arena.text(whole.json!), form, out, error),
      ),
    ),
  );
  assert.deepEqual([whole.csv(), whole.cbom()], [asCsv, asCbom]);
  const kept = whole.keys.find((key) => key.uniqueIdentifier === mine)!;
  const changed = { ...kept, names: ['another'], state: State.COMPROMISED };
  const [, line, ...others] = new Inventory([changed], true).csv().trim().split('\r\n');
  assert.match(line!, /,another,Compromised,AES,256,yes,/);
  assert.deepEqual(others, []);
  // The JSON it came with is not one more thing to compare.
  assert.deepEqual(new Inventory(whole.keys, true), whole);
  const paged = new Between(client);
  assert.deepEqual(await guard.inventory(paged.client, 1), whole);
  assert.ok(count(paged.sent, Operation.LOCATE) > whole.keys.length);

  guard.setPolicy(
    Policy.fromYaml(
      'format: 1\nname: orders\nrules:\n  - rule: no-aes\n    operations: [Create]\n' +
        '    field: Cryptographic Algorithm\n    deny: AES\n',
    ),
  );
  const { madeUnder, today } = find(await guard.inventory(client));
  assert.equal(madeUnder, 'other');
  assert.deepEqual([today.rules, today.policy, today.rule], ['refused', 'orders', 'no-aes']);
  assert.ok(today.why);

  // Without a list there is no inventory: the client's own error.
  await client.setRequestHook(() => ({ refuse: 'no more' }));
  await assert.rejects(guard.inventory(client), (error) => {
    assert.ok(error instanceof KmipError);
    assert.match(error.message, /no more/);
    return true;
  });
});

const HALF = { unique_identifier: 'a', public_key: null, state: 99, public_state: null };

test('the inventory takes the memory of one step, however many keys there are', async (t) => {
  const { guard, client } = await connected(server, POLICY);
  let [held, most] = [0, 0];
  const c = addon();
  const { memory, done } = c;
  t.mock.method(c, 'memory', (size: number) => {
    most = Math.max(most, (held += 1));
    return memory(size);
  });
  t.mock.method(c, 'done', (chunk: Uint8Array) => {
    held -= 1;
    done(chunk);
  });
  const peak = async () => {
    most = 0;
    assert.ok((await guard.inventory(client)).complete);
    return most;
  };
  await make(guard, client, 'dek', 'node-one');
  const few = await peak();
  for (let index = 0; index < 60; index += 1) {
    await make(guard, client, 'dek', `node-many-${String(index)}`);
  }
  assert.equal(await peak(), few);
  assert.equal(held, 0);
});

test('a newer library is read', () => {
  const rotated = rotatedOf(
    JSON.stringify({
      created: HALF,
      replaced: HALF,
      problems: [{ kind: 'new', message: 'm' }],
      x: 1,
    }),
  );
  assert.deepEqual([rotated.state, rotated.problems[0]?.kind], [99, 'other']);
  const [key] = inventoryOf(
    '{"complete": false, "keys": [{"unique_identifier": "a", "object_type": 77, "names": [], ' +
      '"state": null, "algorithm": 2147483649, "length": null, "made_under": "new", ' +
      '"policies": [{"name": "n", "version": "v", "serial": 18446744073709551615}], ' +
      '"recipe": null, "today": {"rules": "new"}, "due": null, "error": "why"}]}',
  ).keys;
  assert.deepEqual([key?.objectType, key?.algorithm, key?.state], [77, 0x80000001, null]);
  assert.deepEqual([key?.madeUnder, key?.today.rules], ['unknown', 'unknown']);
  assert.deepEqual([key?.policies[0]?.serial, key?.quantumSafe], [2n ** 64n - 1n, null]);
});

test('every word of the library is known', () => {
  // Those of `crates/kmipkit-agility/src/steps.rs`.
  const words = [
    'name not moved',
    'not active',
    'dates',
    'replaced not active',
    'not marked',
    'unread',
    'not as recipe',
    'not linked',
    'other names',
    'not as replaced',
    'not tried',
    'wrong answer',
  ];
  const { problems } = rotatedOf(
    JSON.stringify({
      created: HALF,
      replaced: HALF,
      problems: words.map((word) => ({ kind: word, message: word })),
    }),
  );
  assert.deepEqual(
    problems.map(({ kind }) => kind),
    words,
  );
  for (const made_under of ['in force', 'other', 'unmarked', 'unknown']) {
    for (const rules of ['allowed', 'refused', 'unknown']) {
      const key = { ...HALF, names: [], policies: [], made_under, today: { rules, why: 'w' } };
      const [read] = inventoryOf(JSON.stringify({ complete: true, keys: [key] })).keys;
      assert.deepEqual([read?.madeUnder, read?.today.rules], [made_under, rules]);
    }
  }
});

test('a request this package does not know is refused, not sent in part', async () => {
  const arena = new Arena();
  const step = (operation: number, fields: Item, next: bigint | null = null) => {
    const items = Item.structure(Tag.ATTRIBUTES).encode();
    const encoded = fields.encode();
    return arena
      .struct(ffi.kmip_agility_step)
      .set('operation', operation)
      .set('items', arena.bytes(items))
      .set('items_len', items.length)
      .set('fields', arena.bytes(encoded))
      .set('fields_len', encoded.length)
      .set('next', next);
  };
  const payload = (...fields: Item[]) => Item.structure(Tag.REQUEST_PAYLOAD, ...fields);
  const refused = (operation: number, fields: Item) =>
    failed(() => requestOf(step(operation, fields), []), AgilityStatus.INTERNAL);
  await refused(0x7f, payload());
  // A request it knows, with a field it does not.
  for (const operation of [
    Operation.CREATE,
    Operation.CREATE_KEY_PAIR,
    Operation.ENCRYPT,
    Operation.DECRYPT,
    Operation.SIGN,
    Operation.SIGNATURE_VERIFY,
  ]) {
    await refused(
      operation,
      payload(
        Item.bytes(Tag.DATA, Buffer.from('data')),
        Item.enumeration(Tag.OBJECT_TYPE, 2),
        Item.text(Tag.COMMENT, 'new'),
      ),
    );
  }
  // One it knows, of a type it does not.
  await refused(Operation.ENCRYPT, payload(Item.integer(Tag.DATA, 1)));
  await refused(
    Operation.ENCRYPT,
    payload(Item.bytes(Tag.DATA, Buffer.from('data')), Item.integer(Tag.IV_COUNTER_NONCE, 1)),
  );
  await refused(Operation.CERTIFY, payload(Item.integer(Tag.CERTIFICATE_REQUEST_TYPE, 1)));
  await refused(Operation.CERTIFY, payload(Item.integer(Tag.ATTRIBUTES, 1)));
  // The same one twice.
  const twice = Item.bytes(Tag.DATA, Buffer.from('data'));
  await refused(Operation.ENCRYPT, payload(twice, twice));
  // No Maximum Items is not a limit of 0.
  const locate = requestOf(step(Operation.LOCATE, payload()), []);
  assert.ok(locate instanceof LocateRequest);
  assert.equal(locate.maximumItems, null);
  // What it takes of the data is told, to be erased.
  for (const [operation, Class] of [
    [Operation.ENCRYPT, EncryptRequest],
    [Operation.DECRYPT, DecryptRequest],
    [Operation.SIGN, SignRequest],
  ] as const) {
    const secrets: (Buffer | Item)[] = [];
    const data = Item.bytes(Tag.DATA, Buffer.from('secret'));
    const request = requestOf(step(operation, payload(data)), secrets);
    assert.ok(request instanceof (Class as unknown as new () => Request<Response>));
    assert.deepEqual(
      [(request as unknown as { data: unknown }).data],
      secrets.filter(Buffer.isBuffer),
    );
  }

  // Several whose answers cannot all be read: nothing is added to the batch, nor sent.
  const none = { batch: () => null } as unknown as Client;
  const last = step(Operation.LOCATE, payload());
  const error = await exchange(none, 0n, step(Operation.LOCATE, payload(), last.address));
  assert.ok(error instanceof AgilityError && error.status === AgilityStatus.INTERNAL);
});

test('every request of a task is told in the context the task was started in', async () => {
  const { guard, client } = await connected(server, POLICY);
  await make(guard, client, 'dek', 'node-traced');
  const task = new AsyncLocalStorage<string>();
  const calls: (string | undefined)[] = [];
  await client.setTrace((event) => {
    if (event.kind === EventKind.CALL) calls.push(task.getStore());
  });
  await task.run('task', () => guard.rotate(client, 'dek', 'node-traced'));
  assert.ok(calls.length > 1);
  assert.deepEqual([...new Set(calls)], ['task']);
});

test('common_agility_reference_stays_one', async () => {
  // A server of KMIP 3.0 that names what it finds by reference wants it back so.
  const read = Policy.fromYaml(POLICY);
  const guard = new Guard(read, Mode.ENFORCE);
  read.dispose();
  const client = closing(
    await Client.connect(
      options(server, { port: await server.another('references'), version: Version.V3_0 }),
    ),
  );
  const key = (await guard.createKey(client, 'dek', 'node-referred')).uniqueIdentifier;
  assert.deepEqual(key, Id.reference(String(key)));
  await client.activate(key);
  assert.deepEqual(await guard.key(client, 'node-referred'), key);
  const gcm = { blockCipherMode: BlockCipherMode.GCM, tagLength: 16, randomIv: true };
  const kept = encryptedOf(
    await client.encrypt(key, Buffer.from('data'), {
      cryptographicParameters: cryptographicParameters(gcm),
    }),
  );
  assert.deepEqual([kept.uniqueIdentifier, kept.reference], [String(key), true]);
  const rotated = await guard.rotate(client, 'dek', 'node-referred');
  assert.deepEqual(rotated.replaced.uniqueIdentifier, key);
  assert.deepEqual(rotated.created.uniqueIdentifier, await guard.key(client, 'node-referred'));
  // The public key of a pair is found by a link, and named as the pair is.
  const pair = await guard.createKey(client, 'signing', 'node-referred-pair');
  await client.activate(pair.uniqueIdentifier);
  await client.activate(pair.publicKey!);
  const both = await guard.rotate(client, 'signing', 'node-referred-pair');
  assert.deepEqual(both.replaced.publicKey, pair.publicKey);
  assert.ok(both.created.publicKey instanceof Id);
  assert.deepEqual(both.problems, []);
  const { keys } = await guard.inventory(client);
  assert.ok(keys.every(({ uniqueIdentifier }) => uniqueIdentifier instanceof Id));
  const web = (await certificates(client, 0)).certificates.find(({ names }) => names[0] === 'web')!;
  const renewed = await renewCertificate(client, web.uniqueIdentifier);
  assert.deepEqual(renewed.replaced.uniqueIdentifier, web.uniqueIdentifier);
  assert.ok(renewed.created.uniqueIdentifier instanceof Id);
  // A key the program names so arrives so: the server wants no other.
  const made = String(key);
  const too = await guard.createKey(client, 'dek', 'node-referred-too');
  const other = String(too.uniqueIdentifier);
  const refused = async (reference?: boolean): Promise<string> => {
    const both = [
      { publicKey: made, signature: Buffer.from('one'), reference },
      { publicKey: other, signature: Buffer.from('other'), reference },
    ] as const;
    const data = Buffer.from('contract');
    const verifying = () => guard.verifyDual(client, data, both);
    return (await failed(verifying, AgilityStatus.NOT_VERIFIED)).message;
  };
  assert.match(await refused(), /given as a reference/);
  assert.match(await refused(true), /of one kind/);
  await assert.rejects(renewCertificate(client, Id.byName(made)), /not another Id/);
});

test('common_agility_link_by_name', async () => {
  // The links of a server of KMIP 3.0 may say the name of the object they lead to.
  const port = await server.another('links-by-name');
  const client = closing(await Client.connect(options(server, { port, version: Version.V3_0 })));
  const web = (await certificates(client, 0)).certificates.find(({ names }) => names[0] === 'web')!;
  const made = (await renewCertificate(client, web.uniqueIdentifier)).created.uniqueIdentifier;
  const again = await renewCertificate(client, web.uniqueIdentifier);
  assert.deepEqual(again.problems, []);
  assert.deepEqual(again.created.uniqueIdentifier, made);
  assert.deepEqual(again.replaced.replacedBy, made);
  assert.deepEqual(again.created.publicKey, again.replaced.publicKey);
});

test('what a step gives says if its key is a reference', () => {
  // The identifier is a text always, and goes back as it came.
  for (const one of [{}, { reference: true }]) {
    withArena((arena) => {
      const signature = {
        publicKey: 'a',
        signature: Buffer.from('one'),
        cryptographicParameters: null,
        ...one,
      };
      assert.deepEqual(signatureFromC(signatureToC(signature, arena)), signature);
      const encrypted = encryptedFromC(
        encryptedToC({ uniqueIdentifier: 'a', data: Buffer.from('data'), ...one }, arena),
      );
      assert.equal(encrypted?.uniqueIdentifier, 'a');
      assert.equal(encrypted?.reference, one.reference);
      assert.equal('reference' in encrypted, 'reference' in one);
    });
  }
});

test('common_agility_name_with_a_zero', async () => {
  // Two recipes whose names C would cut into one.
  const error = await failed(
    () => Policy.fromYaml('format: 1\nname: "a\\0b"\n'),
    AgilityStatus.INVALID_POLICY,
  );
  assert.match(error.message, /zero character/);
});
