// Migration, re-encryption and two signatures (decision 0040).

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import type { Client, Identifier } from 'kmipkit';
import {
  Batch,
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  EncryptResponse,
  GetAttributesRequest,
  HashingAlgorithm,
  Id,
  Item,
  KmipError,
  LocateRequest,
  Operation,
  revocationReason,
  RevocationReasonCode,
  SignatureVerifyRequest,
  SignRequest,
  State,
  StateError,
} from 'kmipkit';

import { rows } from '../../node/tests/cases.ts';
import { checksOf } from '../src/errors.ts';
import type { Encrypted, Guard, KeySignature, SignatureCheck } from '../src/index.ts';
import { AgilityError, AgilityStatus, encryptedOf, Policy, SignatureState } from '../src/index.ts';
import { Between, byHand, connected, count, failed, make, requestsIn, Server } from './helpers.ts';

const VALID: SignatureCheck = { state: SignatureState.VALID, why: '' };
const WRONG: SignatureCheck = { state: SignatureState.INVALID, why: '' };

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** A policy: before it changes, 128 and ECDSA. */
const policy = (length = 256, signature = 'Ed25519'): string => `\
format: 1
name: payments
serial: ${String(length)}
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: ${String(length)}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ${signature}, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  classic:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
`;

/** A server that makes pairs, signs, and authenticates what it encrypts. */
const pairs = () => connected(server, policy(), server.identity[2]);

/** A key made before the policy changed, which it does then. */
async function oldKey(
  guard: Guard,
  client: Client,
  recipe: string,
  name: string,
): Promise<Identifier> {
  guard.setPolicy(Policy.fromYaml(policy(128, 'ECDSA')));
  const key = await make(guard, client, recipe, name);
  guard.setPolicy(Policy.fromYaml(policy()));
  return key;
}

test('common_agility_migration_plan_changes_nothing', async () => {
  const name = 'node-common-plan';
  const { guard, client } = await pairs();
  const old = await oldKey(guard, client, 'signing', name);
  let requests = 0;
  const planned = async (fails: number) => {
    const steps = guard.planMigrationSteps(client.version, 'signing', name);
    requests = 0;
    for (let asked; (asked = (await steps.next())[0]) !== undefined;) {
      const { request } = asked;
      assert.ok(request instanceof LocateRequest || request instanceof GetAttributesRequest);
      requests++;
      try {
        if (requests === fails) await client.getAttributes('nobody');
        steps.answer(await client.sendRaw(request));
      } catch (why) {
        steps.fail(why);
      }
    }
    return steps.result();
  };
  const plan = await planned(0);
  const without = await planned(requests);
  assert.deepEqual(without, { ...plan, certificates: null, text: without?.text });
  assert.ok(plan?.replacedPublic && plan.replacementPublic);
  assert.deepEqual(plan.replaced, {
    uniqueIdentifier: old,
    algorithm: CryptographicAlgorithm.ECDSA,
    length: 256,
    usage: CryptographicUsageMask.SIGN,
    state: State.ACTIVE,
  });
  assert.deepEqual(plan.replacement, {
    uniqueIdentifier: null,
    algorithm: CryptographicAlgorithm.ED25519,
    length: 256,
    usage: CryptographicUsageMask.SIGN,
    state: null,
  });
  assert.deepEqual(
    [plan.recipe, plan.name, plan.goesOn, plan.certificates, plan.otherOperation, plan.trial],
    ['signing', name, false, [], 0, true],
  );
  assert.ok(plan.text.includes(name));
  assert.deepEqual(await guard.key(client, name), old);
  assert.ok(await guard.migrate(client, 'signing', name));
  assert.equal(await guard.planMigration(client, 'signing', name), null);
});

test('common_agility_migration_tries_the_new_pair', async () => {
  const { guard, client } = await pairs();
  for (const [how, kind, count] of rows('agility_migration_tries_the_new_pair')) {
    const name = `node-common-trial-${how!}`;
    const old = await oldKey(guard, client, 'signing', name);
    const steps = guard.migrateSteps(client.version, 'signing', name, { trial: how !== 'off' });
    let tried = 0;
    let first: Item | undefined;
    for (let asked; (asked = (await steps.next())[0]) !== undefined;) {
      const { request } = asked;
      const signs = request instanceof SignRequest;
      const verifies = request instanceof SignatureVerifyRequest;
      if (signs || verifies) tried++;
      if (signs && how === 'fails') {
        steps.fail(new Error('not today'));
        continue;
      }
      const again = verifies && how === 'same' ? first : undefined;
      const answer = again ?? (await client.sendRaw(request));
      if (verifies) first = answer;
      steps.answer(answer);
    }
    const kinds = (await steps.result())?.problems.map((problem) => problem.kind);
    const well = kind === 'none';
    assert.deepEqual(kinds, well ? [] : [kind!.replace('-', ' '), 'name not moved'], how);
    assert.equal(String(tried), count);
    const same = String(await guard.key(client, name)) === String(old);
    assert.equal(same, !well);
  }
});

test('a key is replaced, and found by its name', async () => {
  const { guard, client } = await pairs();
  for (const recipe of ['dek', 'signing']) {
    const name = `node-migrated-${recipe}`;
    const old = await oldKey(guard, client, recipe, name);
    const migrated = await guard.migrate(client, recipe, name);
    assert.ok(migrated);
    assert.deepEqual(
      [migrated.problems, migrated.state, migrated.replacedState],
      [[], State.ACTIVE, State.ACTIVE],
    );
    assert.equal(migrated.replaced.uniqueIdentifier, old);
    assert.equal(migrated.created.publicKey === null, recipe === 'dek');
    assert.equal(await guard.key(client, name), migrated.created.uniqueIdentifier);
    assert.equal(await guard.migrate(client, recipe, name), null);
  }
  await failed(() => guard.migrate(client, 'dek', 'node-nobody'), AgilityStatus.NOT_FOUND);
});

class Stopped extends Error {}

for (const recipe of ['dek', 'signing']) {
  test(`a migration of ${recipe} stopped at each request goes on`, async () => {
    // Before the key is made the program's own error comes back; after it, the new key. Then it
    // goes on with the same one, or says which there are.
    const makes = recipe === 'dek' ? Operation.CREATE : Operation.CREATE_KEY_PAIR;
    let [first, unfinished, continued] = [0, 0, 0];
    const { guard, client } = await pairs();
    for (let number = 0; number < 100; number += 1) {
      const name = `node-${recipe}-${String(number)}`;
      const old = await oldKey(guard, client, recipe, name);
      const through = new Between(client, () => {
        if (through.sent.length >= number) throw new Stopped('the program stopped');
      });
      const migrated = await guard.migrate(through.client, recipe, name).catch((why: unknown) => {
        assert.ok(why instanceof Stopped);
        return null;
      });
      if (migrated === null) {
        assert.equal(count(through.sent, makes), 0);
        assert.equal(await guard.key(client, name), old);
        first += 1;
        continue;
      }
      assert.equal(count(through.sent, makes), 1);
      const { uniqueIdentifier } = migrated.created;
      if (migrated.problems.length === 0) break;
      assert.ok(migrated.problems.some(({ message }) => message.includes('the program stopped')));
      if (!migrated.problems.some(({ kind }) => kind === 'name not moved')) {
        assert.equal(await guard.key(client, name), uniqueIdentifier);
        continue;
      }
      try {
        const again = await guard.migrate(client, recipe, name);
        assert.ok(again === null || again.created.uniqueIdentifier === uniqueIdentifier);
      } catch (why) {
        assert.ok(why instanceof AgilityError);
        assert.equal(why.status, AgilityStatus.UNFINISHED);
        assert.deepEqual(why.unfinished, {
          named: old,
          replaced: [old],
          waiting: [uniqueIdentifier],
        });
        assert.ok(why.message.includes(String(old)) && why.checks === null);
        unfinished += 1;
        continue;
      }
      assert.equal(await guard.key(client, name), uniqueIdentifier);
      continued += 1;
    }
    assert.ok(first >= 3 && unfinished >= 1 && continued >= 2, String([first, unfinished]));
  });
}

const GCM = () =>
  cryptographicParameters({ blockCipherMode: BlockCipherMode.GCM, tagLength: 16, randomIv: true });
const ORDER = Buffer.from('order 1: 3 pens, and more than sixteen bytes');
const SHELF = Buffer.from('shelf 7');

/** What the key of before encrypted, with the key migrated since. */
async function encrypted(guard: Guard, client: Client, name: string): Promise<Encrypted> {
  const old = await oldKey(guard, client, 'dek', name);
  const more = {
    authenticatedEncryptionAdditionalData: SHELF,
    cryptographicParameters: GCM(),
  };
  const kept = encryptedOf(await client.encrypt(old, ORDER, more), more);
  assert.equal(kept.uniqueIdentifier, old);
  assert.ok(kept.authenticatedEncryptionTag);
  await failed(() => guard.reencrypt(client, 'dek', name, kept), AgilityStatus.NOT_AS_RECIPE);
  assert.ok(await guard.migrate(client, 'dek', name));
  return kept;
}

async function read(client: Client, { uniqueIdentifier, data, ...rest }: Encrypted) {
  return (await client.decrypt(uniqueIdentifier, data, rest)).data;
}

test('data is encrypted again inside the server', async () => {
  const { guard, client } = await pairs();
  const kept = await encrypted(guard, client, 'node-inside');
  const through = new Between(client);
  const messages: number[] = [];
  await client.setRequestHook((message) => {
    messages.push(requestsIn(message));
    return guard.decide(message);
  });
  const moved = await guard.reencrypt(through.client, 'dek', 'node-inside', kept, {
    cryptographicParameters: GCM(),
  });
  await client.setRequestHook(guard.hook);
  // Two requests, and four, in one message, which the hook saw once.
  assert.deepEqual(messages.toSorted().slice(-3), [2, 2, 4]);
  assert.equal(
    messages.reduce((sum, each) => sum + each),
    through.sent.length,
  );
  assert.ok(moved);
  assert.equal(moved.uniqueIdentifier, await guard.key(client, 'node-inside'));
  assert.deepEqual(moved.authenticatedEncryptionAdditionalData, SHELF);
  assert.ok(moved.cryptographicParameters?.equals(GCM()));
  assert.notDeepEqual(moved.data, kept.data);
  assert.deepEqual(await read(client, moved), ORDER);
  // That key did it already.
  assert.equal(await guard.reencrypt(client, 'dek', 'node-inside', moved), null);
  // The server refuses data that is not whole: the client's own error.
  const wrong = { ...kept, authenticatedEncryptionTag: Buffer.from('no, not this tag') };
  for (const throughTheClient of [false, true]) {
    await assert.rejects(
      guard.reencrypt(client, 'dek', 'node-inside', wrong, {
        throughTheClient,
        cryptographicParameters: GCM(),
      }),
      (error) => {
        assert.ok(error instanceof KmipError);
        assert.match(error.message, /the tag is not of this data/);
        return true;
      },
    );
  }
});

test('the plaintext comes only if the program says so', async () => {
  const { guard, client } = await connected(server, policy(), server.forgetsOutput);
  const kept = await encrypted(guard, client, 'node-through');
  const reencrypt = (options?: object) =>
    guard.reencrypt(client, 'dek', 'node-through', kept, {
      cryptographicParameters: GCM(),
      ...options,
    });
  await failed(() => reencrypt(), AgilityStatus.PLAINTEXT_NEEDED);
  const moved = await reencrypt({ throughTheClient: true });
  assert.deepEqual(await read(client, moved!), ORDER);
  await assert.rejects(reencrypt({ through: true }), /has no field through/);
  await assert.rejects(reencrypt({ oldKeys: 'a' }), /oldKeys is an array/);
  await assert.rejects(reencrypt({ oldKeys: [{ key: 'a' }] }), /an OldKey has no field key/);
  const wrong = { ...kept, authenticated_encryption_additional_data: SHELF };
  await assert.rejects(guard.reencrypt(client, 'dek', 'node-through', wrong), /has no field auth/);
  const answer = await client.encrypt(kept.uniqueIdentifier, ORDER, {
    cryptographicParameters: GCM(),
  });
  assert.throws(() => encryptedOf(answer, { aad: SHELF } as never), /has no field aad/);
});

test('no copy of the plaintext is left', async (t) => {
  const { guard, client } = await connected(server, policy(), server.forgetsOutput);
  const kept = await encrypted(guard, client, 'node-erased');
  const copies = [
    t.mock.method(Item.prototype, 'encode'),
    t.mock.method(Item.prototype, 'getBytes'),
  ];
  const [raw, batch] = [t.mock.method(client, 'sendRaw'), t.mock.method(Batch.prototype, 'send')];
  const options = { throughTheClient: true, cryptographicParameters: GCM() };
  assert.ok(await guard.reencrypt(client, 'dek', 'node-erased', kept, options));
  const made = copies.flatMap(({ mock }) => mock.calls.map(({ result }) => result));
  assert.ok(made.length > 0);
  for (const each of made) assert.ok(!each?.includes(ORDER));
  // Nor the item it was read from.
  const asked = copies[1]!.mock.calls.map((call) => call.this as Item);
  assert.ok(asked.length > 0);
  for (const item of asked) assert.throws(() => item.tag, StateError);
  assert.ok(raw.mock.callCount() + batch.mock.callCount() > 0);
  for (const { result } of raw.mock.calls) {
    // One is refused on purpose: the check that the server looks at the tag.
    const answer = await result!.catch(() => null);
    if (answer !== null) assert.throws(() => answer.tag, StateError);
  }
  for (const { result } of batch.mock.calls) {
    const answered = await result!.catch(() => null);
    assert.ok(!answered?.rawTtlv?.includes(ORDER));
  }
});

test('data without a tag is wrong', async () => {
  // The first server authenticates nothing, so nor the additional data.
  const { guard, client } = await connected(server, policy());
  const old = await oldKey(guard, client, 'dek', 'node-wrong');
  const { data } = await client.encrypt(old, ORDER);
  assert.ok(await guard.migrate(client, 'dek', 'node-wrong'));
  const kept = {
    uniqueIdentifier: String(old),
    data: data!,
    authenticatedEncryptionAdditionalData: SHELF,
  };
  for (const throughTheClient of [false, true]) {
    await failed(
      () => guard.reencrypt(client, 'dek', 'node-wrong', kept, { throughTheClient }),
      AgilityStatus.REFUSED,
    );
    // Also if the program says that this key encrypts without one.
    const oldKeys = [{ uniqueIdentifier: String(old) }];
    await failed(
      () => guard.reencrypt(client, 'dek', 'node-wrong', kept, { throughTheClient, oldKeys }),
      AgilityStatus.WRONG_DATA,
    );
  }
});

test('two signatures', async () => {
  const { guard, client } = await pairs();
  const one = await make(guard, client, 'signing', 'node-one');
  await make(guard, client, 'classic', 'node-two');
  const sha256 = cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
  const keys = [
    { recipe: 'signing', name: 'node-one' },
    { recipe: 'classic', name: 'node-two', cryptographicParameters: sha256 },
  ] as const;
  const text = Buffer.from('contract 1');
  await failed(() => guard.signDual(client, [keys[0], keys[0]], text), AgilityStatus.REFUSED);
  const signed = await guard.signDual(client, keys, text);
  const [first, second] = signed;
  assert.equal(first.publicKey, await guard.key(client, 'node-one-public'));
  assert.equal(first.cryptographicParameters, null);
  assert.ok(second.cryptographicParameters?.equals(sha256));
  assert.deepEqual(await guard.verifyDual(client, text, signed), [VALID, VALID]);
  const { version } = client;
  const again = await byHand(guard.signDualSteps(version, keys, text), client);
  const checked = await byHand(guard.verifyDualSteps(version, text, again), client);
  assert.deepEqual(checked, [VALID, VALID]);

  const refused = async (pair: readonly [KeySignature, KeySignature], options = {}) => {
    const why = await failed(
      () => guard.verifyDual(client, text, pair, options),
      AgilityStatus.NOT_VERIFIED,
    );
    assert.equal(why.unfinished, null);
    return why.checks;
  };
  const altered = [first, { ...second, signature: Buffer.from('no') }] as const;
  assert.deepEqual(await refused(altered), [VALID, WRONG]);
  assert.deepEqual(await guard.verifyDual(client, text, altered, { oneIsEnough: true }), [
    VALID,
    WRONG,
  ]);
  // The same one twice: none is looked at.
  assert.equal(await refused([first, first], { oneIsEnough: true }), null);

  guard.setPolicy(
    Policy.fromYaml(
      'format: 1\nname: strict\nrules:\n  - rule: no-rsa\n' +
        '    field: Cryptographic Algorithm\n    deny: [RSA]\n',
    ),
  );
  const denied = await refused(signed);
  assert.equal(denied?.[1].state, SignatureState.DENIED);
  assert.match(denied[1].why, /no-rsa/);
  assert.deepEqual(await guard.verifyDual(client, text, signed, { acceptDenied: true }), [
    VALID,
    VALID,
  ]);
  guard.setPolicy(Policy.fromYaml(policy()));

  // More than a TTLV message has by default, and nothing.
  for (const data of [Buffer.alloc((16 << 20) + 1), Buffer.alloc(0)]) {
    const pair = await guard.signDual(client, keys, data);
    assert.deepEqual(await guard.verifyDual(client, data, pair), [VALID, VALID]);
  }
  // A field with another name is a mistake, and not what the key has by default.
  const misspelt = { ...keys[1], cryptographic_parameters: sha256 };
  await assert.rejects(guard.signDual(client, [keys[0], misspelt], text), /has no field crypto/);
  await assert.rejects(
    guard.verifyDual(client, text, [first, { ...second, cryptographicParameter: 1 } as never]),
    /has no field crypto/,
  );
  const missing = { ...second, signature: null as unknown as Buffer };
  await assert.rejects(guard.verifyDual(client, text, [first, missing]), TypeError);
  await assert.rejects(
    guard.verifyDual(client, text, [first] as unknown as readonly [KeySignature, KeySignature]),
    /the signatures are two, not 1/,
  );

  // The private key alone, whatever is accepted.
  await client.revoke(one, revocationReason(RevocationReasonCode.KEY_COMPROMISE));
  const checks = await refused(signed, { acceptDenied: true, withoutPrivateKey: true });
  assert.equal(checks?.[0].state, SignatureState.UNKNOWN);
  assert.match(checks[0].why, /Compromised/);
  assert.deepEqual(checks[1], VALID);
});

test('a check of a newer library is not valid', () => {
  for (const number of [0, 5, 99]) {
    const [one, other] = checksOf([number, 2], [null, '']);
    assert.deepEqual([one.state, other.state], [SignatureState.UNKNOWN, SignatureState.INVALID]);
  }
});

test('a guard disposed of under way does not lose the new key', async () => {
  const { guard, client } = await pairs();
  const kept = await encrypted(guard, client, 'node-closed');
  await oldKey(guard, client, 'dek', 'node-closed-too');
  const through = new Between(client, () => {
    if (count(through.sent, Operation.CREATE) > 0) guard.dispose();
  });
  const migrated = await guard.migrate(through.client, 'dek', 'node-closed-too');
  // Disposed of, its hook refuses the rest; the migration has its own.
  assert.ok(migrated?.created.uniqueIdentifier);
  assert.ok(migrated.problems.some(({ message }) => message.includes('closed')));
  await assert.rejects(guard.reencrypt(client, 'dek', 'node-closed', kept), /the guard is closed/);
});

test('what names no key is refused', () => {
  const answer = (uniqueIdentifier: string | Id | null, data: Buffer | null = ORDER) =>
    new EncryptResponse({
      uniqueIdentifier,
      data,
      ivCounterNonce: null,
      correlationValue: null,
      authenticatedEncryptionTag: null,
    });
  for (const none of [Id.placeholder(), Id.index(1), Id.byName('k'), Id.reference(''), '', null]) {
    assert.throws(() => encryptedOf(answer(none)), /does not name the key/);
  }
  assert.throws(() => encryptedOf(answer('k', null)), /has no data/);
});

test('common_agility_two_policies_do_not_sign_together', async () => {
  // Each version has one of the two recipes, and none says to sign with both: a change between the
  // two keys does not mix them.
  const { guard, client } = await pairs();
  await make(guard, client, 'signing', 'node-versions-one');
  await make(guard, client, 'classic', 'node-versions-two');
  const only = (recipe: string) => {
    guard.setPolicy(
      Policy.fromYaml(
        `format: 1\nname: payments\nrecipes:\n  ${recipe}:\n    object_type: Key Pair\n`,
      ),
    );
  };
  only('signing');
  const between = new Between(client, () => {
    only('classic');
  });
  await failed(
    () =>
      guard.signDual(
        between.client,
        [
          { recipe: 'signing', name: 'node-versions-one' },
          { recipe: 'classic', name: 'node-versions-two' },
        ],
        Buffer.from('contract'),
      ),
    AgilityStatus.REFUSED,
  );
  assert.ok(between.sent.length > 0 && !between.sent.includes(Operation.SIGN));
});
