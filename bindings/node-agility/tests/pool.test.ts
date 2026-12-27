// The same tasks through an `AsyncPool`: what they give, what they fail with, that no thread of the
// addon waits for them, and what a signal stops, in a pool and in a client.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import type { Item, Options, Verdict } from 'kmipkit';
import {
  AsyncPool,
  BlockCipherMode,
  CancelledError,
  Client,
  cryptographicParameters,
  Refused,
  State,
  StateError,
  Tag,
  Version,
} from 'kmipkit';
import { addon } from 'kmipkit/internal';

import type { Rotated } from '../src/index.ts';
import {
  AgilityStatus,
  certificates,
  encryptedOf,
  Guard,
  inventory,
  Policy,
  renewCertificate,
  SignatureState,
  Mode,
} from '../src/index.ts';
import { closing, connected, failed, make, Operation, options, Server } from './helpers.ts';

const POLICY = `\
format: 1
name: orders
serial: 1
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  classic:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
`;
const DATA = Buffer.from('order 1: 3 pens');

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

const pooled = async (more: Partial<Options>, size = 2): Promise<AsyncPool> =>
  closing(await AsyncPool.connect(options(server, more), size));

const asked = (message: Item): number => message.find(Tag.OPERATION)!.getEnumeration()!;

const GCM = {
  cryptographicParameters: cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    tagLength: 16,
    randomIv: true,
  }),
};

test('the tasks of a key give the same, and no thread of the addon waits', async (t) => {
  const { guard, client } = await connected(server, POLICY);
  const pool = await pooled({ requestHook: guard.hook });
  // Every call that waits on a thread of the addon.
  const threads = t.mock.method(addon(), 'start').mock;
  const { uniqueIdentifier: old, publicKey } = await guard.createKey(pool, 'dek', 'node-pool');
  assert.equal(publicKey, null);
  await pool.activate(old);
  assert.equal(await guard.key(pool, 'node-pool'), old);
  assert.equal(await guard.rotateIfDue(pool, 'dek', 'node-pool'), null);
  const rotated = await guard.rotate(pool, 'dek', 'node-pool');
  assert.deepEqual([rotated.problems, rotated.state], [[], State.ACTIVE]);
  assert.equal(rotated.replaced.uniqueIdentifier, old);
  const [found, plain] = [await guard.inventory(pool, 1), await inventory(pool)];
  // Two at once, one of which fails.
  const [key] = await Promise.all([
    guard.key(pool, 'node-pool'),
    failed(() => guard.rotate(pool, 'dek', 'node-pool-nobody'), AgilityStatus.NOT_FOUND),
  ]);
  assert.equal(threads.callCount(), 0);

  assert.equal(key, await guard.key(client, 'node-pool'));
  assert.equal(key, rotated.created.uniqueIdentifier);
  assert.deepEqual(found, await guard.inventory(client));
  assert.deepEqual(plain, await inventory(client));
  assert.ok(threads.callCount() > 0);

  await pool.close();
  await assert.rejects(guard.key(pool, 'node-pool'), StateError);
});

test('a migration, an encryption and two signatures', async () => {
  const [, , port] = server.identity;
  const { guard, client } = await connected(server, POLICY.replace('256\n', '128\n'), port);
  const old = await make(guard, client, 'dek', 'node-pool-old');
  guard.setPolicy(Policy.fromYaml(POLICY));
  const pool = await pooled({ port, requestHook: guard.hook });
  const kept = encryptedOf(await pool.encrypt(old, DATA, GCM));

  const migrated = await guard.migrate(pool, 'dek', 'node-pool-old');
  assert.deepEqual([migrated?.problems, migrated?.replaced.uniqueIdentifier], [[], old]);
  assert.equal(await guard.migrate(pool, 'dek', 'node-pool-old'), null);

  // Several requests in one message.
  const moved = await guard.reencrypt(pool, 'dek', 'node-pool-old', kept, GCM);
  assert.equal(moved?.uniqueIdentifier, migrated?.created.uniqueIdentifier);
  const { data, ivCounterNonce, authenticatedEncryptionTag } = moved!;
  const more = { ivCounterNonce, authenticatedEncryptionTag };
  assert.deepEqual((await client.decrypt(moved!.uniqueIdentifier, data, more)).data, DATA);

  for (const [recipe, name] of [
    ['signing', 'node-pool-one'],
    ['classic', 'node-pool-two'],
  ] as const) {
    const pair = await guard.createKey(pool, recipe, name);
    await pool.activate(pair.uniqueIdentifier);
    await pool.activate(pair.publicKey!);
  }
  const signed = await guard.signDual(
    pool,
    [
      { recipe: 'signing', name: 'node-pool-one' },
      { recipe: 'classic', name: 'node-pool-two' },
    ],
    DATA,
  );
  const checks = await guard.verifyDual(pool, DATA, signed);
  assert.deepEqual(checks, await guard.verifyDual(client, DATA, signed));
  assert.ok(checks.every(({ state }) => state === SignatureState.VALID));
  await failed(
    () => guard.verifyDual(pool, Buffer.from('another'), signed),
    AgilityStatus.NOT_VERIFIED,
  );
});

test('the certificates, and what the server can do of a policy', async () => {
  const port = await server.certificates();
  const client = closing(await Client.connect(options(server, { port })));
  const pool = await pooled({ port }, 1);
  const month = 30 * 86_400_000;
  const found = await certificates(pool, month);
  assert.deepEqual(found, await certificates(client, month));
  const web = found.certificates.find(({ names }) => names[0] === 'web')!;
  const renewed = await renewCertificate(pool, web.uniqueIdentifier);
  assert.deepEqual([renewed.problems, renewed.created.names], [[], ['web']]);

  const policy = Policy.fromYaml(POLICY);
  assert.deepEqual(await policy.check(pool), await policy.check(client));
});

test('a rotation that fails at each request ends as with a client', async () => {
  /** How a rotation ends whose request `number` is refused. */
  const ends = async (over: 'client' | 'pool', number: number): Promise<unknown> => {
    const { guard, client } = await connected(server, POLICY);
    const name = `node-fails-${over}-${String(number)}`;
    await make(guard, client, 'dek', name);
    let sent = 0;
    const requestHook = (message: Item): Verdict =>
      (sent += 1) > number ? { refuse: 'no more' } : guard.decide(message);
    let through: Client | AsyncPool = client;
    if (over === 'client') await client.setRequestHook(requestHook);
    else {
      through = await pooled({}, 1);
      through.setRequestHook(requestHook);
    }
    try {
      const { created, problems, state } = await guard.rotate(through, 'dek', name);
      assert.ok(created.uniqueIdentifier);
      return [state, problems.map(({ kind }) => kind)];
    } catch (error) {
      assert.ok(error instanceof Refused);
      return error.message;
    }
  };
  const kinds = new Set<string>();
  for (let number = 0; ; number += 1) {
    const [one, other] = [await ends('client', number), await ends('pool', number)];
    assert.deepEqual(one, other);
    kinds.add(typeof one);
    if (Array.isArray(one) && (one[1] as unknown[]).length === 0) break;
  }
  assert.deepEqual([...kinds], ['string', 'object']);
});

/** Whether an error is the one of a task that a signal stopped, for the reason `why`. */
const cancelled = (why: unknown, nothingWasSent: boolean) => (error: unknown) => {
  assert.ok(error instanceof CancelledError, String(error));
  assert.equal(error.cause, why);
  assert.equal(error.nothingWasSent, nothingWasSent);
  return true;
};

for (const over of ['client', 'pool'] as const) {
  test(`what a signal stops, with a ${over}`, async () => {
    const { guard, client: other } = await connected(server, POLICY);
    const why = new Error('the program stops');
    let sent: number[] = [];
    let at = 0;
    let stop = new AbortController();
    const requestHook = (message: Item): Verdict => {
      sent.push(asked(message));
      if (sent.at(-1) === at) stop.abort(why);
      return guard.decide(message);
    };
    const client: Client | AsyncPool =
      over === 'pool'
        ? await pooled({ requestHook }, 1)
        : closing(await Client.connect(options(server, { requestHook })));
    /** What `task` gives when it is stopped as it sends the first `operation`. */
    const stopped = async <T>(
      operation: number,
      task: (more: { signal: AbortSignal }) => Promise<T>,
    ): Promise<T> => {
      [sent, at, stop] = [[], operation, new AbortController()];
      return await task({ signal: stop.signal });
    };
    const name = `node-stopped-by-${over}`;
    await make(guard, other, 'dek', name);

    // The new key is told, and nothing is sent after it.
    const rotated: Rotated = await stopped(Operation.RE_KEY, (more) =>
      guard.rotate(client, 'dek', name, null, more),
    );
    assert.equal(sent.at(-1), Operation.RE_KEY);
    assert.equal(rotated.created.uniqueIdentifier, await guard.key(other, name));
    assert.match(rotated.problems[0]!.message, /the program stops/);
    // Before it there is none to tell.
    await assert.rejects(
      stopped(Operation.LOCATE, (more) => guard.rotate(client, 'dek', name, null, more)),
      cancelled(why, false),
    );
    assert.deepEqual([...sent], [Operation.LOCATE]);
    // Nor is it taken for a key that is not there: the second Locate, which fails too, says more.
    let locates = 0;
    const halfway = new AbortController();
    const failing = closing(
      await Client.connect(
        options(server, {
          requestHook: (message) => {
            if (++locates < 2) return guard.decide(message);
            halfway.abort(why);
            throw new Error('the hook failed');
          },
        }),
      ),
    );
    await assert.rejects(
      guard.rotate(failing, 'dek', 'node-nobody', null, { signal: halfway.signal }),
      cancelled(why, false),
    );
    assert.equal(locates, 2);
    // Nor is what was left to read taken for something that cannot be read.
    await assert.rejects(
      stopped(Operation.GET_ATTRIBUTES, (more) => guard.inventory(client, 500, more)),
      cancelled(why, false),
    );
    assert.equal(sent.at(-1), Operation.GET_ATTRIBUTES);
    assert.equal(sent.filter((each) => each === Operation.GET_ATTRIBUTES).length, 1);

    const { uniqueIdentifier } = await stopped(Operation.CREATE, (more) =>
      guard.createKey(client, 'dek', `${name}-first`, more),
    );
    await other.activate(uniqueIdentifier);
    assert.equal(await guard.key(other, `${name}-first`), uniqueIdentifier);

    // One that was aborted before sends nothing.
    sent = [];
    const signal = AbortSignal.abort(why);
    for (const task of [
      () => guard.createKey(client, 'dek', name, { signal }),
      () => guard.key(client, name, { signal }),
      () => guard.rotateIfDue(client, 'dek', name, null, { signal }),
      () => guard.migrate(client, 'dek', name, { signal }),
      () => guard.reencrypt(client, 'dek', name, { uniqueIdentifier: 'a', data: DATA }, { signal }),
      () =>
        guard.signDual(
          client,
          [
            { recipe: 'signing', name },
            { recipe: 'classic', name },
          ],
          DATA,
          { signal },
        ),
      () =>
        guard.verifyDual(
          client,
          DATA,
          [
            { publicKey: 'a', signature: DATA },
            { publicKey: 'b', signature: DATA },
          ],
          { signal },
        ),
      () => inventory(client, 500, { signal }),
      () => Policy.fromYaml(POLICY).check(client, { signal }),
      () => certificates(client, 0, { signal }),
      () => renewCertificate(client, 'a', { signal }),
    ]) {
      await assert.rejects(task, cancelled(why, true));
    }
    assert.deepEqual(sent, []);
    await assert.rejects(guard.key(client, name, { signal: 'no' as never }), TypeError);
    await assert.rejects(guard.createKey(client, 'dek', name, { signal: 1 as never }), TypeError);
  });
}

test('a signal does not wait for the answer of what only reads', async () => {
  const policy = Policy.fromYaml(POLICY);
  const guard = new Guard(policy, Mode.ENFORCE);
  const why = new Error('the program stops');
  for (const task of [
    (pool: AsyncPool, signal: AbortSignal) => guard.key(pool, 'node-pool', { signal }),
    (pool: AsyncPool, signal: AbortSignal) => policy.check(pool, { signal }),
  ]) {
    const stop = new AbortController();
    const pool = closing(
      await AsyncPool.over(
        {
          exchange: () => {
            stop.abort(why);
            return new Promise<Buffer>(() => undefined);
          },
        },
        Version.V2_1,
      ),
    );
    await assert.rejects(task(pool, stop.signal), cancelled(why, false));
  }
});
