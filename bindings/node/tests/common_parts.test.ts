// The common tests (common_cases.test.ts) of data in parts.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { inspect } from 'node:util';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';

import {
  type AsyncClient,
  AsyncPool,
  BlockCipherMode,
  CancelledError,
  Client,
  ConfigurationError,
  CryptographicAlgorithm,
  DigitalSignatureAlgorithm,
  HashingAlgorithm,
  type HashResponse,
  InvalidArgument,
  KeyPurpose,
  KmipError,
  Operation,
  type Options,
  PaddingMethod,
  type Parts,
  Pool,
  Unverified,
  ValidityIndicator,
  Version,
} from '../src/index.ts';
import { rows, unhex } from './cases.ts';
import { closing, Server } from './server.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** The options for a new server that does as `script` says. */
async function to(script: string): Promise<Options> {
  const [port] = await server.tell(`script ${script}`, 'script');
  return server.options({ port: port!, version: Version.V2_1 });
}

const sent = async (options: Options, operation: string) =>
  (await server.tell(`sent ${String(options.port)} ${operation}`, 'sent'))[0]!;

const GCM = { blockCipherMode: BlockCipherMode.GCM, tagLength: 16 };
const SHA256 = { hashingAlgorithm: HashingAlgorithm.SHA_256 };
const RSA = {
  paddingMethod: PaddingMethod.PKCS1_V1_5,
  hashingAlgorithm: HashingAlgorithm.SHA_256,
  digitalSignatureAlgorithm: DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION,
};
const IV = Buffer.alloc(12, 7);
const how = { cryptographicParameters: GCM, ivCounterNonce: IV };

function cut(data: Buffer, pieces: number): Buffer[] {
  const size = Math.ceil(data.length / pieces);
  return Array.from({ length: Math.ceil(data.length / size) }, (_, at) =>
    data.subarray(at * size, (at + 1) * size),
  );
}

interface Begun<P, R> {
  add(data: Uint8Array): Promise<P>;
  finish(): Promise<R>;
  close(): Promise<void>;
}

/** What the parts gave piece by piece, and at the end. */
async function all<P, R>(begun: Promise<Begun<P, R>>, pieces: Buffer[]): Promise<[P[], R]> {
  const parts = await begun;
  try {
    const out: P[] = [];
    for (const piece of pieces) out.push(await parts.add(piece));
    return [out, await parts.finish()];
  } finally {
    await parts.close();
  }
}

async function givesWhatOneRequestGives(
  on: Client | AsyncClient,
  client: Client,
  data: Buffer,
  count: number,
) {
  const pieces = cut(data, count);
  const key = (await client.createAesKey(256, KeyPurpose.ENCRYPT)).uniqueIdentifier;
  const macKey = (await client.createHmacKey(HashingAlgorithm.SHA_256, 256)).uniqueIdentifier;
  const pair = await client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN);
  const secret = pair.privateKeyUniqueIdentifier;
  const shared = pair.publicKeyUniqueIdentifier;
  for (const each of [key, macKey, secret, shared]) await client.activate(each);
  const once = await client.encrypt(key, data, how);
  const { macData } = await client.mac(macKey, data);
  const { data: digest } = await client.hash({ cryptographicParameters: SHA256, data });

  const [out, end] = await all(on.encryptParts(key, how), pieces);
  assert.deepEqual(Buffer.concat([...out, end.data ?? Buffer.alloc(0)]), once.data);
  assert.deepEqual(end.authenticatedEncryptionTag, once.authenticatedEncryptionTag);
  const tagged = { ...how, authenticatedEncryptionTag: once.authenticatedEncryptionTag };
  const [opened, last] = await all(on.decryptParts(key, tagged), cut(once.data!, count));
  const plain = opened.map((piece) => piece.unverifiedBytes);
  assert.deepEqual(Buffer.concat([...plain, last.data ?? Buffer.alloc(0)]), data);
  assert.deepEqual((await all(on.hashParts(SHA256), pieces))[1].data, digest);
  assert.deepEqual((await all(on.macParts(macKey), pieces))[1].macData, macData);
  const [, maced] = await all(on.macVerifyParts(macKey, macData!), pieces);
  assert.equal(maced.validityIndicator, ValidityIndicator.VALID);
  const rsa = { cryptographicParameters: RSA };
  const [, signed] = await all(on.signParts(secret, rsa), pieces);
  const verifying = on.signatureVerifyParts(shared, signed.signatureData!, rsa);
  assert.equal((await all(verifying, pieces))[1].validityIndicator, ValidityIndicator.VALID);
}

test('common_parts_give_what_one_request_gives', async () => {
  for (const [script, count, data] of rows('parts_give_what_one_request_gives')) {
    const options = await to(script!);
    const client = closing(await Client.connect(options));
    const pool = closing(await AsyncPool.connect(options, 1));
    const taken = await pool.acquire();
    for (const on of [client, taken]) {
      await givesWhatOneRequestGives(on, client, unhex(data!), Number(count));
    }
    await taken.close();
  }
});

test('common_async_pool_closed_with_parts_kept', async () => {
  for (const [script] of rows('async_pool_closed_with_parts_kept')) {
    const pool = await AsyncPool.connect(await to(script!), 1);
    const client = await pool.acquire();
    const parts = await client.hashParts(SHA256);
    await parts.add(Buffer.from('one'));
    const refused = assert.rejects(
      pool.query({}),
      (error) => error instanceof ConfigurationError && error.nothingWasSent,
    );
    await pool.close();
    await refused;
    await parts.close();
  }
});

test('common_parts_of_nothing', async () => {
  for (const [script, digest] of rows('parts_of_nothing')) {
    for (const pieces of [[], [Buffer.alloc(0)]]) {
      const options = await to(script!);
      const client = closing(await Client.connect(options));
      const [, end] = await all(client.hashParts(SHA256), pieces);
      assert.deepEqual(end.data, unhex(digest!));
      assert.equal(await sent(options, 'Hash'), 1);
    }
  }
});

test('common_parts_closed_by_an_error', async () => {
  for (const [script, count] of rows('parts_closed_by_an_error')) {
    const options = await to(script!);
    const retry = { attempts: 2, delayMs: 0, also: [Operation.HASH] };
    const client = closing(await Client.connect({ ...options, retry }));
    const parts = await client.hashParts(SHA256);
    await parts.add(Buffer.from('one'));
    await assert.rejects(parts.add(Buffer.from('two')), (failed) => {
      assert.ok(failed instanceof KmipError && failed.values !== null);
      const { interrupted, during, left, mayRepeat } = failed.values;
      assert.deepEqual(
        [interrupted, during, left.length, mayRepeat],
        [true, Operation.HASH, 0, true],
      );
      return true;
    });
    for (const more of [() => parts.add(Buffer.from('three')), () => parts.finish()]) {
      await assert.rejects(more, (closed) => closed instanceof KmipError && closed.nothingWasSent);
    }
    await parts.close();
    assert.equal(await sent(options, 'Hash'), Number(count));
  }
});

test('common_parts_decrypted_are_unverified', async () => {
  for (const [script, data] of rows('parts_decrypted_are_unverified')) {
    const client = closing(await Client.connect(await to(script!)));
    const key = (await client.createAesKey(256, KeyPurpose.ENCRYPT)).uniqueIdentifier;
    await client.activate(key);
    const once = await client.encrypt(key, unhex(data!), how);
    const tagged = { ...how, authenticatedEncryptionTag: Buffer.alloc(16) };
    const parts = await client.decryptParts(key, tagged);
    for (const piece of cut(once.data!, 2)) {
      const given = await parts.add(piece);
      assert.ok(given instanceof Unverified);
      for (const said of [String(given), inspect(given), JSON.parse(JSON.stringify(given))]) {
        assert.equal(said, '<unverified>');
      }
    }
    await assert.rejects(parts.finish(), KmipError);
    await parts.close();
  }
});

test('common_parts_say_a_missing_result', async () => {
  for (const [script, says] of rows('parts_say_a_missing_result')) {
    const client = closing(await Client.connect(await to(script!)));
    const key = (await client.createHmacKey(HashingAlgorithm.SHA_256, 256)).uniqueIdentifier;
    await client.activate(key);
    const parts = await client.macParts(key);
    await parts.add(Buffer.from('one'));
    await assert.rejects(parts.finish(), (missing) => {
      assert.ok(missing instanceof KmipError && missing.values?.interrupted === true);
      assert.ok(missing.message.includes(unhex(says!).toString()), missing.message);
      return true;
    });
    await parts.close();
  }
});

test('common_parts_refuse_the_client_meanwhile', async () => {
  for (const [script] of rows('parts_refuse_the_client_meanwhile')) {
    const client = await Client.connect(await to(script!));
    let parts = await client.hashParts(SHA256);
    await parts.add(Buffer.from('one'));
    await assert.rejects(
      client.query(),
      (refused) => refused instanceof InvalidArgument && refused.nothingWasSent,
    );
    await parts.close();
    await client.query();
    parts = await client.hashParts(SHA256);
    await client.close();
    await assert.rejects(parts.add(Buffer.from('one')));
    await parts.close();
    await parts.close();
  }
});

/** They are closed: nothing is sent. */
async function areClosed(parts: Parts<HashResponse>) {
  for (const more of [() => parts.add(Buffer.from('more')), () => parts.finish()]) {
    await assert.rejects(
      more,
      (closed) =>
        (closed instanceof KmipError || closed instanceof CancelledError) && closed.nothingWasSent,
    );
  }
  await parts.close();
}

test('common_parts_closed_by_a_cancellation', async () => {
  for (const [script, count] of rows('parts_closed_by_a_cancellation')) {
    const options = await to(script!);
    const pool = closing(await AsyncPool.connect(options, 1));
    const client = await pool.acquire();
    const stop = new AbortController();
    // The signal of the call is that of every part.
    const parts = await client.hashParts(SHA256, { signal: stop.signal });
    await parts.add(Buffer.from('one'));
    await parts.add(Buffer.from('two'));
    const asked = client.query();
    const lost = parts.add(Buffer.from('LOST'));
    await sleep(50);
    stop.abort();
    const error: unknown = await lost.catch((thrown: unknown) => thrown);
    assert.ok(error instanceof CancelledError && error.values?.interrupted);
    await asked;
    await areClosed(parts);
    await client.close();
    assert.equal(await sent(options, 'Hash'), Number(count));
  }
});

test('common_parts_closed_by_what_was_not_added', async () => {
  const wrong: ((parts: Parts<HashResponse>) => Promise<unknown>)[] = [
    (parts) => parts.file('there-is-none'),
    (parts) => parts.file('there-is-none', -1),
    (parts) => parts.add(null as unknown as Uint8Array),
    (parts) => parts.add('a text' as unknown as Uint8Array),
  ];
  for (const [script, count] of rows('parts_closed_by_what_was_not_added')) {
    const options = await to(script!);
    const client = closing(await Client.connect(options));
    const pool = closing(await AsyncPool.connect(options, 1));
    const later = await pool.acquire();
    for (const on of [client, later]) {
      for (const what of wrong) {
        const parts = await on.hashParts(SHA256);
        await parts.add(Buffer.from('one'));
        await assert.rejects(what(parts));
        await areClosed(parts);
      }
    }
    await later.close();
    assert.equal(await sent(options, 'Hash'), Number(count));
  }
});

/** Whichever goes first, the connection is back, and the next one can use it. */
test('parts and client both left to the collector', async () => {
  setFlagsFromString('--expose-gc');
  const gc = runInNewContext('gc') as () => void;
  const options = await to('Streams');
  const pool = closing(await Pool.connect(options, 1));
  const later = closing(await AsyncPool.connect(options, 1));
  const lose = async (on: Client | AsyncClient) => {
    const parts = await on.hashParts(SHA256);
    await parts.add(Buffer.from('one'));
    await parts.add(Buffer.from('two'));
  };
  for (let turn = 0; turn < 10; turn += 1) {
    await (async () => {
      await lose(await pool.acquire());
      await lose(await later.acquire());
    })();
    for (let i = 0; i < 500 && (pool.idle < 1 || later.idle < 1); i += 1) {
      await sleep(10);
      gc();
    }
    assert.deepEqual([pool.idle, later.idle], [1, 1]);
  }
});
