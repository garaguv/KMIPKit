// The common tests (common_cases.test.ts) of post-quantum keys: those of the cases `post_quantum_...`
// and `protected_...`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';

import * as k from '../src/index.ts';
import { rows, unhex } from './cases.ts';
import { on, refused, server } from './shortcuts_server.ts';

const { CryptographicUsageMask, KeyFormatType, KeyPurpose, ProtectionLevel, Tag } = k;
const { ValidityIndicator } = k;

/** A new server of post-quantum keys, or null, and the test is skipped, without an OpenSSL that has
 * them. */
async function postQuantum(context: TestContext) {
  const [port] = await server.tell('shortcuts post-quantum', 'shortcuts');
  if (port !== 0) return await on('post-quantum');
  context.skip('openssl has no ML-DSA or ML-KEM');
  return null;
}

function changed(data: Uint8Array): Buffer {
  const other = Buffer.from(data);
  other[0]! ^= 1;
  return other;
}

function toSign(algorithm: number, context: Uint8Array) {
  if (algorithm === 88) return k.parameters.hashMlDsa(algorithm, context);
  const of = algorithm < 63 ? k.parameters.mlDsa : k.parameters.slhDsa;
  return of(algorithm, context);
}

test('common_post_quantum_signatures', async (t) => {
  for (const [algorithm, of, given] of rows('post_quantum_signatures')) {
    const { client } = (await postQuantum(t)) ?? {};
    if (client === undefined) return;
    const pair = await client.createKeyPairOf(Number(algorithm), { active: true });
    const context = unhex(given!);
    const text = Buffer.from('a text');
    const { signatureData } = await client.sign(pair.privateKeyUniqueIdentifier, text, {
      cryptographicParameters: toSign(Number(of), context),
    });
    const signature = signatureData!;
    for (const [message, signed, used, says] of [
      ['a text', signature, context, ValidityIndicator.VALID],
      ['a test', signature, context, ValidityIndicator.INVALID],
      ['a text', changed(signature), context, ValidityIndicator.INVALID],
      ['a text', signature, Buffer.from('other'), ValidityIndicator.INVALID],
    ] as const) {
      const said = await client.signatureVerify(
        pair.publicKeyUniqueIdentifier,
        Buffer.from(message),
        signed,
        { cryptographicParameters: toSign(Number(of), used) },
      );
      assert.equal(said.validityIndicator, says, `${algorithm} ${of} ${message}`);
    }
  }
});

const toDerive = () => new k.Attributes().addUsage(CryptographicUsageMask.DERIVE_KEY).addActive();

async function keyIn(client: k.Client, id: k.Identifier, keyFormatType?: number): Promise<Buffer> {
  const { object } = await client.get(id, { keyFormatType });
  return Buffer.from(object.keyBytes(client.version));
}

async function derived(client: k.Client, secret: k.Identifier): Promise<Buffer> {
  const of = { info: Buffer.from('for two'), active: true };
  const key = await client.deriveAesKeyHkdf(secret, 256, KeyPurpose.ENCRYPT, of);
  return await keyIn(client, key.uniqueIdentifier);
}

test('common_post_quantum_secret_for_two', async (t) => {
  for (const [algorithm, size] of rows('post_quantum_secret_for_two')) {
    const { client } = (await postQuantum(t)) ?? {};
    if (client === undefined) return;
    const pair = await client.createKeyPairOf(Number(algorithm), { active: true });
    const made = await client.encapsulate({
      uniqueIdentifier: pair.publicKeyUniqueIdentifier,
      attributes: toDerive(),
    });
    assert.equal(made.data.length, Number(size));
    const ours = await derived(client, made.uniqueIdentifier);
    const open = async (data: Uint8Array) =>
      await client.decapsulate({
        uniqueIdentifier: pair.privateKeyUniqueIdentifier,
        data,
        attributes: toDerive(),
      });
    const same = await open(made.data);
    assert.deepEqual(await derived(client, same.uniqueIdentifier), ours);
    try {
      const other = await open(changed(made.data));
      assert.notDeepEqual(await derived(client, other.uniqueIdentifier), ours);
    } catch (error) {
      if (!(error instanceof k.ServerError)) throw error;
    }
  }
});

test('common_post_quantum_key_by_its_seed', async (t) => {
  for (const [number, digits, mask, end] of rows('post_quantum_key_by_its_seed')) {
    const { client, both } = (await postQuantum(t)) ?? {};
    if (client === undefined) return;
    const [algorithm, seed, usage] = [Number(number), unhex(digits!), Number(mask)];
    const active = { active: true };
    const pair = await client.createKeyPairOf(algorithm, { seed, active: true });
    const file = await keyIn(client, pair.publicKeyUniqueIdentifier, KeyFormatType.X_509);
    assert.deepEqual(file.subarray(-64), unhex(end!), number);
    const registered = await client.registerPrivateKeySeed(algorithm, seed, usage, active);
    const imported = await client.importPrivateKeySeed('seeded', algorithm, seed, usage, active);
    for (const key of [
      pair.privateKeyUniqueIdentifier,
      registered.uniqueIdentifier,
      imported.uniqueIdentifier,
    ]) {
      for (const sender of both!) assert.deepEqual(await sender.getPrivateKeySeed(key), seed);
    }
  }
  const { client } = (await postQuantum(t)) ?? {};
  if (client === undefined) return;
  const seed = Buffer.from(Array.from({ length: 48 }, (_, at) => at));
  const one = await client.createKeyPairOf(64, { seed });
  const other = await client.createKeyPairOf(64, { seed });
  assert.deepEqual(
    await keyIn(client, one.publicKeyUniqueIdentifier),
    await keyIn(client, other.publicKeyUniqueIdentifier),
  );
  assert.equal(await client.getPrivateKeySeed(one.privateKeyUniqueIdentifier), null);
});

/** That nothing was sent, and that what is said has no seed. */
async function said(call: () => Promise<unknown>, words: string) {
  const seen = async () => {
    try {
      await call();
    } catch (error) {
      assert.doesNotMatch(`${String(error)} ${JSON.stringify(error)}`, /abab|171, ?171/i);
      throw error;
    }
  };
  await refused(seen, k.InvalidRequest, words);
}

test('common_post_quantum_seed_refused', async () => {
  const { client } = await on('3.0');
  for (const [what, number, size, mask, words] of rows('post_quantum_seed_refused')) {
    const [algorithm, seed, usage] = [
      Number(number),
      Buffer.alloc(Number(size), 171),
      Number(mask),
    ];
    if (what !== 'key') {
      await said(async () => await client.createKeyPairOf(algorithm, { seed }), words!);
    }
    if (what !== 'pair') {
      const register = async () => await client.registerPrivateKeySeed(algorithm, seed, usage);
      await said(register, words!);
      const bring = async () => await client.importPrivateKeySeed('a', algorithm, seed, usage);
      await said(bring, words!);
    }
  }
  const before = (await on('plain')).client;
  const seed = Buffer.alloc(32, 171);
  const sign = CryptographicUsageMask.SIGN;
  for (const call of [
    async () => await before.createKeyPairOf(61, { seed }),
    async () => await before.registerPrivateKeySeed(61, seed, sign),
    async () => await before.importPrivateKeySeed('a', 61, seed, sign),
    async () => await before.getPrivateKeySeed('a'),
  ]) {
    await said(call, 'KMIP 2.1');
  }
  const short = (await on('3.0,short-seed')).client;
  const key = (await short.registerPrivateKeySeed(61, seed, sign)).uniqueIdentifier;
  await refused(() => short.getPrivateKeySeed(key), k.InvalidResponse, 'has 32 bytes');
});

test('common_post_quantum_key_in_a_file', async (t) => {
  for (const [number, publicUse, privateUse] of rows('post_quantum_key_in_a_file')) {
    const { client } = (await postQuantum(t)) ?? {};
    if (client === undefined) return;
    const pair = await client.createKeyPairOf(Number(number));
    const named = pair.publicKeyUniqueIdentifier;
    const whole = await keyIn(client, named, KeyFormatType.X_509);
    const file = (await client.get(named, { keyFormatType: KeyFormatType.RAW })).object.toPem();
    assert.ok(file.startsWith('-----BEGIN PUBLIC KEY-----\n'), file);
    const secret = await keyIn(client, pair.privateKeyUniqueIdentifier, KeyFormatType.PKCS_8);
    const key = await client.registerPublicKey(Buffer.from(file), Number(publicUse));
    const other = await client.registerPrivateKey(secret, Number(privateUse));
    for (const each of [key, other]) {
      const says = await client.getAttributes(each.uniqueIdentifier, {
        attributeReferences: [Tag.CRYPTOGRAPHIC_ALGORITHM],
      });
      const own = [...says.attributes].find((item) => item.tag === Tag.CRYPTOGRAPHIC_ALGORITHM);
      assert.equal(own?.value, Number(number));
    }
    assert.deepEqual(await keyIn(client, key.uniqueIdentifier, KeyFormatType.X_509), whole);
  }
});

test('common_protected_for_years', async () => {
  const make = async (client: k.Client, years: number, level: number) => {
    const attributes = new k.Attributes().addProtection(years, level);
    const of = { attributes, active: true };
    return (await client.createAesKey(256, KeyPurpose.ENCRYPT, of)).uniqueIdentifier;
  };
  const { client, both } = await on('plain');
  for (const [what, years, given, seconds] of rows('protected_for_years')) {
    if (what === 'not') {
      const many = async () => await make(client, Number(years), ProtectionLevel.HIGH);
      await said(many, `1 to 136 years, and not for ${years!}`);
      continue;
    }
    const level = Number(given);
    const key = await make(client, Number(years), level);
    const kept = { period: Number(seconds), level, quantumSafe: true, unread: [] };
    for (const sender of both) assert.deepEqual(await sender.getProtection(key), kept);
  }
  const attributes = new k.Attributes().addInteger(Tag.NIST_SECURITY_CATEGORY, 5);
  const category = async () => await client.createAesKey(256, KeyPurpose.ENCRYPT, { attributes });
  await said(category, 'KMIP 2.1');
  const drops = (await on('drops-protection')).client;
  const dropped = await drops.getProtection(await make(drops, 13, ProtectionLevel.HIGH));
  assert.deepEqual(dropped, { period: null, level: null, quantumSafe: null, unread: [] });
  const other = await on('another-type');
  const key = await make(other.client, 13, ProtectionLevel.HIGH);
  const unread = [Tag.PROTECTION_PERIOD];
  const kept = { period: null, level: ProtectionLevel.HIGH, quantumSafe: true, unread };
  for (const sender of other.both) assert.deepEqual(await sender.getProtection(key), kept);
  const refuses = (await on('refuses-protection')).client;
  await refused(
    async () => await make(refuses, 13, ProtectionLevel.HIGH),
    k.ServerError,
    'not so safe',
  );
});
