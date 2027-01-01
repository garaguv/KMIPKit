// The common tests (common_cases.test.ts) of the calls that programs use most: those of the cases
// `shortcut_...`.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import * as k from '../src/index.ts';
import { rows, unhex } from './cases.ts';
import { on, refused } from './shortcuts_server.ts';

const { CryptographicAlgorithm, CryptographicUsageMask, KeyPurpose, Tag, WrapMode } = k;
const ENCRYPT = CryptographicUsageMask.ENCRYPT;
const USES = ENCRYPT | CryptographicUsageMask.DECRYPT;

/** ChaCha20-Poly1305 is not of FIPS. */
const notHere = (algorithm: string) => algorithm !== 'AES' && k.fipsState().inUse;

/** The two calls of an algorithm. */
const calls = (sender: k.Client | k.AsyncPool, algorithm: string) =>
  algorithm === 'AES'
    ? {
        encrypt: sender.encryptAesGcm.bind(sender),
        decrypt: sender.decryptAesGcm.bind(sender),
      }
    : {
        encrypt: sender.encryptChaCha20Poly1305.bind(sender),
        decrypt: sender.decryptChaCha20Poly1305.bind(sender),
      };

const algorithmOf = (name: string) =>
  name === 'AES' ? CryptographicAlgorithm.AES : CryptographicAlgorithm.CHACHA20POLY1305;

test('common_shortcut_data_in_one_call', async () => {
  for (const [name] of rows('shortcut_data_in_one_call')) {
    if (notHere(name!)) continue;
    const { client, both } = await on('plain');
    const of = { usage: USES, active: true };
    const make = () => client.createSymmetricKey(algorithmOf(name!), 256, KeyPurpose.ENCRYPT, of);
    const key = (await make()).uniqueIdentifier;
    const other = (await make()).uniqueIdentifier;
    const additionalData = Buffer.from('for 42');
    for (const text of [Buffer.from('a text'), Buffer.alloc(0)]) {
      for (const sender of both) {
        const { encrypt, decrypt } = calls(sender, name!);
        const made = await encrypt(key, text, { additionalData });
        assert.deepEqual(made.key, key);
        assert.deepEqual(
          [made.iv.length, made.data.length, made.tag.length],
          [12, text.length, 16],
        );
        const kept = { key: made.key, iv: made.iv, data: made.data, tag: made.tag };
        assert.deepEqual(await decrypt(kept, { additionalData }), text);
      }
    }
    const { encrypt, decrypt } = calls(client, name!);
    const made = await encrypt(key, Buffer.from('a text'), { additionalData });
    const changed = (part: 'iv' | 'data' | 'tag') => {
      const bytes = Buffer.from(made[part]);
      bytes[0]! ^= 1;
      return { ...made, [part]: bytes };
    };
    const wrong: [k.EncryptedData, Buffer | null][] = [
      [made, null],
      [made, Buffer.from('for 43')],
      [changed('data'), additionalData],
      [changed('iv'), additionalData],
      [changed('tag'), additionalData],
      [{ ...made, key: other }, additionalData],
    ];
    for (const [encrypted, more] of wrong) {
      await assert.rejects(decrypt(encrypted, { additionalData: more }), (error: unknown) => {
        assert.ok(error instanceof k.ServerError);
        assert.equal(error.resultReason, k.ResultReason.CRYPTOGRAPHIC_FAILURE);
        assert.match(error.hint ?? '', /have to be the same/);
        return true;
      });
    }
  }
});

test('common_shortcut_data_of_a_vector', async () => {
  for (const [name, ...row] of rows('shortcut_data_of_a_vector')) {
    if (notHere(name!)) continue;
    const [bytes, iv, additionalData, data, tag, text] = row.map(unhex);
    const { client } = await on('plain');
    const usage = CryptographicUsageMask.DECRYPT;
    const made = await client.registerSymmetricKey(algorithmOf(name!), bytes!, usage, {
      active: true,
    });
    const encrypted = { key: made.uniqueIdentifier, iv: iv!, data: data!, tag: tag! };
    assert.deepEqual(await calls(client, name!).decrypt(encrypted, { additionalData }), text);
  }
});

test('common_shortcut_data_that_is_not_whole', async () => {
  for (const [what, first, second, third] of rows('shortcut_data_that_is_not_whole')) {
    if (what === 'before') {
      const { client } = await on('plain');
      const [iv, tag] = [Buffer.alloc(Number(first)), Buffer.alloc(Number(second))];
      const given = { key: 'a-key', iv, data: Buffer.from('abc'), tag };
      await refused(() => client.decryptAesGcm(given), k.InvalidRequest, third!);
      continue;
    }
    const { client } = await on(first!);
    const key = (await client.createAesKey(256, KeyPurpose.ENCRYPT, { usage: USES, active: true }))
      .uniqueIdentifier;
    const encrypt = () => client.encryptAesGcm(key, Buffer.from('a text'));
    if (what === 'encrypt') {
      await refused(encrypt, k.InvalidResponse, second!);
    } else {
      const made = await encrypt();
      await refused(() => client.decryptAesGcm(made), k.InvalidResponse, second!);
    }
  }
});

test('common_shortcut_data_with_something_else_said', async () => {
  const { client } = await on('plain');
  const of = { usage: USES, active: true };
  const key = (await client.createAesKey(256, KeyPurpose.ENCRYPT, of)).uniqueIdentifier;
  const text = Buffer.from('a text');
  // Only the additional data is taken besides: for who writes no types, the rest changes nothing.
  const ways: Record<string, object> = {
    tag: { authenticatedEncryptionTag: Buffer.alloc(1) },
    nonce: { ivCounterNonce: Buffer.alloc(11) },
    parameters: { cryptographicParameters: k.parameters.aesCbcPkcs5(false) },
    parts: { initIndicator: true },
  };
  for (const [what, named] of rows('shortcut_data_with_something_else_said')) {
    const said = ways[named!]!;
    const made = await client.encryptAesGcm(key, text, what === 'encrypt' ? said : {});
    assert.deepEqual([made.iv.length, made.tag.length], [12, 16]);
    const opened = await client.decryptAesGcm(made, what === 'decrypt' ? said : {});
    assert.deepEqual(opened, text);
  }
});

test('common_shortcut_object_by_its_name', async () => {
  for (const [words, count, one, all] of rows('shortcut_object_by_its_name')) {
    const { client, both } = await on(words!);
    const made: k.Identifier[] = [];
    for (let n = 0; n < Number(count); n++) {
      made.push(
        (await client.createAesKey(256, KeyPurpose.ENCRYPT, { name: 'the name' })).uniqueIdentifier,
      );
    }
    for (const sender of both) {
      if (one === 'refused') {
        await refused(() => sender.findByName('the name'), k.InvalidResponse, '');
        continue;
      }
      const found = await sender.findByName('the name');
      assert.deepEqual(found.one, one === 'yes' ? made[0] : null);
      assert.equal(found.all.length, Number(all));
    }
  }
});

const hashOf = (name: string) =>
  name === '-' ? null : k.HashingAlgorithm[name as keyof typeof k.HashingAlgorithm];

/** The bytes `data` in the server, to derive from. */
async function secret(client: k.Client, kind: k.SecretDataType, data: Buffer) {
  const stored = k.secretData(kind, {
    keyFormatType: k.KeyFormatType.OPAQUE,
    keyMaterial: data,
  });
  const usage = CryptographicUsageMask.DERIVE_KEY;
  return (await client.register(stored, { usage, active: true })).uniqueIdentifier;
}

test('common_shortcut_key_derived', async () => {
  for (const [how, data, salt, more, bits, hash, wanted] of rows('shortcut_key_derived')) {
    const { client } = await on('plain');
    const [length, purpose] = [Number(bits), KeyPurpose.ENCRYPT];
    const options = { hash: hashOf(hash!), active: true };
    let made: k.DeriveKeyResponse;
    if (how === 'hkdf') {
      const key = await secret(client, k.SecretDataType.SEED, unhex(data!));
      const inputs = { salt: unhex(salt!), info: unhex(more!) };
      made = await client.deriveAesKeyHkdf(key, length, purpose, { ...inputs, ...options });
    } else {
      const key = await secret(client, k.SecretDataType.PASSWORD, unhex(data!));
      const iterations = more === '-' ? null : Number(more);
      made = await client.deriveAesKeyPbkdf2(key, length, purpose, unhex(salt!), {
        iterations,
        ...options,
      });
    }
    const { object } = await client.get(made.uniqueIdentifier);
    assert.deepEqual(object.keyBytes(client.version), unhex(wanted!));
    const encrypted = await client.encryptAesGcm(made.uniqueIdentifier, Buffer.from('a text'));
    assert.equal(String(await client.decryptAesGcm(encrypted)), 'a text');
  }
});

test('common_shortcut_attributes_said_twice', async () => {
  const { client } = await on('plain');
  const [wrapping, key] = await twoKeys(client);
  const wrapped = await client.getWrappedKey(key, wrapping);
  const usage = CryptographicUsageMask.DERIVE_KEY;
  const made = await client.createAesKey(256, KeyPurpose.ENCRYPT, { usage, active: true });
  const mask = () => ({
    attributes: new k.Attributes().addUsage(CryptographicUsageMask.DECRYPT),
    active: true,
  });
  const from = [made.uniqueIdentifier, 256, KeyPurpose.ENCRYPT] as const;
  const derived = await client.deriveAesKeyHkdf(...from, { info: Buffer.from('a'), ...mask() });
  const what = [CryptographicAlgorithm.AES, 128, wrapped, wrapping, USES] as const;
  const imported = await client.importWrappedKey('an', ...what, mask());
  const commonAttributes = new k.Attributes().addDateTime(Tag.ACTIVATION_DATE, 1);
  const pair = await client.createEcKeyPair(k.RecommendedCurve.P_256, KeyPurpose.SIGN, {
    commonAttributes,
    active: true,
  });
  for (const [id, wanted] of [
    [derived.uniqueIdentifier, 8],
    [imported.uniqueIdentifier, 8],
    [pair.privateKeyUniqueIdentifier, null],
    [pair.publicKeyUniqueIdentifier, null],
  ] as const) {
    const attributeReferences = [Tag.CRYPTOGRAPHIC_USAGE_MASK, Tag.ACTIVATION_DATE];
    const says = [...(await client.getAttributes(id, { attributeReferences })).attributes];
    const masks = says.filter((item) => item.tag === Tag.CRYPTOGRAPHIC_USAGE_MASK);
    assert.equal(masks.length, 1);
    if (wanted !== null) assert.equal(masks[0]!.value, wanted);
    assert.equal(says.filter((item) => item.tag === Tag.ACTIVATION_DATE).length, 1);
  }
});

test('common_shortcut_key_derived_refused', async () => {
  const purposes = { encrypt: KeyPurpose.ENCRYPT, wrap: KeyPurpose.WRAP, sign: KeyPurpose.SIGN };
  const { client } = await on('plain');
  for (const row of rows('shortcut_key_derived_refused')) {
    const [how, size, more, length, purpose, hash, words] = row;
    const salt = Buffer.alloc(Number(size));
    const given = ['a', Number(length), purposes[purpose as 'wrap']] as const;
    const iterations = more === '-' ? null : Number(more);
    const derive = () =>
      how === 'hkdf'
        ? client.deriveAesKeyHkdf(...given, { salt, hash: hashOf(hash!) })
        : client.deriveAesKeyPbkdf2(...given, salt, { iterations, hash: hashOf(hash!) });
    await refused(derive, k.InvalidRequest, words!);
  }
});

const SIXTEEN = Buffer.from(Array.from({ length: 16 }, (_, n) => n));

/** A key to wrap, without padding too if `how` says it, and one of the bytes 0 to 15 to encrypt and
 * decrypt. */
async function twoKeys(client: k.Client, how?: number) {
  const attributes = new k.Attributes();
  if (how === WrapMode.UNPADDED) {
    attributes.addItem(k.cryptographicParameters(k.parameters.aesKeyWrap(false)));
  }
  const of = { attributes, active: true };
  const wrapping = await client.createAesKey(256, KeyPurpose.WRAP, of);
  const key = await client.registerSymmetricKey(CryptographicAlgorithm.AES, SIXTEEN, USES, {
    active: true,
  });
  return [wrapping.uniqueIdentifier, key.uniqueIdentifier] as const;
}

test('common_shortcut_key_wrapped_with_another', async () => {
  for (const [way] of rows('shortcut_key_wrapped_with_another')) {
    const of = way === '0' ? {} : { how: Number(way) };
    const { client, both } = await on('plain');
    const [wrapping, key] = await twoKeys(client, of.how);
    const [wrapped, again] = [
      await both[0].getWrappedKey(key, wrapping, of),
      await both[1].getWrappedKey(key, wrapping, of),
    ];
    assert.equal(wrapped.length, 24);
    assert.deepEqual(wrapped, again);
    assert.equal(wrapped.indexOf(SIXTEEN), -1);
    const what = [CryptographicAlgorithm.AES, 128, wrapped, wrapping, USES] as const;
    const registered = await client.registerWrappedKey(...what, { ...of, active: true });
    const imported = await client.importWrappedKey('imported', ...what, { ...of, active: true });
    assert.equal(imported.uniqueIdentifier, 'imported');
    for (const id of [registered.uniqueIdentifier, imported.uniqueIdentifier]) {
      const { object } = await client.get(id);
      assert.deepEqual(object.keyBytes(client.version), SIXTEEN);
      const block = object.child(Tag.KEY_BLOCK)!;
      assert.equal(block.child(Tag.CRYPTOGRAPHIC_ALGORITHM)?.value, CryptographicAlgorithm.AES);
      assert.equal(block.child(Tag.CRYPTOGRAPHIC_LENGTH)?.value, 128);
    }
    const text = Buffer.from('a text');
    const encrypted = await client.encryptAesGcm(registered.uniqueIdentifier, text);
    assert.deepEqual(await client.decryptAesGcm({ ...encrypted, key }), text);
  }
});

test('common_shortcut_key_that_is_not_wrapped', async () => {
  for (const [words, why] of [
    ['in-clear', 'without wrapping it'],
    ['another-key', 'and not with'],
    ['another-way', 'and not with AESKeyWrapPadding'],
    ['another-algorithm', 'and not with AES'],
  ] as const) {
    const { client, both } = await on(words);
    const [wrapping, key] = await twoKeys(client);
    for (const sender of both) {
      await refused(() => sender.getWrappedKey(key, wrapping), k.InvalidResponse, why);
    }
  }
  const { client } = await on('plain');
  for (const row of rows('shortcut_key_that_is_not_wrapped')) {
    const [, size, usage, length, kind, words] = row;
    const wrapped = Buffer.alloc(Number(size));
    const what = [CryptographicAlgorithm.AES, Number(length), wrapped, 'a', Number(usage)] as const;
    const of = kind === 'Configuration' ? k.ConfigurationError : k.InvalidRequest;
    await refused(() => client.registerWrappedKey(...what), of, words!);
    await refused(() => client.importWrappedKey('an', ...what), of, words!);
  }
});

test('common_shortcut_certificate_of_a_request', async () => {
  const given = rows('shortcut_certificate_of_a_request');
  const of = (word: string) => given.filter((row) => row[0] === word).map((row) => row[1]!);
  const [text] = of('csr');
  const der = Buffer.from(text!, 'base64');
  const pem = (name: string) => {
    const label = name.replaceAll('_', ' ');
    const body = text!.match(/.{1,64}/g)!.join('\n');
    return Buffer.from(`-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`);
  };
  const good = [...of('label').map(pem), der];
  const { client } = await on('plain');
  for (const csr of good) {
    const made = await client.certifyCsr(csr);
    const got = await client.get(made.uniqueIdentifier);
    assert.equal(got.objectType, k.ObjectType.CERTIFICATE);
    assert.equal(got.object.toDer()[0], 0x30);
  }
  const twice = Buffer.concat([good[0]!, good[0]!]);
  for (const csr of [...of('not').map(unhex), twice, Buffer.concat([der, Buffer.alloc(1)])]) {
    await refused(() => client.certifyCsr(csr), k.ConfigurationError, '');
  }
});

test('common_shortcut_ready_for_post_quantum', async () => {
  const known = (word: string) => (word === '-' ? null : word === 'yes');
  for (const row of rows('shortcut_ready_for_post_quantum')) {
    const [words, says, encapsulation, why] = row;
    const { both } = await on(words!, { groups: 'secp256r1' });
    for (const sender of both) {
      const ready = await sender.postQuantumReadiness();
      assert.deepEqual([ready.ready, ready.connection], [false, false]);
      assert.equal(ready.server, known(says!));
      assert.equal(ready.encapsulation, known(encapsulation!));
      assert.ok(String(ready).startsWith('Not ready for post-quantum'));
      assert.ok(ready.explanation.includes(why!.replaceAll('_', ' ')), ready.explanation);
    }
  }
});
