// The common tests (common_cases.test.ts) of an AES key that two sides have from a KEM.

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import {
  AsyncPool,
  Attributes,
  BlockCipherMode,
  Client,
  CreateKeyPairRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  KmipError,
  type Left,
  ObjectType,
  type Options,
  Tag,
  Version,
} from '../src/index.ts';
import { rows, unhex } from './cases.ts';
import { closing, Server } from './server.ts';

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

async function to(script: string): Promise<Options> {
  const [port] = await server.tell(`script ${script}`, 'script');
  const version = script.startsWith('KEM') ? Version.V3_0 : Version.V2_1;
  return server.options({ port: port!, version });
}

const sent = async (options: Options, operation: string) =>
  Number((await server.tell(`sent ${String(options.port)} ${operation}`, 'sent'))[0]);

/** An ML-KEM pair, active: the public key and the private one. */
async function pair(client: Client) {
  const agrees = () => new Attributes().addUsage(CryptographicUsageMask.KEY_AGREEMENT);
  const request = new CreateKeyPairRequest({
    commonAttributes: new Attributes().addEnumeration(
      Tag.CRYPTOGRAPHIC_ALGORITHM,
      CryptographicAlgorithm.ML_KEM_768,
    ),
    privateKeyAttributes: agrees(),
    publicKeyAttributes: agrees(),
  });
  const made = await client.send(request);
  const ids = [made.publicKeyUniqueIdentifier, made.privateKeyUniqueIdentifier] as const;
  for (const id of ids) await client.activate(id);
  return ids;
}

const HOW = {
  cryptographicParameters: {
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    blockCipherMode: BlockCipherMode.GCM,
    tagLength: 16,
  },
  ivCounterNonce: Buffer.alloc(12, 7),
};

test('common_kem_key_the_same_on_both_sides', async () => {
  for (const [script, long, told] of rows('kem_key_the_same_on_both_sides')) {
    const [options, bits, information] = [await to(script!), Number(long), unhex(told!)];
    const client = closing(await Client.connect(options));
    const pool = closing(await AsyncPool.connect(options, 1));
    const [publicKey, privateKey] = await pair(client);
    let destroyed = 0;
    for (const on of [client, pool]) {
      const from = await on.encapsulateAesKey(publicKey, bits, information);
      const at = await on.decapsulateAesKey(privateKey, from.encapsulated, bits, information);
      assert.deepEqual([from.left, at.left, at.encapsulated.length], [[], [], 0]);
      assert.deepEqual(from.kemKey, publicKey);
      assert.notDeepEqual(from.key, at.key);
      const said = await client.encrypt(from.key, Buffer.from('an order'), HOW);
      const { authenticatedEncryptionTag } = said;
      const heard = await client.decrypt(at.key, said.data, {
        ...HOW,
        authenticatedEncryptionTag,
      });
      assert.equal(heard.data!.toString(), 'an order');
      destroyed += 2;
      assert.equal(await sent(options, 'Destroy'), destroyed);
    }
  }
});

test('common_kem_key_of_fixed_bytes', async () => {
  for (const [script, long, told, sealed] of rows('kem_key_of_fixed_bytes')) {
    const client = closing(await Client.connect(await to(script!)));
    const [, privateKey] = await pair(client);
    const given = Buffer.alloc(1088, 7);
    const got = await client.decapsulateAesKey(privateKey, given, Number(long), unhex(told!));
    const said = await client.encrypt(got.key, Buffer.from('an order'), HOW);
    const all = Buffer.concat([said.data!, said.authenticatedEncryptionTag!]);
    assert.equal(all.toString('hex'), sealed);
  }
});

test('common_kem_key_says_what_is_left', async () => {
  for (const [script, ends, types] of rows('kem_key_says_what_is_left')) {
    const client = closing(await Client.connect(await to(script!)));
    const [publicKey] = await pair(client);
    const asked = client.encapsulateAesKey(publicKey, 256, Buffer.from('orders'));
    let left: readonly Left[] = [];
    if (ends === 'key') {
      ({ left } = await asked);
    } else {
      await assert.rejects(asked, (failed) => {
        assert.ok(failed instanceof KmipError && failed.values?.interrupted);
        ({ left } = failed.values);
        return failed.values.mayRepeat === (left.length === 0);
      });
    }
    for (const each of left) {
      assert.ok(each.object !== null && each.sure && each.why !== '');
      assert.ok(each.name?.startsWith('kmipkit-kem-'));
    }
    const expected = types === '-' ? [] : [ObjectType.SECRET_DATA];
    assert.deepEqual(
      left.map((each) => each.objectType),
      expected,
    );
  }
});

test('common_kem_key_refused_before_sending', async () => {
  for (const [script, long, told, zeros, who] of rows('kem_key_refused_before_sending')) {
    const options = await to(script!);
    const client = closing(await Client.connect(options));
    const [bits, information] = [Number(long), unhex(told!)];
    const nothing = (refused: unknown) => refused instanceof KmipError && refused.nothingWasSent;
    const given = Buffer.alloc(Number(zeros));
    await assert.rejects(client.decapsulateAesKey('key', given, bits, information), nothing);
    if (who === 'both') {
      await assert.rejects(client.encapsulateAesKey('key', bits, information), nothing);
    }
    const orders = Buffer.from('orders');
    await assert.rejects(client.encapsulateAesKey('key', 256, orders, { usage: 0 }), RangeError);
    assert.equal(await sent(options, 'Encapsulate'), 0);
    assert.equal(await sent(options, 'Decapsulate'), 0);
  }
});
