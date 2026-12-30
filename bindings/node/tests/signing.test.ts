// Signing with a key of the KMS (docs/platform-keys.md), verified by `node:crypto`, against the server
// of the tests whose signatures are real.

import assert from 'node:assert/strict';
import { constants, createHash, publicEncrypt, verify } from 'node:crypto';
import { after, before, test } from 'node:test';

import { activePair } from './pairs.ts';
import { Server } from './server.ts';
import {
  ConfigurationError,
  CryptographicAlgorithm,
  HashingAlgorithm,
  InvalidResponse,
  KmipKey,
  PaddingMethod,
  Pool,
  ServerError,
} from '../src/index.ts';
import type { SignOptions } from '../src/index.ts';

let server: Server;
let pool: Pool;
before(async () => {
  server = await Server.start();
  pool = await Pool.connect(server.options({ port: (await server.signing())[0] }), 4);
});
after(async () => {
  await pool.close();
  await server.stop();
});

const { EC, ED25519, RSA } = CryptographicAlgorithm;
const HASHES = [
  [HashingAlgorithm.SHA_256, 'sha256'],
  [HashingAlgorithm.SHA_384, 'sha384'],
  [HashingAlgorithm.SHA_512, 'sha512'],
] as const;
const MESSAGES = [Buffer.alloc(0), Buffer.from('a message'), Buffer.alloc((1 << 20) + 1, 7)];
const MESSAGE = MESSAGES[1]!;

const pair = (algorithm: number, length = 0) =>
  pool.use((client) => activePair(client, algorithm, length));
const read = async (algorithm: number, length = 0) =>
  KmipKey.read(pool, ...(await pair(algorithm, length)));

test('a key says the identifier of the private one', async () => {
  for (const [algorithm, length] of [
    [RSA, 2048],
    [EC, 256],
    [ED25519, 0],
  ] as const) {
    const [privateKey, publicKey] = await pair(algorithm, length);
    assert.equal((await KmipKey.read(pool, privateKey, publicKey)).privateKeyId, privateKey);
  }
});

test('an RSA key signs with PKCS #1 v1.5 and PSS', async () => {
  const key = await read(RSA, 2048);
  assert.equal(key.publicKey.asymmetricKeyType, 'rsa');
  for (const [hashingAlgorithm, hash] of HASHES) {
    for (const message of MESSAGES) {
      const digest = createHash(hash).update(message).digest();
      for (const [data, digested] of [[message, false] as const, [digest, true] as const]) {
        const options = { hashingAlgorithm, digested };
        const plain = await key.sign(data, { ...options, paddingMethod: PaddingMethod.PKCS1_V1_5 });
        assert.ok(verify(hash, message, key.publicKey, plain));
        const pss = await key.sign(data, { ...options, paddingMethod: PaddingMethod.PSS });
        const [padding, saltLength] = [constants.RSA_PKCS1_PSS_PADDING, digest.length];
        assert.ok(verify(hash, message, { key: key.publicKey, padding, saltLength }, pss));
      }
    }
  }
});

test('the keys of the three curves sign with each hash', async () => {
  for (const length of [256, 384, 521]) {
    const key = await read(EC, length);
    assert.equal(key.publicKey.asymmetricKeyType, 'ec');
    for (const [hashingAlgorithm, hash] of HASHES) {
      const signature = await key.sign(MESSAGE, { hashingAlgorithm });
      assert.ok(verify(hash, MESSAGE, key.publicKey, signature));
      const digest = createHash(hash).update(MESSAGE).digest();
      const of = await key.sign(digest, { hashingAlgorithm, digested: true });
      assert.ok(verify(hash, MESSAGE, key.publicKey, of));
    }
  }
});

test('an Ed25519 key signs', async () => {
  const key = await read(ED25519);
  for (const message of MESSAGES) {
    const signature = await key.sign(message);
    assert.equal(signature.length, 64);
    assert.ok(verify(null, message, key.publicKey, signature));
  }
});

test('an RSA key decrypts with OAEP', async () => {
  const [rsa, ec] = [await read(RSA, 2048), await read(EC, 256)];
  const { SHA_1, SHA_256, MD5 } = HashingAlgorithm;
  const padding = constants.RSA_PKCS1_OAEP_PADDING;
  for (const [hashingAlgorithm, oaepHash] of [[SHA_1, 'sha1'] as const, ...HASHES]) {
    // The mask of `node:crypto` has the same hash.
    const sealed = publicEncrypt({ key: rsa.publicKey, padding, oaepHash }, MESSAGE);
    assert.deepEqual(await rsa.decrypt(sealed, { hashingAlgorithm }), MESSAGE);
    const maskHashingAlgorithm = hashingAlgorithm === SHA_1 ? SHA_256 : SHA_1;
    await assert.rejects(
      rsa.decrypt(sealed, { hashingAlgorithm, maskHashingAlgorithm }),
      ServerError,
    );
  }
  for (const [key, hashingAlgorithm] of [
    [rsa, MD5],
    [ec, SHA_256],
  ] as const) {
    await assert.rejects(
      key.decrypt(Buffer.alloc(256), { hashingAlgorithm }),
      (error) => error instanceof ConfigurationError && !error.nothingWasSent,
    );
  }
  await assert.rejects(rsa.decrypt(MESSAGE, {} as never), TypeError);
});

test('what would not verify is refused', async () => {
  const [rsa, ec, ed] = [await read(RSA, 2048), await read(EC, 256), await read(ED25519)];
  const [SHA_256, PKCS1] = [HashingAlgorithm.SHA_256, PaddingMethod.PKCS1_V1_5];
  const refused: [key: KmipKey, data: Buffer, options: SignOptions][] = [
    [rsa, MESSAGE, { hashingAlgorithm: HashingAlgorithm.SHA_1, paddingMethod: PKCS1 }],
    [rsa, MESSAGE, { hashingAlgorithm: SHA_256 }],
    [rsa, MESSAGE, {}],
    [rsa, Buffer.alloc(31), { hashingAlgorithm: SHA_256, paddingMethod: PKCS1, digested: true }],
    [ec, MESSAGE, { hashingAlgorithm: SHA_256, paddingMethod: PKCS1 }],
    [ec, MESSAGE, {}],
    [ed, MESSAGE, { hashingAlgorithm: SHA_256 }],
  ];
  for (const [key, data, options] of refused) {
    await assert.rejects(
      key.sign(data, options),
      (error) => error instanceof ConfigurationError && !error.nothingWasSent,
      JSON.stringify(options),
    );
  }
  await assert.rejects(ec.sign('m' as never), TypeError);
  await assert.rejects(ec.sign(MESSAGE, { hash: SHA_256 } as never), TypeError);

  const [[privateKey, publicKey], [other]] = [await pair(EC, 256), await pair(EC, 256)];
  await assert.rejects(KmipKey.read(pool, privateKey, privateKey), /Private Key/);
  const wrong = await KmipKey.read(pool, other, publicKey);
  await assert.rejects(wrong.sign(MESSAGE, { hashingAlgorithm: SHA_256 }), InvalidResponse);
});

test('many calls sign at once with one key', async () => {
  const key = await read(EC, 256);
  await Promise.all(
    Array.from({ length: 60 }, async (_, index) => {
      const message = Buffer.from(String(index));
      const signature = await key.sign(message, { hashingAlgorithm: HashingAlgorithm.SHA_256 });
      assert.ok(verify('sha256', message, key.publicKey, signature));
    }),
  );
});
