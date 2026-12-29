// Signing tokens (docs/jwt.md), verified by `node:crypto` from the JWK Set alone, against the server
// of the tests whose signatures are real.

import assert from 'node:assert/strict';
import type { JsonWebKey } from 'node:crypto';
import { constants, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { closing, ROOT, Server } from './server.ts';
import { activePair } from './pairs.ts';
import type { Item } from '../src/index.ts';
import {
  AsyncPool,
  Attributes,
  byok,
  Client,
  Cloud,
  ConfigurationError,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  Envelope,
  Id,
  IdKind,
  InvalidResponse,
  JwsKey,
  jwkSet,
  KeyFormatType,
  KmipKey,
  Operation,
  Pool,
  privateKey as privateKeyOf,
  publicKey as publicKeyOf,
  Refused,
  revocationReason,
  RevocationReasonCode,
  Tag,
  Version,
} from '../src/index.ts';

let server: Server;
let client: Client;
let port: number;
before(async () => {
  server = await Server.start();
  [port] = await server.signing();
  client = await Client.connect(server.options({ port }));
});
after(async () => {
  await client.close();
  await server.stop();
});

const base64url = (text: string) => Buffer.from(text).toString('base64url');

/** What a receiver does: the key of the `kid` of the token, with the algorithm that key says. */
function verified(jwks: string, token: string): boolean {
  const [header, claims, signature] = token.split('.') as [string, string, string];
  const { kid } = JSON.parse(Buffer.from(header, 'base64url').toString()) as { kid: string };
  const { keys } = JSON.parse(jwks) as { keys: (JsonWebKey & { kid: string; alg: string })[] };
  const jwk = keys.find((each) => each.kid === kid)!;
  assert.equal(jwk['use'], 'sig');
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const pss = {
    padding: constants.RSA_PKCS1_PSS_PADDING,
    saltLength: Number(jwk.alg.slice(2)) / 8,
  };
  return verify(
    jwk.alg === 'EdDSA' ? null : `sha${jwk.alg.slice(2)}`,
    Buffer.from(`${header}.${claims}`),
    { key, dsaEncoding: 'ieee-p1363', ...(jwk.alg.startsWith('PS') ? pss : {}) },
    Buffer.from(signature, 'base64url'),
  );
}

const { EC, ED25519, ED448, RSA } = CryptographicAlgorithm;
const PAIRS: [algorithm: number, length: number, names: string[]][] = [
  [EC, 256, ['ES256']],
  [EC, 384, ['ES384']],
  [EC, 521, ['ES512']],
  [ED25519, 0, ['EdDSA']],
  [ED448, 0, ['EdDSA']],
  [RSA, 2048, ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']],
];
for (const [algorithm, length, names] of PAIRS) {
  test(`node:crypto verifies ${names.join(', ')} of ${String(length)} bits`, async () => {
    const [privateKey, publicKey] = await activePair(client, algorithm, length);
    assert.equal((await JwsKey.read(client, publicKey)).algorithm, names[0]);
    for (const name of names) {
      const key = await JwsKey.read(client, publicKey, name);
      assert.equal(key.algorithm, name);
      const jwks = jwkSet([key, key]);
      assert.equal(jwks, `{"keys":[${key.jwk}]}`);
      const header = base64url(`{"alg":"${name}","kid":"${key.kid}"}`);
      const signed = `${header}.${base64url('{"sub":"ana"}')}`;
      const signature = await key.sign(client, privateKey, Buffer.from(signed));
      const end = signature.toString('base64url');
      assert.ok(verified(jwks, `${signed}.${end}`), name);
      assert.ok(!verified(jwks, `${header}.${base64url('{"sub":"eva"}')}.${end}`), name);
    }
  });
}

test('what would not verify is refused', async () => {
  const [privateKey, publicKey] = await activePair(client, EC, 256);
  const [other] = await activePair(client, EC, 256);
  const [, weak] = await activePair(client, RSA, 1024);
  const refused = async (made: Promise<unknown>, message: RegExp) => {
    await assert.rejects(
      made,
      (error) => error instanceof ConfigurationError && message.test(error.message),
    );
  };
  await refused(JwsKey.read(client, privateKey), /is a Private Key/);
  await refused(JwsKey.read(client, weak), /1024 bits/);
  await refused(JwsKey.read(client, publicKey, 'HS256'), /HS256/);
  const key = await JwsKey.read(client, publicKey);
  await assert.rejects(key.sign(client, other, Buffer.from('a.b')), InvalidResponse);
  await assert.rejects(key.sign(client, privateKey, 'a.b' as never), TypeError);
  assert.throws(() => jwkSet(['a key' as never]), TypeError);
  assert.equal(jwkSet([]), '{"keys":[]}');
});

test('the copy of what is signed is erased', async (t) => {
  const [privateKey, publicKey] = await activePair(client, EC, 256);
  const key = await JwsKey.read(client, publicKey);
  const from = t.mock.method(Buffer, 'from');
  const input = new TextEncoder().encode('a.token');
  await key.sign(client, privateKey, input);
  const copies = from.mock.calls.filter((call) => call.arguments[0] === (input as never));
  assert.deepEqual(
    copies.map(({ result }) => result),
    [Buffer.alloc(input.length)],
  );
});

test('many tokens are signed at once with one key', async () => {
  const [privateKey, publicKey] = await activePair(client, EC, 256);
  const key = await JwsKey.read(client, publicKey);
  const others = [1, 2].map(() => Client.connect(server.options({ port })));
  const clients = (await Promise.all(others)).map((each) => closing(each));
  const header = base64url(`{"alg":"ES256","kid":"${key.kid}"}`);
  await Promise.all(
    Array.from({ length: 30 }, async (_, index) => {
      const signed = `${header}.${base64url(`{"jti":${String(index)}}`)}`;
      const signature = await key.sign(clients[index % 2]!, privateKey, Buffer.from(signed));
      assert.ok(verified(jwkSet([key]), `${signed}.${signature.toString('base64url')}`));
    }),
  );
});

test('a reference that a server of KMIP 3.0 gave is taken back', async () => {
  const options = server.options({
    port: await server.another('references'),
    versions: [Version.V3_0],
  });
  const pool = closing(await AsyncPool.connect(options, 2));
  const { privateKeyUniqueIdentifier: privateKey, publicKeyUniqueIdentifier: publicKey } =
    await pool.createKeyPair(EC, 256, {
      usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
    });
  assert.ok(privateKey instanceof Id && privateKey.kind === IdKind.REFERENCE);
  await pool.activate(privateKey);
  const { uniqueIdentifier: key } = await pool.createAesKey(256, {
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  await pool.activate(key);
  const one = closing(await Client.connect(options));

  await (await JwsKey.read(one, publicKey)).sign(one, privateKey, Buffer.from('a.b'));
  const keys = closing(await Pool.connect(options, 1));
  assert.deepEqual((await KmipKey.read(keys, privateKey, publicKey)).privateKeyId, privateKey);
  const envelope = closing(new Envelope(key));
  assert.deepEqual(envelope.key, key);
  await envelope.accept(key);
  const sealed = await envelope.seal(one, Buffer.from('a'), Buffer.from('c'));
  assert.equal((await envelope.open(one, sealed, Buffer.from('c'))).toString(), 'a');

  const reason = revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
  await assert.rejects(one.retire(Id.placeholder(), reason), /a message of its own/);
  assert.deepEqual((await one.retire(key, reason)).uniqueIdentifier, key);
  assert.deepEqual((await pool.retire(privateKey, reason)).uniqueIdentifier, privateKey);
});

test('common_key_error_after_the_server_was_asked', async () => {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const { uniqueIdentifier } = await client.createAesKey(256, { usage });
  await client.activate(uniqueIdentifier);
  const tooLong = 'a'.repeat(1025);
  const [data, none] = [Buffer.from('data'), Buffer.from('none')];
  const envelope = closing(new Envelope(uniqueIdentifier));
  const other = closing(new Envelope(tooLong));
  const sealed = await envelope.seal(client, data, none);
  const says = (nothingWasSent: boolean) => (error: unknown) =>
    error instanceof ConfigurationError && error.nothingWasSent === nothingWasSent;
  await assert.rejects(JwsKey.read(client, uniqueIdentifier), says(false));
  await assert.rejects(envelope.rewrap(client, sealed, tooLong), says(false));
  await assert.rejects(byok.wrap(client, uniqueIdentifier, Cloud.AWS, none), says(true));
  await assert.rejects(other.seal(client, data, none), says(true));
});

test('common_later_request_refused', async () => {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const { uniqueIdentifier } = await client.createAesKey(256, { usage });
  await client.activate(uniqueIdentifier);
  const envelope = closing(new Envelope(uniqueIdentifier));
  const sealed = await envelope.seal(client, Buffer.from('data'), Buffer.from('none'));
  const reason = revocationReason(RevocationReasonCode.SUPERSEDED);
  const says = (nothingWasSent: boolean) => (error: unknown) =>
    error instanceof Refused &&
    error.message.includes('not now') &&
    error.nothingWasSent === nothingWasSent;
  await client.setRequestHook((message) => {
    const asked = message.find(Tag.OPERATION)?.getEnumeration();
    return asked === Operation.DESTROY || asked === Operation.ENCRYPT
      ? { refuse: 'not now' }
      : 'send';
  });
  try {
    await assert.rejects(envelope.rewrap(client, sealed, uniqueIdentifier), says(false));
    await assert.rejects(client.retire(uniqueIdentifier, reason), says(false));
    await assert.rejects(client.destroy(uniqueIdentifier), says(true));
  } finally {
    await client.setRequestHook(null);
  }
});

test('common_jwt_vectors', async () => {
  const lines = readFileSync(join(ROOT, 'docs/jwt/vectors.txt'), 'utf8').split(/\r?\n/);
  let signed = 0;
  for (const line of lines) {
    const [, algorithm, kid, privateKey, publicKey, input, signature] = line.split(' ');
    if (line === '' || line.startsWith('#') || privateKey === '-') continue;
    const kinds = {
      RS: CryptographicAlgorithm.RSA,
      ES: CryptographicAlgorithm.ECDSA,
      Ed: CryptographicAlgorithm.ED25519,
    };
    const block = (keyFormatType: KeyFormatType, key: string) => ({
      keyFormatType,
      keyMaterial: Buffer.from(key, 'hex'),
      cryptographicAlgorithm: kinds[algorithm!.slice(0, 2) as keyof typeof kinds],
      cryptographicLength: 256,
    });
    const register = async (object: Item, use: number) => {
      const attributes = new Attributes().addCryptographicUsageMask(use);
      const { uniqueIdentifier } = await client.register(object, { attributes });
      await client.activate(uniqueIdentifier);
      return String(uniqueIdentifier);
    };
    const shown = publicKeyOf(block(KeyFormatType.X_509, publicKey!));
    const kept = privateKeyOf(block(KeyFormatType.PKCS_8, privateKey!));
    const its = await register(shown, CryptographicUsageMask.VERIFY);
    const own = await register(kept, CryptographicUsageMask.SIGN);
    const key = await JwsKey.read(client, its);
    assert.deepEqual([key.algorithm, key.kid], [algorithm, kid]);
    const made = (await key.sign(client, own, Buffer.from(input!))).toString('base64url');
    assert.equal(made === signature, !algorithm!.startsWith('ES'), line);
    signed += 1;
  }
  assert.equal(signed, 4);
});
