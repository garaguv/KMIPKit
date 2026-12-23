// The cryptography of this side that is not `node:crypto` itself, against
// published values and against OpenSSL.

import assert from 'node:assert/strict';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { createServer } from 'node:tls';
import { test } from 'node:test';

import { HashingAlgorithm } from 'kmipkit';

import * as local from '../src/local.ts';

const hex = (text: string) => Buffer.from(text, 'hex');

test('AES-CMAC gives the values of RFC 4493', () => {
  const key = hex('2b7e151628aed2a6abf7158809cf4f3c');
  const message = hex(
    '6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51' +
      '30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710',
  );
  for (const [length, expected] of [
    [0, 'bb1d6929e95937287fa37d129b756746'],
    [16, '070a16b46b4d4144f79bdd9dd04a287c'],
    [40, 'dfa66747de9ae63030ca32611497c827'],
    [64, '51f0bebf7e3b9d92fc49741779363cfe'],
  ] as const) {
    assert.equal(local.cmac(key, message.subarray(0, length))?.toString('hex'), expected);
  }
});

test('AES Key Wrap gives the values of RFC 3394 and RFC 5649', () => {
  const kek = hex('000102030405060708090a0b0c0d0e0f');
  const key = hex('00112233445566778899aabbccddeeff');
  const wrapped = '1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5';
  assert.equal(local.aesWrap(kek, key, false)?.toString('hex'), wrapped);
  assert.deepEqual(local.aesUnwrap(kek, hex(wrapped), false), key);
  const other = hex('5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8');
  const padded = '138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a';
  const twenty = hex('c37b7e6492584340bed12207808941155068f738');
  assert.equal(local.aesWrap(other, twenty, true)?.toString('hex'), padded);
  assert.equal(local.aesUnwrap(kek, hex(padded), true), null);
});

test('a certificate, a request and an archive are ones to OpenSSL', () => {
  for (const key of [local.rsaKey(), local.ecKey(local.Curve.P256)]) {
    const read = local.x509FromDer(local.certificate(key, 'a name'));
    assert.ok(read?.verify(read.publicKey) === true && read.checkPrivateKey(key));
    assert.equal(
      local.nameText(read, 'subject'),
      '[countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "a name"]',
    );
    assert.equal(local.nameText(read, 'issuer'), local.nameText(read, 'subject'));
    assert.ok(local.certificateRequest(key, 'a name')!.length > 100);
    const made = local.pkcs12Archive(key, 'a password');
    assert.ok(made?.certificate instanceof X509Certificate);
    // It opens with its password and with no other.
    createServer({ pfx: made.archive, passphrase: 'a password' }).close();
    assert.throws(() => createServer({ pfx: made.archive, passphrase: 'another' }));
  }
});

test('a key is made again from its numbers, and only if they fit together', () => {
  const key = local.rsaKey();
  const number = (name: string) => local.keyNumber(key, name)!;
  const crt = ['factor1', 'factor2', 'exponent1', 'exponent2', 'coefficient1'];
  const numbers = { n: number('n'), e: number('e'), d: number('d') };
  for (const values of [crt.map((name) => number(`rsa-${name}`)), null]) {
    assert.ok(local.rsaPrivate({ ...numbers, crt: values })?.equals(key));
    const wrong = local.small(local.big(numbers.d) - 2n);
    assert.equal(local.rsaPrivate({ ...numbers, d: wrong, crt: values }), null);
  }
  for (const curve of Object.values(local.Curve)) {
    const pair = local.ecKey(curve);
    const again = local.ecPrivate(curve, local.keyNumber(pair, 'priv')!);
    assert.deepEqual(local.publicKeyToDer(again!), local.publicKeyToDer(pair));
    const point = local.ecPublic(curve, local.ecPoint(pair)!);
    assert.deepEqual(local.publicKeyToDer(point!), local.publicKeyToDer(pair));
  }
  const dsa = local.dsaKey();
  const [p, g, x] = ['p', 'g', 'priv'].map((name) => local.big(local.keyNumber(dsa, name)!));
  assert.equal(local.power(g!, x!, p!), local.big(local.keyNumber(dsa, 'pub')!));
  assert.equal(local.keyBits(dsa), 2048);
  const pkcs8 = local.privateKeyToPkcs8(dsa)!;
  assert.ok(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }).equals(dsa));
});

test('what cannot be done says why', () => {
  assert.equal(local.hashed(HashingAlgorithm.MD2, Buffer.alloc(1)), null);
  assert.match(local.whyNot(), /no digest for hashing algorithm/);
});
