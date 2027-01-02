// The check of the private keys a server returns, without a server.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { CryptographicAlgorithm, Item, KeyFormatType, Tag, Version } from 'kmipkit';

import { privateOf } from '../src/checks/objects.ts';
import { Session, TTLV_TLS } from '../src/harness.ts';
import * as kit from '../src/kit.ts';
import * as local from '../src/local.ts';

// It connects when a step needs the server, and none does.
const read = (block: Item) =>
  privateOf(new Session({ version: Version.V2_1, transport: TTLV_TLS }), block);

test('a private key of another public key is not accepted, with the CRT values and without', () => {
  const number = (name: string) => local.big(local.keyNumber(local.rsaKey(), name)!);
  const block = (d: bigint, crt: boolean) => {
    const material = Item.structure(
      Tag.KEY_MATERIAL,
      Item.bigInteger(Tag.MODULUS, number('n')),
      Item.bigInteger(Tag.PRIVATE_EXPONENT, d),
      Item.bigInteger(Tag.PUBLIC_EXPONENT, number('e')),
    );
    if (crt) {
      material.add(Item.bigInteger(Tag.P, number('rsa-factor1')));
      material.add(Item.bigInteger(Tag.Q, number('rsa-factor2')));
      material.add(Item.bigInteger(Tag.PRIME_EXPONENT_P, number('rsa-exponent1')));
      material.add(Item.bigInteger(Tag.PRIME_EXPONENT_Q, number('rsa-exponent2')));
      material.add(Item.bigInteger(Tag.CRT_COEFFICIENT, number('rsa-coefficient1')));
    }
    const format = KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY;
    return kit.makeTransparentBlock(format, material, CryptographicAlgorithm.RSA, 2048);
  };
  for (const crt of [true, false]) {
    assert.ok(read(block(number('d'), crt))?.equals(local.rsaKey()));
    assert.equal(read(block(number('d') - 2n, crt)), null);
  }
});

test('a private key is read as its format says', () => {
  const sec1 = local.ecKey(local.Curve.P256).export({ format: 'der', type: 'sec1' });
  const of = (format: number, der: Buffer) =>
    read(kit.makeKeyBlock(format, der, CryptographicAlgorithm.EC, 256));
  assert.ok(of(KeyFormatType.ECPRIVATEKEY, sec1));
  assert.equal(of(KeyFormatType.PKCS_8, sec1), null);
  // Another private number (its last byte), with the same public point.
  const wrong = Buffer.from(sec1);
  wrong[38]! ^= 1;
  assert.equal(of(KeyFormatType.ECPRIVATEKEY, wrong), null);
});
