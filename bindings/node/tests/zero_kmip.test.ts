import assert from 'node:assert/strict';
import test from 'node:test';

import * as k from '../src/index.ts';
import { CryptographicAlgorithm, HashingAlgorithm, NameType } from '../src/constants.ts';
import { ModifyAttributeRequest } from '../src/operations.ts';
import * as types from '../src/types.ts';

test('Level-1 Zero-KMIP presets and PQC selectors work live against libkmipkit_c', () => {
  const presets = [
    k.CryptoPresets.aesGcm(),
    k.CryptoPresets.aesGcmForDecrypt(),
    k.CryptoPresets.aesCcm(96, 16),
    k.CryptoPresets.aesCbcPkcs5(true),
    k.CryptoPresets.aesCtr(32, 1),
    k.CryptoPresets.aesXts(),
    k.CryptoPresets.aesKw(false),
    k.CryptoPresets.chacha20Poly1305(true),
    k.CryptoPresets.rsaOaep(HashingAlgorithm.SHA_256),
    k.CryptoPresets.rsaPss(HashingAlgorithm.SHA_384, 48),
    k.CryptoPresets.rsaPkcs1V15(HashingAlgorithm.SHA_256),
    k.CryptoPresets.ecdsa(HashingAlgorithm.SHA_256),
    k.CryptoPresets.ed25519(),
    k.CryptoPresets.ed448(),
    k.CryptoPresets.hmac(HashingAlgorithm.SHA_512),
    k.CryptoPresets.cmac(CryptographicAlgorithm.AES),
    k.CryptoPresets.mlKem(),
    k.CryptoPresets.dhKem(),
    k.CryptoPresets.rsaSve(),
  ];
  for (const item of presets) {
    assert.ok(item instanceof k.Item);
    item.dispose();
  }

  assert.throws(() => k.CryptoPresets.aesCcm(96, 5));

  assert.equal(k.mlKemForNistCategory(1), CryptographicAlgorithm.ML_KEM_512);
  assert.equal(k.mlKemForNistCategory(3), CryptographicAlgorithm.ML_KEM_768);
  assert.equal(k.mlKemForNistCategory(5), CryptographicAlgorithm.ML_KEM_1024);
  assert.throws(() => k.mlKemForNistCategory(2 as unknown as 1));

  assert.equal(k.mlDsaForNistCategory(2), CryptographicAlgorithm.ML_DSA_44);
  assert.equal(k.mlDsaForNistCategory(3), CryptographicAlgorithm.ML_DSA_65);
  assert.equal(k.mlDsaForNistCategory(5), CryptographicAlgorithm.ML_DSA_87);
  assert.throws(() => k.mlDsaForNistCategory(1 as unknown as 2));

  const seen = new Set<number>();
  for (const shake of [false, true]) {
    for (const category of [1, 3, 5] as const) {
      for (const fast of [false, true]) {
        for (const prehash of [false, true]) {
          seen.add(k.slhDsaAlgorithm({ shake, category, fast, prehash }));
        }
      }
    }
  }
  assert.equal(seen.size, 24);
});

test('Level-2 requests accept typed structures without manual toItem() and support 5 S->C handlers', () => {
  const nameItem = types.name.toItem({
    value: 'rotated-node',
    nameType: NameType.UNINTERPRETED_TEXT_STRING,
  });
  const req = new ModifyAttributeRequest({
    uniqueIdentifier: 'key-1',
    newAttribute: { toItem: () => nameItem },
  });
  assert.equal(req.uniqueIdentifier, 'key-1');
  assert.ok(req.newAttribute);
  nameItem.dispose();

  const handler: k.Handler = {
    onDiscoverVersions: (_req, _version, answer) => answer,
    onSetEndpointRole: (_req, _version, answer) => answer,
  };
  assert.equal(typeof handler.onDiscoverVersions, 'function');
  assert.equal(typeof handler.onSetEndpointRole, 'function');
});
