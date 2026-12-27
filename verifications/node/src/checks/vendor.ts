// What a product adds to KMIP, the one that --vendor names: here what no other
// check is near to. The rows of its algorithms are where those of KMIP are, in
// `algorithms`, `objects` and `operations`.
//
// The counterpart of verifications/rust/src/checks/vendor.rs: the same checks,
// in the same order, with the same rows and texts. The cases in files are only
// in the program in Rust (docs/vendor-cases.md).

import { Cosmian, CryptographicAlgorithm, CryptographicUsageMask, Item, Tag } from 'kmipkit';
import * as kit from '../kit.ts';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';

const CURVES = [
  {
    name: 'Ed25519',
    algorithm: CryptographicAlgorithm.ED25519,
    bits: 256,
    curve: Cosmian.RecommendedCurve.CURVE_ED25519,
  },
  {
    name: 'Ed448',
    algorithm: CryptographicAlgorithm.ED448,
    bits: 456,
    curve: Cosmian.RecommendedCurve.CURVE_ED448,
  },
] as const;

async function opaqueOfTheVendor(s: Session): Promise<boolean> {
  const item = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, Cosmian.OpaqueDataType.VENDOR),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, kit.kitBytes(21, 100)),
  );
  const identifier = await kit.register(s, item);
  if (identifier === null) return false;
  const got = await kit.get(s, identifier);
  return got !== null && s.ensure(kit.itemEqual(got, item), `Get returned ${kit.describe(s, got)}`);
}

async function curveOfTheVendor(s: Session, wanted: (typeof CURVES)[number]): Promise<boolean> {
  const pair = await kit.keyPair(
    s,
    wanted.algorithm,
    wanted.bits,
    0,
    CryptographicUsageMask.SIGN,
    CryptographicUsageMask.VERIFY,
  );
  if (pair === null) return false;
  const found = await kit.attribute(s, pair[1], Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS);
  if (found instanceof kit.Failed) return false;
  const curve = kit.childEnumeration(found, Tag.RECOMMENDED_CURVE);
  if (curve === 0) return s.failWrong('the public key has no Recommended Curve');
  return s.ensure(
    curve === wanted.curve,
    `the Recommended Curve is ${s.enumName(Tag.RECOMMENDED_CURVE, curve)}`,
  );
}

export async function run(s: Session): Promise<void> {
  await s.check(
    Area.VENDOR_COSMIAN,
    'Opaque Data Type: Vendor',
    '100 bytes',
    'Register (Opaque Object, Opaque Data Type 0x80123456); Get',
    opaqueOfTheVendor,
  );
  for (const wanted of CURVES) {
    await s.check(
      Area.VENDOR_COSMIAN,
      'Recommended Curve: Curve Ed25519 and Curve Ed448',
      wanted.name,
      'Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key',
      curveOfTheVendor,
      wanted,
    );
  }
  for (const row of ['Those of the product', 'Those of --vendor-cases']) {
    s.notRun(
      Area.VENDOR_CASES,
      row,
      'every case',
      'the requests of the cases',
      'only the program in Rust',
    );
  }
}
