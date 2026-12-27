// What a product adds to KMIP, the one that --vendor names: here what no other
// check is near to. The rows of its algorithms are where those of KMIP are, in
// `algorithms`, `objects` and `operations`.
//
// The counterpart of verifications/rust/src/checks/vendor.rs: the same checks,
// in the same order, with the same rows and texts. The cases in files are only
// in the program in Rust (docs/vendor-cases.md).

import {
  Attributes,
  Cosmian,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  Item,
  Tag,
} from 'kmipkit';
import * as kit from '../kit.ts';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { checked, ensure, need, step } from './envelope.ts';
import { locate, text } from './operations.ts';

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

/** A new key with a tag that no other object has, and the tag. */
async function tagged(s: Session): Promise<[string, string]> {
  const tag = s.newName();
  const key = need(await kit.createAes(s, 256, kit.CIPHER_USAGE));
  // Its value is a JSON array of texts.
  const attribute = Item.vendorAttribute(Cosmian.Attribute.TAG, JSON.stringify([tag]));
  await step(s, 'Add Attribute', (c) => c.addAttribute(key, attribute));
  return [key, tag];
}

/** The tag of an object as the server gives it; empty if it has none. */
async function tagOf(s: Session, key: string): Promise<string> {
  const wanted = { attributeReferences: [Cosmian.Attribute.TAG] };
  const answer = await step(s, 'Get Attributes', (c) => c.getAttributes(key, wanted));
  return String(answer.attributes?.vendorAttribute(Cosmian.Attribute.TAG)?.value ?? '');
}

async function withTheTag(s: Session, tag: string): Promise<(string | null)[]> {
  const wanted = new Attributes().addVendorAttribute(Cosmian.Attribute.TAG, JSON.stringify([tag]));
  return (need(await locate(s, wanted)).uniqueIdentifiers ?? []).map(text);
}

async function tagSet(s: Session): Promise<void> {
  const [key, tag] = await tagged(s);
  const read = await tagOf(s, key);
  ensure(s, read.includes(tag), `Get Attributes returned ${read}, without the tag ${tag}`);
  const found = await withTheTag(s, tag);
  const what = `Locate by the tag found ${found.length} objects, and not the key alone`;
  ensure(s, found.length === 1 && found[0] === key, what);
}

async function tagDeleted(s: Session): Promise<void> {
  const [key, tag] = await tagged(s);
  await step(s, 'Delete Attribute', (c) => c.deleteAttribute(key, Cosmian.Attribute.TAG));
  const read = await tagOf(s, key);
  ensure(s, !read.includes(tag), `Get Attributes returned ${read} after Delete Attribute`);
  const found = await withTheTag(s, tag);
  ensure(s, found.length === 0, 'Locate by the tag finds the key after Delete Attribute');
}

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
    'Vendor Attribute: tag',
    'set, read and located by',
    'Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its ' +
      'name; Locate, by its value, which must find the key and nothing else',
    checked(tagSet),
  );
  await s.check(
    Area.VENDOR_COSMIAN,
    'Vendor Attribute: tag',
    'deleted',
    'Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its ' +
      'name; Get Attributes, by its name, and Locate, by its value, which must find ' +
      'nothing',
    checked(tagDeleted),
  );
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
