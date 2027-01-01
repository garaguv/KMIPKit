// What touches no network: names, items, attributes, structures and the
// three encodings.

import assert from 'node:assert/strict';
import { mock, test } from 'node:test';
import { inspect } from 'node:util';

import './server.ts';
import * as k from '../src/index.ts';
import { inBraces } from '../src/item.ts';
import { objectTypeOf } from '../src/named.ts';
import { addon } from '../src/native.ts';
import { Keep, waitToC } from '../src/convert.ts';
import { milliseconds } from '../src/values.ts';

const { Attributes, Encoding, Item, ItemType, Tag, Version } = k;
const USAGE = k.CryptographicUsageMask.ENCRYPT | k.CryptographicUsageMask.DECRYPT;

test('names and numbers', () => {
  assert.equal(k.tagName(Tag.UNIQUE_IDENTIFIER), 'Unique Identifier');
  assert.equal(k.tagName(0x54ffff), null);
  assert.equal(k.valueName(Tag.STATE, k.State.ACTIVE), 'Active');
  assert.equal(k.valueName(Tag.STATE, 0x7777), null);
  assert.equal(k.statusName(k.Status.TIMEOUT), 'TIMEOUT');
  assert.equal(k.statusName(9999), null);
  assert.equal(k.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, USAGE), 'Encrypt | Decrypt');
  assert.equal(k.maskDescribe(Tag.STATE, 1), null);
  assert.equal(k.tagInVersion(Tag.CERTIFICATE_LINK, Version.V3_0), true);
  assert.equal(k.tagInVersion(Tag.CERTIFICATE_LINK, Version.V2_0), false);
  assert.equal(k.versionName(Version.V2_1), '2.1');
  assert.equal(k.versionName(0x104), '1.4');
  assert.equal(k.enumName(k.State, k.State.PRE_ACTIVE), 'PRE_ACTIVE');
  assert.ok(k.vendorProducts().includes('Cosmian KMS'));
  const tag = k.vendorTags('cosmian').find((e) => e.wireName === 'CertificateAttributes');
  assert.deepEqual(tag, {
    value: k.vendorTag('Cosmian KMS', 'CertificateAttributes'),
    name: 'Certificate Attributes',
    wireName: 'CertificateAttributes',
    itemType: k.ItemType.STRUCTURE,
    enumeration: null,
    tags: [],
    since: '5.30.0',
    introduced: false,
    until: null,
  });
  const value = k.vendorValues('cosmian').find((e) => e.wireName === 'GCMSIV');
  assert.equal(value?.enumeration, 'Block Cipher Mode');
  assert.deepEqual(value?.tags, [k.Tag.BLOCK_CIPHER_MODE]);
  assert.deepEqual(k.vendorTags('no such product'), []);
  assert.equal(k.vendorProduct('cosmian'), k.Cosmian.PRODUCT);
  assert.equal(k.vendorProduct('nobody'), null);
  assert.equal(
    k.vendorTag(k.Cosmian.PRODUCT, 'CertificateAttributes'),
    k.Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
  );
});

test('items are built and read, and a child is a copy', () => {
  const parameters = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.BLOCK_CIPHER_MODE, k.BlockCipherMode.GCM),
    Item.integer(Tag.TAG_LENGTH, 16),
  );
  assert.equal(parameters.type, ItemType.STRUCTURE);
  assert.equal(parameters.length, 2);
  assert.equal(parameters.child(Tag.BLOCK_CIPHER_MODE)?.getEnumeration(), k.BlockCipherMode.GCM);
  assert.equal(parameters.child(Tag.BLOCK_CIPHER_MODE)?.getInteger(), null);
  assert.equal(parameters.at(-1)?.value, 16);
  assert.equal(parameters.at(2), undefined);
  assert.ok(parameters.find(Tag.TAG_LENGTH)?.equals(Item.integer(Tag.TAG_LENGTH, 16)));
  assert.equal(
    String(parameters),
    '<Item CryptographicParameters={BlockCipherMode=GCM, TagLength=16}>',
  );
  assert.equal(inspect(parameters), String(parameters));
  // The highest bit makes the Integer negative.
  const mask = Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, 0x80000001);
  assert.equal(String(mask), '<Item CryptographicUsageMask=Sign|0x80000000>');
  const negative = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, -1);
  assert.equal(String(negative), '<Item CryptographicLength=-1>');
  const outer = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION, parameters);
  const inner = outer.at(0)!;
  inner.add(Item.integer(Tag.IV_LENGTH, 96));
  assert.deepEqual([inner.length, outer.at(0)!.length], [3, 2]);
  const length = Item.integer(Tag.TAG_LENGTH, 12);
  assert.equal(Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS, length, length).length, 2);
  // What is nested deeper than what is read is not added; a message has less.
  let deepest = Item.structure(Tag.ATTRIBUTE_VALUE);
  for (let level = 1; level < 128; level += 1) {
    if (level === 64) assert.ok(Item.decode(deepest.encode()).equals(deepest));
    deepest = Item.structure(Tag.ATTRIBUTE_VALUE, deepest);
  }
  assert.throws(() => deepest.encode(), /deeper than 64 levels/);
  assert.throws(() => Item.structure(Tag.ATTRIBUTE_VALUE, deepest), /nested too deep/);
  assert.equal(length.value, 12);
  assert.throws(() => length.add(Item.integer(Tag.TAG_LENGTH, 1)));
  assert.deepEqual(
    [...parameters].map((each) => each.tag),
    [Tag.BLOCK_CIPHER_MODE, Tag.TAG_LENGTH],
  );
});

test('every type of item', () => {
  assert.equal(Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 1n << 40n).getLongInteger(), 1n << 40n);
  assert.deepEqual(Item.bigInteger(Tag.MODULUS, 65537n).getBytes(), Buffer.from([1, 0, 1]));
  assert.deepEqual(Item.bigInteger(Tag.MODULUS, -1n).getBytes(), Buffer.from([0xff]));
  assert.equal(Item.boolean(Tag.SENSITIVE, true).getBoolean(), true);
  assert.equal(Item.text(Tag.OBJECT_GROUP, 'group ñ').getText(), 'group ñ');
  assert.equal(Item.dateTime(Tag.ACTIVATION_DATE, 1798761600).getDateTime(), 1798761600n);
  assert.equal(Item.interval(Tag.LEASE_TIME, 60).getInterval(), 60);
  assert.equal(Item.dateTimeExtended(Tag.ACTIVATION_DATE, 5).type, ItemType.DATE_TIME_EXTENDED);
  assert.equal(Item.reference(Tag.UNIQUE_IDENTIFIER, 'k').getText(), 'k');
  assert.deepEqual(
    [Version.V2_1, Version.V3_0].map(
      (version) => Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, 'k', version).type,
    ),
    [ItemType.TEXT_STRING, ItemType.IDENTIFIER],
  );
  assert.equal(Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, USAGE).value, USAGE);
  assert.equal(Item.protocolVersion(Version.V2_1).getProtocolVersion(), Version.V2_1);
  assert.equal(Item.text(Tag.NAME_VALUE, '2.1').getProtocolVersion(), null);
  const link = Item.link(k.LinkType.REPLACEMENT_OBJECT_LINK, 'new-key', Version.V3_0);
  assert.equal(link.tag, Tag.REPLACEMENT_OBJECT_LINK);
  assert.deepEqual(link.asLink(), {
    linkType: k.LinkType.REPLACEMENT_OBJECT_LINK,
    linkedObject: 'new-key',
  });
});

test('a text with a zero byte is written again as it was read', () => {
  const made = [
    [Item.text, ItemType.TEXT_STRING],
    [Item.identifier, ItemType.IDENTIFIER],
    [Item.reference, ItemType.REFERENCE],
    [Item.nameReference, ItemType.NAME_REFERENCE],
  ] as const;
  for (const [make, type] of made) {
    const item = make.call(Item, Tag.COMMENT, 'zero\0byte');
    assert.equal(item.type, type);
    for (const encoding of [Encoding.TTLV, Encoding.JSON]) {
      const read = Item.decode(item.encode(encoding), encoding);
      assert.equal(read.getText(), 'zero\0byte');
      assert.deepEqual(read.encode(encoding), item.encode(encoding));
    }
  }
  assert.throws(() => Item.text(Tag.COMMENT, '\0\ud800'), RangeError);
});

test('what does not fit is refused by its name, never cut', () => {
  assert.throws(() => Item.structure(0x12345678), RangeError);
  assert.throws(() => Item.integer(Tag.TAG_LENGTH, 2 ** 31), RangeError);
  assert.throws(() => Item.integer(Tag.TAG_LENGTH, 1.5), RangeError);
  assert.throws(() => Item.integer(Tag.TAG_LENGTH, '1' as never), TypeError);
  assert.throws(() => Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 1n << 64n), RangeError);
  assert.throws(() => Item.boolean(Tag.SENSITIVE, 1 as never), TypeError);
  assert.throws(() => Item.bytes(Tag.KEY_MATERIAL, 'text' as never), TypeError);
  assert.throws(() => new (Item as never as new () => unknown)(), /static function/);
  assert.throws(() => new (k.Client as never as new (o: object) => unknown)({}), /static function/);
  // A lone surrogate would arrive as something else.
  assert.throws(() => Item.text(Tag.OBJECT_GROUP, '\ud800'), RangeError);
});

for (const [name, encoding] of Object.entries(Encoding)) {
  test(`items are written and read in ${name}`, () => {
    const item = k.cryptographicParameters({
      blockCipherMode: k.BlockCipherMode.GCM,
      tagLength: 16,
      randomIv: false,
      pSource: Buffer.from([0, 1, 255]),
    });
    assert.ok(Item.decode(item.encode(encoding), encoding).equals(item));
    assert.throws(() => Item.decode(Buffer.from('zz'), encoding), k.InvalidArgument);
  });
}

for (const [name, encoding] of Object.entries(Encoding)) {
  test(`an item is read within limits in ${name}`, () => {
    const item = Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256));
    const whole = item.encode(encoding);
    const within = { maxMessageSize: whole.length, maxDepth: 2 };
    assert.ok(Item.decode(whole, encoding, undefined, within).equals(item));
    assert.ok(Item.decode(whole, encoding, undefined, {}).equals(item));
    assert.throws(
      () => Item.decode(whole, encoding, undefined, { maxMessageSize: whole.length - 1 }),
      k.InvalidArgument,
    );
    assert.throws(
      () => Item.decode(whole, encoding, undefined, { maxDepth: 1 }),
      k.InvalidArgument,
    );
    assert.throws(() => Item.decode(whole, encoding, undefined, { maxDepth: -1 }), RangeError);
    for (const wrong of [{ maxSize: 1024 }, 1024, [1024]]) {
      assert.throws(() => Item.decode(whole, encoding, undefined, wrong as never), TypeError);
    }
    // Limits of 0 are the default ones, and no limits, none for TTLV.
    const large = Item.bytes(Tag.DATA, Buffer.alloc(2 ** 24)).encode(encoding);
    for (const zero of [{}, { maxMessageSize: 0, maxDepth: 0 }]) {
      assert.throws(() => Item.decode(large, encoding, undefined, zero), k.InvalidArgument);
    }
    if (encoding === Encoding.TTLV) assert.equal(Item.decode(large).getBytes()?.length, 2 ** 24);
  });
}

test('an item is described with the names of a vendor', () => {
  const item = Item.structure(k.Cosmian.Tag.CERTIFICATE_ATTRIBUTES);
  assert.ok(!item.describe().includes('Certificate Attributes'));
  assert.equal(item.describe({ vendors: [k.Cosmian.PRODUCT] }), 'Certificate Attributes\n');
  assert.throws(() => item.describe({ vendors: ['no such product'] }), TypeError);
});

test('the options of a listener say whether they verify who connects', () => {
  assert.ok(k.verifiesClients({ address: '127.0.0.1:0' }));
  assert.ok(!k.verifiesClients({ address: '127.0.0.1:0', insecureAcceptAnyone: true }));
});

test('an item disposed of by the getters of a naming is not written', () => {
  const item = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 1);
  const naming = {
    get vendors() {
      item.dispose();
      return [];
    },
  };
  assert.throws(() => item.encode(Encoding.JSON, naming), /the item was disposed of/);
});

test('the names of a vendor', () => {
  const item = Item.structure(k.Cosmian.Tag.CERTIFICATE_ATTRIBUTES);
  assert.ok(item.encode(Encoding.JSON).includes('0x540001'));
  const naming = { vendors: [k.Cosmian.PRODUCT], vendorNames: true };
  const named = item.encode(Encoding.JSON, naming);
  assert.ok(named.includes('CertificateAttributes'));
  assert.ok(Item.decode(named, Encoding.JSON, naming).equals(item));
  assert.throws(() => Item.decode(named, Encoding.JSON), k.KmipError);
  assert.throws(() => item.encode(Encoding.JSON, { nope: true } as never), /nope/);
  // Its type has a name in the package too.
  const fields: k.CertificateAttributesFields = { subjectCn: 'backup-signer', subjectC: 'ES' };
  const attributes = k.Cosmian.certificateAttributes(fields);
  assert.equal(attributes.tag, k.Cosmian.Tag.CERTIFICATE_ATTRIBUTES);
  assert.equal(attributes.length, 24);
});

test('attributes', () => {
  const attributes = new Attributes()
    .addName('a-key')
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, k.CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addUsage(USAGE)
    .addLongInteger(Tag.USAGE_LIMITS_TOTAL, 5)
    .addBoolean(Tag.SENSITIVE, true)
    .addText(Tag.OBJECT_GROUP, 'group')
    .addBytes(Tag.DIGEST, Buffer.from([1]))
    .addDateTime(Tag.ACTIVATION_DATE, 1798761600)
    .addInterval(Tag.LEASE_TIME, 60)
    .addItem(Item.text(Tag.CONTACT_INFORMATION, 'ops'))
    .addRaw(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 7));
  assert.equal(attributes.length, 12);
  assert.equal(attributes.name, 'a-key');
  assert.equal(attributes.get(Tag.CRYPTOGRAPHIC_LENGTH)?.value, 256);
  assert.deepEqual(
    attributes.getAll(Tag.CRYPTOGRAPHIC_LENGTH).map((each) => each.value),
    [256, 7],
  );
  assert.deepEqual([attributes.has(Tag.SENSITIVE), attributes.has(Tag.STATE)], [true, false]);
  assert.equal(new Attributes().name, null);
  assert.throws(() => new Attributes().addInteger(0x12345678, 1), RangeError);
});

test('what is printed names the values and hides the secrets', () => {
  const attributes = new Attributes(
    k.name('line1\nline2'),
    Item.enumeration(Tag.STATE, 0x80000001),
    Item.integer(Tag.CRYPTOGRAPHIC_USAGE_MASK, USAGE),
    Item.text(Tag.PASSWORD, 'hunter\n2'),
  );
  assert.equal(
    String(attributes),
    "<Attributes Name='line1\\nline2', State=0x80000001, " +
      'CryptographicUsageMask=Encrypt|Decrypt, Password=(hidden)>',
  );
  const secrets = [
    Item.bytes(Tag.KEY_MATERIAL, Buffer.from('top secret')),
    Item.text(Tag.CREDENTIAL_VALUE, 'top secret'),
    k.symmetricKey({ keyFormatType: k.KeyFormatType.RAW, keyMaterial: Buffer.from('top secret') }),
    new k.EncryptRequest({ uniqueIdentifier: 'k', data: Buffer.from('top secret') }),
    new k.RngSeedRequest({ data: Buffer.from('top secret') }),
  ] as const;
  for (const each of secrets) {
    for (const shown of [inspect(each, { depth: 9 }), JSON.stringify(each)]) {
      assert.ok(!shown.includes('top secret'), shown);
      assert.ok(!shown.includes(Buffer.from('top secret').toString('hex')), shown);
      assert.ok(!shown.includes('116,111,112'), shown);
    }
  }
});

test('printing an item and taking its children copy no more than what they give', () => {
  const secret = Item.bytes(Tag.KEY_MATERIAL, Buffer.from('top secret'));
  const empty = Item.structure(Tag.ATTRIBUTES);
  const value = Item.structure(
    Tag.KEY_VALUE,
    Item.structure(Tag.KEY_BLOCK, secret, empty),
    empty,
    Item.text(Tag.COMMENT, ''),
    Item.text(Tag.COMMENT, ' a: {b}, c=d '),
    k.name('k'),
    Item.text(Tag.COMMENT, ''),
  );
  const copyOf = mock.method(Item, 'copyOf');
  const dispose = mock.method(Item.prototype, 'dispose');
  const counted = (body: () => unknown) => {
    copyOf.mock.resetCalls();
    dispose.mock.resetCalls();
    const gave = body();
    return [gave, copyOf.mock.callCount(), dispose.mock.callCount()];
  };
  try {
    const shown =
      '<Item KeyValue={KeyBlock={KeyMaterial=(10 bytes, hidden), Attributes={}}, Attributes={}, ' +
      'Comment=, Comment= a: {b}, c=d , Name={NameValue=k, NameType=UninterpretedTextString}, ' +
      'Comment=}>';
    assert.deepEqual(
      counted(() => String(value)),
      [shown, 0, 0],
    );
    assert.deepEqual(
      counted(() => value.children(Tag.COMMENT).map((each) => each.value)),
      [['', ' a: {b}, c=d ', ''], 3, 0],
    );
    // What is copied to be shown is erased at once.
    assert.deepEqual(
      counted(() => String(k.name('k'))),
      ["<Item Name='k'>", 1, 1],
    );
    const attributes = new Attributes(k.name('k'), Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256));
    assert.deepEqual(
      counted(() => String(attributes)),
      ["<Attributes Name='k', CryptographicLength=256>", 3, 3],
    );
    assert.deepEqual(
      counted(() => attributes.getAll(Tag.CRYPTOGRAPHIC_LENGTH).length),
      [1, 1, 0],
    );
  } finally {
    mock.restoreAll();
  }
  assert.equal(String(Item.text(Tag.COMMENT, '')), "<Item Comment=''>");
});

test('the garbage collector is told how much an item keeps', () => {
  const size = 4 << 20;
  const item = Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, Buffer.alloc(size)));
  // What it is told, and not the total it answers with: that has the Buffers of every test
  // too, which come and go when the collector runs. An item it collects meanwhile is told
  // as fewer, and only those of here have so many bytes.
  const kept = mock.method(addon(), 'kept');
  const told = () => {
    const large = kept.mock.calls.map((call) => call.arguments[0]);
    kept.mock.resetCalls();
    return large.filter((bytes) => Math.abs(bytes) >= size);
  };
  try {
    const copies = [item.clone(), item.at(0)!, item.find(Tag.KEY_MATERIAL)!];
    const more = told().filter((bytes) => bytes > 0);
    assert.equal(more.length, 3);
    for (const each of copies) each.dispose();
    copies[0]!.dispose();
    const fewer = told().map((bytes) => -bytes);
    for (const bytes of more) assert.ok(fewer.includes(bytes), `${bytes} of ${fewer.join()}`);
    // What is added to a structure is told when it is added, and with the structure when it goes.
    item.add(item.at(0)!);
    item.dispose();
    const last = told();
    assert.ok(last.includes(-more[0]! - more[1]!), last.join());
  } finally {
    mock.restoreAll();
  }
});

test('a description that was cut is shown up to there', () => {
  const cut = '... (cut at 1 MiB, 1234 items not shown whole)';
  const described = `Credential\n  CredentialValue\n    Username: ana\n${cut}\n`;
  assert.equal(inBraces(described), `Credential={CredentialValue={Username=ana}} ${cut}`);
});

test('structures', () => {
  const material = Buffer.from(Array.from({ length: 16 }, (_, i) => i));
  const block = {
    keyFormatType: k.KeyFormatType.RAW,
    keyMaterial: material,
    cryptographicAlgorithm: k.CryptographicAlgorithm.AES,
    cryptographicLength: 128,
  };
  const key = k.symmetricKey(block);
  assert.ok(key.equals(Item.structure(Tag.SYMMETRIC_KEY, k.keyBlock(block))));
  assert.deepEqual(key.keyBytes(Version.V2_1), material);
  assert.equal(k.privateKey(block).tag, Tag.PRIVATE_KEY);
  assert.equal(k.publicKey(block).tag, Tag.PUBLIC_KEY);
  assert.equal(k.secretData(k.SecretDataType.PASSWORD, block).tag, Tag.SECRET_DATA);
  const certificate = k.certificate(k.CertificateType.X_509, Buffer.from([0x30, 0]));
  assert.throws(() => certificate.keyBytes(Version.V2_1), {
    name: 'InvalidArgument',
    hint: /Certificate Value/,
  });
  const reason = k.revocationReason(k.RevocationReasonCode.CESSATION_OF_OPERATION, 'retired');
  assert.equal(reason.child(Tag.REVOCATION_MESSAGE)?.getText(), 'retired');
  // Nothing given is nothing written; 0 and false are values.
  assert.equal(k.cryptographicParameters({}).length, 0);
  const zero = k.cryptographicParameters({ ivLength: 0, randomIv: false });
  assert.deepEqual(
    [...zero].map((each) => each.value),
    [false, 0],
  );
  assert.throws(() => k.cryptographicParameters({ tagLength: 2 ** 40 }), /tagLength/);
  assert.throws(() => k.cryptographicParameters({ randomIv: 1 as never }), /randomIv/);
  assert.throws(() => k.revocationReason(0), RangeError);
  assert.throws(() => k.keyBlock({ ...block, keyMaterial: 'k' as never }), TypeError);
  // A length of 0 is a 0, and one that is not given is not there.
  const lengths = [0, undefined].map((cryptographicLength) =>
    k
      .keyBlock({ ...block, cryptographicLength })
      .child(Tag.CRYPTOGRAPHIC_LENGTH)
      ?.getInteger(),
  );
  assert.deepEqual(lengths, [0, undefined]);
  const domain = k.cryptographicDomainParameters({ qlength: 0, recommendedCurve: 1 });
  assert.equal(domain.child(Tag.QLENGTH)!.getInteger(), 0);
  assert.equal(domain.child(Tag.RECOMMENDED_CURVE)!.getEnumeration(), 1);
});

test('identifiers', () => {
  assert.notEqual(k.Id.placeholder().number, 0);
  assert.equal(String(k.Id.reference('k1')), 'k1');
  assert.equal(String(k.Id.index(2)), 'INDEX:2');
  assert.equal(k.Id.byName('n').text, 'n');
});

test('requests say what they are given that they do not have', () => {
  assert.throws(() => new k.GetRequest({ nope: 1 } as never), /nope/);
  assert.equal(new k.GetRequest({ uniqueIdentifier: 'x' }).uniqueIdentifier, 'x');
  assert.deepEqual(
    k.withSettings(
      { maskNames: k.MaskNames.NUMBER },
      {
        tagNames: k.TagNames.HEXADECIMAL,
        maskNames: 0,
      },
    ),
    { maskNames: k.MaskNames.NUMBER, tagNames: k.TagNames.HEXADECIMAL },
  );
});

test('a large message and its many items', () => {
  const large = Item.structure(Tag.ATTRIBUTES);
  for (let i = 0; i < 2000; i += 1) large.add(Item.text(Tag.OBJECT_GROUP, `group ${String(i)}`));
  const back = Item.decode(large.encode());
  assert.equal(back.length, 2000);
  assert.equal(back.at(1999)?.getText(), 'group 1999');
  assert.ok(
    Item.decode(Item.bytes(Tag.DATA, Buffer.alloc(5_000_000, 1)).encode())
      .getBytes()!
      .every((b) => b === 1),
  );
});

test('a time of less than a millisecond is not none', () => {
  const times = [0.9, 1, 1.1, 0, -0.5, 7n].map((ms) => milliseconds(ms, 'int64_t', 'ms'));
  assert.deepEqual(times, [1n, 1n, 2n, 0n, -1n, 7n]);
  assert.throws(() => milliseconds(-0.5, 'uint64_t', 'ms'), RangeError);
  for (const wrong of [NaN, Infinity, 2 ** 53]) {
    assert.throws(() => milliseconds(wrong, 'int64_t', 'ms'), RangeError);
  }
  assert.throws(() => milliseconds('1', 'int64_t', 'ms'), TypeError);
  const keep = new Keep();
  const given = { upToMs: 1.9, everyMs: 0.1, silenceMs: Infinity };
  const { wait } = waitToC(Buffer.from('v'), given, keep);
  const waits = [wait.get('up_to_ms'), wait.get('every_ms'), wait.get('silence_ms')];
  assert.deepEqual(waits, [2n, 1n, 2n ** 62n]);
  keep.wipe();
});

test('every managed object by its name has its type', () => {
  let names: string[] = [];
  try {
    objectTypeOf({} as never);
  } catch (error) {
    names = (error as Error).message.split(': ')[1]!.split(', ');
  }
  assert.equal(names.length, 13);
  for (const name of names) {
    const type = objectTypeOf({ [name]: {} } as never);
    assert.ok(Object.values<number>(k.ObjectType).includes(type), name);
  }
});
