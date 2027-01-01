// The common tests: one for each case of tests/common/cases.txt, under the same name in every
// language (docs/testing.md#the-common-tests). Those that were here before are in the other files.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import type { AddressInfo, Socket } from 'node:net';
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import { inspect } from 'node:util';
import { test } from 'node:test';

import * as k from '../src/index.ts';
import { rows, unhex } from './cases.ts';
import './server.ts'; // names the library

const { Client, Item, KeyPurpose, Operation, Tag, Version } = k;

/** A client over a transport of the program that answers as `handler` says, and keeps the messages. */
async function inMemory(
  options: { hook?: k.RequestHook; trace?: k.Trace; version?: k.Version } = {},
) {
  const sent: k.Item[] = [];
  const transport: k.Transport = {
    async exchange(request) {
      sent.push(Item.decode(request));
      return (await k.respond({}, request)).response;
    },
  };
  const client = await Client.over(transport, options.version ?? Version.V2_1);
  if (options.hook) await client.setRequestHook(options.hook);
  if (options.trace) await client.setTrace(options.trace);
  return { client, sent };
}

/** The Unique Identifier of each request of a message. */
const identifiers = (message: k.Item) =>
  message
    .children(Tag.BATCH_ITEM)
    .map((each) => each.child(Tag.REQUEST_PAYLOAD)!.child(Tag.UNIQUE_IDENTIFIER)?.value);

const query = () => new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });

// Items, structures and requests.

/** The item of a type and a value, as the lines say them. */
const make: Record<string, (value: string) => k.Item> = {
  integer: (value) => Item.integer(Tag.COMMENT, Number(value)),
  long: (value) => Item.longInteger(Tag.COMMENT, BigInt(value)),
  big: (value) => Item.bigInteger(Tag.COMMENT, unhex(value)),
  number: (value) => Item.bigInteger(Tag.COMMENT, BigInt(value)),
  enumeration: (value) => Item.enumeration(Tag.COMMENT, Number(value)),
  boolean: (value) => Item.boolean(Tag.COMMENT, value === 'true'),
  text: (value) => Item.text(Tag.COMMENT, unhex(value).toString()),
  bytes: (value) => Item.bytes(Tag.COMMENT, unhex(value)),
  date: (value) => Item.dateTime(Tag.COMMENT, BigInt(value)),
  interval: (value) => Item.interval(Tag.COMMENT, Number(value)),
  'date-micros': (value) => Item.dateTimeExtended(Tag.COMMENT, BigInt(value)),
  identifier: (value) => Item.identifier(Tag.COMMENT, unhex(value).toString()),
  reference: (value) => Item.reference(Tag.COMMENT, unhex(value).toString()),
  'name-reference': (value) => Item.nameReference(Tag.COMMENT, unhex(value).toString()),
};

test('common_item_written_and_read', () => {
  for (const [type, value, written] of rows('item_written_and_read')) {
    assert.equal(make[type!]!(value!).encode().toString('hex'), written, value);
    const read = Item.decode(unhex(written!));
    const is = read.value;
    const said =
      typeof is === 'string'
        ? Buffer.from(is).toString('hex')
        : is instanceof Uint8Array
          ? Buffer.from(is).toString('hex')
          : String(is);
    assert.equal(said || '-', value, written);
    assert.equal(read.encode().toString('hex'), written);
  }
});

test('common_item_equal_to_another', () => {
  for (const [type, value, otherType, other, said] of rows('item_equal_to_another')) {
    const [one, two] = [make[type!]!(value!), make[otherType!]!(other!)];
    const line = [type, value, otherType, other].join(' ');
    assert.equal(one.equals(two), said === 'equal', line);
    const [within, beside] = [one, two].map((each) => Item.structure(Tag.ATTRIBUTES, each));
    assert.equal(within!.equals(beside!), said === 'equal', line);
  }
});

test('common_item_read_within_limits', () => {
  for (const [data, size, depth, items, said] of rows('item_read_within_limits')) {
    const limits = {
      maxMessageSize: Number(size),
      maxDepth: Number(depth),
      maxMessageItems: Number(items),
    };
    const read = () => Item.decode(unhex(data!), k.Encoding.TTLV, undefined, limits);
    if (said === 'read') read();
    else assert.throws(read, new RegExp(said!.replaceAll('_', ' ')));
  }
});

test('common_item_shown_to_a_person', () => {
  const lines = rows('item_shown_to_a_person').map(([data]) => unhex(data!));
  // An Attributes with 50,000 Data and the item of the first line.
  const inside = Buffer.concat([Buffer.from('4200c20800000000'.repeat(50_000), 'hex'), lines[0]!]);
  const start = Buffer.from('4201250100000000', 'hex');
  start.writeUInt32BE(inside.length, 4);
  const many = Item.decode(Buffer.concat([start, inside]));
  for (const item of [many, ...lines.map((data) => Item.decode(data))]) {
    assert.ok(item.describe().includes('hidden'));
    for (const text of [item.describe(), String(item), inspect(item)]) {
      assert.ok(!text.includes('s3cr3t'));
    }
  }
  const shown = many.describe().trimEnd().split('\n');
  const left = 50_002 - (shown.length - 1);
  assert.equal(shown.at(-1), `... (cut at 1 MiB, ${left} items not shown whole)`);
});

test('common_item_of_pkcs11_by_its_name', () => {
  for (const [name, text, bytes, number] of rows('item_of_pkcs11_by_its_name')) {
    const encoding = name === 'xml' ? k.Encoding.XML : k.Encoding.JSON;
    const read = () => Item.decode(unhex(text!), encoding);
    if (number === 'refused') {
      assert.throws(read, /unknown value/);
      continue;
    }
    const item = read();
    assert.equal(item.encode().toString('hex'), bytes);
    assert.ok(item.encode(encoding).toString().includes(number!), text);
  }
});

test('common_item_text_that_is_no_text', async () => {
  assert.throws(() => Item.text(Tag.COMMENT, 'a\ud800').encode(), RangeError);
  const { client, sent } = await inMemory();
  await assert.rejects(client.destroy('a\ud800'), RangeError);
  assert.equal(sent.length, 0);
  await client.close();
});

test('common_payload_as_an_item', () => {
  const classes = {
    'get-request': k.GetRequest,
    'encrypt-request': k.EncryptRequest,
    'get-response': k.GetResponse,
    'encrypt-response': k.EncryptResponse,
  };
  const all = rows('payload_as_an_item');
  for (const [name, data] of all) {
    const read = classes[name as keyof typeof classes].fromItem(
      Item.decode(unhex(data!)),
      Version.V2_1,
    );
    assert.equal(read.uniqueIdentifier, 'a-key');
    assert.equal(read.toItem(Version.V2_1).encode().toString('hex'), data);
  }
  const first = Item.decode(unhex(all[0]![1]!));
  assert.throws(() => k.CreateRequest.fromItem(first, Version.V2_1), k.InvalidArgument);
  assert.throws(() => k.GetResponse.fromItem(first, Version.V2_1), k.InvalidArgument);
  const byName = new k.GetRequest({ uniqueIdentifier: k.Id.byName('a name') });
  assert.throws(
    () => byName.toItem(Version.V2_1),
    (error) => error instanceof k.InvalidRequest && error.isNotInVersion,
  );
});

test('common_names_of_the_standard', () => {
  const versions = { '2.0': Version.V2_0, '2.1': Version.V2_1, '3.0': Version.V3_0 };
  for (const [of, name, number, has] of rows('names_of_the_standard')) {
    const written = unhex(name!).toString();
    const expected = number === '-' ? null : parseInt(number!, 16);
    if (of === 'tag') {
      assert.equal(k.tagFromName(written), expected);
      continue;
    }
    const tag = parseInt(of!, 16);
    assert.equal(k.valueFromName(tag, written), expected);
    for (const [shown, version] of Object.entries(versions)) {
      if (expected !== null) {
        assert.equal(k.valueInVersion(tag, expected, version), has!.split(',').includes(shown));
      }
      assert.ok(!k.valueInVersion(tag, 0x7777, version));
    }
  }
});

test('common_names_in_json_and_xml', () => {
  for (const [of, given, name, wireName] of rows('names_in_json_and_xml')) {
    const number = parseInt(given!, 16);
    if (of === 'list') {
      const values = k.valuesOf(number).map((value) => value.toString(16));
      assert.equal(values.join(',') || '-', name);
      continue;
    }
    const tag = parseInt(of!, 16);
    const names =
      of === 'tag'
        ? [k.tagName(number), k.tagWireName(number)]
        : [k.valueName(tag, number), k.valueWireName(tag, number)];
    const expected = [name!, wireName!].map((each) =>
      each === '-' ? null : unhex(each).toString(),
    );
    assert.deepEqual(names, expected);
  }
  const tags = k.allTags();
  assert.ok(tags.length > 0 && tags.every((tag, at) => at === 0 || tag > tags[at - 1]!));
  for (const tag of tags) {
    assert.equal(k.tagFromName(k.tagWireName(tag)!), tag);
    for (const value of k.valuesOf(tag)) {
      assert.equal(k.valueFromName(tag, k.valueWireName(tag, value)!), value);
    }
  }
});

test('common_message_with_its_header', () => {
  const [[request], [response]] = rows('message_with_its_header') as [string[], string[]];
  const version = Version.V2_1;
  const ana = { username: 'ana', password: 'a-word' };
  const message = k.types.requestMessage.toItem({
    header: {
      version,
      maximumResponseSize: 4096,
      clientCorrelationValue: 'a-call',
      serverCorrelationValue: 'a-log',
      asynchronousIndicator: k.AsynchronousIndicator.OPTIONAL,
      attestationCapableIndicator: true,
      attestationTypes: [k.AttestationType.TPM_QUOTE],
      credentials: [k.types.credentialUsernameAndPassword.toItem(ana)],
      batchErrorContinuationOption: k.BatchErrorContinuationOption.CONTINUE,
      batchOrderOption: true,
      timeStamp: 1_700_000_000,
    },
    batchItems: [
      {
        operation: Operation.DESTROY,
        uniqueBatchItemId: Buffer.of(1),
        payload: [...new k.DestroyRequest({ uniqueIdentifier: 'a-key' }).toItem(version)],
      },
    ],
  });
  assert.equal(message.encode().toString('hex'), request);
  assert.doesNotMatch(inspect(k.types.requestMessage.fromItem(message)), /a-word/);

  const answer = k.types.responseMessage.fromItem(Item.decode(unhex(response!)));
  const said = answer.header;
  assert.equal(said.version, version);
  assert.equal(said.timeStamp, 1_700_000_000n);
  assert.deepEqual(said.nonce?.id, Buffer.of(10));
  assert.deepEqual(said.nonce?.value, Buffer.of(11));
  assert.deepEqual(said.serverHashedPassword, Buffer.of(12));
  assert.doesNotMatch(inspect(answer), /Buffer 0c/);
  assert.deepEqual(said.attestationTypes, [k.AttestationType.TPM_QUOTE]);
  assert.equal(said.clientCorrelationValue, 'a-call');
  assert.equal(said.serverCorrelationValue, 'a-log');
  assert.equal(answer.batchItems.length, 1);
  const result = answer.batchItems[0]!;
  assert.equal(result.operation, Operation.DESTROY);
  assert.deepEqual(result.uniqueBatchItemId, Buffer.of(1));
  assert.equal(result.resultStatus, k.ResultStatus.SUCCESS);
  const destroyed = k.DestroyResponse.fromItem(result.payload!, said.version);
  assert.equal(destroyed.uniqueIdentifier, 'a-key');
});

test('common_message_as_its_type', () => {
  const { types } = k;
  const all: Record<string, (item: k.Item) => k.Item> = {
    request: (item) => types.requestMessage.toItem(types.requestMessage.fromItem(item)),
    response: (item) => types.responseMessage.toItem(types.responseMessage.fromItem(item)),
    request_header: (item) => types.requestHeader.toItem(types.requestHeader.fromItem(item)),
    response_header: (item) => types.responseHeader.toItem(types.responseHeader.fromItem(item)),
  };
  for (const [type, data, result] of rows('message_as_its_type')) {
    const again = all[type!]!;
    const item = Item.decode(unhex(data!));
    if (result === 'read_only') {
      const read = types.responseMessage.fromItem(item);
      assert.equal(read.batchItems[0]!.resultStatus, k.ResultStatus.OPERATION_FAILED);
      assert.equal(read.batchItems[0]!.resultReason, null);
      assert.throws(() => types.responseMessage.toItem(read), /Result Reason/);
      continue;
    }
    if (result === 'refused') {
      assert.throws(() => again(item), data);
      continue;
    }
    const made = again(item);
    const expected = result === 'same' ? data : result;
    assert.equal(made.encode().toString('hex'), expected);
    for (const encoding of [k.Encoding.JSON, k.Encoding.XML]) {
      const back = again(Item.decode(made.encode(encoding), encoding));
      assert.equal(back.encode().toString('hex'), expected);
    }
  }
  const wrapper = new k.DestroyRequest({ uniqueIdentifier: 'a-key' }).toItem(k.Version.V2_1);
  const operation = Operation.DESTROY;
  // In JavaScript nothing says before that they are missing.
  const result = { operation } as k.types.Given<k.types.ResponseBatchItem>;
  const header = { version: k.Version.V2_1 } as k.types.Given<k.types.ResponseHeader>;
  assert.throws(() => types.responseBatchItem.toItem(result), /resultStatus/);
  assert.throws(() => types.responseHeader.toItem(header), /timeStamp/);
  assert.throws(() => types.requestBatchItem.toItem({ operation, payload: [wrapper] }));
});

test('common_structure_missing_or_unexpected', () => {
  for (const [data, tag, what] of rows('structure_missing_or_unexpected')) {
    assert.throws(
      () => k.types.name.fromItem(Item.decode(unhex(data!))),
      (error) => {
        assert.ok(error instanceof k.KmipError);
        const { missing, unexpected } = error.values!;
        assert.equal(error.values!.tag, parseInt(tag!, 16));
        assert.deepEqual([missing, unexpected], [what === 'missing', what === 'unexpected']);
        return true;
      },
    );
  }
});

test('common_vendor_attribute_by_its_name', async () => {
  const name = ['example', 'tier'] as const;
  const make: Record<string, (value: string) => k.VendorAttributeValue> = {
    text: (value) => unhex(value).toString(),
    integer: Number,
    boolean: (value) => value === 'true',
    date: (value) => new Date(Number(value) * 1000),
    bytes: unhex,
    long: (value) => Item.longInteger(Tag.ATTRIBUTE_VALUE, BigInt(value)),
  };
  const written: Record<string, string> = {};
  const hex = (item: k.Item) => item.encode().toString('hex');
  for (const [kind, value, digits] of rows('vendor_attribute_by_its_name')) {
    written[kind!] = digits!;
    if (kind === 'reference') continue;
    const given = make[kind!]!(value!);
    const list = new k.Attributes()
      .addVendorAttribute(['other', 'tier'], 'x')
      .addItem(
        Item.structure(
          Tag.ATTRIBUTE,
          Item.text(Tag.VENDOR_IDENTIFICATION, 'example'),
          Item.text(Tag.ATTRIBUTE_NAME, 'tier'),
        ),
      )
      .addVendorAttribute(name, given);
    assert.equal(hex(list.at(2)!), digits);
    assert.equal(hex(Item.vendorAttribute(name, given)), digits);
    assert.ok(digits!.endsWith(hex(list.vendorAttribute(name)!)), digits);
    assert.equal(list.vendorAttribute(['example', 'other']), null);
  }
  const { client, sent } = await inMemory();
  await assert.rejects(
    client.createSymmetricKey(k.CryptographicAlgorithm.AES, 256, KeyPurpose.ENCRYPT, {
      attributes: new k.Attributes().addVendorAttribute(name, 365),
    }),
  );
  await assert.rejects(client.getAttributes('key', { attributeReferences: [name] }));
  await assert.rejects(client.deleteAttribute('key', name));
  assert.equal(sent.length, 3);
  assert.ok(hex(sent[0]!).includes(written['integer']!));
  assert.ok(hex(sent[1]!).includes(written['reference']!));
  assert.ok(hex(sent[2]!).includes(written['reference']!));
  assert.throws(() => Item.vendorAttribute(name, Item.integer(Tag.COMMENT, 1)), RangeError);
  await client.close();
});

test('common_structure_where_an_item_is_asked', async () => {
  const sent: string[] = [];
  const transport: k.Transport = {
    exchange(request) {
      sent.push(Buffer.from(request).toString('hex'));
      return Promise.resolve(Buffer.alloc(0));
    },
  };
  const client = await Client.over(transport, Version.V2_1);
  const get = new k.GetRequest({
    uniqueIdentifier: 'a-key',
    keyFormatType: k.KeyFormatType.RAW,
    keyWrappingSpecification: {
      wrappingMethod: k.WrappingMethod.ENCRYPT,
      encryptionKeyInformation: { uniqueIdentifier: 'kek' },
    },
  });
  // What a program reads is the item, and the two types take an item or its fields.
  const read: k.Item | null | undefined = get.keyWrappingSpecification;
  assert.equal(read?.tag, k.Tag.KEY_WRAPPING_SPECIFICATION);
  const options: k.GetOptions = { keyWrappingSpecification: read };
  const fields: k.GetFields = {
    ...options,
    keyWrappingSpecification: { wrappingMethod: k.WrappingMethod.ENCRYPT },
  };
  assert.equal(new k.GetRequest(fields).keyWrappingSpecification?.tag, read?.tag);
  const plain: k.GetOptions = { keyWrappingSpecification: fields.keyWrappingSpecification };
  assert.ok(plain.keyWrappingSpecification);
  // The types of before are gone, of every operation.
  const source = readFileSync(new URL('../src/operations.ts', import.meta.url), 'utf8');
  assert.deepEqual(source.match(/export (type|interface) \w+Given\b/g), null);
  await assert.rejects(client.send(get), k.KmipError);
  const reason = { code: k.RevocationReasonCode.SUPERSEDED, message: 'old' };
  await assert.rejects(client.revoke('a-key', reason), k.KmipError);
  await assert.rejects(client.retire('a-key', reason, k.State.ACTIVE), k.KmipError);
  const name = {
    name: { value: 'b-key', nameType: k.NameType.UNINTERPRETED_TEXT_STRING },
  };
  await assert.rejects(client.addAttribute('a-key', name), k.KmipError);
  const attributes = new k.Attributes(name);
  await assert.rejects(client.createAesKey(128, k.KeyPurpose.ENCRYPT, { attributes }), k.KmipError);
  const certificate = {
    certificateType: k.CertificateType.X_509,
    certificateValue: Buffer.of(1, 2),
  };
  await assert.rejects(
    client.send(new k.ValidateRequest({ certificates: [certificate] })),
    k.KmipError,
  );
  const user = { username: 'user', password: 'pass' };
  await client.addCredential({ credentialUsernameAndPassword: user });
  await assert.rejects(client.send(get), k.KmipError);
  const expected = rows('structure_where_an_item_is_asked').map(([, message]) => message!);
  assert.equal(sent.length, expected.length);
  assert.ok(sent.pop()!.includes(expected.pop()!));
  for (const [at, message] of sent.entries()) assert.ok(message.endsWith(expected[at]!), message);
});

test('common_structure_that_is_registered', async () => {
  let sent = '';
  const transport: k.Transport = {
    exchange(request) {
      sent = Buffer.from(request).toString('hex');
      return Promise.resolve(Buffer.alloc(0));
    },
  };
  const client = await Client.over(transport, Version.V2_1);
  const keyBlock = {
    keyFormatType: k.KeyFormatType.RAW,
    keyMaterial: Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex'),
    cryptographicAlgorithm: k.CryptographicAlgorithm.AES,
    cryptographicLength: 128,
  };
  await assert.rejects(client.register({ symmetricKey: { keyBlock } }), k.KmipError);
  assert.ok(sent.endsWith(rows('structure_that_is_registered')[0]![0]!), sent);
  // One, and of that list.
  sent = '';
  for (const wrong of [
    {},
    { symmetricKey: { keyBlock }, publicKey: { keyBlock } },
    { keyBlock },
    { name: { value: 'b-key' } },
  ]) {
    const said = /one structure by its name in types: symmetricKey, /;
    await assert.rejects(async () => client.register(wrong as never), said);
  }
  assert.equal(sent, '');
  await client.close();
});

test('common_adjustment_of_each_type', async () => {
  const sent: string[] = [];
  const transport: k.Transport = {
    exchange(request) {
      sent.push(Buffer.from(request).toString('hex'));
      return Promise.resolve(Buffer.alloc(0));
    },
  };
  const client = await Client.over(transport, Version.V2_1);
  const expected = rows('adjustment_of_each_type').map(([, amount]) => amount!);
  for (const amount of expected) {
    const adjust = {
      uniqueIdentifier: 'a-key',
      attributeReference: Item.attributeReference(Tag.ACTIVATION_DATE),
      adjustmentType: k.AdjustmentType.INCREMENT,
      adjustmentValue: Item.decode(unhex(amount)),
    };
    await assert.rejects(client.adjustAttribute(adjust), k.KmipError);
  }
  assert.equal(sent.length, expected.length);
  for (const [at, message] of sent.entries()) assert.ok(message.endsWith(expected[at]!), message);
  await client.close();
});

test('common_message_extensions', async () => {
  const written = new Map(rows('message_extensions').map(([kind, data]) => [kind!, data!]));
  const gold = {
    vendorIdentification: 'example',
    criticalityIndicator: false,
    vendorExtension: [Item.text(0x540001, 'gold')],
  };
  const seven = {
    vendorIdentification: 'acme',
    criticalityIndicator: true,
    vendorExtension: [Item.integer(0x540002, 7)],
  };
  for (const kind of ['read', 'critical']) {
    const sent: string[] = [];
    const transport: k.Transport = {
      exchange(request) {
        sent.push(Buffer.from(request).toString('hex'));
        return Promise.resolve(unhex(written.get(kind)!));
      },
    };
    const client = await Client.over(transport, Version.V2_1);
    const destroy = () => new k.DestroyRequest({ uniqueIdentifier: 'key' });
    const answer = client.send(destroy(), { messageExtensions: [gold, seven] });
    if (kind === 'read') {
      const [read, ...others] = (await answer).messageExtensions;
      assert.equal(others.length, 0);
      const hex = (each: k.types.MessageExtension) =>
        k.types.messageExtension.toItem(each).encode().toString('hex');
      assert.equal(hex(read!), hex(gold));
    } else {
      await assert.rejects(answer, k.KmipError);
    }
    const batch = client.batch();
    batch.add(destroy());
    batch.messageExtensions(batch.add(destroy()), [gold, seven]);
    // The answer has one item: only what was sent matters.
    await batch.send().catch(() => undefined);
    assert.equal(sent.length, 2);
    const request = written.get('request')!;
    for (const message of sent) {
      assert.equal(message.indexOf(request), message.length - request.length);
    }
    await client.close();
  }
});

test('common_refusal_in_another_version', async () => {
  for (const [kind, data] of rows('refusal_in_another_version')) {
    const exchange = () => Promise.resolve(unhex(data!));
    const client = await Client.over({ exchange }, Version.V2_1);
    const destroy = () => new k.DestroyRequest({ uniqueIdentifier: 'key' });
    const batch = client.batch();
    batch.add(destroy());
    for (const ask of [() => client.send(destroy()), () => batch.send()]) {
      await assert.rejects(ask, (error: unknown) => {
        if (kind === 'done') return error instanceof k.InvalidResponse;
        assert.ok(error instanceof k.ServerError);
        assert.equal(error.resultReason, k.ResultReason.INVALID_MESSAGE);
        assert.equal(error.resultMessage, 'it cannot be read');
        assert.ok(error.message.includes('it cannot be read'), error.message);
        assert.ok(error.message.includes('KMIP 1.4'), error.message);
        return true;
      });
    }
    await client.close();
  }
});

test('common_vendor_of_the_program', () => {
  const path = resolve(import.meta.dirname, '../../../vendors/example.yaml');
  const acme = k.loadVendor(path);
  assert.equal(acme, 'Acme KMS');
  assert.ok(k.vendorProducts().includes(acme));
  const names = { vendors: [acme], vendorNames: true };
  for (const [data, word] of rows('vendor_of_the_program')) {
    const json = Item.decode(unhex(data!)).encode(k.Encoding.JSON, names);
    assert.ok(json.includes(word!));
    assert.equal(Item.decode(json, k.Encoding.JSON, names).encode().toString('hex'), data);
  }
  const text = readFileSync(path, 'utf8');
  assert.equal(k.loadVendorText(text), acme);
  assert.throws(
    () => k.loadVendorText(text.replace('name: Rack Position', 'name: Rack Place')),
    (error) => error instanceof k.InvalidArgument && error.message.includes('something else'),
  );
  const wrong = text.replace('"54A001"', '"420001"').replace('8000A002', '00000002');
  assert.throws(
    () => k.loadVendorText(wrong),
    (error: Error) => error.message.includes('420001') && error.message.includes('00000002'),
  );
});

test('common_vendor_file_that_is_checked', () => {
  const path = resolve(import.meta.dirname, '../../../vendors/example.yaml');
  const text = readFileSync(path, 'utf8').replace(
    'product: Acme KMS',
    'product: Acme KMS that is checked',
  );
  const known = k.vendorProducts();
  k.validateVendor(text);
  assert.deepEqual(k.vendorProducts(), known);
  const wrong = text.replace('"54A001"', '"420001"').replace('8000A002', '00000002');
  const expected = rows('vendor_file_that_is_checked');
  for (const check of [k.validateVendor, k.loadVendorText]) {
    assert.throws(
      () => check(wrong),
      (error) => {
        assert.ok(error instanceof k.InvalidArgument);
        assert.deepEqual(
          error.problems.map(({ key }) => key),
          expected.map(([key]) => key),
        );
        error.problems.forEach(({ line, column, message }, at) => {
          assert.ok(line > (error.problems[at - 1]?.line ?? 0) && column > 0);
          assert.ok(message.includes(expected[at]![1]!), message);
        });
        return true;
      },
    );
  }
  assert.throws(
    () => Item.decode(Buffer.alloc(0), k.Encoding.JSON),
    (error) => error instanceof k.InvalidArgument && error.problems.length === 0,
  );
});

test('common_settings_as_a_naming', () => {
  const settings: k.Settings = {
    tagNames: k.TagNames.HEXADECIMAL,
    enumerationNames: k.EnumerationNames.HEXADECIMAL,
    maskNames: k.MaskNames.NUMBER,
    extensionNames: k.ExtensionNames.BY_NAME,
    jsonNumbers: k.JsonNumbers.HEXADECIMAL,
    jsonDateTimes: k.JsonDateTimes.HEXADECIMAL,
    structureTypes: k.StructureTypes.WRITTEN,
    xmlNamespace: k.XmlNamespace.WRITTEN,
    textReading: k.TextReading.STRICT,
  };
  const names = k.settingsNaming(settings, ['Cosmian KMS']);
  const plain = k.settingsNaming({});
  for (const [data, json, xml] of rows('settings_as_a_naming')) {
    const item = Item.decode(unhex(data!));
    assert.equal(item.encode(k.Encoding.JSON, names).toString('hex'), json);
    assert.equal(item.encode(k.Encoding.XML, names).toString('hex'), xml);
    assert.deepEqual(item.encode(k.Encoding.JSON, plain), item.encode(k.Encoding.JSON));
  }
  const username = Buffer.from('{"tag":"username","type":"TextString","value":"x"}');
  assert.throws(() => Item.decode(username, k.Encoding.JSON, names), k.InvalidArgument);
  assert.equal(Item.decode(username, k.Encoding.JSON, plain).value, 'x');
});

test('common_profile_that_is_refused', () => {
  for (const [text, shown] of rows('profile_that_is_refused')) {
    assert.throws(
      () => k.Profile.loadText(unhex(text!).toString('utf8')),
      (error) =>
        error instanceof k.InvalidArgument &&
        error.message.includes(shown!) &&
        !['\n', '\x1b', '\u2028'].some((each) => error.message.includes(each)),
    );
  }
});

test('common_request_with_an_empty_identifier', async () => {
  const { client, sent } = await inMemory();
  const batch = client.batch();
  batch.add(new k.DestroyRequest({ uniqueIdentifier: '' }));
  batch.add(new k.DestroyRequest({}));
  await batch.send();
  assert.deepEqual(identifiers(sent[0]!), ['', undefined]);
  await client.close();
});

test('common_request_with_an_empty_text', async () => {
  const { client, sent } = await inMemory();
  for (const call of [{ clientCorrelationValue: '' }, {}]) {
    await assert.rejects(client.destroy('a-key', { call }), k.KmipServerError);
  }
  const values = sent.map(
    (each) => each.child(Tag.REQUEST_HEADER)!.child(Tag.CLIENT_CORRELATION_VALUE)?.value,
  );
  assert.deepEqual(values, ['', undefined]);
  await client.close();
});

test('common_request_with_limits_of_zero', async () => {
  const { client, sent } = await inMemory();
  for (const call of [{ headerFields: { maximumResponseSize: 0 } }, { exchangeTimeoutMs: 0 }]) {
    await assert.rejects(client.destroy('a-key', { call }), RangeError);
  }
  assert.equal(sent.length, 0);
  await client.close();
});

test('common_request_of_re_provision', async () => {
  const { client, sent } = await inMemory();
  const certificate = k.certificate(k.CertificateType.X_509, Buffer.from('der'));
  await assert.rejects(client.reProvision({ certificate }), k.KmipServerError);
  assert.equal(sent[0]!.find(Tag.OPERATION)?.value, Operation.RE_PROVISION);
  assert.ok(sent[0]!.find(Tag.CERTIFICATE)?.equals(certificate));
  await client.close();
});

test('common_helpers_take_a_reference', async () => {
  const wrappingKey = unhex(rows('helpers_take_a_reference')[0]![0]!);
  const key = k.Id.reference('k1');
  const envelope = new k.Envelope(key);
  assert.equal(envelope.key, key);
  const one = Buffer.from([1]);
  for (const helper of [
    (client: k.Client) => client.retire(key, k.revocationReason(k.RevocationReasonCode.SUPERSEDED)),
    (client: k.Client) => k.byok.wrap(client, key, k.Cloud.AWS, wrappingKey),
    (client: k.Client) => k.JwsKey.read(client, key),
    (client: k.Client) => envelope.seal(client, one, one),
  ]) {
    const { client, sent } = await inMemory({ version: Version.V3_0 });
    await assert.rejects(helper(client), k.KmipServerError);
    const named = sent[0]!.find(Tag.UNIQUE_IDENTIFIER)!;
    assert.ok(named.equals(Item.reference(Tag.UNIQUE_IDENTIFIER, 'k1')), String(named));
    await client.close();
  }
});

test('common_attribute_reference_of_a_tag', () => {
  const [standard, vendors] = rows('attribute_reference_of_a_tag').map(([bytes]) => unhex(bytes!));
  assert.deepEqual(Item.attributeReference(Tag.STATE).encode(), standard);
  assert.deepEqual(Item.attributeReference(['example', 'tier']).encode(), vendors);
  assert.throws(() => Item.attributeReference(0x12), RangeError);
  assert.throws(() => Item.attributeReference(null as never), TypeError);
});

test('common_link_to_a_name', () => {
  const type = k.LinkType.REPLACEMENT_OBJECT_LINK;
  const named = Item.link(type, k.Id.byName('new-key'), Version.V3_0);
  assert.deepEqual(named.encode(), unhex(rows('link_to_a_name')[0]![0]!));
  assert.deepEqual(named.linkedId(), k.Id.byName('new-key'));
  assert.deepEqual(named.asLink(), { linkType: type, linkedObject: 'new-key' });
  assert.equal(Item.link(type, 'new-key', Version.V2_1).linkedId(), 'new-key');
  assert.equal(Item.text(Tag.NAME, 'new-key').linkedId(), null);
  assert.throws(() => Item.link(type, k.Id.byName('new-key'), Version.V2_1), RangeError);
});

test('common_object_type_of_an_item', () => {
  assert.equal(Item.structure(Tag.SYMMETRIC_KEY).objectType(), k.ObjectType.SYMMETRIC_KEY);
  assert.equal(Item.text(Tag.NAME, 'a-key').objectType(), null);
});

test('common_structure_with_a_zero', () => {
  for (const length of [0, undefined]) {
    const block = k.types.keyBlock.toItem({
      keyFormatType: k.KeyFormatType.RAW,
      keyMaterial: Buffer.from('k'),
      cryptographicLength: length,
    });
    assert.equal(block.child(Tag.CRYPTOGRAPHIC_LENGTH)?.value, length);
    assert.equal(k.types.keyBlock.fromItem(block).cryptographicLength, length ?? null);
    const domain = k.types.cryptographicDomainParameters.toItem({ qlength: length });
    assert.equal(domain.child(Tag.QLENGTH)?.value, length);
    assert.equal(k.types.cryptographicDomainParameters.fromItem(domain).qlength, length ?? null);
  }
});

test('common_request_with_a_zero_in_a_text', async () => {
  const { client, sent } = await inMemory();
  const text = 'a\0b';
  await assert.rejects(client.destroy(text), RangeError);
  await assert.rejects(
    client.destroy('a-key', { call: { clientCorrelationValue: text } }),
    RangeError,
  );
  assert.throws(
    () => Item.link(k.LinkType.REPLACEMENT_OBJECT_LINK, text, Version.V2_1),
    RangeError,
  );
  assert.equal(sent.length, 0);
  await client.close();
});

test('common_secrets_are_not_shown', async () => {
  const secret = Buffer.from('hunter2');
  const fields = { username: 'ana', password: 'hunter2' };
  const password = k.types.credentialUsernameAndPassword.toItem(fields);
  const object = k.secretData(k.SecretDataType.PASSWORD, {
    keyFormatType: k.KeyFormatType.OPAQUE,
    keyMaterial: secret,
  });
  const request = new k.RegisterRequest({
    objectType: k.ObjectType.SECRET_DATA,
    object,
  });
  const { client } = await inMemory();
  await client.addCredential(password);
  const texts = [await client.previewRequest(request), String(password), String(object)];
  for (const value of [password, object, request, client]) {
    texts.push(inspect(value, { depth: 9 }), JSON.stringify(value) ?? '');
  }
  const shown = ['hunter2', secret.toString('hex'), secret.toString('base64').slice(0, 9)];
  shown.push([...secret].join(','), [...secret].join(', '));
  for (const text of texts) {
    for (const each of shown) assert.ok(!text.toLowerCase().includes(each.toLowerCase()), text);
  }
  await client.close();
});

/** What a line asks for: its parameters in TTLV, or the value of its algorithm. */
function readyToUse(name: string, args: string[]): string {
  const p = k.parameters;
  const yes = (at: number) => args[at] === 'true';
  const number = (at: number) => Number(args[at]);
  const data = (at: number) => unhex(args[at]!);
  const written = (made: k.CryptographicParametersFields) =>
    k.cryptographicParameters(made).encode().toString('hex');
  const all: Record<string, () => string> = {
    aes_gcm: () => written(p.aesGcm(yes(0))),
    aes_ccm: () => written(p.aesCcm(BigInt(args[0]!), number(1), number(2), yes(3))),
    aes_cbc_pkcs5: () => written(p.aesCbcPkcs5(yes(0))),
    aes_ctr: () => written(p.aesCtr(number(0), args[1] === '-' ? null : number(1), yes(2))),
    aes_key_wrap: () => written(p.aesKeyWrap(yes(0))),
    chacha20_poly1305: () => written(p.chacha20Poly1305(yes(0))),
    rsa_oaep: () => written(p.rsaOaep(number(0), number(1), data(2))),
    rsa_pss: () => written(p.rsaPss(number(0), number(1))),
    rsa_pkcs1_v15: () => written(p.rsaPkcs1V15(number(0))),
    ecdsa: () => written(p.ecdsa(number(0))),
    hmac: () => written(p.hmac(number(0))),
    cmac: () => written(p.cmac(number(0))),
    ml_dsa: () => written(p.mlDsa(number(0), data(1), yes(2))),
    hash_ml_dsa: () => written(p.hashMlDsa(number(0), data(1), yes(2))),
    slh_dsa: () => written(p.slhDsa(number(0), data(1), yes(2))),
    ml_kem_algorithm: () => String(p.mlKemAlgorithm(number(0))),
    ml_dsa_algorithm: () => String(p.mlDsaAlgorithm(number(0), yes(1))),
    slh_dsa_algorithm: () =>
      String(p.slhDsaAlgorithm(number(0), { shake: yes(1), fast: yes(2), preHash: yes(3) })),
  };
  return all[name]!();
}

test('common_parameters_ready_to_use', () => {
  for (const row of rows('parameters_ready_to_use')) {
    const [name, args, expected] = [row[0]!, row.slice(1, -1), row.at(-1)!];
    if (expected === 'refused') {
      assert.throws(() => readyToUse(name, args), k.InvalidRequest, row.join(' '));
    } else {
      assert.equal(readyToUse(name, args), expected, row.join(' '));
    }
  }
  assert.throws(() => k.parameters.hmac(0), k.InvalidArgument);
  assert.throws(() => k.parameters.slhDsaAlgorithm(3, { pre_hash: true } as object), TypeError);
  // Only the fields that are said.
  assert.deepEqual(Object.keys(k.parameters.aesGcm(false)).sort(), [
    'blockCipherMode',
    'cryptographicAlgorithm',
    'ivLength',
    'tagLength',
  ]);
});

test('common_parameters_in_a_request', async () => {
  const versions = { '2.0': Version.V2_0, '2.1': Version.V2_1, '3.0': Version.V3_0 };
  for (const [version, name, expected] of rows('parameters_in_a_request')) {
    const { client, sent } = await inMemory({ version: versions[version as '2.0'] });
    const context = Buffer.from(name === 'ml_dsa' ? 'payments' : '');
    const of = k.CryptographicAlgorithm.ML_DSA_65;
    const parameters =
      name === 'aes_gcm' ? k.parameters.aesGcm(true) : k.parameters.mlDsa(of, context);
    const options = { cryptographicParameters: k.cryptographicParameters(parameters) };
    const data = Buffer.from('hello');
    const refused = expected === 'refused';
    const failed = await (
      name === 'aes_gcm'
        ? client.encrypt('key-1', data, options)
        : client.sign('key-1', data, options)
    ).then(
      () => null,
      (error: unknown) => error,
    );
    assert.equal(failed instanceof k.InvalidRequest, refused, String(failed));
    assert.equal(sent.length, refused ? 0 : 1);
    for (const message of sent) {
      const payload = message.child(Tag.BATCH_ITEM)!.child(Tag.REQUEST_PAYLOAD)!;
      const item = payload.child(Tag.CRYPTOGRAPHIC_PARAMETERS)!;
      assert.equal(item.encode().toString('hex'), expected);
    }
    await client.close();
  }
});

/** Asks for the key of a line of `keys_made_for_one_thing`, to be active. */
async function makeTheKey(client: k.Client, kind: string, args: string[]): Promise<unknown> {
  const [first, second, third] = [Number(args[0]), Number(args[1]), Number(args[2])];
  const active = { active: true };
  const block = {
    keyFormatType: k.KeyFormatType.RAW,
    keyMaterial: new Uint8Array(16),
    cryptographicAlgorithm: k.CryptographicAlgorithm.AES,
    cryptographicLength: 128,
  };
  const all: Record<string, () => Promise<unknown>> = {
    aes_key: () => client.createAesKey(first, second, active),
    symmetric_key: () => client.createSymmetricKey(first, second, third, active),
    algorithm: () => client.createKeyPair(first, second, third, active),
    hmac_key: () => client.createHmacKey(first, second, active),
    rsa: () => client.createRsaKeyPair(first, second, active),
    ec: () => client.createEcKeyPair(first, second, active),
    algorithm_of: () => client.createKeyPairOf(first, active),
    register: () => client.register(k.symmetricKey(block), active),
  };
  return await all[kind]!();
}

test('common_keys_made_for_one_thing', async () => {
  const versions = { '2.0': Version.V2_0, '2.1': Version.V2_1, '3.0': Version.V3_0 };
  for (const row of rows('keys_made_for_one_thing')) {
    const [line, expected] = [row.join(' '), row.at(-1)!];
    const { client, sent } = await inMemory({ version: versions[row[0] as '2.0'] });
    const failed = await makeTheKey(client, row[1]!, row.slice(2, -1)).then(
      () => null,
      (error: unknown) => error,
    );
    const refused = expected === 'refused';
    assert.equal(failed instanceof k.InvalidRequest, refused, `${line}: ${String(failed)}`);
    assert.equal(sent.length, refused ? 0 : 1, line);
    for (const message of sent) {
      const payload = message.child(Tag.BATCH_ITEM)!.child(Tag.REQUEST_PAYLOAD)!;
      const written = payload.encode().toString('hex');
      // Its date, which has to be of one hour ago, is a 0 in the line.
      const at = written.indexOf('4200010900000008') + 16;
      const ago = Date.now() / 1000 - Number.parseInt(written.slice(at, at + 16), 16);
      assert.ok(ago >= 3599 && ago < 3660, `${line}: ${ago} seconds ago`);
      assert.equal(written.slice(0, at) + '0'.repeat(16) + written.slice(at + 16), expected, line);
    }
    await client.close();
  }
});

function registerTheLine(client: k.Client, row: readonly string[]): Promise<unknown> {
  const usage = Number(row[2]);
  const data = Buffer.from(row[4]!.replace('-', ''), 'hex');
  const passphrase = row[3] === '-' ? null : Buffer.from(row[3]!, 'hex').toString();
  switch (row[0]) {
    case 'symmetric_key':
      return client.registerSymmetricKey(Number(row[1]), data, usage);
    case 'private_key':
      return client.registerPrivateKey(data, usage, { passphrase });
    case 'public_key':
      return client.registerPublicKey(data, usage);
    default:
      return client.registerCertificate(data, usage);
  }
}

test('common_keys_and_certificates_registered', async () => {
  for (const row of rows('keys_and_certificates_registered')) {
    const [line, expected] = [row.join(' '), row[5]!];
    const { client, sent } = await inMemory();
    const failed = await registerTheLine(client, row).then(
      () => null,
      (error: unknown) => error,
    );
    assert.ok(!String(failed).includes('another'), line);
    if (expected === 'unreadable' || expected === 'refused') {
      const kind = expected === 'refused' ? k.InvalidRequest : k.ConfigurationError;
      assert.ok(failed instanceof kind, `${line}: ${String(failed)}`);
      assert.equal(sent.length, 0, line);
    } else {
      const payload = sent[0]!.child(Tag.BATCH_ITEM)!.child(Tag.REQUEST_PAYLOAD)!;
      assert.equal(payload.encode().toString('hex'), expected, line);
    }
    await client.close();
  }
});

test('common_objects_as_files', () => {
  for (const [written, der, pem] of rows('objects_as_files')) {
    const item = Item.decode(Buffer.from(written!, 'hex'));
    if (der === 'unreadable') {
      const said = (error: unknown) =>
        error instanceof k.ConfigurationError && error.message.includes(pem!);
      assert.throws(() => item.toDer(), said);
      assert.throws(() => item.toPem(), said);
    } else {
      assert.equal(item.toDer().toString('hex'), der);
      assert.equal(Buffer.from(item.toPem()).toString('hex'), pem);
    }
  }
});

test('common_usage_and_date_said_again', async () => {
  const { client, sent } = await inMemory();
  const mask = k.CryptographicUsageMask;
  const date = (seconds: bigint) => Item.dateTime(Tag.ACTIVATION_DATE, seconds);
  const said = new k.Attributes().addUsage(mask.ENCRYPT).addItem(date(1000n));
  const signs = new k.Attributes().addUsage(mask.SIGN | mask.CERTIFICATE_SIGN);
  const range = new k.Attributes().addItem(date(1000n)).addItem(date(2000n));
  const { ENCRYPT, SIGN } = k.KeyPurpose;
  await assert.rejects(client.createAesKey(256, ENCRYPT, { active: true, attributes: said }));
  await assert.rejects(client.createRsaKeyPair(3072, SIGN, { privateKeyAttributes: signs }));
  await assert.rejects(client.locate({ attributes: range }));
  const batch = client.batch();
  const both = new k.Attributes().addUsage(mask.SIGN | mask.VERIFY);
  batch.createRsaKeyPair(3072, SIGN, { commonAttributes: both });
  await batch.send();
  const values = (at: number, list: number, tag: number) =>
    sent[at]!.child(Tag.BATCH_ITEM)!
      .child(Tag.REQUEST_PAYLOAD)!
      .child(list)!
      .children(tag)
      .map((each) => Number(each.value));
  assert.deepEqual(values(0, Tag.ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK), [4]);
  assert.deepEqual(values(0, Tag.ATTRIBUTES, Tag.ACTIVATION_DATE), [1000]);
  assert.deepEqual(values(1, Tag.PRIVATE_KEY_ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK), [4097]);
  assert.deepEqual(values(1, Tag.PUBLIC_KEY_ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK), [2]);
  assert.deepEqual(values(2, Tag.ATTRIBUTES, Tag.ACTIVATION_DATE), [1000, 2000]);
  assert.deepEqual(values(3, Tag.COMMON_ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK), [3]);
  const payload = sent[3]!.child(Tag.BATCH_ITEM)!.child(Tag.REQUEST_PAYLOAD)!;
  assert.equal(payload.child(Tag.PRIVATE_KEY_ATTRIBUTES), null);
  assert.equal(payload.child(Tag.PUBLIC_KEY_ATTRIBUTES), null);
  await client.close();
});

// The name of no case, as it is of JavaScript: not from an asynchronous function, in which what is
// thrown rejects too.
test('a key that is refused rejects, and is not thrown', (): Promise<void> => {
  const pooled = k.AsyncPool.over(
    { exchange: async (request) => (await k.respond({}, request)).response },
    Version.V2_1,
  );
  return Promise.all([inMemory(), pooled]).then(([{ client }, pool]) => {
    const seen = [client, pool].flatMap((on) => [
      on.createAesKey(100, k.KeyPurpose.ENCRYPT).catch((error: unknown) => error),
      on.createHmacKey(k.HashingAlgorithm.SHA_256, 8).catch((error: unknown) => error),
      on.createRsaKeyPair(1024, k.KeyPurpose.SIGN).catch((error: unknown) => error),
      on
        .createEcKeyPair(k.RecommendedCurve.P_192, k.KeyPurpose.SIGN)
        .catch((error: unknown) => error),
      on.createKeyPairOf(k.CryptographicAlgorithm.RSA).catch((error: unknown) => error),
    ]);
    return Promise.all(seen).then((errors) => {
      assert.equal(errors.length, 10);
      for (const error of errors) assert.ok(error instanceof k.InvalidRequest, String(error));
      return Promise.all([client.close(), pool.close()]).then(() => undefined);
    });
  });
});

// Functions of the program.

test('common_hook_that_throws', async () => {
  const { client, sent } = await inMemory({
    hook: () => {
      throw new Error('the hook fails');
    },
  });
  await assert.rejects(client.destroy('a-key'), k.Refused);
  assert.equal(sent.length, 0);
  await client.close();
});

test('common_trace_that_throws', async () => {
  const { client, sent } = await inMemory({
    trace: () => {
      throw new Error('the trace fails');
    },
  });
  await client.discoverVersions();
  assert.equal(sent.length, 1);
  await client.close();
});

test('common_transport_that_throws', async () => {
  const gone: k.Transport = {
    exchange() {
      throw new Error('the tunnel is gone');
    },
  };
  const client = await Client.over(gone, Version.V2_1);
  await assert.rejects(client.discoverVersions(), (error) => {
    assert.ok(error instanceof k.ConnectionFailure, String(error));
    assert.match(inspect(error), /the tunnel is gone/);
    return true;
  });
  await client.close();
});

test('common_transport_that_says_its_error', async () => {
  const kinds: Record<string, new (message: string) => k.KmipError> = {
    timeout: k.TimeoutFailure,
    tls: k.TlsError,
    http: k.HttpError,
    invalid_response: k.InvalidResponse,
    connection: k.ConnectionFailure,
  };
  const said = 'the tunnel is gone';
  for (const [kind, whose] of rows('transport_that_says_its_error')) {
    const Failure = kinds[kind!]!;
    const failures =
      whose === 'platform'
        ? [
            Object.assign(new Error(said), { code: 'ETIMEDOUT' }),
            new DOMException(said, 'TimeoutError'),
          ]
        : [new Failure(said)];
    for (const failure of failures) {
      const gone: k.Transport = {
        exchange() {
          throw failure;
        },
      };
      for (const sender of [
        await Client.over(gone, Version.V2_1),
        await k.AsyncPool.over(gone, Version.V2_1),
      ]) {
        await assert.rejects(sender.discoverVersions(), (error) => {
          assert.ok(error instanceof Failure, String(error));
          assert.match(inspect(error), /the tunnel is gone/);
          return true;
        });
        await sender.close();
      }
    }
  }
});

test('common_retry_without_a_wait', async () => {
  let retries = 0;
  const started = Date.now();
  const options = {
    host: '127.0.0.1',
    port: 1,
    connectRetry: { attempts: 3, delayMs: 60_000, maxDelayMs: 0 },
    trace: (event: k.Event) => void (retries += event.kind === k.EventKind.RETRYING ? 1 : 0),
  };
  await assert.rejects(Client.connect(options), k.ConnectionFailure);
  assert.equal(retries, 3);
  assert.ok(Date.now() - started < 30_000);
  const never = { attempts: 0, delayMs: 0, backoff: 2, maxDelayMs: 30_000, also: [] };
  await assert.rejects(Client.connect({ ...options, connectRetry: never }), k.ConnectionFailure);
  assert.equal(retries, 3);
});

test('common_tls_suite_that_openssl_does_not_have', async () => {
  const good = 'TLS_AES_256_GCM_SHA384';
  await assert.rejects(
    k.checkTls({ cipherSuites: `${good}:TLS_AES_256_GCM_SHA348` }),
    (error) =>
      error instanceof k.ConfigurationError &&
      error.values?.setting === 'cipher_suites' &&
      error.message.includes('TLS_AES_256_GCM_SHA348'),
  );
  await k.checkTls({ cipherSuites: good });
});

test('common_nobody_listens', async () => {
  await assert.rejects(
    Client.connect({ host: '127.0.0.1', port: 1 }),
    (error) => error instanceof k.ConnectionFailure && error.nothingWasSent,
  );
});

test('common_unread_answer_says_its_encoding', async () => {
  const json: k.Transport = {
    encoding: k.Encoding.JSON,
    exchange: () => Promise.resolve(Buffer.from('{}')),
  };
  const client = await Client.over(json, Version.V2_1);
  for (const keepUnreadAnswer of [undefined, 1]) {
    await assert.rejects(client.discoverVersions({ call: { keepUnreadAnswer } }), (error) => {
      assert.ok(error instanceof k.InvalidResponse);
      assert.equal(error.unreadEncoding, k.Encoding.JSON);
      assert.equal(error.unreadAnswer === null, keepUnreadAnswer === undefined);
      return true;
    });
  }
  for (const keepUnreadAnswer of [1, 0]) {
    await client.setSettings({ keepUnreadAnswer });
    const settings = await client.settings();
    assert.equal(settings.keepUnreadAnswer, keepUnreadAnswer);
    await client.setSettings(settings);
  }
  await client.close();
  await assert.rejects(Client.connect({ host: '127.0.0.1', port: 1 }), { unreadEncoding: null });
});

test('common_tls_details_of_one_connection', async () => {
  const of = [
    { version: 'TLSv1.2', cipherSuite: 'one', group: 'one' },
    { version: 'TLSv1.3', cipherSuite: 'two', group: 'two' },
  ];
  const asked = of.values();
  const renewed: k.Transport = {
    get tlsDetails() {
      return asked.next().value!;
    },
    exchange: () => Promise.reject(new Error('nothing is sent')),
  };
  const client = await Client.over(renewed, Version.V2_1);
  assert.deepEqual([await client.tlsDetails(), await client.tlsDetails()], of);
  await client.close();
});

test('common_refusal_says_how_it_was_sent', async () => {
  const [answer] = rows('refusal_says_how_it_was_sent')[0]!;
  const json: k.Transport = {
    encoding: k.Encoding.JSON,
    exchange: () => Promise.resolve(unhex(answer!)),
  };
  const client = await Client.over(json, Version.V2_1);
  await assert.rejects(
    client.get('nothing', { call: { maskNames: k.MaskNames.NUMBER } }),
    (error) => {
      assert.ok(error instanceof k.ServerError);
      assert.deepEqual(error.sent, {
        operation: Operation.GET,
        encoding: k.Encoding.JSON,
        settings: { maskNames: k.MaskNames.NUMBER },
        profile: null,
      });
      return true;
    },
  );
  await client.close();
  await assert.rejects(Client.connect({ host: '127.0.0.1', port: 1 }), { sent: null });
});

test('common_error_with_a_long_identifier', async () => {
  for (const [length, answer] of rows('error_with_a_long_identifier')) {
    const whole = 'k'.repeat(Number(length));
    const transport: k.Transport = { exchange: () => Promise.resolve(unhex(answer!)) };
    const client = await Client.over(transport, Version.V2_1);
    await assert.rejects(client.destroy('key'), (error) => {
      assert.ok(error instanceof k.InvalidResponse);
      assert.equal(error.values?.answeredIdentifier, whole);
      assert.ok(error.message.includes('k'.repeat(128)), error.message);
      assert.ok(!error.message.includes('k'.repeat(129)), error.message);
      assert.equal(error.message.includes('of 300 characters'), whole.length > 128);
      return true;
    });
    await client.close();
  }
});

// Batches.

test('common_batch_answer_that_cannot_be_read', async () => {
  const operation = (type: number) =>
    Buffer.from([0x42, 0, 0x5c, type, 0, 0, 0, 4, 0, 0, 0, Operation.DISCOVER_VERSIONS]);
  const transport: k.Transport = {
    async exchange(request) {
      const { response } = await k.respond({}, request);
      // Each Operation of the answer of Query comes after the two of the batch items.
      operation(2).copy(response, response.indexOf(operation(5)));
      return response;
    },
  };
  const client = await Client.over(transport, Version.V2_1);
  const batch = client.batch();
  const [asked, versions] = [batch.add(query()), batch.discoverVersions()];
  const results = await batch.send();
  assert.throws(() => results.get(asked), k.InvalidResponse);
  assert.ok(results.payload(asked).child(Tag.OPERATION));
  results.get(versions);
  await client.close();
});

test('common_batch_with_the_request_as_it_was_added', async () => {
  const { client, sent } = await inMemory();
  const batch = client.batch();
  const request = new k.DestroyRequest({ uniqueIdentifier: 'first' });
  batch.add(request);
  request.uniqueIdentifier = 'second';
  batch.add(request);
  await batch.send();
  assert.deepEqual(identifiers(sent[0]!), ['first', 'second']);
  await client.close();
});

test('common_batch_with_the_receipt_of_another', async () => {
  const { client } = await inMemory();
  const [one, other] = [client.batch(), client.batch()];
  const receipt = one.discoverVersions();
  other.discoverVersions();
  await one.send();
  const results = await other.send();
  assert.throws(() => results.get(receipt), RangeError);
  await client.close();
});

test('common_batch_is_sent_once', async () => {
  const { client, sent } = await inMemory();
  const batch = client.batch();
  const receipt = batch.discoverVersions();
  await batch.send();
  await assert.rejects(batch.send(), k.InvalidRequest);
  assert.throws(() => batch.extensions(receipt, []), k.InvalidRequest);
  assert.throws(() => batch.messageExtensions(receipt, []), k.InvalidRequest);
  assert.equal(sent.length, 1);
  await client.close();
});

test('common_batch_setting_taken_back', async () => {
  const { client, sent } = await inMemory({ hook: () => ({ refuse: 'not now' }) });
  const batch = client.batch({
    clientCorrelationValue: 'first',
    errorContinuation: k.BatchErrorContinuationOption.CONTINUE,
    anyOrder: true,
  });
  batch.destroy('a-key');
  await assert.rejects(batch.send(), k.Refused);
  assert.equal(sent.length, 0);
  await client.setRequestHook(null);
  batch.options = {};
  await batch.send();
  const header = sent[0]!.child(Tag.REQUEST_HEADER)!;
  for (const tag of [
    Tag.CLIENT_CORRELATION_VALUE,
    Tag.BATCH_ERROR_CONTINUATION_OPTION,
    Tag.BATCH_ORDER_OPTION,
  ]) {
    assert.equal(header.child(tag), null);
  }
  await client.close();
});

test('common_batch_that_is_empty', async () => {
  const { client, sent } = await inMemory();
  await assert.rejects(client.batch().send());
  assert.equal(sent.length, 0);
  await client.close();
});

// Pools.

const nobody = { host: '127.0.0.1', port: 1, version: Version.V2_1 };

test('common_pool_of_size_zero', async () => {
  await assert.rejects(k.Pool.connect(nobody, 0), k.InvalidArgument);
  await assert.rejects(k.AsyncPool.connect(nobody, 0), k.InvalidArgument);
});

test('common_pool_counts_after_closing', async () => {
  const pool = await k.Pool.connect(nobody, 3);
  const transport = { exchange: () => Promise.reject(new Error('nothing is asked')) };
  const other = await k.AsyncPool.over(transport, Version.V2_1);
  assert.deepEqual([pool.size, other.size], [3, 1]);
  await Promise.all([pool.close(), other.close()]);
  assert.deepEqual([pool.size, pool.idle, pool.inUse], [3, 0, 0]);
  assert.deepEqual([other.size, other.idle, other.inUse, other.inFlight], [1, 0, 0, 0]);
});

test('common_credentials_in_their_order', async () => {
  const device = k.types.credentialDevice.toItem({ deviceSerialNumber: 'serial-1' });
  const pool = await k.Pool.connect({ ...nobody, username: 'ana', credentials: [device] }, 1);
  const shown = await pool.previewRequest(new k.GetRequest({ uniqueIdentifier: 'a-key' }));
  const [user, of] = [shown.indexOf('UsernameAndPassword'), shown.indexOf('Device')];
  assert.ok(user >= 0 && user < of, shown);
  await pool.close();
});

test('common_pool_checks_without_a_connection', async () => {
  const pool = await k.Pool.connect(nobody, 1);
  const request = new k.GetRequest({ uniqueIdentifier: 'a-key' });
  await pool.validateRequest(request);
  assert.match(await pool.previewRequest(request), /a-key/);
  assert.deepEqual([pool.inUse, pool.idle], [0, 0]);
  await pool.close();
});

test('common_async_pool_says_its_version', async () => {
  let asked = 0;
  const transport: k.Transport = {
    exchange: () => Promise.reject(new Error(`asked ${String((asked += 1))}`)),
  };
  const pool = await k.AsyncPool.over(transport, Version.V2_0);
  assert.equal(pool.version, Version.V2_0);
  assert.equal(asked, 0);
  await pool.close();
});

/** A transport of the program that answers when it is told to. */
function told(exchangeTimeoutMs = 0, poolWaitMs?: number) {
  const asked = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
  const answers = Promise.withResolvers<void>();
  let count = 0;
  const transport: k.Transport = {
    exchangeTimeoutMs,
    ...(poolWaitMs === undefined ? {} : { poolWaitMs }),
    async exchange(request) {
      asked[count++]?.resolve();
      await answers.promise;
      return (await k.respond({}, request)).response;
    },
  };
  return { transport, asked: asked.map((each) => each.promise), answers };
}

test('common_async_pool_closed_at_once', async () => {
  for (const waits of [false, true]) {
    const { transport, asked, answers } = told();
    const pool = await k.AsyncPool.over(transport, Version.V2_1);
    const first = pool.discoverVersions();
    await asked[0];
    const second = pool.discoverVersions();
    const refused = waits
      ? undefined
      : assert.rejects(
          second,
          (error) => error instanceof k.ConfigurationError && error.nothingWasSent,
        );
    let closed = false;
    let closing: Promise<unknown> = Promise.resolve();
    if (waits) closing = pool.close().then(() => (closed = true));
    else pool.closeNow();
    assert.ok(pool.closed);
    await assert.rejects(pool.discoverVersions(), k.StateError);
    await refused;
    assert.equal(closed, false);
    answers.resolve();
    await first;
    if (waits) await second;
    await closing;
    await pool.close();
  }
  const pool = await k.AsyncPool.over(told().transport, Version.V2_1);
  const client = await pool.acquire();
  pool.closeNow();
  assert.ok(client.closed);
  await assert.rejects(client.discoverVersions(), k.StateError);
  await pool.close();
});

test('common_async_pool_closed_by_its_hook', async () => {
  const other = await k.AsyncPool.over(told().transport, Version.V2_1);
  other.setRequestHook(() => {
    other.closeNow();
    return 'send';
  });
  await other.validateRequest(new k.QueryRequest());
  assert.ok(other.closed);
  await other.close();

  for (const lent of [false, true]) {
    const pool = await k.AsyncPool.over(told().transport, Version.V2_1);
    const on = lent ? await pool.acquire() : pool;
    const asked = Promise.withResolvers<void>();
    const answer = Promise.withResolvers<void>();
    on.setRequestHook(async () => {
      asked.resolve();
      await answer.promise;
      return 'send';
    });
    const check = on.validateRequest(new k.QueryRequest());
    await asked.promise;
    pool.closeNow();
    assert.ok(pool.closed && on.closed);
    answer.resolve();
    await check;
    await pool.close();
  }
});

test('common_async_pool_opening_that_is_ended', async () => {
  const sockets: Socket[] = [];
  const silent = createServer((socket) => void sockets.push(socket.on('error', () => {})));
  await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
  const { port } = silent.address() as AddressInfo;
  const options = { host: '127.0.0.1', port, timeoutMs: 60_000, connectTimeoutMs: 60_000 };
  const started = Date.now();
  const signal = AbortSignal.timeout(200);
  await assert.rejects(k.AsyncPool.connect(options, 1, { signal }), k.CancelledError);
  assert.ok(Date.now() - started < 20_000);
  for (const socket of sockets) socket.destroy();
  silent.close();
});

test('common_async_transport_with_a_time_of_its_own', async () => {
  const { transport, answers } = told(50);
  const pool = await k.AsyncPool.over(transport, Version.V2_1);
  const started = Date.now();
  await assert.rejects(pool.discoverVersions(), k.TimeoutFailure);
  assert.ok(Date.now() - started < 20_000);
  answers.resolve();
  await pool.close();
});

test('common_async_transport_with_a_wait_of_its_own', async () => {
  const { transport, asked, answers } = told(0, 50);
  const pool = await k.AsyncPool.over(transport, Version.V2_1);
  const first = pool.discoverVersions();
  await asked[0];
  const started = Date.now();
  await assert.rejects(pool.discoverVersions(), k.PoolTimeout);
  assert.ok(Date.now() - started < 20_000);
  answers.resolve();
  await first;
  await pool.close();
});

// The same as common_refusal_in_another_version, with the pool and a client taken from it.
test('a refusal in another version, through the asynchronous pool', async () => {
  const destroy = () => new k.DestroyRequest({ uniqueIdentifier: 'key' });
  for (const [kind, data] of rows('refusal_in_another_version')) {
    const exchange = () => Promise.resolve(unhex(data!));
    const pool = await k.AsyncPool.over({ exchange }, Version.V2_1);
    for (const taken of [false, true]) {
      // The one connection of the pool: nothing else is asked of the pool while it is out.
      const one = taken ? await pool.acquire() : pool;
      const batch = one.batch();
      batch.add(destroy());
      for (const ask of [() => one.send(destroy()), () => batch.send()]) {
        await assert.rejects(ask, (error: unknown) => {
          if (kind === 'done') return error instanceof k.InvalidResponse;
          assert.ok(error instanceof k.ServerError);
          assert.equal(error.resultReason, k.ResultReason.INVALID_MESSAGE);
          assert.equal(error.resultMessage, 'it cannot be read');
          assert.ok(error.message.includes('KMIP 1.4'), error.message);
          return true;
        });
      }
    }
    await pool.close();
  }
});

test('common_trace_of_a_cancelled_call', async () => {
  const { transport, asked, answers } = told();
  const pool = await k.AsyncPool.over(transport, Version.V2_1);
  const unsent: boolean[] = [];
  pool.setTrace((event) => {
    if (event.kind !== k.EventKind.CALL) return;
    assert.equal(event.errorKind, k.Status.CANCELLED);
    unsent.push(event.nothingWasSent === true);
  });
  const inHook = new AbortController();
  pool.setRequestHook(() => {
    inHook.abort();
    return 'send';
  });
  const { signal } = inHook;
  await assert.rejects(pool.discoverVersions({ call: { signal } }), k.CancelledError);
  pool.setRequestHook(null);
  const sent = new AbortController();
  const request = pool.discoverVersions({ call: { signal: sent.signal } });
  await asked[0];
  sent.abort();
  await assert.rejects(request, k.CancelledError);
  answers.resolve();
  await pool.close();
  assert.deepEqual(unsent, [true, false]);
});

test('common_answers_of_a_handler', async () => {
  for (const [word, request, expected, after, times] of rows('answers_of_a_handler')) {
    const { Item, Tag } = k;
    let calls = 0;
    // Refuses, or gives the answer an extension with a tag of KMIP.
    const asked = () => {
      calls += 1;
      if (word === 'refuses' || (word === 'once' && calls > 1)) {
        throw new k.Refusal(k.ResultReason.PERMISSION_DENIED, 'not now');
      }
      return word === 'kmip-tag'
        ? { extensions: [Item.text(Tag.APPLICATION_NAMESPACE, 'ns')] }
        : {};
    };
    const changes: Record<string, Partial<k.QueryResponse>> = {
      other: { vendorIdentification: 'Example' },
      namespaces: { applicationNamespaces: ['ns'] },
      defaults: { defaultsInformation: Item.structure(Tag.DEFAULTS_INFORMATION) },
      masks: { protectionStorageMasks: [1] },
      credentials: {
        credentialInformation: Item.structure(
          Tag.CREDENTIAL_INFORMATION,
          Item.enumeration(Tag.CREDENTIAL_TYPE, 1),
        ),
      },
    };
    const roles: Record<string, k.EndpointRole> = {
      other: k.EndpointRole.SERVER,
      unknown: 0x80000001,
    };
    /* eslint-disable @typescript-eslint/no-misused-spread */
    const handler: k.Handler = {
      onPut: () => void (calls += 1),
      onQuery: (_, _version, response) => {
        return new k.QueryResponse({ ...response, ...asked(), ...changes[word!] });
      },
      onDiscoverVersions: (_, _version, response) => {
        const change = asked();
        let { protocolVersions } = response;
        if (word === 'other') protocolVersions = protocolVersions!.slice(1, 2);
        if (word === 'stranger') protocolVersions = [Item.protocolVersion(k.Version.V3_0)];
        return new k.DiscoverVersionsResponse({ ...response, ...change, protocolVersions });
      },
      onSetEndpointRole: (_, _version, response) => {
        const change = asked();
        const endpointRole = roles[word!] ?? response.endpointRole;
        return Promise.resolve(
          new k.SetEndpointRoleResponse({ ...response, ...change, endpointRole }),
        );
      },
    };
    /* eslint-enable @typescript-eslint/no-misused-spread */
    const said = await k.respond(handler, unhex(request!), { timeStamp: 1_700_000_000 });
    assert.equal(said.response.toString('hex'), expected, word);
    assert.equal(said.role, after === 'client' ? k.EndpointRole.CLIENT : k.EndpointRole.SERVER);
    assert.equal(calls, Number(times), word);
  }
});

test('common_respond_to_so_many_items', async () => {
  for (const [request] of rows('respond_to_so_many_items')) {
    for (const maxMessageItems of [2, 0]) {
      const { response } = await k.respond({}, unhex(request!), { maxMessageItems });
      const text = k.Item.decode(response).describe();
      assert.equal(text.includes('item limit'), maxMessageItems === 2);
      assert.equal(text.includes('OperationFailed'), maxMessageItems === 2);
    }
  }
});

test('common_probe_with_a_connection_for_each_request', async () => {
  const connection = { host: '127.0.0.1', connection: k.Connection.PER_REQUEST };
  const { exit } = await k.probe.run({ connection, tlsPort: 1, httpsPort: 1 });
  assert.equal(exit, k.ProbeExit.FAILED);
  const wrong = { ...connection, maskNames: k.MaskNames.NUMBER };
  await assert.rejects(k.probe.run({ connection: wrong, tlsPort: 1, httpsPort: 1 }), /mask_names/);
});

test('common_shortcut_of_each_operation', async () => {
  const [uniqueIdentifier, attributeReference] = [
    'k',
    Item.attributeReference(Tag.USAGE_LIMITS_COUNT),
  ];
  const starts: Record<string, (client: k.Client, payload: k.Item) => Promise<unknown>> = {
    hash: (client, payload) =>
      client.hash({
        cryptographicParameters: payload.child(Tag.CRYPTOGRAPHIC_PARAMETERS)!,
        data: Buffer.from('abc'),
      }),
    check: (client) => client.check({ uniqueIdentifier }),
    encapsulate: (client) => client.encapsulate({ uniqueIdentifier }),
    derive_key: (client, payload) =>
      client.deriveKey({
        objectType: k.ObjectType.SECRET_DATA,
        uniqueIdentifiers: [uniqueIdentifier],
        derivationMethod: k.DerivationMethod.HMAC,
        derivationParameters: payload.child(Tag.DERIVATION_PARAMETERS)!,
      }),
    import: (client, payload) =>
      client.import({
        uniqueIdentifier,
        objectType: k.ObjectType.CERTIFICATE,
        object: payload.child(Tag.CERTIFICATE)!,
      }),
    put: (client, payload) =>
      client.put({
        uniqueIdentifier,
        putFunction: k.PutFunction.NEW,
        object: payload.child(Tag.CERTIFICATE)!,
      }),
    create_split_key: (client) =>
      client.createSplitKey({
        objectType: k.ObjectType.SPLIT_KEY,
        splitKeyParts: 3,
        splitKeyThreshold: 2,
        splitKeyMethod: k.SplitKeyMethod.XOR,
      }),
    query: (client) => client.query({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] }),
    adjust_attribute: (client) =>
      client.adjustAttribute({
        uniqueIdentifier,
        attributeReference,
        adjustmentType: k.AdjustmentType.INCREMENT,
      }),
    interop: (client) =>
      client.interop({ interopFunction: k.InteropFunction.BEGIN, interopIdentifier: 'm1' }),
    get_usage_allocation: (client) =>
      client.getUsageAllocation({ uniqueIdentifier, usageLimitsCount: 5 }),
    ping: (client) => client.ping(),
  };
  for (const [name, digits] of rows('shortcut_of_each_operation')) {
    const { client, sent } = await inMemory({ version: Version.V3_0 });
    await starts[name!]!(client, Item.decode(unhex(digits!))).catch((error: unknown) => {
      assert.ok(error instanceof k.KmipServerError, String(error));
    });
    const payload = sent[0]!.child(Tag.BATCH_ITEM)!.child(Tag.REQUEST_PAYLOAD)!;
    assert.equal(payload.encode().toString('hex'), digits, name);
    await client.close();
  }
});

// The envelope.

test('common_envelope_time_that_is_negative', async () => {
  const envelope = new k.Envelope('a-key');
  for (const ms of [-1000, -0.5]) {
    await assert.rejects(envelope.reuseDataKey(1, ms), RangeError);
    await assert.rejects(envelope.cacheDataKeys(1, ms), RangeError);
  }
  await envelope.close();
});

test('common_envelope_limits', async () => {
  for (const [name, value] of rows('envelope_limits')) {
    const limit = (k.Envelope as unknown as Record<string, number>)[name!.toUpperCase()];
    assert.equal(String(limit), value, name);
  }
  const envelope = new k.Envelope('a-key');
  assert.equal(envelope.key, 'a-key');
  await envelope.close();
});

// The attributes of the keys of tapes.

const FORMATS: Record<string, k.TapeFormat> = {
  lto: k.TapeFormat.LTO,
  lto4: k.TapeFormat.LTO4,
  lto5: k.TapeFormat.LTO5,
  lto6: k.TapeFormat.LTO6,
  lto7: k.TapeFormat.LTO7,
};

test('common_tape_key_attributes', () => {
  for (const row of rows('tape_key_attributes')) {
    const [name, uHex, aHex, barcodeHex, namespace, identifier] = row as [
      string,
      string,
      string,
      string,
      string,
      string,
    ];
    const [format, u, a] = [FORMATS[name]!, unhex(uHex), unhex(aHex)];
    const barcode = unhex(barcodeHex).toString();
    const alternative = Item.structure(
      Tag.ALTERNATIVE_NAME,
      Item.text(Tag.ALTERNATIVE_NAME_VALUE, barcode),
      Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, k.AlternativeNameType.UNINTERPRETED_TEXT_STRING),
    );
    const key = Item.structure(
      Tag.APPLICATION_SPECIFIC_INFORMATION,
      Item.text(Tag.APPLICATION_NAMESPACE, namespace),
      Item.text(Tag.APPLICATION_DATA, identifier),
    );
    const written = (list: Iterable<k.Item>) => [...list].map((item) => item.encode());
    assert.equal(k.tape.keyIdentifier(format, u, a), identifier);
    assert.deepEqual(written(k.tape.attributesToLocate(format, u, a)), written([key]));
    assert.deepEqual(
      written(k.tape.attributesToCreate(format, u, a, barcode)),
      written([alternative, key]),
    );
  }
});

test('common_tape_key_refused', () => {
  const refused = (call: () => unknown, words: string) => {
    assert.throws(call, (error: Error) => {
      assert.ok(error instanceof k.InvalidArgument, String(error));
      assert.ok(error.message.includes(words), error.message);
      return true;
    });
  };
  for (const [name, unauthenticated, authenticated, said] of rows('tape_key_refused')) {
    const format = FORMATS[name!]!;
    const u = Buffer.alloc(Number(unauthenticated), 171);
    const a = Buffer.alloc(Number(authenticated), 171);
    const calls = [
      () => k.tape.keyIdentifier(format, u, a),
      () => k.tape.attributesToCreate(format, u, a, 'XXA012A1'),
      () => k.tape.attributesToLocate(format, u, a),
    ];
    if (/^\d+$/.test(said!)) {
      assert.deepEqual(
        calls.map((call) => call().length),
        [Number(said), 2, 1],
      );
    } else {
      for (const call of calls) refused(call, said!.replaceAll('_', ' '));
    }
  }
  const one = Uint8Array.of(1);
  refused(
    () => k.tape.attributesToCreate(k.TapeFormat.LTO4, one, one, ''),
    'the barcode of the tape is empty',
  );
});

test('a handler changed while it serves goes on as it was', async () => {
  const handler: k.Handler = {
    onMessage: () => {
      delete handler.onSetEndpointRole;
    },
    onSetEndpointRole: () => {
      throw new k.Refusal(k.ResultReason.PERMISSION_DENIED, 'not now');
    },
  };
  // The server asks this end to be the client.
  const line = rows('answers_of_a_handler').find(
    ([word, request]) => word === 'refuses' && request!.includes('42015105'),
  )!;
  const { response, role } = await k.respond(handler, unhex(line[1]!), {
    timeStamp: 1_700_000_000,
  });
  assert.equal(response.toString('hex'), line[2]);
  assert.equal(role, k.EndpointRole.SERVER);
});

test('a function of before is looked up for each request, and may have no prototype', async () => {
  const bare = <T extends object>(function_: T): T => Object.setPrototypeOf(function_, null) as T;
  const handler: k.Handler = {
    onMessage: () => {
      handler.onPut = () => {
        throw new k.Refusal(k.ResultReason.PERMISSION_DENIED, 'closed');
      };
    },
    onPut: () => undefined,
    onDiscoverVersions: bare(() => null),
  };
  const lines = rows('answers_of_a_handler');
  // A Put that the handler of the list takes, and a Discover Versions.
  const put = lines.find(
    (line) => line[1]!.includes('42005c05000000040000001c') && line[4] === '1',
  )!;
  const { response } = await k.respond(handler, unhex(put[1]!));
  assert.ok(response.includes('closed'));
  const versions = lines.find(([word]) => word === 'same')!;
  assert.ok((await k.respond(handler, unhex(versions[1]!))).response.length > 0);
});
