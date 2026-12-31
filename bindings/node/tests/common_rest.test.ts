// More of the common tests (common_cases.test.ts): the settings in each place that takes them, and
// what a server that says what it saw is needed for. And the few things that only this package has
// no other test of.

import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import * as k from '../src/index.ts';
import { rows, unhex } from './cases.ts';
import { closing, PROFILE_FILE, Server } from './server.ts';

const { AsyncPool, Client, Cosmian, Item, Tag, Version } = k;

let server: Server;
let folder: string;
before(async () => {
  server = await Server.start();
  folder = mkdtempSync(join(tmpdir(), 'kmipkit-node-rest-'));
});
after(async () => {
  await server.stop();
  rmSync(folder, { recursive: true, force: true });
});

const watch = async (how: string) => (await server.tell(`watch ${how}`, 'watch'))[0]!;

const to = (port: number, more: Partial<k.Options> = {}) =>
  server.options({ port, version: Version.V2_1, ...more });

const aes = () =>
  new k.Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, k.CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addInteger(
      Tag.CRYPTOGRAPHIC_USAGE_MASK,
      k.CryptographicUsageMask.ENCRYPT | k.CryptographicUsageMask.DECRYPT,
    );

const create = (attributes = aes()) =>
  new k.CreateRequest({ objectType: k.ObjectType.SYMMETRIC_KEY, attributes });

const field = () => Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES);

/** What came of a request, in the words of the lines, or what the server says. */
async function came(ask: () => Promise<unknown>): Promise<string> {
  try {
    await ask();
    return 'taken';
  } catch (error) {
    if (error instanceof k.KmipServerError) return error.resultMessage ?? '';
    assert.ok(error instanceof k.KmipError, String(error));
    assert.ok(!error.nothingWasSent);
    const kept = error.unreadAnswer;
    return kept !== null && Buffer.from(kept.data).includes('hunter2') ? 'kept' : 'refused';
  }
}

const VALUES: Record<string, k.Settings> = {
  tag_names: { tagNames: k.TagNames.HEXADECIMAL },
  enumeration_names: { enumerationNames: k.EnumerationNames.HEXADECIMAL },
  mask_names: { maskNames: k.MaskNames.NUMBER },
  extension_names: { extensionNames: k.ExtensionNames.BY_NAME },
  json_numbers: { jsonNumbers: k.JsonNumbers.HEXADECIMAL },
  json_date_times: { jsonDateTimes: k.JsonDateTimes.HEXADECIMAL },
  structure_types: { structureTypes: k.StructureTypes.WRITTEN },
  xml_namespace: { xmlNamespace: k.XmlNamespace.WRITTEN },
  text_reading: { textReading: k.TextReading.STRICT },
  unreadable_attributes: { unreadableAttributes: k.UnreadableAttributes.KEEP },
  identifier_check: { identifierCheck: k.IdentifierCheck.OFF },
  keep_unread_answer: { keepUnreadAnswer: 4096 },
};

/** What came of `request` with `given` said in each place that takes it. */
async function places(
  options: k.Options,
  request: k.Request<k.Response>,
  extensions: k.Item[],
  given: k.Settings,
): Promise<Record<string, string>> {
  const found: Record<string, string> = {};
  const connected = await Client.connect({ ...options, ...given });
  found['options'] = await came(() => connected.send(request, { extensions }));
  await connected.close();
  const inABatch = async (open: k.Client | k.AsyncPool, late: boolean) => {
    const batch = open.batch(late ? {} : given);
    if (late) batch.options = { ...batch.options, ...given };
    const receipt = batch.add(request);
    batch.extensions(receipt, extensions);
    return await came(async () => (await open.sendBatch(batch)).get(receipt));
  };
  for (const [name, open] of [
    ['client', await Client.connect(options)],
    ['pool', await AsyncPool.connect(options, 1)],
  ] as const) {
    found[`${name}: call`] = await came(() => open.send(request, { extensions, ...given }));
    found[`${name}: batch`] = await inABatch(open, false);
    found[`${name}: batch, later`] = await inABatch(open, true);
    await open.setSettings(given);
    found[`${name}: open`] = await came(() => open.send(request, { extensions }));
    await open.close();
  }
  return found;
}

test('common_settings_in_each_place', async () => {
  for (const [name, , how, wanted] of rows('settings_in_each_place')) {
    const echo = how === 'json' || how === 'xml';
    const options = to(echo ? server.echo : await watch(how!), {
      encoding: how === 'xml' ? k.Encoding.XML : k.Encoding.JSON,
      vendors: ['Cosmian KMS'],
    });
    const request = echo
      ? create(aes().addDateTime(Tag.ACTIVATION_DATE, 7))
      : new k.GetAttributesRequest({ uniqueIdentifier: 'fake-1' });
    for (const given of [VALUES[name!]!, {}]) {
      const said = Object.keys(given).length > 0;
      const all = await places(options, request, echo ? [field()] : [], given);
      for (const [place, answer] of Object.entries(all)) {
        const there = echo ? answer.includes(unhex(wanted!).toString()) : answer === wanted;
        assert.equal(there, said, `${name!} ${how!} ${place}: ${answer}`);
      }
    }
  }
});

test('common_naming_of_an_item', () => {
  for (const [name, how, ttlv, text] of rows('naming_of_an_item')) {
    const encoding = how === 'xml' ? k.Encoding.XML : k.Encoding.JSON;
    const [item, wanted] = [Item.decode(unhex(ttlv!)), unhex(text!)];
    const camel = name!.replace(/_(.)/g, (_all, letter: string) => letter.toUpperCase());
    const naming: k.Naming = {
      [camel]: true,
      ...(name === 'vendor_names' ? { vendors: ['Cosmian KMS'] } : {}),
    };
    if (name === 'strict_reading') {
      assert.throws(() => Item.decode(wanted, encoding, naming), k.KmipError);
      assert.ok(Item.decode(wanted, encoding).equals(item));
      continue;
    }
    const written = Buffer.from(item.encode(encoding, naming));
    assert.ok(written.includes(wanted), `${name!}: ${written.toString()}`);
    assert.ok(Item.decode(written, encoding, naming).equals(item));
    assert.ok(!Buffer.from(item.encode(encoding)).includes(wanted), name);
  }
});

test('common_names_of_another_version', () => {
  for (const [how, ttlv, has, hasNot] of rows('names_of_another_version')) {
    const encoding = how === 'xml' ? k.Encoding.XML : k.Encoding.JSON;
    const item = Item.decode(unhex(ttlv!));
    const written = Buffer.from(item.encode(encoding));
    assert.ok(written.includes(unhex(has!)), written.toString());
    assert.ok(!written.includes(unhex(hasNot!)), written.toString());
    assert.ok(Item.decode(written, encoding).equals(item));
  }
});

/** A client in memory, and the messages it sends. */
async function inMemory(): Promise<{ client: k.Client; sent: Buffer[] }> {
  const sent: Buffer[] = [];
  const exchange = async (request: Uint8Array) => {
    sent.push(Buffer.from(request));
    return (await k.respond({}, request)).response;
  };
  return { client: closing(await Client.over({ exchange }, Version.V2_1)), sent };
}

test('common_batch_that_may_be_answered_later', async () => {
  const indicator = unhex(rows('batch_that_may_be_answered_later')[0]![0]!);
  const { client, sent } = await inMemory();
  for (const options of [{ asynchronous: k.AsynchronousIndicator.MANDATORY }, {}]) {
    const batch = client.batch(options);
    batch.add(new k.DestroyRequest({ uniqueIdentifier: 'key' }));
    await client.sendBatch(batch);
  }
  assert.deepEqual(
    sent.map((message) => message.includes(indicator)),
    [true, false],
  );
});

test('common_batch_that_names_by_index', async () => {
  const { client, sent } = await inMemory();
  const batch = client.batch();
  batch.add(new k.DestroyRequest({ uniqueIdentifier: k.Id.index(2) }));
  batch.add(new k.EncryptRequest({ data: k.DataSource.index(1) }));
  await client.sendBatch(batch);
  for (const [written] of rows('batch_that_names_by_index'))
    assert.ok(sent[0]!.includes(unhex(written!)), written);
});

test('common_retry_as_it_was_said', async () => {
  for (const [numbers, least] of rows('retry_as_it_was_said')) {
    const [attempts, delayMs, backoff, most] = numbers!.split(':').map(Number);
    const retry: k.Retry = {
      attempts: attempts!,
      delayMs: delayMs!,
      backoff: backoff || undefined,
      maxDelayMs: most || undefined,
    };
    const within = async (task: () => Promise<unknown>) => {
      const started = performance.now();
      await task();
      const took = performance.now() - started;
      // A timer of the platform may be a millisecond early.
      assert.ok(took >= Number(least) - 5 && took < 20_000, `${numbers!}: ${String(took)}`);
    };
    const client = closing(await Client.connect(to(await watch('loses-2'), { retry })));
    await within(() => client.locate());
    const closes = to(await watch('closes-2'), { connectRetry: retry });
    await within(async () => closing(await Client.connect(closes)));
  }
  const loses = async (retry: k.Retry) =>
    closing(await Client.connect(to(await watch('loses-1'), { retry })));
  const once = await loses({ attempts: 1 });
  await assert.rejects(once.send(create()), (error) => {
    assert.ok(error instanceof k.ConnectionFailure);
    return !error.nothingWasSent;
  });
  const also = await loses({ attempts: 1, also: [k.Operation.CREATE] });
  assert.ok((await also.send(create())).uniqueIdentifier);
  for (const initIndicator of [undefined, true]) {
    const client = await loses({ attempts: 1, also: [k.Operation.ENCRYPT] });
    await assert.rejects(
      client.encrypt('a-key', Buffer.from('one'), { initIndicator }),
      (error) => error instanceof k.ConnectionFailure === (initIndicator === true),
    );
  }
});

test('common_transfer_that_cannot_begin', async () => {
  const [from, target] = await server.transfer('import');
  const old = closing(await Client.connect(to(from)));
  const fresh = closing(await Client.connect(to(target)));
  const wrappingKey = { source: 'nothing', target: 'kek-target' };
  const run = k.transfer.run(old, fresh, 'old', join(folder, 'old.journal'), {
    everything: true,
    wrappingKey,
  });
  await assert.rejects(run, (error) => {
    assert.ok(error instanceof k.ConfigurationError);
    assert.match(error.message, /`nothing`/);
    return !error.nothingWasSent;
  });
  assert.equal(await server.holds(target), 1);
});

test('common_transfer_that_says_nothing', async () => {
  const [from, target] = await server.transfer('import');
  const old = closing(await Client.connect(to(from)));
  const fresh = closing(await Client.connect(to(target)));
  const journal = join(folder, 'nothing.journal');
  for (const options of [{}, { everything: true, only: ['aes'] }])
    await assert.rejects(
      k.transfer.run(old, fresh, 'old', journal, options),
      (error) => error instanceof k.InvalidArgument && error.nothingWasSent,
    );
  // What an object inherits is not something it says.
  const inherited = { everything: { value: true, configurable: true } };
  Object.defineProperties(Object.prototype, inherited);
  try {
    for (const options of [{}, Object.create({ only: ['aes'] }) as object])
      await assert.rejects(k.transfer.run(old, fresh, 'old', journal, options), k.InvalidArgument);
  } finally {
    delete (Object.prototype as { everything?: boolean }).everything;
  }
  const none = await k.transfer.run(old, fresh, 'old', journal, { only: [] });
  assert.ok(none.complete);
  assert.deepEqual(none.objects, []);
  assert.equal(await server.holds(target), 1);
});

test('common_transfer_journal_of_an_older_version', async () => {
  const [from, target] = await server.transfer('import');
  const old = closing(await Client.connect(to(from)));
  const fresh = closing(await Client.connect(to(target)));
  const journal = join(folder, 'older.journal');
  const run = async () => {
    const options = { only: ['aes', 'aes-old'], allowClearMaterial: true };
    const { objects } = await k.transfer.run(old, fresh, 'old', journal, options);
    return objects.map(({ outcome }) => outcome);
  };
  const { MOVED, ALREADY_THERE } = k.TransferOutcome;
  assert.deepEqual(await run(), [MOVED, MOVED]);
  const older = unhex(rows('transfer_journal_of_an_older_version')[0]![0]!);
  writeFileSync(journal, older);
  assert.deepEqual(await run(), [ALREADY_THERE, ALREADY_THERE]);
  assert.deepEqual(readFileSync(journal), older);
});

/** Two keys of the KMS of `client` that encrypt and decrypt. */
async function twoKeys(client: k.Client): Promise<string[]> {
  const keys = [];
  for (let made = 0; made < 2; made += 1) {
    const { uniqueIdentifier } = await client.send(create());
    await client.activate(uniqueIdentifier);
    keys.push(String(uniqueIdentifier));
  }
  return keys;
}

test('common_envelope_rewrapped_alone', async () => {
  const client = closing(await Client.connect(to(await server.another('envelope'))));
  const [old, fresh] = await twoKeys(client);
  const [plain, sealed, second, opened] = ['plain', 'sealed', 'second', 'opened'].map((name) =>
    join(folder, name),
  );
  writeFileSync(plain!, 'what is sealed');
  const context = Buffer.from('a file');
  const envelope = closing(new k.Envelope(old!));
  const other = closing(new k.Envelope(fresh!));
  await envelope.sealFile(client, plain!, sealed!, context);
  for (const file of [second!, sealed!]) {
    await envelope.rewrapFile(client, sealed!, file, fresh!);
    assert.equal(k.Envelope.infoFile(file).key, fresh);
    await other.openFile(client, file, opened!, context);
    assert.equal(readFileSync(opened!, 'utf8'), 'what is sealed');
  }
});

test('common_client_changed_while_open', async () => {
  const device = Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, k.CredentialType.DEVICE),
    Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, 'SN-0042')),
  );
  const [encoding, extensionNames] = [k.Encoding.JSON, k.ExtensionNames.BY_NAME];
  const echo = to(server.echo, { encoding, extensionNames });
  for (const open of [
    closing(await Client.connect(echo)),
    closing(await AsyncPool.connect(echo, 1)),
  ]) {
    const sent = () => came(() => open.send(create(), { extensions: [field()] }));
    assert.doesNotMatch(await sent(), /SN-0042/);
    await open.addCredential(device);
    assert.match(await sent(), /SN-0042/);
    assert.equal(await open.removeCredential(device), true);
    assert.equal(await open.removeCredential(device), false);
    assert.doesNotMatch(await sent(), /SN-0042|CertificateAttributes/);
    await open.addVendor('Cosmian KMS');
    assert.match(await sent(), /CertificateAttributes/);
  }
  const given = to(await watch('given'));
  for (const open of [
    closing(await Client.connect(given)),
    closing(await AsyncPool.connect(given, 1)),
  ]) {
    const sent = () =>
      came(() => open.send(new k.GetAttributesRequest({ uniqueIdentifier: 'fake-1' })));
    assert.equal(await sent(), 'refused');
    await open.setSettings({ unreadableAttributes: k.UnreadableAttributes.KEEP });
    assert.equal(await sent(), 'taken');
    await open.setSettings({ unreadableAttributes: k.UnreadableAttributes.FAIL });
    assert.equal(await sent(), 'refused');
    // What a program of 1.x wrote is told what to write now.
    assert.throws(
      () => (open as never)['setUnreadableAttributes'],
      /2\.0\.0 on: write setSettings/,
    );
    await open.setSettings({ maskNames: k.MaskNames.NUMBER });
    const settings = await open.settings();
    assert.equal(settings.maskNames, k.MaskNames.NUMBER);
  }
});

test('what a profile says', () => {
  const cosmian = new k.Profile('Cosmian KMS', '5.30.0');
  assert.equal(cosmian.name, 'cosmian_kms');
  assert.deepEqual(cosmian.vendor, { product: 'Cosmian KMS', version: [5, 30, 0] });
  assert.match(cosmian.source, /docs\/interop\/cosmian-kms/);
  assert.deepEqual(cosmian.identifies, {
    vendorIdentification: 'cosmian',
    serverName: 'Cosmian KMS',
    productName: null,
    versionFrom: k.VersionFrom.SERVER_VERSION,
  });
  assert.equal(cosmian.negotiation, k.Negotiation.UNREADABLE_IS_REFUSAL);

  const example = k.Profile.fromFile(PROFILE_FILE, '1.2.0');
  assert.deepEqual([example.name, example.vendor, example.builtIn], ['example_kms', null, false]);
  const strict = readFileSync(PROFILE_FILE, 'utf8')
    .replaceAll('Example KMS', 'Strict KMS')
    .replace(
      'setting: mask_names\n    value: number',
      'setting: negotiation\n    value: only_refusals',
    );
  const loaded = k.Profile.fromText(strict, '1.2.0');
  assert.equal(loaded.negotiation, k.Negotiation.ONLY_REFUSALS);

  const answer = new k.QueryResponse({
    vendorIdentification: 'cosmian',
    serverInformation: Item.structure(
      Tag.SERVER_INFORMATION,
      Item.text(Tag.SERVER_NAME, 'Cosmian KMS'),
      Item.text(Tag.SERVER_VERSION, '5.30.0'),
    ),
  });
  const detected = k.Profile.identify(answer);
  assert.equal(detected.serverName, 'Cosmian KMS');
  assert.equal(detected.profile?.version, '5.30.0');
});

test('what a vendor adds, by its name', () => {
  const { BLOCK_CIPHER_MODE } = Tag;
  assert.equal(k.vendorValue('Cosmian KMS', BLOCK_CIPHER_MODE, 'GCMSIV'), 0x80000002);
  assert.equal(k.vendorValue('Cosmian KMS', BLOCK_CIPHER_MODE, 'Nothing'), 0);
  const { REPLACEMENT_OBJECT_LINK } = k.LinkType;
  assert.equal(Item.linkTag(REPLACEMENT_OBJECT_LINK, Version.V2_1), Tag.LINK);
  const alone = Item.linkTag(REPLACEMENT_OBJECT_LINK, Version.V3_0);
  assert.equal(alone, Tag.REPLACEMENT_OBJECT_LINK);
});

test('a batch says how many it has, and which are ephemeral', async () => {
  const { client } = await inMemory();
  const batch = client.batch();
  batch.add(new k.DestroyRequest({ uniqueIdentifier: 'a' }));
  const second = batch.add(new k.DestroyRequest({ uniqueIdentifier: 'b' }));
  batch.ephemeral(second);
  assert.deepEqual([...batch.ephemeralRequests], [1]);
  assert.equal((await client.sendBatch(batch)).length, 2);
});

test('a data key is reused for so many bytes, and an envelope says that it is closed', async () => {
  const client = closing(await Client.connect(to(await server.another('envelope'))));
  const [key] = await twoKeys(client);
  let asked = 0;
  await client.setRequestHook(() => {
    asked += 1;
    return 'send';
  });
  const envelope = new k.Envelope(key!);
  await envelope.reuseDataKey(100, 60_000);
  await envelope.reuseDataKeyBytes(10);
  const seal = () => envelope.seal(client, Buffer.alloc(6), Buffer.from('c'));
  await seal();
  await envelope.reuseDataKeyBytes(1000);
  for (let sealed = 0; sealed < 3; sealed += 1) await seal();
  const before = asked;
  await seal();
  assert.equal(asked, before);
  await envelope.reuseDataKeyBytes(0);
  await seal();
  assert.equal(asked, before + 1);
  assert.equal(envelope.closed, false);
  await envelope.close();
  assert.equal(envelope.closed, true);
});
