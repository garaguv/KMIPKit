// A client, a pool and an asynchronous pool against the test server: the
// calls, the settings, the hook, and what is kept, refused and freed.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { type AddressInfo, createServer, type Socket } from 'node:net';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';

import { rows, unhex } from './cases.ts';
import { closing, PROFILE_FILE, Server } from './server.ts';
import * as k from '../src/index.ts';
import { addon, library } from '../src/native.ts';

const { AsyncPool, Batch, Client, Encoding, Item, KeyPurpose, Pool, Profile, Tag, Version } = k;
const USAGE = k.CryptographicUsageMask.ENCRYPT | k.CryptographicUsageMask.DECRYPT;

let server: Server;
let client: k.Client;
before(async () => {
  server = await Server.start();
  client = await Client.connect(server.options());
});
after(async () => {
  await client.close();
  await server.stop();
});

/** The options of the server that answers with a failure whose message is the request. */
const echo = (more: Partial<k.Options> = {}) =>
  server.options({
    port: server.echo,
    encoding: Encoding.JSON,
    version: Version.V2_1,
    ...more,
  });

/** What a server received, as `echo` says it. */
async function echoed(sent: Promise<unknown>): Promise<string> {
  let text = '';
  await assert.rejects(sent, (error) => {
    assert.ok(error instanceof k.ServerError, String(error));
    text = error.resultMessage!;
    return true;
  });
  return text;
}

test('common_pool_sends_by_itself', async () => {
  const pool = closing(await Pool.connect(server.options(), 1));
  const { protocolVersions } = await pool.send(new k.DiscoverVersionsRequest({}));
  assert.ok(protocolVersions!.length > 0);
  assert.deepEqual([pool.idle, pool.inUse], [1, 0]);

  const refusing = closing(await Pool.connect(echo(), 1));
  const request = new k.GetRequest({ uniqueIdentifier: 'a-key' });
  const call = { clientCorrelationValue: 'by-the-pool' };
  const held = await refusing.acquire();
  const sent = echoed(refusing.send(request, call));
  // What it sends is what it was given, and not what is there when its turn comes.
  request.uniqueIdentifier = 'another';
  call.clientCorrelationValue = 'another';
  await held.close();
  const text = await sent;
  assert.match(text, /by-the-pool/);
  assert.match(text, /a-key/);
  assert.deepEqual([refusing.idle, refusing.inUse], [1, 0]);
});

test('common_pool_closed_at_once', async () => {
  for (const waits of [false, true]) {
    const asked = Promise.withResolvers<void>();
    const goesOn = Promise.withResolvers<void>();
    const requestHook = async (): Promise<k.Verdict> => {
      asked.resolve();
      await goesOn.promise;
      return 'send';
    };
    const pool = await Pool.connect({ ...server.options(), requestHook }, 1);
    const client = await pool.acquire();
    let answered = false;
    const sending = client.discoverVersions().then(() => (answered = true));
    await asked.promise;
    let closed = false;
    let closing: Promise<unknown> = Promise.resolve();
    if (waits) closing = pool.close().then(() => (closed = true));
    else pool.closeNow();
    assert.ok(pool.closed);
    await assert.rejects(pool.acquire(), k.StateError);
    await assert.rejects(client.discoverVersions(), k.StateError);
    await sleep(200);
    assert.deepEqual([answered, closed], [false, false]);
    goesOn.resolve();
    await sending;
    await closing;
    await pool.close();
  }
});

test('the life of a key', async () => {
  const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT, {
    name: 'life',
    usage: USAGE,
  });
  assert.equal(typeof uniqueIdentifier, 'string');
  const { object, objectType } = await client.get(uniqueIdentifier);
  assert.equal(objectType, k.ObjectType.SYMMETRIC_KEY);
  assert.equal(object.keyBytes(client.version).length, 32);
  const { attributes } = await client.getAttributes(uniqueIdentifier, {
    attributeReferences: [k.Tag.NAME],
    // The server sends a Short Unique Identifier too, as text.
    call: { unreadableAttributes: k.UnreadableAttributes.KEEP },
  });
  assert.equal(attributes.name, 'life');
  const found = await client.locate({ attributes: new k.Attributes().addName('life') });
  assert.ok(found.uniqueIdentifiers!.includes(uniqueIdentifier));
  await client.activate(uniqueIdentifier);
  await client.retire(
    String(uniqueIdentifier),
    k.revocationReason(k.RevocationReasonCode.CESSATION_OF_OPERATION),
  );
  await assert.rejects(client.get(uniqueIdentifier), k.ServerError);
});

// A pair is two objects, and in KMIP a name is of one object only.
test('each key of a pair has a name of its own', async () => {
  const pairs = closing(await Client.connect(server.options({ port: server.identity[0]! })));
  const rsa = k.CryptographicAlgorithm.RSA;
  const pair = await pairs.createKeyPair(rsa, 2048, KeyPurpose.SIGN, {
    name: ['signing', 'verifying'],
  });
  const found = await pairs.locate({ attributes: new k.Attributes().addName('signing') });
  assert.deepEqual(found.uniqueIdentifiers, [pair.privateKeyUniqueIdentifier]);
  const other = await pairs.locate({ attributes: new k.Attributes().addName('verifying') });
  assert.deepEqual(other.uniqueIdentifiers, [pair.publicKeyUniqueIdentifier]);
  const one = 'pair' as unknown as [string, string];
  await assert.rejects(
    async () => pairs.createKeyPair(rsa, 2048, KeyPurpose.SIGN, { name: one }),
    /\['signing'/,
  );
});

// The program was told by the exception, and the list stays as it was.
test('a list can be used after an attribute was refused', async () => {
  const attributes = new k.Attributes()
    .addEnumeration(k.Tag.CRYPTOGRAPHIC_ALGORITHM, k.CryptographicAlgorithm.AES)
    .addInteger(k.Tag.CRYPTOGRAPHIC_LENGTH, 256);
  assert.throws(() => attributes.addText(0x12, 'a'), /0x000012 is not a tag/);
  attributes.addName('refused');
  const { uniqueIdentifier } = await client.create(k.ObjectType.SYMMETRIC_KEY, { attributes });
  assert.equal(typeof uniqueIdentifier, 'string');
});

test('KMIP 3.0 over HTTPS, in JSON and in XML', async () => {
  for (const encoding of [Encoding.JSON, Encoding.XML]) {
    const other = await Client.connect(
      // The path turns `https` on.
      server.options({
        port: server.https,
        httpsPath: '/kmip',
        encoding,
        version: Version.V3_0,
      }),
    );
    assert.equal(other.version, Version.V3_0);
    const { uniqueIdentifier } = await other.createAesKey(128, KeyPurpose.ENCRYPT);
    assert.equal((await other.get(uniqueIdentifier)).object.keyBytes(other.version).length, 16);
    // The HTTPS server of the tests serves one connection at a time.
    await other.close();
  }
});

test('a batch: its receipts, and an error of one request', async () => {
  const batch = client.batch();
  const created = batch.createAesKey(128, KeyPurpose.ENCRYPT, { name: 'batched' });
  const got = batch.get(k.Id.placeholder());
  const missing = batch.get('no-such-object');
  assert.equal(batch.length, 3);
  const results = await batch.send();
  assert.equal(results.get(got).object.keyBytes(client.version).length, 16);
  assert.equal(results.error(created), null);
  assert.ok(results.error(missing) instanceof k.ServerError);
  assert.throws(() => results.get(missing), k.ServerError);
  const other = client.batch();
  const foreign = other.discoverVersions();
  assert.throws(() => results.get(foreign), RangeError);
  assert.throws(() => other.ephemeral(got), RangeError);
  assert.throws(() => new Batch({} as never, undefined as never), TypeError);
  // As 1.4.0 made one: TypeScript refuses it too.
  // @ts-expect-error a batch is of its client
  assert.throws(() => new Batch(), /client\.batch\(options\)/);
  // A setting that is null says nothing, as in the options.
  const set = client.batch({ tagNames: k.TagNames.HEXADECIMAL });
  set.setSettings({ tagNames: null } as never);
  assert.equal(set.options.tagNames, k.TagNames.HEXADECIMAL);
  for (const wrong of [{ errorContinuation: '' }, { asynchronous: false }]) {
    const batch = client.batch(wrong as never);
    batch.discoverVersions();
    await assert.rejects(batch.send(), TypeError);
  }
});

test('what JavaScript takes for false is not an option that was not given', async () => {
  for (const name of ['requestHook', 'trace', 'retry', 'connectRetry']) {
    for (const wrong of [false, '', 0]) {
      await assert.rejects(Client.connect(server.options({ [name]: wrong })), TypeError);
    }
  }
});

test('the copy of a credential is erased', async (t) => {
  const of = closing(await Client.connect(server.options()));
  const clone = t.mock.method(k.Item.prototype, 'clone');
  const credential = k.Item.structure(
    Tag.CREDENTIAL,
    k.Item.enumeration(Tag.CREDENTIAL_TYPE, k.CredentialType.USERNAME_AND_PASSWORD),
    k.Item.structure(
      Tag.CREDENTIAL_VALUE,
      k.Item.text(Tag.USERNAME, 'someone'),
      k.Item.text(Tag.PASSWORD, 'of the test'),
    ),
  );
  await of.addCredential(credential);
  assert.equal(await of.removeCredential(credential), true);
  assert.equal(clone.mock.callCount(), 2);
  for (const { result } of clone.mock.calls) assert.throws(() => result!.tag, k.StateError);
});

test('every setting reaches the wire, of a call and of the connection', async () => {
  const attributes = new k.Attributes()
    .addInteger(Tag.CRYPTOGRAPHIC_USAGE_MASK, USAGE)
    .addDateTime(Tag.ACTIVATION_DATE, 978_307_200);
  const cases: [k.Settings, string, string][] = [
    [
      { maskNames: k.MaskNames.NUMBER },
      '"CryptographicUsageMask","type":"Integer","value":12}',
      '"value":"Encrypt|Decrypt"}',
    ],
    [
      { enumerationNames: k.EnumerationNames.HEXADECIMAL },
      '"tag":"ObjectType","type":"Enumeration","value":"0x00000002"}',
      '"value":"SymmetricKey"}',
    ],
    [{ tagNames: k.TagNames.HEXADECIMAL }, '{"tag":"0x420078",', '{"tag":"RequestMessage",'],
    [
      { jsonNumbers: k.JsonNumbers.HEXADECIMAL },
      '"ProtocolVersionMajor","type":"Integer","value":"0x00000002"}',
      '"ProtocolVersionMajor","type":"Integer","value":2}',
    ],
    [
      { jsonDateTimes: k.JsonDateTimes.HEXADECIMAL },
      '"type":"DateTime","value":"0x000000003A4FC880"}',
      '"type":"DateTime","value":"2001-01-01T00:00:00+00:00"}',
    ],
    [
      { structureTypes: k.StructureTypes.WRITTEN },
      '{"tag":"RequestMessage","type":"Structure","value":[',
      '{"tag":"RequestMessage","value":[',
    ],
  ];
  const create = (of: k.Client | k.AsyncPool, more: k.Call = {}) =>
    echoed(of.createAesKey(256, KeyPurpose.ENCRYPT, { attributes, call: more }));
  const standard = closing(await Client.connect(echo()));
  for (const [setting, told, usual] of cases) {
    assert.ok((await create(standard)).includes(usual));
    assert.ok((await create(standard, setting)).includes(told));
    const connection = closing(await Client.connect(echo(setting)));
    assert.ok((await create(connection)).includes(told));
    assert.deepEqual(await connection.settings(), setting);
    const pool = closing(await AsyncPool.connect(echo(), 1));
    assert.ok((await create(pool, setting)).includes(told));
    pool.setSettings(setting);
    assert.ok((await create(pool)).includes(told));
  }
  const [setting, told, usual] = cases[0]!;
  await standard.setSettings(setting);
  assert.ok((await create(standard)).includes(told));
  // A call comes before the connection, which comes before the profile.
  const profile = Profile.find('Cosmian KMS', '5.30.0');
  const profiled = closing(await Client.connect(echo({ profile })));
  assert.ok((await create(profiled)).includes(told));
  assert.ok((await create(profiled, { maskNames: k.MaskNames.BY_NAME })).includes(usual));
  await assert.rejects(
    standard.createAesKey(128, KeyPurpose.ENCRYPT, { call: { maskNames: 'number' as never } }),
    TypeError,
  );
  await assert.rejects(standard.discoverVersions({ call: { maskName: 1 } } as never), /maskName/);
});

test('common_profile_without_settings', async () => {
  for (const [product, version, name] of [
    ['keytend-kmip-server', '0.10.0', 'keytend_kmip_server'],
    ['PyKMIP', '0.11.0', 'pykmip'],
  ] as const) {
    const profile = Profile.find(product, version);
    assert.equal(Profile.find(name, version).toString(), profile.toString());
    assert.deepEqual([profile.name, profile.builtIn], [name, true]);
    assert.deepEqual([profile.vendor, profile.identifies, profile.negotiation], [null, null, 0]);
    assert.deepEqual(profile.entries(), []);
    assert.deepEqual(profile.settings(), {});
    for (const encoding of [Encoding.JSON, Encoding.XML]) {
      const sent = async (more: Partial<k.Options>) =>
        echoed(
          closing(await Client.connect(echo({ encoding, ...more }))).createAesKey(
            256,
            KeyPurpose.ENCRYPT,
            {
              attributes: new k.Attributes().addInteger(Tag.CRYPTOGRAPHIC_USAGE_MASK, USAGE),
            },
          ),
        );
      assert.equal(await sent({ profile }), await sent({}));
    }
    const text = (source: string) =>
      `format: 1\nproduct: ${name}\nversions: [${version}]\nsource: ${source}\nsettings: []\n`;
    Profile.loadText(text('mine'));
    assert.equal(Profile.find(product, version).builtIn, false);
    assert.equal(Profile.all().filter((one) => one.name === name).length, 1);
    assert.throws(() => Profile.loadText(text('another')), k.InvalidArgument);
  }
});

test('an answer about another object is refused, unless told', async () => {
  const other = closing(
    await Client.connect(server.options({ port: server.otherIdentifier, version: Version.V2_1 })),
  );
  const { uniqueIdentifier } = await other.createAesKey(256, KeyPurpose.ENCRYPT);
  const id = String(uniqueIdentifier);
  await assert.rejects(other.get(id), (error) => {
    assert.ok(error instanceof k.InvalidResponse);
    assert.ok(error.message.includes(`\`${id}-other\``));
    assert.equal(error.values?.requestedIdentifier, id);
    assert.equal(error.values?.answeredIdentifier, `${id}-other`);
    assert.equal(error.values?.waitedMs, null);
    assert.match(error.hint!, /`identifierCheck: IdentifierCheck\.OFF` in `Options` or `Call`/);
    assert.ok(!/kmip_|KMIP_|::/.test(error.message + error.hint!));
    return true;
  });
  const got = await other.get(id, { call: { identifierCheck: k.IdentifierCheck.OFF } });
  assert.equal(got.uniqueIdentifier, `${id}-other`);
});

test('what is wrong with a document, or with the profile asked for, as values', () => {
  const valuesOf = (call: () => unknown): k.ErrorValues => {
    try {
      call();
    } catch (error) {
      return (error as k.KmipError).values!;
    }
    throw new Error('it did not fail');
  };
  const asked = valuesOf(() => Profile.find('Cosmian KMS', '5.0.0'));
  assert.deepEqual([asked.product, asked.productVersion], ['Cosmian KMS', '5.0.0']);
  assert.ok(asked.productVersions.includes('5.30.0'));
  // A BatchCount, an integer, of 3 bytes.
  const ttlv = Buffer.from([0x42, 0, 0x0d, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0]);
  const wrong = valuesOf(() => Item.decode(ttlv));
  assert.equal(wrong.ttlvProblem, k.TtlvProblem.INVALID_LENGTH);
  assert.equal(wrong.ttlvValue, 3n);
  assert.equal(wrong.foundType, k.ItemType.INTEGER);
  assert.ok(wrong.ttlvOffset !== null);
  // Whoever logs an error as JSON has it whole.
  assert.throws(
    () => Item.decode(ttlv),
    (error) => {
      const written = JSON.parse(JSON.stringify(error)) as { values: k.ErrorValues };
      assert.deepEqual(written.values, { ...wrong, ttlvValue: '3' });
      return true;
    },
  );
  // A type of zero is none of KMIP, and is what was found.
  const typeless = valuesOf(() => Item.decode(Buffer.from([0x42, 0, 0x0d, 0, 0, 0, 0, 0])));
  assert.deepEqual(
    [typeless.ttlvProblem, typeless.foundType],
    [k.TtlvProblem.UNKNOWN_ITEM_TYPE, 0],
  );
  const json =
    '{"tag":"RequestMessage","value":[{"tag":"BatchCount","type":"Integer","value":"x"}]}';
  const text = valuesOf(() => Item.decode(Buffer.from(json), Encoding.JSON));
  assert.equal(text.itemPath, 'RequestMessage/BatchCount');
  assert.ok(text.problem);
  assert.deepEqual([text.ttlvOffset, text.tag], [null, null]);
});

test('an answer that cannot be read is kept only when asked for', async () => {
  const of = (more: Partial<k.Options> = {}) =>
    server.options({
      port: server.unreadable,
      encoding: Encoding.JSON,
      version: Version.V2_1,
      ...more,
    });
  const failure = async (from: k.Client, call: k.Call = {}) => {
    try {
      await from.discoverVersions({ call });
    } catch (error) {
      assert.ok(error instanceof k.InvalidResponse, String(error));
      return error;
    }
    return assert.fail('it was read');
  };
  const plain = closing(await Client.connect(of()));
  const nothing = await failure(plain);
  assert.equal(nothing.unreadAnswer, null);
  assert.match(nothing.hint!, /`keepUnreadAnswer` in `Options` or `Call`/);
  const events: k.Event[] = [];
  const keeping = closing(
    await Client.connect(of({ keepUnreadAnswer: 9, trace: (event) => events.push(event) })),
  );
  const start = (await failure(keeping)).unreadAnswer!;
  assert.deepEqual([start.encoding, start.data.length, start.length], [Encoding.JSON, 9, 93]);
  assert.ok(start.isTruncated);
  const whole = await failure(keeping, { keepUnreadAnswer: 1000 });
  assert.ok(whole.unreadAnswer!.data.includes('hunter2'));
  while (events.filter(({ kind }) => kind === k.EventKind.FAILED).length < 2) await sleep(5);
  const { inspect } = await import('node:util');
  for (const shown of [
    inspect(whole, { depth: 9 }),
    String(whole),
    whole.stack,
    JSON.stringify(events),
  ]) {
    assert.ok(!shown!.includes('hunter2'), shown);
  }
  assert.equal((await failure(keeping, { keepUnreadAnswer: 0 })).unreadAnswer, null);
});

test('the server says what it is, and a profile is only suggested', async () => {
  const known = closing(await Client.connect(server.options({ port: server.identity[0]! })));
  const detected = await known.detectProfile();
  assert.equal(detected.profile?.toString(), Profile.find('Cosmian KMS', '5.30.0').toString());
  const newer = closing(await AsyncPool.connect(server.options({ port: server.identity[1]! }), 1));
  assert.equal((await newer.detectProfile()).profile, null);
  Profile.load(PROFILE_FILE);
  const loaded = closing(await Client.connect(server.options({ port: server.identity[3]! })));
  assert.equal((await loaded.detectProfile()).profile?.builtIn, false);
  assert.throws(() => Profile.validate('nonsense: ['), k.InvalidArgument);
  assert.throws(() => Profile.find('No Such Product', '1.0.0'), k.InvalidArgument);
  for (const profile of Profile.all()) {
    assert.ok(profile.entries().every(({ note }) => note.reason.length > 0) || !profile.builtIn);
  }
});

test('the hook sees each request, without its credentials, and judges it', async () => {
  const seen: k.Item[] = [];
  const operationsOf = (message: k.Item) =>
    message.children(Tag.BATCH_ITEM).map((each) => each.child(Tag.OPERATION)!.getEnumeration());
  const noDestroy: k.RequestHook = async (message) => {
    seen.push(message);
    await sleep(1);
    return operationsOf(message).includes(k.Operation.DESTROY)
      ? { refuse: 'this program never destroys keys' }
      : 'send';
  };
  const given = server.options({ username: 'ana', password: 'secret', requestHook: noDestroy });
  const hooked = closing(await Client.connect(given));
  const pool = closing(await AsyncPool.connect(given, 2));
  for (const each of [hooked, pool]) {
    const { uniqueIdentifier } = await each.createAesKey(128, KeyPurpose.ENCRYPT);
    await assert.rejects(each.destroy(uniqueIdentifier), (error) => {
      assert.ok(error instanceof k.Refused);
      assert.ok(error.nothingWasSent);
      assert.match(error.message, /^KMIPKit: .*never destroys keys/);
      return true;
    });
    await each.get(uniqueIdentifier);
    await each.setRequestHook(null);
    await each.destroy(uniqueIdentifier);
  }
  assert.ok(seen.every((message) => message.find(Tag.CREDENTIAL) === null));
});

test('a pool closed by the getters of its new settings is freed after they are set', async (t) => {
  const pool = await AsyncPool.connect(server.options(), 1);
  const freed = t.mock.method(library().later, 'kmip_async_pool_free');
  const { kmip_async_pool_set_settings: set } = library().now;
  t.mock.method(
    library().now,
    'kmip_async_pool_set_settings',
    (...given: Parameters<typeof set>) => {
      assert.equal(freed.mock.callCount(), 0);
      return set(...given);
    },
  );
  pool.setSettings({
    get maskNames() {
      void pool.close();
      return undefined;
    },
  });
  await pool.close();
  assert.equal(freed.mock.callCount(), 1);
});

test('a pool checks a request without a connection', async () => {
  let asked = 0;
  // Nobody listens there.
  const pool = await Pool.connect(
    {
      host: 'localhost',
      port: 1,
      versions: [Version.V2_0, Version.V2_1],
      requestHook: () => {
        asked += 1;
        return 'send';
      },
    },
    1,
  );
  const ask = new k.GetRequest({ uniqueIdentifier: 'a-key' });
  await pool.validateRequest(ask);
  assert.match(await pool.previewRequest(ask), /a-key/);
  assert.equal(asked, 2);
  const byName = new k.GetRequest({ uniqueIdentifier: k.Id.byName('a-key') });
  await assert.rejects(pool.validateRequest(byName), k.InvalidRequest);
  assert.equal(pool.idle, 0);
  await pool.close();
  await assert.rejects(pool.validateRequest(ask), k.StateError);
});

test('the hook a check in progress asks is kept until it ends', async (t) => {
  const released = t.mock.method(addon(), 'release');
  const pool = closing(await AsyncPool.connect(server.options(), 1));
  for (const check of ['validateRequest', 'previewRequest'] as const) {
    const asked = Promise.withResolvers<void>();
    const answer = Promise.withResolvers<k.Verdict>();
    pool.setRequestHook(() => {
      asked.resolve();
      return answer.promise;
    });
    const checked = pool[check](new k.DiscoverVersionsRequest({}));
    await asked.promise;
    released.mock.resetCalls();
    try {
      pool.setRequestHook(null);
      await sleep(20);
      assert.equal(released.mock.callCount(), 0, check);
    } finally {
      answer.resolve({ refuse: 'the old one says no' });
    }
    await assert.rejects(checked, /the old one says no/);
    while (released.mock.callCount() === 0) await sleep(5);
    assert.equal(released.mock.callCount(), 1, check);
  }
});

test('a hook may add to a request, and nothing else', async () => {
  const rebuilt = (item: k.Item, change: (item: k.Item) => k.Item): k.Item =>
    item.type === k.ItemType.STRUCTURE
      ? change(Item.structure(item.tag, ...[...item].map((each) => rebuilt(each, change))))
      : change(item);
  const grouped: k.RequestHook = (message) => ({
    fill: rebuilt(message, (item) =>
      item.tag === Tag.ATTRIBUTES ? item.add(Item.text(Tag.OBJECT_GROUP, 'by-policy')) : item,
    ),
  });
  const request = k.createAesKeyRequest(256, KeyPurpose.ENCRYPT);
  await client.setRequestHook(grouped);
  assert.match(await client.previewRequest(request), /by-policy/);
  await client.destroy((await client.send(request)).uniqueIdentifier);
  const wrong: [k.RequestHook, RegExp][] = [
    [
      (message) => ({
        fill: rebuilt(message, (item) =>
          item.tag === Tag.CRYPTOGRAPHIC_LENGTH ? Item.integer(item.tag, 128) : item,
        ),
      }),
      /changes what the program wrote/,
    ],
    [
      () => Promise.reject<k.Verdict>(new Error('the policy is not loaded')),
      /the policy is not loaded/,
    ],
    [() => undefined as never, /undefined/],
    [() => 'yes' as never, /yes|not a Verdict/],
  ];
  for (const [hook, said] of wrong) {
    await client.setRequestHook(hook);
    await assert.rejects(client.createAesKey(256, KeyPurpose.ENCRYPT), (error) => {
      assert.ok(error instanceof k.Refused);
      assert.match(error.message, said);
      return true;
    });
  }
  // What the hook threw is the cause, with what the program put in it.
  await client.setRequestHook(null);
  assert.ok(!(await client.previewRequest(request)).includes('by-policy'));
});

test('a call from inside a function its own call waits for is refused, not a deadlock', async () => {
  for (const does of ['a call', 'closing']) {
    const inner = await Client.connect(server.options());
    await inner.setRequestHook(async () => {
      if (does === 'closing') await inner.close();
      else await inner.discoverVersions();
      return 'send';
    });
    await assert.rejects(inner.createAesKey(128, KeyPurpose.ENCRYPT), (error) => {
      assert.ok(error instanceof k.Refused);
      assert.match(error.message, /is waiting for the function that calls it/);
      return true;
    });
    await inner.close();
  }
  // A trace is not waited for: it may use its client.
  const told: Promise<unknown>[] = [];
  const traced = closing(
    await Client.connect(
      server.options({
        trace: (event) => {
          if (event.kind === k.EventKind.CALL && event.operation === 'Create') {
            told.push(traced.discoverVersions());
          }
        },
      }),
    ),
  );
  await traced.createAesKey(128, KeyPurpose.ENCRYPT);
  while (told.length === 0) await sleep(5);
  await Promise.all(told);
});

test('calls at once on one client take turns; on an asynchronous pool, they do not', async () => {
  const { uniqueIdentifier } = await client.createAesKey(128, KeyPurpose.ENCRYPT);
  const some = await Promise.all(Array.from({ length: 20 }, () => client.get(uniqueIdentifier)));
  assert.equal(some.length, 20);
  const pool = closing(await AsyncPool.connect(server.options(), 4));
  const many = await Promise.all(Array.from({ length: 200 }, () => pool.get(uniqueIdentifier)));
  assert.equal(
    new Set(many.map((each) => each.object.keyBytes(pool.version).toString('hex'))).size,
    1,
  );
  // The library counts a request out a moment after its answer is given.
  while (pool.inFlight > 0) await sleep(5);
  assert.equal(pool.size, 4);
});

test('a credential of any type in the options is in every connection', async () => {
  const device = Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, k.CredentialType.DEVICE),
    Item.structure(
      Tag.CREDENTIAL_VALUE,
      Item.text(Tag.DEVICE_SERIAL_NUMBER, 'SN-0042'),
      Item.text(Tag.PASSWORD, 'hunter2'),
    ),
  );
  const options = server.options({ username: 'someone', credentials: [device] });
  const pool = await Pool.connect(options, 2);
  for (const lent of [await pool.acquire(), await pool.acquire()]) {
    const preview = await lent.previewRequest(new k.DiscoverVersionsRequest());
    assert.match(preview, /someone[^]*SN-0042/);
    assert.doesNotMatch(preview, /hunter2/);
    await lent.discoverVersions();
    await lent.close();
  }
  await pool.close();
  const shared = await AsyncPool.connect(options, 1);
  assert.equal(shared.tlsDetails()?.version, 'TLSv1.3');
  assert.equal(shared.removeCredential(device), true);
  await shared.close();
  await assert.rejects(
    Client.connect(server.options({ credentials: [Item.text(Tag.USERNAME, 'nobody')] })),
    k.InvalidArgument,
  );
  await assert.rejects(
    // @ts-expect-error a name is not a credential
    Client.connect(server.options({ credentials: ['alice'] })),
    TypeError,
  );
});

test('a pool lends its clients', async () => {
  const pool = await Pool.connect(server.options({ poolWaitMs: 50 }), 1);
  const lent = await pool.acquire();
  assert.deepEqual([pool.inUse, pool.idle], [1, 0]);
  assert.equal(await pool.tryAcquire(), null);
  await assert.rejects(pool.acquire(), (error) => {
    assert.ok(error instanceof k.PoolTimeout);
    assert.match(error.hint!, /`(Options\.)?poolWaitMs`/);
    assert.ok(error.values!.waitedMs! >= 40, `waited ${error.values!.waitedMs} ms`);
    return true;
  });
  await lent.setSettings({ maskNames: k.MaskNames.NUMBER });
  await lent.close();
  // Given back as it was.
  await pool.use(async (again) => {
    assert.deepEqual(await again.settings(), {});
  });
  await assert.rejects(
    pool.use(() => Promise.reject(new Error('mine'))),
    /^Error: mine$/,
  );
  await pool.close();
  assert.ok(pool.closed);
  await assert.rejects(pool.acquire(), { code: 'ERR_KMIP_CLOSED' });
});

const late = new Error('it waits still');

test('a call waits its time, and more by default when a connection comes back', async () => {
  // What the program said is the whole wait, also when one comes back meanwhile.
  const pool = closing(await Pool.connect(server.options({ poolWaitMs: 600 }), 1));
  const lent = await pool.acquire();
  const started = performance.now();
  const [first, second] = [pool.acquire(), pool.acquire()];
  await sleep(300);
  await lent.close();
  const again = await first;
  await assert.rejects(second, (error) => {
    const waited = performance.now() - started;
    return error instanceof k.PoolTimeout && waited > 590 && waited < 10_000;
  });
  await again.close();
  // Not said, it is 30 seconds: the library says how long is left.
  const free = closing(await Pool.connect(server.options(), 1));
  const only = await free.acquire();
  const waiting = free.acquire();
  await assert.rejects(Promise.race([waiting, sleep(100).then(() => Promise.reject(late))]), late);
  await only.close();
  await (await waiting).close();
});

test('a connection being opened does not hold back another, and one that fails its place', async (t) => {
  // A server that accepts, and says nothing.
  const accepted: Socket[] = [];
  const silent = createServer((socket) => accepted.push(socket));
  await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
  t.after(() => silent.close());
  const { port } = silent.address() as AddressInfo;
  const pool = closing(await Pool.connect({ host: '127.0.0.1', port, poolWaitMs: 0 }, 2));
  const calls = [pool.acquire(), pool.acquire()].map((each) => assert.rejects(each, k.TlsError));
  await assert.rejects(pool.acquire(), k.PoolTimeout);
  while (accepted.length < 2) await sleep(5);
  for (const socket of accepted) socket.destroy();
  await Promise.all(calls);
  assert.equal(pool.inUse, 0);
});

test('a wait for an answer and the calls that take a connection take turns', async () => {
  const order: string[] = [];
  const trace = ({ kind, text }: k.Event) => {
    if (kind === k.EventKind.REQUEST && text.includes('Poll')) order.push('poll');
  };
  const pool = closing(await Pool.connect(server.options({ trace }), 1));
  const lent = await pool.acquire();
  const before = pool.use(() => void order.push('before'));
  // It is asked whether to stop before the Poll, and again while that waits in the queue.
  let asked = 0;
  const { signal } = new AbortController();
  Object.defineProperty(signal, 'aborted', { get: () => ((asked += 1), false) });
  const answer = pool.waitFor(Buffer.from('nothing'), { upToMs: 60_000, signal });
  const refused = assert.rejects(answer, k.KmipError);
  asked = 0;
  while (asked < 3) await sleep(10);
  const after = pool.use(() => void order.push('after'));
  await lent.close();
  await Promise.all([before, refused, after]);
  assert.deepEqual(order, ['before', 'poll', 'after']);
});

test('a turn whose call does not start is left, and its place is for another', async (t) => {
  const pool = closing(await Pool.connect(server.options({ poolWaitMs: 1000 }), 1));
  const later = library().later as { kmip_pool_turn_take: unknown };
  const none = t.mock.method(later, 'kmip_pool_turn_take' as never, () =>
    Promise.reject(new Error('the system gives no more threads')),
  );
  await assert.rejects(pool.acquire(), /no more threads/);
  none.mock.restore();
  assert.equal(pool.inUse, 0);
  await (await pool.acquire()).close();
});

test('a call that waits without limit looks whether it has a connection, told or not', async (t) => {
  const pool = closing(await Pool.connect(server.options({ poolWaitMs: -1 }), 1));
  const lent = await pool.acquire();
  const now = library().now as { kmip_pool_turn_new: (...given: unknown[]) => number };
  const { kmip_pool_turn_new: made } = now;
  // Nobody tells it.
  t.mock.method(now, 'kmip_pool_turn_new', (of: unknown, _told: unknown, ...rest: unknown[]) =>
    made(of, null, ...rest),
  );
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const waiting = pool.acquire();
  await new Promise(setImmediate);
  await lent.close();
  t.mock.timers.tick(30_000);
  await (await waiting).close();
});

test('an old name of a pool says the new one', async () => {
  const pool = closing(await Pool.connect(server.options(), 1));
  assert.throws(() => (pool as never)['get'], /2\.0\.0 on: write acquire\(\)/);
  assert.throws(() => (pool as never)['tryGet'], /write tryAcquire\(\)/);
  assert.throws(() => (Client.prototype as never)['sendBatch'], /write batch\.send\(\)/);
});

test('a wait of 0 for a connection does not wait', async () => {
  const pool = closing(await Pool.connect(server.options({ poolWaitMs: 0 }), 1));
  const lent = await pool.acquire();
  const started = performance.now();
  await assert.rejects(pool.acquire(), k.PoolTimeout);
  assert.ok(performance.now() - started < 1000);
  await lent.close();
  await (await pool.acquire()).close();
  const free = closing(await k.AsyncPool.connect(server.options({ poolWaitMs: 0 }), 1));
  const taken = await free.acquire();
  await assert.rejects(free.discoverVersions(), /after 0/);
  await taken.close();
  // Longer than a timer of Node.js takes.
  const long = closing(await Pool.connect(server.options({ poolWaitMs: 2 ** 31 }), 1));
  const only = await long.acquire();
  const waiting = long.acquire();
  await sleep(20);
  await only.close();
  await (await waiting).close();
});

test('one version in the list is asked for, and a version is not', async () => {
  const client = await Client.connect(server.options({ versions: [Version.V2_1] }));
  await client.close();
  assert.equal(client.version, Version.V2_1);
  // The echo server refuses Discover Versions.
  const echo = (options: Partial<k.Options>) =>
    Client.connect(server.options({ port: server.echo, encoding: k.Encoding.JSON, ...options }));
  await assert.rejects(echo({ versions: [Version.V2_1] }), k.KmipError);
  await (await echo({ version: Version.V2_1, versions: [Version.V2_0] })).close();
});

test('a zero that can mean nothing is refused', async () => {
  for (const [wrong, says] of [
    [{ port: 0 }, /Options\.port cannot be 0/],
    [{ version: 0 }, /Options\.version is a Version/],
    [{ timeoutMs: 0 }, /Options\.timeoutMs cannot be 0/],
    [{ connectTimeoutMs: 0n }, /Options\.connectTimeoutMs cannot be 0/],
    [{ exchangeTimeoutMs: 0 }, /Options\.exchangeTimeoutMs cannot be 0/],
    [{ keepUnreadAnswer: -1 }, /Options\.keepUnreadAnswer cannot be negative/],
    [{ retry: { delayMs: 10 } }, /Options\.retry without attempts/],
    [{ retry: { attempts: 1, backoff: 0 } }, /Retry\.backoff cannot be 0/],
  ] as const) {
    await assert.rejects(Client.connect({ ...server.options(), ...wrong }), {
      name: 'RangeError',
      message: says,
    });
  }
  const client = closing(await Client.connect(server.options({ retry: { attempts: 0 } })));
  await assert.rejects(client.discoverVersions({ call: { exchangeTimeoutMs: 0 } }), RangeError);
  await assert.rejects(Client.over({ exchange: () => new Uint8Array() }, 0), RangeError);
});

test('closing waits for the calls in progress, and ends for whoever asks', async () => {
  const other = await Client.connect(server.options());
  const calls = [other.createAesKey(128, KeyPurpose.ENCRYPT), other.discoverVersions()];
  await Promise.all([other.close(), other.close()]);
  await Promise.all(calls);
  await assert.rejects(other.discoverVersions(), k.StateError);
  assert.ok(other.closed);
});

test('what cannot be connected to says why', async () => {
  await assert.rejects(Client.connect(server.options({ caFile: null })), k.TlsError);
  // The authority may be in any of several files.
  const caFiles = [server.file('client.pem'), server.file('ca.pem')];
  await (await Client.connect(server.options({ caFile: null, caFiles }))).close();
  await assert.rejects(
    Client.connect({ host: 'localhost', caFile: '/nowhere/ca.pem' }),
    (error) => {
      assert.ok(error instanceof k.ConfigurationError);
      assert.match(error.message, /^KMIPKit: a setting cannot be used: /);
      return true;
    },
  );
  await assert.rejects(Client.connect({ ...server.options(), hots: 1 } as never), /hots/);
  await assert.rejects(Client.connect(server.options({ port: 70_000 })), /Options\.port|port/);
  const encrypted = { keyFile: server.file('client-encrypted.key') };
  await assert.rejects(Client.connect(server.options(encrypted)), k.ConfigurationError);
  const keyPassphrase = 'kmipkit test passphrase';
  const opened = closing(await Client.connect(server.options({ ...encrypted, keyPassphrase })));
  assert.match((await opened.tlsDetails())!.version, /TLS/);
  const pem = (name: string) => readFileSync(server.file(name));
  const fromMemory = closing(
    await Client.connect({
      host: 'localhost',
      port: server.tls,
      caPem: pem('ca.pem'),
      certificatePem: pem('client.pem'),
      keyPem: pem('client.key'),
    }),
  );
  await fromMemory.discoverVersions();
});

test('requests of another version are refused before they are sent', async () => {
  await assert.rejects(client.validateRequest(new k.CreateGroupRequest({})), (error) => {
    assert.ok(error instanceof k.InvalidRequest);
    assert.ok(!/kmip_|KMIP_/.test(`${error.message} ${error.hint ?? ''}`));
    return true;
  });
  await assert.rejects(client.get(3 as never), TypeError);
  await assert.rejects(client.sendRaw({} as never), TypeError);
  const raw = await client.sendRaw(new k.DiscoverVersionsRequest({}));
  assert.equal(raw.tag, Tag.RESPONSE_PAYLOAD);
});

test('an operation of a vendor, alone, in a batch and through a pool', async () => {
  // The one the server of the tests has: it answers its payload.
  const ECHO = 0x80000001;
  const UNKNOWN = 0x80000002;
  const hello = [Item.text(Tag.COMMENT, 'hello')];
  const said = (answer: k.Item) => {
    assert.equal(answer.tag, Tag.RESPONSE_PAYLOAD);
    assert.equal(answer.child(Tag.COMMENT)!.value, 'hello');
  };
  const refused = (reason: k.ResultReason) => (error: unknown) =>
    error instanceof k.ServerError && error.resultReason === reason;
  const headerFields = { maximumResponseSize: 64 };
  said(await client.sendOperation(ECHO, hello));
  assert.equal((await client.sendOperation(ECHO)).length, 0);
  await assert.rejects(client.sendOperation(0x7fffffff), k.InvalidRequest);
  await assert.rejects(client.sendOperation(ECHO, ['hello'] as never), TypeError);
  await assert.rejects(client.sendOperation(ECHO, null as never), TypeError);
  const unsupported = refused(k.ResultReason.OPERATION_NOT_SUPPORTED);
  await assert.rejects(client.sendOperation(UNKNOWN), unsupported);
  const tooLarge = refused(k.ResultReason.RESPONSE_TOO_LARGE);
  await assert.rejects(client.sendOperation(ECHO, hello, { headerFields }), tooLarge);

  const batch = client.batch({ errorContinuation: k.BatchErrorContinuationOption.CONTINUE });
  const first = batch.addOperation(ECHO, hello);
  const unknown = batch.addOperation(UNKNOWN);
  const query = batch.query({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  for (const neither of [0x7fffffff, 0x90000000]) {
    assert.throws(
      () => batch.addOperation(neither),
      (error) => error instanceof k.InvalidRequest && error.nothingWasSent,
    );
  }
  assert.equal(batch.length, 3);
  const results = await batch.send();
  said(results.get(first));
  assert.ok(unsupported(results.error(unknown)));
  const { operations } = results.get(query);
  assert.ok(operations!.length > 0);
  assert.throws(() => results.payload(query), /get gives it/);
  said(results.payload(first));
  assert.throws(() => results.payload(unknown), unsupported);
  assert.throws(() => results.payload(client.batch().addOperation(ECHO)), RangeError);

  // What the connection says, a call says over it.
  const careful = await Client.connect(server.options({ headerFields }));
  await assert.rejects(careful.sendOperation(ECHO, hello), tooLarge);
  const large = { headerFields: { maximumResponseSize: 100_000 } };
  said(await careful.sendOperation(ECHO, hello, large));
  await careful.close();

  const pool = await AsyncPool.connect(server.options(), 2);
  said(await pool.sendOperation(ECHO, hello));
  await assert.rejects(pool.sendOperation(UNKNOWN), unsupported);
  const through = pool.batch();
  const echoed = through.addOperation(ECHO, hello);
  said((await through.send()).get(echoed));
  await pool.close();
});

test('the fields of a vendor go in one request of a batch', async () => {
  const sent: k.Item[] = [];
  const field = (value: number) => Item.integer(0x54ffff, value);
  const handler: k.Handler = {
    onQuery: (_, _version, response) => {
      // eslint-disable-next-line @typescript-eslint/no-misused-spread
      return new k.QueryResponse({ ...response, extensions: [field(9)] });
    },
  };
  const transport: k.Transport = {
    async exchange(request) {
      sent.push(Item.decode(request));
      return (await k.respond(handler, request)).response;
    },
  };
  const query = new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  const over = await Client.over(transport, Version.V2_1);
  const batch = over.batch();
  const first = batch.add(query);
  const second = batch.add(query);
  const asked = batch.addOperation(0x80000001, [Item.text(Tag.COMMENT, 'hello')]);
  batch.extensions(second, [field(1), field(2)]);
  batch.extensions(second, [field(3)]); // Added after those of before.
  batch.extensions(asked, [field(4)]);
  batch.ephemeral(asked);
  assert.throws(() => batch.extensions(over.batch().add(query), [field(5)]), RangeError);
  assert.throws(() => batch.extensions(first, null as never), TypeError);
  assert.throws(() => batch.extensions(first, [null] as never), TypeError);
  const results = await batch.send();
  await over.close();
  // Those of a response are read there too.
  assert.deepEqual(
    results.get(first).extensions.map((each) => each.value),
    [9],
  );
  const items = sent[0]!.children(Tag.BATCH_ITEM);
  const payloads = items.map((each) => each.child(Tag.REQUEST_PAYLOAD)!);
  const fields = payloads.map((each) => each.children(0x54ffff).map((one) => one.value));
  assert.deepEqual(fields, [[], [1, 2, 3], [4]]);
  assert.deepEqual(
    [...payloads[2]!].map((each) => each.tag),
    [Tag.COMMENT, 0x54ffff],
  );
  assert.ok(items[2]!.child(Tag.EPHEMERAL));
});

test('a batch is sent once', async () => {
  const transport: k.Transport = {
    async exchange(request) {
      return (await k.respond({}, request)).response;
    },
  };
  const over = await Client.over(transport, Version.V2_1);
  const batch = over.batch({ errorContinuation: 'x' as never });
  const invalid = (error: unknown) => error instanceof k.InvalidRequest && error.nothingWasSent;
  await assert.rejects(over.batch().send(), invalid);
  const receipt = batch.discoverVersions();
  // KMIP 2.1 does not have it: the batch keeps the others.
  assert.throws(() => batch.deactivate({ uniqueIdentifier: 'a-key' }), invalid);
  assert.equal(batch.length, 1);
  await assert.rejects(batch.send(), TypeError);
  // Nothing was sent: it can still be.
  batch.options.errorContinuation = 0;
  await over.setRequestHook(() => ({ refuse: 'not now' }));
  await assert.rejects(batch.send(), k.Refused);
  await over.setRequestHook(null);
  // Nothing interrupts a request of a client.
  await assert.rejects(batch.send({ signal: AbortSignal.abort() }), /exchangeTimeoutMs/);
  assert.equal((await batch.send()).error(receipt), null);
  await assert.rejects(batch.send(), invalid);
  assert.throws(() => batch.discoverVersions(), invalid);
  await over.close();
});

test('the payload of a response that cannot be read', async () => {
  const operation = (type: number) =>
    Buffer.from([0x42, 0, 0x5c, type, 0, 0, 0, 4, 0, 0, 0, k.Operation.DISCOVER_VERSIONS]);
  // An Operation in the answer of a Query is an Integer.
  const transport: k.Transport = {
    async exchange(request) {
      const { response } = await k.respond({}, request);
      operation(2).copy(response, response.indexOf(operation(5)));
      return response;
    },
  };
  const over = await Client.over(transport, Version.V2_1);
  const batch = over.batch();
  const query = batch.query({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  const read = batch.discoverVersions();
  const results = await batch.send();
  await over.close();
  assert.throws(() => results.get(query), k.InvalidResponse);
  assert.ok([...results.payload(query)].some((each) => each.type === k.ItemType.INTEGER));
  assert.throws(() => results.payload(read), /get gives it/);
});

test('a transport is closed with its pool, whatever is kept of it', async () => {
  const sha256 = { hashingAlgorithm: k.HashingAlgorithm.SHA_256 };
  for (const givenBack of ['parts, client', 'client, parts']) {
    let [closed, asked] = [0, 0];
    const pool = await AsyncPool.over(
      {
        async exchange(request) {
          asked += 1;
          return (await k.respond({}, request)).response;
        },
        close: () => (closed += 1),
      },
      Version.V2_1,
    );
    const client = await pool.acquire();
    const parts = await client.hashParts(sha256);
    await parts.add(Buffer.from('one'));
    await pool.close();
    assert.equal(closed, 1, givenBack);
    await assert.rejects(parts.finish());
    for (const each of givenBack === 'parts, client' ? [parts, client] : [client, parts]) {
      await each.close();
    }
    // A function of it called now would come in a turn of its own.
    await sleep(20);
    assert.deepEqual([closed, asked], [1, 0], givenBack);
  }
  // All of it left to the collector, which chooses the order.
  setFlagsFromString('--expose-gc');
  const gc = runInNewContext('gc') as () => void;
  let closed = 0;
  await (async () => {
    const exchange = () => Promise.reject(new Error('nothing is sent'));
    const pool = await AsyncPool.over({ exchange, close: () => (closed += 1) }, Version.V2_1);
    await (await (await pool.acquire()).hashParts(sha256)).add(Buffer.from('one'));
  })();
  for (let i = 0; i < 500 && closed === 0; i += 1) {
    await sleep(10);
    gc();
  }
  await sleep(20);
  assert.equal(closed, 1);
});

test('a batch reads what is added at once', async () => {
  const sent: k.Item[] = [];
  const transport: k.Transport = {
    async exchange(request) {
      sent.push(Item.decode(request));
      return (await k.respond({}, request)).response;
    },
  };
  const attributes = new k.Attributes().addName('first');
  const queryFunctions: k.QueryFunction[] = [k.QueryFunction.QUERY_OPERATIONS];
  const secret = Buffer.from('secret');
  const field = Item.structure(0x54ffff, Item.integer(0x54fffe, 1));
  const over = await Client.over(transport, Version.V2_1);
  const batch = over.batch();
  const destroy = new k.DestroyRequest({ uniqueIdentifier: 'k1' });
  const destroyed = batch.add(destroy);
  batch.create(k.ObjectType.SYMMETRIC_KEY, { attributes });
  batch.query({ queryFunctions });
  batch.add(new k.EncryptRequest({ uniqueIdentifier: 'k1', data: secret }));
  batch.extensions(destroyed, [field]);
  batch.addOperation(0x80000001, [field]);
  destroy.uniqueIdentifier = null;
  attributes.addContactInformation('later');
  queryFunctions.push(k.QueryFunction.QUERY_OBJECTS);
  field.add(Item.integer(0x54fffe, 2));
  secret.fill(0);
  await batch.send();
  await over.close();
  const payloads = sent[0]!
    .children(Tag.BATCH_ITEM)
    .map((each) => each.child(Tag.REQUEST_PAYLOAD)!);
  assert.equal(payloads[0]!.child(Tag.UNIQUE_IDENTIFIER)!.value, 'k1');
  assert.equal(payloads[0]!.child(0x54ffff)!.length, 1);
  assert.equal(payloads[1]!.child(Tag.ATTRIBUTES)!.length, 1);
  assert.equal(payloads[2]!.length, 1);
  assert.equal(payloads[4]!.child(0x54ffff)!.length, 1);
  assert.equal(String(payloads[3]!.child(Tag.DATA)!.value), 'secret');
  // Its signal is the one of `send`.
  // @ts-expect-error It is not one of its options.
  assert.throws(() => client.batch({ signal: AbortSignal.abort() }), TypeError);
});

test('the fields of the header a program says arrive', async () => {
  const sent: k.Item[] = [];
  const transport: k.Transport = {
    async exchange(request) {
      sent.push(Item.decode(request).child(Tag.REQUEST_HEADER)!);
      return (await k.respond({}, request)).response;
    },
  };
  const query = new k.QueryRequest({ queryFunctions: [k.QueryFunction.QUERY_OPERATIONS] });
  const headerFields: k.HeaderFields = {
    maximumResponseSize: 4096,
    attestationCapable: false,
    attestationTypes: [k.AttestationType.TPM_QUOTE],
    serverCorrelationValue: 'answer-1',
    timeStamp: k.TimeStamp.AT,
    timeStampAt: 7,
  };
  const older = await Client.over(transport, Version.V2_1);
  await older.send(query);
  await older.send(query, { headerFields });
  const anyOrder = (of: k.Client) => {
    const batch = of.batch({ headerFields, anyOrder: true });
    batch.add(query);
    return batch;
  };
  await anyOrder(older).send();
  await older.close();
  assert.equal(sent[0]!.child(Tag.MAXIMUM_RESPONSE_SIZE), null);
  assert.equal(sent[0]!.child(Tag.TIME_STAMP), null);
  for (const header of sent.slice(1)) {
    assert.equal(header.child(Tag.MAXIMUM_RESPONSE_SIZE)!.value, 4096);
    assert.equal(header.child(Tag.ATTESTATION_CAPABLE_INDICATOR)!.value, false);
    assert.equal(header.child(Tag.ATTESTATION_TYPE)!.value, k.AttestationType.TPM_QUOTE);
    assert.equal(header.child(Tag.SERVER_CORRELATION_VALUE)!.value, 'answer-1');
    assert.ok(header.child(Tag.TIME_STAMP));
  }
  assert.equal(sent[1]!.child(Tag.BATCH_ORDER_OPTION), null);
  assert.equal(sent[2]!.child(Tag.BATCH_ORDER_OPTION)!.value, false);

  // KMIP 3.0 has no Batch Order Option.
  const newer = await Client.over(transport, Version.V3_0);
  await assert.rejects(anyOrder(newer).send(), k.InvalidRequest);
  await assert.rejects(newer.send(query, { headerFields: { nothing: 1 } as never }), TypeError);
  for (const maximumResponseSize of [0, -1]) {
    await assert.rejects(newer.send(query, { headerFields: { maximumResponseSize } }), RangeError);
  }
  assert.equal(sent.length, 3);
  await newer.close();
});

test('a batch sends the values of a later version as given when asked', async () => {
  let sent = 0;
  const transport: k.Transport = {
    async exchange(request) {
      sent += 1;
      return (await k.respond({}, request)).response;
    },
  };
  const client = await Client.over(transport, Version.V2_1);
  // ML-KEM is of KMIP 3.0.
  const attributes = new k.Attributes().addEnumeration(
    Tag.CRYPTOGRAPHIC_ALGORITHM,
    k.CryptographicAlgorithm.ML_KEM_768,
  );
  const batch = client.batch();
  const locate = new k.LocateRequest({ attributes });
  assert.throws(
    () => batch.add(locate),
    (error) => error instanceof k.InvalidRequest && error.isNotInVersion,
  );
  batch.options.valuesAsGiven = true;
  batch.add(locate);
  assert.equal(sent, 0);
  await batch.send();
  assert.equal(sent, 1);
  await client.close();
});

test('the calls that wait for a client of a pool wait without a thread, in their order', async () => {
  const waited: number[] = [];
  const trace = (event: k.Event) => {
    if (event.kind === k.EventKind.POOL_WAITED) waited.push(event.durationUs);
  };
  const pool = await Pool.connect(server.options({ trace }), 1);
  // One, so that the calls also begin in the order of their turns.
  const lent = await pool.acquire();
  const threads = () => (process.platform === 'linux' ? readdirSync('/proc/self/task').length : 0);
  const before = threads();
  const order: number[] = [];
  const waiting = Array.from({ length: 200 }, (_, i) =>
    pool.use(async (each) => {
      order.push(i);
      await each.discoverVersions();
    }),
  );
  await sleep(50);
  assert.ok(threads() - before < 10, String(threads() - before));
  assert.equal(await pool.tryAcquire(), null);
  await lent.close();
  await Promise.all(waiting);
  assert.deepEqual(
    order,
    order.map((_, i) => i),
  );
  while (waited.length < waiting.length) await sleep(5);
  assert.ok(waited.every((us) => us >= 40_000));
  // Closing it ends the waits.
  const last = await pool.acquire();
  const late = [pool.acquire(), pool.acquire()].map((each) =>
    assert.rejects(each, { code: 'ERR_KMIP_CLOSED' }),
  );
  await pool.close();
  await Promise.all(late);
  assert.ok(last.closed);
});

test('a client that cannot be given back on a thread is given back all the same', async (t) => {
  const pool = await Pool.connect(server.options({ poolWaitMs: 1000 }), 1);
  const lent = await pool.acquire();
  const later = library().later as { kmip_client_free: unknown };
  const none = t.mock.method(later, 'kmip_client_free' as never, () =>
    Promise.reject(new Error('the system gives no more threads')),
  );
  await lent.close();
  none.mock.restore();
  assert.deepEqual([pool.inUse, pool.idle], [0, 1]);
  await (await pool.acquire()).close();
  await pool.close();
});

test('closing from a function a call waits for is a promise that rejects', async () => {
  let said: Promise<unknown> | undefined;
  const hooked = closing(
    await Client.connect(
      server.options({
        requestHook: async () => {
          said ??= hooked.close().then(
            () => 'closed',
            (error: unknown) => (error as k.StateError).code,
          );
          await said;
          return 'send';
        },
      }),
    ),
  );
  await hooked.discoverVersions();
  assert.equal(await said, 'ERR_KMIP_REENTRANT');
});

test('what is dropped without being closed is freed, and keeps nothing', () => {
  const index = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  const { caFile, certificateFile, keyFile } = server.options();
  const options = JSON.stringify({
    host: 'localhost',
    port: server.tls,
    caFile,
    certificateFile,
    keyFile,
  });
  const said = execFileSync(
    process.execPath,
    [
      '--expose-gc',
      '--input-type=module',
      '-e',
      `import { setTimeout as sleep } from 'node:timers/promises';
       const { Client, AsyncPool, KeyPurpose, Pool } = await import(${JSON.stringify(index)});
       const watched = [];
       async function drop(make) {
         const holder = {};
         // The trace refers to what it is given to.
         holder.of = await make({ ...${options}, trace: () => holder.of });
         watched.push(new WeakRef(holder));
         // Dropped with a call in progress, which still ends.
         return holder.of.createAesKey ? holder.of.createAesKey(128, KeyPurpose.ENCRYPT) : holder.of.acquire().then((c) => c.createAesKey(128, KeyPurpose.ENCRYPT));
       }
       const calls = [
         await drop((o) => Client.connect(o)),
         await drop((o) => AsyncPool.connect(o, 1)),
         await drop((o) => Pool.connect(o, 1)),
       ];
       console.log(calls.length);
       for (let i = 0; i < 50 && watched.some((each) => each.deref()); i += 1) {
         // What a WeakRef gave is kept until the end of the job.
         await sleep(10);
         gc();
       }
       console.log(watched.filter((each) => each.deref()).length);`,
    ],
    { encoding: 'utf8', timeout: 60_000 },
  );
  assert.equal(said, '3\n0\n');
});

test('an identifier or data left out is an error', async () => {
  const batch = client.batch();
  const none = undefined as unknown as string;
  const nothing = null as unknown as string;
  const [text, bytes] = ['key', Buffer.from('data')];
  for (const add of [
    () => batch.activate(nothing),
    () => batch.destroy(none),
    () => batch.get(nothing),
    () => batch.certify(null),
    () => batch.encrypt(nothing, bytes),
  ]) {
    assert.throws(add, { name: 'TypeError', message: /the identifier is .*Id\.placeholder\(\)$/ });
  }
  for (const add of [
    () => batch.encrypt(text, null),
    () => batch.sign(text, undefined as unknown as null),
    () => batch.signatureVerify(text, null, bytes),
  ]) {
    assert.throws(add, { name: 'TypeError', message: /the data is .*an empty Uint8Array/ });
  }
  assert.equal(batch.length, 0);
  // An empty text is sent as it is, and the server answers.
  const told = closing(await Client.connect(echo()));
  await assert.rejects(async () => told.activate(nothing), TypeError);
  assert.match(await echoed(told.get('')), /"UniqueIdentifier".*""/s);
  // What the call says is another thing.
  batch.activate(k.Id.placeholder());
  batch.certify(null, { certificateRequestValue: bytes });
  batch.encrypt(text, Buffer.alloc(0));
  batch.encrypt(text, null, { correlationValue: bytes, finalIndicator: true });
  batch.sign(text, null, { digestedData: bytes });
  assert.equal(batch.length, 5);
});

test('a trace that throws is told although the stack of its error is no text', async () => {
  const warned = new Promise<Error & { detail?: string }>((resolve) => {
    process.on('warning', function heard(warning) {
      if (!warning.message.includes('no text')) return;
      process.off('warning', heard);
      resolve(warning);
    });
  });
  const thrown = Object.assign(new Error('no text'), { stack: [{ frame: 1 }] });
  const trace = (): unknown => Promise.reject(thrown);
  const one = closing(await Client.connect(server.options({ trace })));
  await one.discoverVersions();
  const { message, detail } = await warned;
  assert.equal(message, 'a trace failed; the call goes on: no text');
  assert.ok(!detail);
});

test('a trace that throws is told in the words of every language, on one line', async () => {
  const warned = new Promise<Error & { detail?: string }>((resolve) => {
    process.on('warning', function heard(warning) {
      if (!warning.message.includes('trace')) return;
      process.off('warning', heard);
      resolve(warning);
    });
  });
  const trace = () => {
    throw new TypeError('the file\n(node:1) is\u001b[2K gone\u2028');
  };
  const one = closing(await Client.connect(server.options({ trace })));
  await one.discoverVersions();
  const { message, detail } = await warned;
  const reason = String.raw`the file\n(node:1) is\u{1b}[2K gone\u{2028}`;
  assert.equal(message, `a trace failed; the call goes on: ${reason}`);
  const [first, ...frames] = detail!.split('\n');
  assert.equal(first, `TypeError: ${reason}`);
  assert.ok(frames.length > 0 && frames.every((each) => each.startsWith('    at ')), detail);
});

test('common_message_of_too_many_items', async () => {
  await assert.rejects(Client.connect(server.options({ maxMessageItems: 2 })), (error: Error) => {
    assert.ok(error instanceof k.InvalidResponse, String(error));
    assert.equal(error.values?.ttlvProblem, k.TtlvProblem.TOO_MANY_ITEMS);
    return true;
  });
  for (const most of [0, 2]) {
    // A server that asks once, and what it is answered.
    const requests = [unhex(rows('message_of_too_many_items')[0]![0]!)];
    let answer = '';
    const asking: k.Transport = {
      maxMessageItems: most,
      exchange: async (request) => (await k.respond({}, request)).response,
      receive: () => requests.pop() ?? null,
      reply: (response) => void (answer = response.toString('latin1')),
    };
    const client = closing(await Client.over(asking, Version.V2_1));
    assert.equal(await client.serve({}), k.ServeEnd.CLOSED);
    assert.equal(answer.includes('item limit'), most === 2);
  }
});

test('common_revocation_lists_from_text', async () => {
  const crlPem = readFileSync(server.file('ca.crl'));
  await (await Client.connect(server.options({ crlPem }))).close();
  const both = server.options({ crlPem, crlFile: server.file('ca.crl') });
  await (await Client.connect(both)).close();
  await (await Client.connect(server.options({ crlFiles: [server.file('ca.crl')] }))).close();
  const revoked = server.file('revoked.crl');
  for (const lists of [{ crlPem: readFileSync(revoked) }, { crlFiles: [revoked] }]) {
    await assert.rejects(Client.connect(server.options(lists)), (error: Error) => {
      assert.ok(
        error instanceof k.TlsError && error.message.includes('certificate revoked'),
        error.message,
      );
      return true;
    });
  }
});

test('common_tls_session_reused', async () => {
  const port = await server.another('resumes');
  const connection = k.Connection.PER_REQUEST;
  const resumed = async (options: Partial<k.Options>, requests: number) => {
    const one = await Client.connect(server.options({ port, ...options }));
    for (let sent = 0; sent < requests; sent += 1) await one.discoverVersions();
    await one.close();
    return (await server.tell(`resumed ${port}`, 'resumed'))[1]!;
  };
  const reused = await resumed({ connection }, 3);
  assert.ok(reused > 0);
  assert.equal(await resumed({ connection, disableTlsSessionReuse: true }, 3), reused);
  const other = { certificateFile: server.file('other.pem'), keyFile: server.file('other.key') };
  assert.equal(await resumed({ ...other, version: k.Version.V2_1 }, 1), reused);
});

test('common_server_named_by_its_common_name', async () => {
  const port = await server.another('common-name');
  const named = { host: '127.0.0.1', port, serverName: 'kms.example.com' };
  await (await Client.connect(server.options({ ...named, allowCommonName: true }))).close();
  const gone = { ...server.options(named), requireSubjectAltName: true } as k.Options;
  await assert.rejects(Client.connect(gone), /is gone from 2\.0\.0 on: .* allowCommonName: true/);
  await assert.rejects(Client.connect(server.options(named)), (error: Error) => {
    assert.ok(
      error instanceof k.TlsError && error.message.includes('Subject Alternative Name'),
      error.message,
    );
    return true;
  });
});

test('common_tls_checked_without_connecting', async () => {
  const none = server.file('no-such-file');
  const encrypted = server.file('client-encrypted.key');
  for (const [setting, changes] of [
    ['ca_file', { caFile: none }],
    ['certificate_file', { certificateFile: none }],
    ['key_file', { keyFile: server.file('server.key') }],
    ['key_passphrase', { keyFile: encrypted }],
    ['key_passphrase', { keyFile: encrypted, keyPassphrase: 'hunter2' }],
    ['cipher_list', { cipherList: 'NO-SUCH-CIPHER' }],
    ['groups', { groups: 'NO-SUCH-GROUP' }],
    [
      'maximum_tls_version',
      { minimumTlsVersion: k.TlsVersion.TLS_1_3, maximumTlsVersion: k.TlsVersion.TLS_1_2 },
    ],
    ['crl_file', { crlFile: none }],
    ['crl_pem', { crlPem: new Uint8Array() }],
  ] as const) {
    const options = server.options(changes);
    const said: string[] = [];
    // Connecting says the same.
    for (const tried of [k.checkTls, (of: k.Options) => Client.connect(of)]) {
      await assert.rejects(tried(options), (error: Error) => {
        assert.ok(error instanceof k.ConfigurationError, String(error));
        assert.equal(error.values?.setting, setting, error.message);
        assert.ok(!error.message.includes('hunter2'), error.message);
        said.push(error.message);
        return true;
      });
    }
    assert.equal(said[0], said[1]);
  }
  // It needs no server, and what only the server can say is not an error.
  await k.checkTls({
    host: 'no-such-host.invalid',
    certificateFile: server.file('client.pem'),
    keyFile: encrypted,
    keyPassphrase: 'kmipkit test passphrase',
    crlFile: server.file('revoked.crl'),
  });
});

test('the signatures accepted, and the revocation lists', async () => {
  // The key of the server is on P-256.
  const good = server.options({
    signatureAlgorithms: 'ecdsa_secp256r1_sha256',
    crlFile: server.file('ca.crl'),
  });
  await (await Client.connect(good)).close();
  const pool = await AsyncPool.connect(good, 1);
  assert.ok(pool.tlsDetails());
  await pool.close();
  for (const [changes, kind, says] of [
    [{ signatureAlgorithms: 'rsa_pss_rsae_sha256' }, k.TlsError, 'handshake'],
    [{ signatureAlgorithms: 'ed25519:NO-SUCH-NAME' }, k.ConfigurationError, 'NO-SUCH-NAME'],
    [{ crlFile: server.file('revoked.crl') }, k.TlsError, 'certificate revoked'],
    [{ crlFile: server.file('no-such.crl') }, k.ConfigurationError, 'no-such.crl'],
  ] as const) {
    await assert.rejects(Client.connect(server.options(changes)), (error: Error) => {
      assert.ok(error instanceof kind, String(error));
      assert.ok(error.message.includes(says), error.message);
      return true;
    });
  }
});
