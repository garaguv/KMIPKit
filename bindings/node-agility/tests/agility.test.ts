// The package against the test server of the repository, as the C tests of kmipkit-agility-ffi and
// the Python ones do.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import type { Options, Verdict } from 'kmipkit';
import {
  Attributes,
  Client,
  ConnectionFailure,
  CreateKeyPairRequest,
  CreateRequest,
  CredentialType,
  CryptographicUsageMask,
  Encoding,
  GetAttributesRequest,
  Id,
  Item,
  KmipError,
  ObjectType,
  Operation,
  Refused,
  StateError,
  TlsError,
  TlsVersion,
  Tag,
  Version,
} from 'kmipkit';
import { Arena } from 'kmipkit/internal';

import * as ffi from '../src/ffi.ts';
import { identifierOf, verdictOf } from '../src/guard.ts';
import type {
  CentralOptions,
  Change,
  ClientReport,
  ConnectionFunction,
  Finding,
  KeySignature,
} from '../src/index.ts';
import * as agility from '../src/index.ts';
import {
  AgilityError,
  AgilityStatus,
  CentralServer,
  ChangeKind,
  FindingKind,
  Guard,
  Mode,
  Policy,
  PolicyTag,
  SigningKey,
  Source,
  Store,
  TrustedKey,
  Unavailable,
} from '../src/index.ts';
import { keyRequestOf } from '../src/policy.ts';
import {
  aes,
  closing,
  connected,
  connection,
  failed,
  folder,
  keys,
  options,
  ROOT,
  Server,
  until,
} from './helpers.ts';

const POLICY = `\
format: 1
name: payments
serial: 7
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
      Cryptographic Length: 3072
rules:
  - rule: no-short-aes
    field: Cryptographic Length
    deny: [128]
`;

const INVALID =
  'format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n';

const CLIENTS = 'format: 1\nclients:\n  - cn: client\n    policies: [payments]\n';

const version = (serial: number, denied: string): string =>
  `format: 1\nname: payments\nserial: ${String(serial)}\n` +
  `rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [${denied}]\n`;

let server: Server;
before(async () => {
  server = await Server.start();
});
after(() => server.stop());

/** Puts a new version in the folder as a whole. */
async function write(where: string, text: string, name = 'payments.yaml'): Promise<void> {
  const temporary = join(where, `.${name}.new`);
  writeFileSync(temporary, text);
  // Windows refuses to replace a file while the store reads it.
  await until(() => {
    try {
      renameSync(temporary, join(where, name));
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
      return false;
    }
  });
}

const serial = (guard: Guard): number => Number(guard.policies()[0]?.serial ?? 0n);

const files = () => ({
  certificateFile: server.file('server.pem'),
  keyFile: server.file('server.key'),
  caFile: server.file('ca.pem'),
});

async function started(where: string, more: Partial<CentralOptions> = {}): Promise<CentralServer> {
  return closing(
    // What changes is seen by refresh(), and not before.
    await CentralServer.start({
      folder: where,
      ...files(),
      address: '127.0.0.1:0',
      everyMs: 3_600_000,
      ...more,
    }),
  );
}

test('a policy is read and checked, and says where it is wrong', async () => {
  const where = folder();
  const policy = Policy.fromYaml(POLICY);
  assert.deepEqual(
    [policy.name, policy.serial, policy.version.length, policy.deprecated, policy.recipes],
    ['payments', 7n, 16, false, ['payments-dek', 'payments-signing']],
  );
  const invalid = await failed(() => Policy.fromYaml(INVALID), AgilityStatus.INVALID_POLICY);
  assert.deepEqual([invalid.line, invalid.column, invalid.key], [6, 12, 'rules[0].field']);
  assert.match(invalid.message, /Nothing/);
  assert.deepEqual([invalid.name, invalid.code], ['AgilityError', 'KMIP_AGILITY_INVALID_POLICY']);
  assert.deepEqual([invalid.unfinished, invalid.checks, invalid.cause], [null, null, undefined]);
  const missing = await failed(() => Policy.fromFile(join(where, 'no.yaml')), AgilityStatus.IO);
  assert.deepEqual([missing.line, missing.column, missing.key], [0, 0, '']);
  writeFileSync(join(where, 'payments.yaml'), POLICY);
  assert.equal(Policy.fromFile(join(where, 'payments.yaml')).name, 'payments');
  policy.dispose();
  policy.dispose();
  assert.throws(() => new Guard(policy, Mode.ENFORCE), /the policy is closed/);
});

test('a signed policy is read only with the key that signed it', async () => {
  const where = folder();
  const [ours, public_] = keys(where, 'ours');
  const [, other] = keys(where, 'theirs');
  const pem = Buffer.from(ours);
  const signing = new SigningKey(pem);
  pem.fill(0);
  const signed = signing.sign(POLICY);
  assert.ok(signed.startsWith(POLICY));
  assert.equal(Policy.fromSignedYaml(signed, [new TrustedKey(public_)]).name, 'payments');
  for (const [text, by] of [
    [signed, other],
    [POLICY, public_],
  ] as const) {
    await failed(
      () => Policy.fromSignedYaml(text, [new TrustedKey(by.toString())]),
      AgilityStatus.INVALID_POLICY,
    );
  }
  const otherDigest = signing.signWith(POLICY, 'sha384');
  assert.match(otherDigest, /# kmipkit-signature: sha384:/);
  assert.equal(Policy.fromSignedYaml(otherDigest, [new TrustedKey(public_)]).name, 'payments');
  await failed(() => signing.signWith(POLICY, 'sha1'), AgilityStatus.SIGNATURE);
  await failed(() => new SigningKey('not a key'), AgilityStatus.SIGNATURE);
  signing.dispose();
  assert.throws(() => signing.sign(POLICY), /closed/);
});

test('what is inside a recipe', () => {
  const policy = Policy.fromYaml(`\
format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
    rotate_every: 90 days
  signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
`);
  const key = policy.recipe('dek');
  assert.ok(key?.makes instanceof CreateRequest);
  assert.deepEqual([key.name, key.rotateEverySeconds], ['dek', 90 * 86_400]);
  assert.equal(key.makes.objectType, ObjectType.SYMMETRIC_KEY);
  assert.deepEqual(
    [...key.makes.attributes!].map((each) => each.tag),
    [Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH],
  );
  const pair = policy.recipe('signing');
  assert.ok(pair?.makes instanceof CreateKeyPairRequest);
  assert.equal(pair.rotateEverySeconds, null);
  assert.deepEqual(
    [pair.makes.privateKeyAttributes!, pair.makes.publicKeyAttributes!].map((each) =>
      [...each].map((item) => item.value),
    ),
    [[CryptographicUsageMask.SIGN], [CryptographicUsageMask.VERIFY]],
  );
  assert.equal(policy.recipe('other'), null);
});

test('the rules of a floor are applied to what is sent', async () => {
  const floor = Policy.fromYaml(
    'format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n' +
      '    field: Cryptographic Algorithm\n    allow: RSA\n',
  );
  const limited = Policy.fromYaml('format: 1\nname: open\n').under(floor);
  assert.equal(limited.name, 'open');
  const guard = new Guard(limited, Mode.ENFORCE);
  const rules: string[] = [];
  guard.onFinding((finding) => rules.push(finding.rule));
  const client = closing(await Client.connect(options(server, { requestHook: guard.hook })));
  await assert.rejects(client.send(aes(256)), Refused);
  assert.deepEqual(rules, ['floor/rsa']);
  await failed(() => Policy.fromYaml(POLICY).under(floor), AgilityStatus.INVALID_POLICY);
});

/** Whether the object has the mark of the policies. */
async function marked(client: Client, identifier: unknown): Promise<boolean> {
  const payload = await client.sendRaw(
    new GetAttributesRequest({
      uniqueIdentifier: String(identifier),
      attributeReferences: [
        Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.APPLICATION_SPECIFIC_INFORMATION),
      ],
    }),
  );
  return [...payload.child(Tag.ATTRIBUTES)!].some(
    (each) => each.child(Tag.APPLICATION_NAMESPACE)?.getText() === agility.TAG_NAMESPACE,
  );
}

test('the guard refuses, reports, marks and makes keys by recipe', async () => {
  const findings: Finding[] = [];
  const { guard, client } = await connected(server, POLICY);
  guard.onFinding((finding) => findings.push(finding));
  assert.deepEqual([guard.mode, guard.tag], [Mode.ENFORCE, 0]);

  // Allowed, and marked.
  assert.ok(await marked(client, (await client.send(aes(256))).uniqueIdentifier));

  // Refused by the rule: nothing is sent.
  await assert.rejects(client.send(aes(128)), (error) => {
    assert.ok(error instanceof Refused && error.nothingWasSent);
    assert.match(error.message, /no-short-aes/);
    return true;
  });
  assert.deepEqual(
    findings.map(({ message: _, ...rest }) => rest),
    [
      {
        policy: 'payments',
        rule: 'no-short-aes',
        kind: FindingKind.REFUSED,
        operation: Operation.CREATE,
        enforced: true,
      },
    ],
  );

  // Warn mode: sent as written, and reported.
  guard.mode = Mode.WARN;
  await client.send(aes(128));
  assert.deepEqual([findings.length, findings[1]?.enforced], [2, false]);

  // Without a listener, nothing is told.
  guard.onFinding(null);
  await client.send(aes(128));
  assert.equal(findings.length, 2);
  guard.mode = Mode.ENFORCE;

  // A key by recipe, with the recipe in its mark.
  const created = await guard.createKey(client, 'payments-dek', 'orders');
  assert.equal(created.publicKey, null);
  assert.ok(await marked(client, created.uniqueIdentifier));

  // A recipe no policy has: refused before anything is sent.
  await failed(() => guard.createKey(client, 'nothing', 'x'), AgilityStatus.REFUSED);

  // A pair, to send another way.
  const pair = guard.keyRequest('payments-signing', 'signer', Version.V2_1);
  assert.ok(pair instanceof CreateKeyPairRequest && pair.commonAttributes);

  // The policy in force, and another one.
  assert.deepEqual(
    guard.policies().map(({ name }) => name),
    ['payments'],
  );
  guard.setPolicy(Policy.fromYaml(version(1, 'DES')));
  await client.send(aes(128));

  // The mark nowhere.
  guard.tag = PolicyTag.OFF;
  assert.equal(guard.tag, PolicyTag.OFF);
  assert.equal(await marked(client, (await client.send(aes(256))).uniqueIdentifier), false);
});

test('a listener is replaced, and a guard disposed of refuses everything', async () => {
  const told = { first: 0, second: 0 };
  const { guard, client } = await connected(server, POLICY);
  guard.onFinding(() => (told.first += 1));
  guard.onFinding(() => (told.second += 1));
  await assert.rejects(client.send(aes(128)), Refused);
  assert.deepEqual(told, { first: 0, second: 1 });
  guard.dispose();
  await assert.rejects(client.send(aes(256)), /closed/);
});

test('what a guard found is told although it is replaced or disposed of at once', async () => {
  let message!: Item;
  const requestHook = (each: Item) => {
    message = each.clone();
    return 'send' as const;
  };
  const client = closing(await Client.connect(options(server, { requestHook })));
  await client.send(aes(128));
  const told: string[] = [];
  const listener = (name: string) => () => told.push(name);
  const guard = new Guard(Policy.fromYaml(POLICY), Mode.ENFORCE);
  for (const name of ['replaced', 'stopped', 'disposed']) {
    guard.onFinding(listener(name));
    assert.notEqual(guard.decide(message), 'send');
    if (name === 'stopped') guard.onFinding(null);
  }
  guard.dispose();
  assert.deepEqual(told, []);
  await until(() => told.length === 3);
  assert.deepEqual(told, ['replaced', 'stopped', 'disposed']);
});

test('a listener may use what it listens to, change itself, and throw', async (t) => {
  const warned: string[] = [];
  const warning = (each: Error) => warned.push(each.message);
  process.on('warning', warning);
  t.after(() => process.off('warning', warning));
  const said: unknown[] = [];
  const { guard, client } = await connected(server, POLICY);
  guard.mode = Mode.WARN;
  guard.onFinding(() => {
    said.push(guard.policies().map(({ name }) => name));
    guard.onFinding(null);
    throw new Error('of the program');
  });
  await client.send(aes(128));
  await client.send(aes(128));
  assert.deepEqual(said, [['payments']]);
  await until(() =>
    warned.some((each) =>
      /a listener of findings failed; the request goes on: of the pr/.test(each),
    ),
  );

  const where = folder();
  await write(where, version(1, 'DES'));
  const store = new Store(Source.folder(where));
  const ended = new Promise<unknown>((resolve) => {
    store.onChange(async () => {
      const refreshed = await store.refresh();
      await store.close();
      resolve(refreshed);
    });
  });
  await store.guard(Mode.ENFORCE);
  assert.deepEqual(await ended, []);
  await assert.rejects(store.refresh(), /the store is closed/);
});

test('the store follows a folder', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  const told: Change[] = [];
  const store = closing(new Store(Source.folder(where)));
  store.onChange((change) => told.push(change));
  const guard = await store.guard(Mode.ENFORCE);
  assert.deepEqual(
    told.map(({ kind }) => kind),
    [ChangeKind.APPLIED],
  );
  const [stored] = await store.policies();
  assert.deepEqual([stored?.policy.name, stored?.fingerprint.length], ['payments', 64]);
  assert.deepEqual(await store.refresh(), []);
  await write(where, version(2, 'DES, 3DES'));
  const [change] = await store.refresh();
  assert.deepEqual([change?.kind, change?.policy], [ChangeKind.APPLIED, 'payments']);
  assert.equal(serial(guard), 2);
  await write(where, INVALID);
  assert.equal((await store.refresh())[0]?.kind, ChangeKind.INVALID);
  assert.equal(serial(guard), 2);
  store.onChange(null);
  await write(where, version(4, 'DES'));
  await store.refresh();
  assert.equal(told.length, 3);

  // A folder that does not exist: the first guard says so.
  const nothing = closing(
    new Store(Source.folder(join(where, 'no')), { whenUnavailable: Unavailable.REFUSE }),
  );
  await failed(() => nothing.guard(Mode.ENFORCE), AgilityStatus.UNAVAILABLE);

  // A source given to a store cannot be used again.
  const source = Source.folder(where);
  await new Store(source).close();
  assert.throws(() => new Store(source), /the source was disposed of/);

  // A profile that does not exist.
  await failed(
    () => Source.central({ ...connection(server, 1), profile: ['Nothing', '1'] }),
    AgilityStatus.CONFIGURATION,
  );
});

test('a store reads on its own, signed policies only, and its guards keep it', async () => {
  const where = folder();
  const [ours, public_] = keys(where, 'ours');
  const policies = join(where, 'policies');
  mkdirSync(policies);
  const serials = join(where, 'serials.json');
  const signing = new SigningKey(ours);
  await write(policies, signing.sign(version(1, 'DES')));
  // Nothing but the guard holds the store: it still reads every 20 ms.
  const guard = await new Store(Source.folder(policies), {
    everyMs: 20,
    floor: Policy.fromYaml(version(1, 'DES')),
    signedBy: [new TrustedKey(public_)],
    rememberSerials: serials,
  }).guard(Mode.ENFORCE);
  await write(policies, signing.sign(version(2, 'DES')));
  await until(() => serial(guard) === 2);
  assert.match(readFileSync(serials, 'utf8'), /payments/);
  guard.dispose();
});

test('each change of a folder, and what a floor refuses', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  const found: number[] = [];
  const floor = Policy.fromYaml(
    'format: 1\nname: floor\nrules:\n' +
      '  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n',
  );
  const store = closing(
    new Store(Source.folder(where), {
      floor,
      whenUnavailable: Unavailable.REFUSE,
      reconnectMs: [20, 40],
    }),
  );
  const guard = await store.guard(Mode.ENFORCE);
  guard.onFinding(({ kind }) => found.push(kind));
  const client = closing(await Client.connect(options(server, { requestHook: guard.hook })));
  const refresh = async (): Promise<Change> => {
    const changes = await store.refresh();
    assert.equal(changes.length, 1);
    return changes[0]!;
  };
  await write(
    where,
    'format: 1\nname: payments\nserial: 2\nrecipes:\n  old:\n    object_type: Symmetric Key\n' +
      '    attributes: {Cryptographic Algorithm: RC4}\n',
  );
  const weak = await refresh();
  assert.equal(weak.kind, ChangeKind.INVALID);
  assert.match(weak.message, /floor\/no-rc4/);

  await write(where, 'format: 1\nname: payments\nserial: 3\ndeprecated: true\n');
  assert.equal((await refresh()).kind, ChangeKind.DEPRECATED);
  assert.equal((await store.policies())[0]?.policy.deprecated, true);
  await write(where, version(4, 'DES'));
  assert.equal((await refresh()).kind, ChangeKind.APPLIED);

  // Without its policy, the guard refuses every request.
  rmSync(join(where, 'payments.yaml'));
  const gone = await refresh();
  assert.equal(gone.kind, ChangeKind.UNAVAILABLE);
  assert.match(gone.message, /refuse every request/);
  await assert.rejects(client.send(aes(256)), /the policies cannot be had/);
  assert.deepEqual(found, [FindingKind.UNAVAILABLE]);
  await write(where, version(4, 'DES'));
  assert.equal((await refresh()).kind, ChangeKind.AVAILABLE);
  await client.send(aes(256));
});

test('a policy kept in a KMS', async () => {
  const text = version(5, 'DES').replace('name: payments', 'name: kept-in-the-kms');
  // Any other connection: here JSON over HTTPS, with the certificate from memory.
  const https: Options = {
    host: 'localhost',
    port: server.https,
    https: true,
    encoding: Encoding.JSON,
    caFile: server.file('ca.pem'),
    certificatePem: readFileSync(server.file('client.pem')),
    keyPem: readFileSync(server.file('client.key')),
    username: 'alice',
    password: 'secret',
    credentials: [
      Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
        Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, 'SN-0042')),
      ),
    ],
    version: Version.V2_1,
  };
  const kms = { ...connection(server, server.tls), version: Version.V2_1, timeoutMs: 10_000 };
  for (const [admin, reached] of [
    [options(server), kms],
    [https, { options: https }],
  ] as const) {
    const client = await Client.connect(admin);
    await client.register(
      Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, Buffer.from(text)),
      ),
      { name: 'kept-in-the-kms' },
    );
    await client.close();
    const store = closing(new Store(Source.kmip(reached, ['kept-in-the-kms'])));
    const guard = await store.guard(Mode.ENFORCE);
    assert.deepEqual(
      guard.policies().map(({ name }) => name),
      ['kept-in-the-kms'],
    );
    assert.equal(serial(guard), 5);
  }
  const traced = { options: { ...https, trace: () => undefined } };
  assert.throws(() => Source.central(traced), TypeError);
  const both = { ...kms, options: https };
  assert.throws(() => Source.central(both), TypeError);
  const wrong = { ...https, credentials: [Item.text(Tag.USERNAME, 'not a credential')] };
  assert.throws(() => Source.central({ options: wrong }), /connection\.credentials/);
});

test('the item made of the credentials is erased when the call ends', (t) => {
  const credential = Item.structure(Tag.CREDENTIAL, Item.text(Tag.PASSWORD, 'a password'));
  const { structure } = Item;
  const made: Item[] = [];
  t.mock.method(Item, 'structure', (tag: number, ...items: Item[]) => {
    const item = structure.call(Item, tag, ...items);
    made.push(item);
    return item;
  });
  const reached = { options: { host: 'localhost', credentials: [credential] } };
  // It is not a whole credential: the copy goes, however the call ends.
  assert.throws(() => Source.central(reached), /connection\.credentials/);
  assert.equal(made.length, 1);
  assert.throws(() => made[0]!.tag, StateError);
  assert.equal(credential.tag, Tag.CREDENTIAL);
});

test('a function gives each connection', async () => {
  const name = 'asked-each-time';
  const client = await Client.connect(options(server));
  await client.register(
    Item.structure(
      Tag.OPAQUE_OBJECT,
      Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001),
      Item.bytes(
        Tag.OPAQUE_DATA_VALUE,
        Buffer.from(version(5, 'DES').replace('name: payments', `name: ${name}`)),
      ),
    ),
    { name },
  );
  await client.close();
  const good = {
    host: 'localhost',
    port: server.tls,
    caFile: server.file('ca.pem'),
    certificatePem: readFileSync(server.file('client.pem')),
    keyPem: readFileSync(server.file('client-encrypted.key')),
    keyPassphrase: 'kmipkit test passphrase',
  };
  // What the program has each time: the password, the host and the certificate change.
  const turns: [turn: () => unknown, why: RegExp | null][] = [
    [
      () => {
        throw new Error('the vault\0is closed');
      },
      /the function that gives the connection failed: the vault is closed/,
    ],
    [() => Promise.reject(new Error('no answer')), /connection failed: no answer/],
    [() => undefined, /cannot connect/],
    [() => ({ options: { ...good, keyPassphrase: 'of yesterday' } }), /cannot connect/],
    [() => ({ options: { ...good, crlFile: 'no-such.crl' } }), /no-such\.crl/],
    [() => connection(server, 1), /cannot connect/],
    [
      async () => {
        // It would wait for itself.
        for (const use of [
          () => store.refresh(),
          () => store.guard(Mode.ENFORCE),
          () => store.close(),
          () => store.checkWith('x', connection(server, 1)),
        ]) {
          await assert.rejects(use, { code: 'ERR_KMIP_REENTRANT' });
        }
        return { options: good };
      },
      null,
    ],
  ];
  let calls = 0;
  const ofNow = (() => turns[calls++]![0]()) as ConnectionFunction;
  const store = closing(new Store(Source.kmip(ofNow, [name])));
  assert.equal(calls, 0);
  for (const [at, [, why]] of turns.entries()) {
    if (why === null) assert.equal(serial(await store.guard(Mode.ENFORCE)), 5);
    else {
      const error = await failed(() => store.guard(Mode.ENFORCE), AgilityStatus.UNAVAILABLE);
      assert.match(error.message, why);
    }
    assert.equal(calls, at + 1);
  }
  // A source no store took asks nothing.
  Source.central(ofNow).dispose();
  assert.equal(calls, turns.length);
});

test('a store that is closed while it asks for a connection', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const central = await started(where);
  let calls = 0;
  let ended = 0;
  const store = new Store(
    Source.central(async () => {
      calls += 1;
      // The second is the one on which it listens, on a thread of the library.
      if (calls === 2) await new Promise((resolve) => setTimeout(resolve, 300));
      ended += 1;
      return connection(server, central.port);
    }),
  );
  await store.guard(Mode.ENFORCE);
  await until(() => calls === 2);
  assert.equal(ended, 1);
  await store.close();
  assert.deepEqual([calls, ended], [2, 2]);

  // One that has not started when the store begins to close fails, and is not run.
  let asked = false;
  const closed = new Store(
    Source.central(() => {
      asked = true;
      return connection(server, central.port);
    }),
  );
  const guard = closed.guard(Mode.ENFORCE);
  const refused = assert.rejects(guard, /the store is closed/);
  await closed.close();
  await refused;
  assert.equal(asked, false);
});

test('the central server gives its policies to a store', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const central = await started(where);
  const store = closing(new Store(Source.central(connection(server, central.port))));
  const guard = await store.guard(Mode.ENFORCE);
  assert.deepEqual(await agility.validate(where), []);
  assert.notDeepEqual(await agility.validate(join(where, 'no')), []);
  assert.equal(central.address, `127.0.0.1:${String(central.port)}`);
  assert.equal(serial(guard), 1);
  // Once there is one: a store listens on a thread of its own.
  const clientOf = async (which: (client: ClientReport) => boolean): Promise<ClientReport> => {
    let found: ClientReport | undefined;
    await until(async () => (found = (await central.clients()).find(which)) !== undefined);
    return found!;
  };
  const listening = await clientOf((client) => client.listening);
  assert.match(listening.identity, /client/);
  assert.match(listening.address!, /^127\.0\.0\.1:/);
  assert.ok(listening.connected && listening.number > 0);
  const { deliveries: _, ...said } = JSON.parse(listening.json) as typeof listening;
  assert.deepEqual({ ...said, deliveries: listening.deliveries }, listening);
  assert.deepEqual(listening.policies, ['payments']);

  // Deprecated: no longer applied.
  assert.equal(await agility.deprecate(where, 'payments'), join(where, 'payments.yaml'));
  assert.deepEqual(await central.refresh(), ['payments']);
  await store.refresh();
  assert.equal(serial(guard), 0);

  // Restored: applied again, a later serial.
  await agility.restore(where, 'payments');
  assert.deepEqual(await central.refresh(), ['payments']);
  await store.refresh();
  assert.equal(serial(guard), 3);
  // The answer to the version in force, which may come after the store has it.
  const [published] = agility.CentralStatus.of(await central.status()).policies;
  const object = published!.version;
  const reported = await clientOf((client) => client.deliveries[0]?.object === object);
  assert.deepEqual(reported.deliveries[0], {
    policy: 'payments',
    object,
    answer: 'applied',
    why: null,
  });
  assert.deepEqual(await central.policies(), [{ name: 'payments', uniqueIdentifier: object }]);

  await failed(() => agility.deprecate(where, 'nothing'), AgilityStatus.FAILED);
  // A serial is exact, however large.
  const most = '18446744073709551615';
  await write(where, version(1, 'DES').replace('serial: 1', `serial: ${most}`));
  await central.refresh();
  const { policies, clients } = agility.CentralStatus.of(await central.status());
  assert.deepEqual([policies[0]?.name, policies[0]?.serial], ['payments', BigInt(most)]);
  assert.equal(clients[0]?.cn, 'client');
});

test('signed policies of a central server', async () => {
  const where = folder();
  const [ours, public_] = keys(where, 'ours');
  const policies = join(where, 'policies');
  const state = join(where, 'state');
  mkdirSync(policies);
  const clients = join(where, 'who.yaml');
  const give = (...names: string[]) => {
    writeFileSync(
      clients,
      `format: 1\nclients:\n  - cn: client\n    policies: [${names.join(', ')}]\n`,
    );
  };
  const signing = new SigningKey(ours);
  const trusted = new TrustedKey(public_);
  await write(policies, signing.sign(version(1, 'DES')));
  writeFileSync(join(policies, 'other.yaml'), signing.sign('format: 1\nname: other\n'));
  writeFileSync(join(policies, 'unsigned.yaml'), 'format: 1\nname: unsigned\n');
  give('other', 'payments');
  const mistakes = await agility.validate(policies, { clients, keys: [trusted] });
  assert.equal(mistakes.length, 1);
  assert.match(mistakes[0]!, /unsigned\.yaml/);

  const central = await started(policies, { signedBy: [trusted], clients, state });
  assert.match(String(agility.CentralStatus.of(await central.status()).problems), /unsigned\.yaml/);
  for (const [signedBy, expected, left] of [
    [null, ChangeKind.WITHDRAWN, 1],
    [[trusted], ChangeKind.KEPT, 2],
  ] as const) {
    give('other', 'payments');
    await central.refresh();
    const source = Source.central(connection(server, central.port));
    const store = new Store(source, { signedBy });
    const guard = await store.guard(Mode.ENFORCE);
    assert.equal(guard.policies().length, 2);
    const told = new Promise<Change>((resolve) => {
      store.onChange(resolve);
    });
    give('payments');
    await central.refresh();
    // Told by the server, or read now: once either way.
    await store.refresh();
    const { policy, kind } = await told;
    assert.deepEqual([policy, kind], ['other', expected]);
    assert.equal(guard.policies().length, left);
    await store.close();
  }

  // A signed file is written again with its key, not without.
  await failed(() => agility.deprecate(policies, 'payments'), AgilityStatus.FAILED);
  const deprecating = agility.deprecate(policies, 'payments', signing);
  // In use until the call ends.
  signing.dispose();
  await deprecating;
  assert.deepEqual(await central.refresh(), ['payments']);
  await agility.restore(policies, 'payments', new SigningKey(ours));
  assert.deepEqual(await central.refresh(), ['payments']);

  // The state knows a later serial than the file.
  rmSync(join(policies, 'unsigned.yaml'));
  await write(policies, new SigningKey(ours).sign(version(1, 'DES')));
  const [mistake] = await agility.validate(policies, { clients, keys: [trusted], state });
  assert.match(mistake!, /serial 1 is not above 3/);
});

test('the options of a central server arrive', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  const elsewhere = folder();
  const clients = join(elsewhere, 'who.yaml');
  writeFileSync(clients, CLIENTS);
  const central = await started(where, {
    everyMs: 30_000,
    pingEveryMs: 30_000,
    clients,
    state: join(elsewhere, 'state'),
    handshakes: [4, 2],
    handshakeTimeoutMs: 2_000,
    maxConnections: 8,
    messageTimeoutMs: -1,
    timeoutMs: -1,
    acceptTimeoutMs: -1,
    maxMessageSize: 1 << 20,
    maxDepth: 32,
    maxConnectionsPerClient: 1,
  });
  const { address, port } = central;
  closing(await Client.connect(options(server, { port })));
  // The same certificate: one is its limit.
  await assert.rejects(Client.connect(options(server, { port })), KmipError);
  const { CentralStatus } = agility;
  const status = CentralStatus.of(await central.status());
  assert.deepEqual([status.hasTrouble, status.problems], [false, []]);
  assert.ok(Date.now() - status.policies[0]!.since.getTime() < 3_600_000);
  assert.ok(Date.now() - status.written!.getTime() < 60_000);
  // A program of 1.5.1 may make one.
  const old: agility.CentralStatus = { policies: [], clients: [], problems: [], hasTrouble: false };
  assert.equal(old.written, undefined);
  const refused = CentralStatus.of(`{"policies": [{"name": "p", "version": "v",
    "serial": 18446744073709551615, "state": "deprecated", "since": 10}], "problems": ["left out"],
    "clients": [{"number": 1, "identity": "CN=a", "cn": "a", "line": null, "connected": true,
    "since": 10, "policies": [{"policy": "p", "state": "refused", "why": "old"},
    {"policy": "q", "state": "new", "why": null}]}]}`);
  const since = new Date(10_000);
  assert.deepEqual(refused, {
    policies: [{ name: 'p', version: 'v', serial: 2n ** 64n - 1n, deprecated: true, since }],
    clients: [
      {
        number: 1,
        identity: 'CN=a',
        cn: 'a',
        line: null,
        connected: true,
        since,
        policies: [
          { policy: 'p', state: 'refused', why: 'old' },
          { policy: 'q', state: 'other', why: null },
        ],
      },
    ],
    problems: ['left out'],
    hasTrouble: true,
    written: null,
  });
  await failed(() => CentralStatus.of('{}'), AgilityStatus.INVALID_ARGUMENT);
  // Written a moment after the server starts.
  await until(() => existsSync(join(elsewhere, 'state', 'status.json')));
  await central.close();
  // Of a server that is closed, those it had.
  assert.deepEqual([central.address, central.port], [address, port]);
  // A message too large for it: the limits are the listener's.
  const small = await started(where, { clients, maxMessageSize: 32 });
  await assert.rejects(Client.connect(options(server, { port: small.port })), KmipError);
});

test('a central server takes its certificate from memory', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const passphrase = 'kmipkit test passphrase';
  const read = (name: string) => readFileSync(server.file(name));
  const none = { certificateFile: null, keyFile: null, caFile: null };
  const memory = { ...none, caPem: read('ca.pem') };
  const pkcs12 = read('server.p12');
  const certificatePem = read('server.pem');
  const keyPem = read('server-encrypted.key');
  const encrypted = server.file('server-encrypted.key');
  for (const given of [
    { ...memory, pkcs12, pkcs12Password: passphrase },
    { ...memory, certificatePem, keyPem, keyPassphrase: passphrase },
    { keyFile: encrypted, keyPassphrase: passphrase },
  ]) {
    const central = await started(where, given);
    // It agrees on a version of KMIP, which the server answers.
    await (await Client.connect(options(server, { port: central.port }))).close();
    await central.close();
  }
  for (const given of [
    { ...memory, pkcs12, pkcs12Password: 'wrong' },
    { ...memory, certificatePem, keyPem },
    // No certificate; half of one; nobody to accept.
    memory,
    { ...memory, certificatePem },
    { ...none, pkcs12, pkcs12Password: passphrase },
  ]) {
    await assert.rejects(started(where, given), AgilityError);
  }
});

test('a central server chooses its minimum TLS version and its ciphers', async () => {
  const where = folder();
  await write(where, version(1, 'DES'));
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const agrees = async (
    central: Partial<CentralOptions>,
    client: Parameters<typeof options>[1],
  ): Promise<boolean> => {
    const listening = await started(where, central);
    try {
      await (await Client.connect(options(server, { port: listening.port, ...client }))).close();
      return true;
    } catch (error) {
      if (error instanceof TlsError) return false;
      throw error;
    } finally {
      await listening.close();
    }
  };
  const atMost12 = { maximumTlsVersion: TlsVersion.TLS_1_2 };
  const only13 = { minimumTlsVersion: TlsVersion.TLS_1_3 };
  assert.equal(await agrees({}, atMost12), true);
  assert.equal(await agrees({ minimumTlsVersion: TlsVersion.TLS_1_3 }, atMost12), false);
  assert.equal(await agrees({ minimumTlsVersion: TlsVersion.TLS_1_3 }, {}), true);
  // The certificates of the tests have elliptic curve keys.
  const [cipher, other] = ['ECDHE-ECDSA-AES256-GCM-SHA384', 'ECDHE-ECDSA-AES128-GCM-SHA256'];
  assert.equal(await agrees({ cipherList: cipher }, { cipherList: other, ...atMost12 }), false);
  assert.equal(await agrees({ cipherList: cipher }, { cipherList: cipher, ...atMost12 }), true);
  const [suite, another] = ['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256'];
  assert.equal(await agrees({ cipherSuites: suite }, { cipherSuites: another, ...only13 }), false);
  assert.equal(await agrees({ cipherSuites: suite }, { cipherSuites: suite, ...only13 }), true);
  // A list OpenSSL does not have is said when the server starts.
  await failed(() => started(where, { cipherList: 'NO-SUCH' }), AgilityStatus.CONFIGURATION);
});

test('a central server gives a whole message a deadline', async (t) => {
  const where = folder();
  await write(where, version(1, 'DES'));
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const central = await started(where, { messageTimeoutMs: 1_000 });
  // What the client sends arrives a byte at a time, once `slow`.
  let slow = false;
  const relay = createServer((from) => {
    const to = connect(central.port, '127.0.0.1');
    to.pipe(from);
    void (async () => {
      try {
        for await (const data of from as AsyncIterable<Buffer>) {
          if (!slow) to.write(data);
          else {
            for (const byte of data) {
              to.write(Buffer.of(byte));
              await new Promise((resolve) => setTimeout(resolve, 200));
              if (to.destroyed) return;
            }
          }
        }
      } catch {
        // It was cut, which is what is tested.
      } finally {
        to.destroy();
        from.destroy();
      }
    })();
    to.on('error', () => undefined);
  });
  await new Promise<void>((resolve) => relay.listen(0, '127.0.0.1', resolve));
  t.after(() => relay.close());
  const { port } = relay.address() as AddressInfo;
  const client = closing(
    await Client.connect(options(server, { port, retry: { attempts: 0 }, timeoutMs: 30_000 })),
  );
  slow = true;
  const begun = Date.now();
  await assert.rejects(client.discoverVersions(), ConnectionFailure);
  assert.ok(Date.now() - begun < 15_000);
});

test('what cannot cross is refused', async () => {
  const where = folder();
  const zero = /zero byte/;
  assert.throws(() => Policy.fromYaml(`${POLICY}\0# more`), zero);
  assert.throws(() => Source.folder(`${where}\0/elsewhere`), zero);
  await assert.rejects(agility.deprecate(where, 'payments\0-staging'), zero);
  // Every connection is mutual TLS; a port is a port.
  const to = connection(server, 1);
  assert.throws(() => Source.central({ ...to, keyFile: null as unknown as string }), /mutual TLS/);
  for (const port of [-1, 65_536]) assert.throws(() => Source.central({ ...to, port }), /port/);
  assert.throws(() => Source.central({ ...to, timeoutMs: -1 }), /timeoutMs must be from 0/);
  for (const profile of [[], ['a', 'b', 'c']] as never[]) {
    assert.throws(() => Source.central({ ...to, profile }), /profile has 1 or 2 elements/);
  }
  assert.throws(
    () => new Store(Source.folder(where), { reconnectMs: [10] as never }),
    /reconnectMs has 2 elements, not 1/,
  );
  // A store takes its source also if an option is refused.
  const closed = Policy.fromYaml(POLICY);
  closed.dispose();
  const source = Source.folder(where);
  assert.throws(() => new Store(source, { floor: closed }), /the policy is closed/);
  assert.throws(() => new Store(source), /the source was disposed of/);
  for (const wrong of [
    { maxConnections: -1 },
    { maxConnectionsPerClient: -1 },
    { handshakes: [-1, 8] as const },
    { handshakes: [8] as never },
    { handshakes: [8, 8, 8] as never },
    { everyMs: -1 },
    { pingEveryMs: -1 },
    { handshakeTimeoutMs: -1 },
    { maxMessageSize: -1 },
    { maxDepth: -1 },
  ]) {
    await assert.rejects(started(where, wrong), RangeError);
  }
  await assert.rejects(started(where, { evry: 1 } as object), /has no field evry/);
});

test('what is not of its class is refused before the library reads it', async () => {
  const where = folder();
  const { guard, client } = await connected(server, POLICY);
  const policy = Policy.fromYaml(POLICY);
  const source = Source.folder(where);
  const given = <T>(value: unknown) => value as T;
  for (const wrong of [
    () => new Guard(given(source), Mode.ENFORCE),
    () => {
      guard.setPolicy(given(source));
    },
    () => new Store(given(policy)),
    () => agility.validate(where, { keys: [given(policy)] }),
    () => agility.deprecate(where, 'payments', given(policy)),
    () => new (given<new (text: string) => unknown>(Policy))(POLICY),
    () => new (given<new (text: string) => unknown>(Source))(where),
    () => {
      guard.onFinding(given('text'));
    },
  ]) {
    await assert.rejects(async () => {
      await wrong();
    }, TypeError);
  }
  for (const [mode, error] of [
    [2 ** 32, RangeError],
    [-1, RangeError],
    [true, TypeError],
  ] as const) {
    assert.throws(() => (guard.mode = given(mode)), error);
    assert.throws(() => new Guard(policy, given(mode)), error);
  }
  assert.equal(guard.mode, Mode.ENFORCE);
  const one: KeySignature = { publicKey: 'k', signature: Buffer.from('s') };
  for (const flag of ['oneIsEnough', 'acceptDenied', 'withoutPrivateKey']) {
    await assert.rejects(
      guard.verifyDual(client, Buffer.alloc(0), [one, one], { [flag]: 'false' }),
      new RegExp(`${flag} is true or false`),
    );
  }
});

test('what the program disposes of while it is asked for a value is not used', async () => {
  const { guard, client } = await connected(server, POLICY);
  const hooked = new Guard(Policy.fromYaml(POLICY), Mode.ENFORCE);
  const message = Item.text(Tag.NAME_VALUE, 'x');
  const { encode } = message;
  message.encode = () => {
    hooked.dispose();
    return encode.call(message);
  };
  assert.throws(() => hooked.decide(message), /the guard is closed/);

  const asking = Object.create(client, {
    version: {
      get: () => {
        guard.dispose();
        return Version.V2_1;
      },
    },
  }) as Client;
  await assert.rejects(guard.key(asking, 'x'), /the guard is closed/);

  const floor = Policy.fromYaml(POLICY);
  const given = {
    floor,
    get signedBy() {
      floor.dispose();
      return null;
    },
  };
  assert.throws(() => new Store(Source.folder(folder()), given), /the policy is closed/);
});

test('what a newer library says is not lost', () => {
  const arena = new Arena();
  const decision = arena.struct(ffi.kmip_agility_decision);
  assert.equal(verdictOf(decision), 'send');
  decision.set('verdict', 3);
  assert.match((verdictOf(decision) as { refuse: string }).refuse, /does not know \(3\)/);
  decision.set('reason', arena.text('why'));
  assert.deepEqual(verdictOf(decision), { refuse: 'why' });
  // Neither a key nor a pair is not made as a pair.
  const request = arena.struct(ffi.kmip_agility_key_request).set('kind', 3);
  assert.throws(
    () => keyRequestOf(request),
    (error) => error instanceof AgilityError && error.status === AgilityStatus.INTERNAL,
  );
  // An identifier is as the server wrote it.
  for (const id of ['k2', Id.reference('k1')]) assert.equal(identifierOf(id), id);
  for (const none of [Id.reference(''), Id.placeholder(), Id.index(1), '', null]) {
    assert.throws(() => identifierOf(none), /no identifier/);
  }
});

test('an object the program marked itself is found not marked', async () => {
  const kinds: number[] = [];
  const { guard, client } = await connected(server, POLICY);
  guard.onFinding(({ kind }) => kinds.push(kind));
  const request = aes(256);
  request.attributes!.addItem(
    Item.structure(
      Tag.APPLICATION_SPECIFIC_INFORMATION,
      Item.text(Tag.APPLICATION_NAMESPACE, 'billing'),
      Item.text(Tag.APPLICATION_DATA, 'acct-42'),
    ),
  );
  await client.send(request);
  assert.deepEqual(kinds, [FindingKind.NOT_MARKED]);
});

test('a profile is loaded into the agility library', async () => {
  const file = join(ROOT, 'crates/kmipkit/tests/profile-files/example-kms.yaml');
  const to = { ...connection(server, 1), profile: ['Example KMS', '1.2.0'] as const };
  await failed(() => Source.central(to), AgilityStatus.CONFIGURATION);
  agility.loadProfile(file);
  assert.doesNotThrow(() => {
    Source.central(to).dispose();
  });
  agility.loadProfileText(readFileSync(file, 'utf8'));
  await failed(() => {
    agility.loadProfileText('format: 1\nnothing: here\n');
  }, AgilityStatus.INVALID_ARGUMENT);
});

/** Every text in `item`, at any depth. */
function texts(item: Item): string[] {
  const own = item.getText();
  return own === null ? [...item].flatMap(texts) : [own];
}

test('each place of the mark, and each finding', async () => {
  const guard = new Guard(
    Policy.fromYaml(`\
format: 1
name: each
rules:
  - {rule: warns, field: Cryptographic Length, warn: 256}
  - {rule: fills, field: Object Group, fill: payments}
`),
    Mode.ENFORCE,
  );
  const findings: Finding[] = [];
  let sent: string[][] = [];
  guard.onFinding((finding) => findings.push(finding));
  const requestHook = (message: Item): Verdict => {
    const verdict = guard.decide(message);
    sent.push(typeof verdict === 'object' && 'fill' in verdict ? texts(verdict.fill) : []);
    return verdict;
  };
  const client = closing(await Client.connect(options(server, { requestHook })));
  for (const [tag, others] of [
    [PolicyTag.APPLICATION_SPECIFIC_INFORMATION, [agility.TAG_NAMESPACE]],
    [PolicyTag.VENDOR_ATTRIBUTE, [agility.TAG_VENDOR, agility.TAG_ATTRIBUTE]],
    [PolicyTag.DESCRIPTION, []],
  ] as const) {
    guard.tag = tag;
    sent = [];
    await client.send(aes(256));
    const [written] = sent;
    const mark = written!.filter((text) => text.includes('"name":"each"'));
    assert.equal(mark.length, 1);
    assert.deepEqual(written!.toSorted(), [...mark, 'payments', ...others].toSorted());
  }
  assert.deepEqual(
    findings.map(({ kind, rule }) => [kind, rule]),
    [1, 2, 3].flatMap(() => [
      [FindingKind.FILLED, 'fills'],
      [FindingKind.WARNED, 'warns'],
    ]),
  );
  assert.equal(findings[1]?.message, 'Cryptographic Length 256 is discouraged');

  // Off: sent as written, and nothing is told.
  guard.mode = Mode.OFF;
  findings.length = 0;
  sent = [];
  await client.send(aes(256));
  assert.deepEqual([sent, findings], [[[]], []]);
});

test('the request of each kind of key', async () => {
  const guard = new Guard(
    Policy.fromYaml(`\
format: 1
name: kinds
recipes:
  pair:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: Sign}
    public_key_attributes: {Cryptographic Usage Mask: Verify}
  secret:
    object_type: Secret Data
    attributes: {Cryptographic Length: 256}
  rotates:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Rotate Automatic: true}
`),
    Mode.ENFORCE,
  );
  const pair = guard.keyRequest('pair', 'signer', Version.V2_1);
  assert.ok(pair instanceof CreateKeyPairRequest);
  for (const [attributes, usage, name] of [
    [pair.privateKeyAttributes, 1, 'signer'],
    [pair.publicKeyAttributes, 2, `signer${agility.PUBLIC_SUFFIX}`],
  ] as const) {
    const items = [...(attributes as Attributes)];
    assert.equal(
      items.find(({ tag }) => tag === Tag.CRYPTOGRAPHIC_USAGE_MASK)?.getInteger(),
      usage,
    );
    assert.ok(items.flatMap(texts).includes(name));
  }
  const secret = guard.keyRequest('secret', 'token', Version.V2_1);
  assert.ok(secret instanceof CreateRequest);
  assert.equal(secret.objectType, ObjectType.SECRET_DATA);
  // Rotate Automatic is not in KMIP 2.0.
  const error = await failed(
    () => guard.keyRequest('rotates', 'k', Version.V2_0),
    AgilityStatus.INVALID_REQUEST,
  );
  assert.match(error.message, /Rotate Automatic/);
});

test('a central server that cannot be made does not keep the process', async () => {
  const module = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  const code = `
    const { CentralServer } = await import(${JSON.stringify(module)});
    try { new CentralServer({}); } catch (error) { console.log(error.name); }
  `;
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--input-type=module', '-e', code],
    { timeout: 20_000 },
  );
  assert.equal(stdout.trim(), 'TypeError');
});

test('a central server that the program does not keep goes on until it is closed', async () => {
  const where = folder();
  await write(where, POLICY);
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const given = { folder: where, ...files(), address: '127.0.0.1:0' };
  const module = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  const code = `
    import { connect } from 'node:net';
    const { CentralServer } = await import(${JSON.stringify(module)});
    const port = await (async () => (await CentralServer.start(${JSON.stringify(given)})).port)();
    for (let i = 0; i < 20; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
      gc();
    }
    const socket = connect(port, '127.0.0.1');
    socket.on('connect', () => { console.log('it listens'); process.exit(); });
    socket.on('error', (error) => { console.log(error.code); process.exit(); });
  `;
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--expose-gc', '--input-type=module', '-e', code],
    { timeout: 60_000 },
  );
  assert.equal(stdout.trim(), 'it listens');
});

test('a central server ends with the worker that started it', async () => {
  const where = folder();
  await write(where, POLICY);
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const given = { folder: where, ...files(), address: '127.0.0.1:0' };
  const module = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  // The first worker ends while it serves; the others, at any moment of the start of one.
  const worker = `
    import { parentPort } from 'node:worker_threads';
    const { CentralServer } = await import(${JSON.stringify(module)});
    const started = CentralServer.start(${JSON.stringify(given)});
    parentPort.postMessage(0);
    parentPort.postMessage((await started).port);
  `;
  const code = `
    import { readdirSync, readlinkSync } from 'node:fs';
    import { connect } from 'node:net';
    import { setTimeout as sleep } from 'node:timers/promises';
    import { Worker } from 'node:worker_threads';
    const url = new URL('data:text/javascript,' + encodeURIComponent(${JSON.stringify(worker)}));
    const start = (whole) => new Promise((resolve, reject) => {
      const worker = new Worker(url);
      worker.on('error', reject).on('message', (port) => {
        if (port !== 0 || !whole) resolve([worker, port]);
      });
    });
    const answers = (port) => new Promise((resolve) => {
      const socket = connect(port, '127.0.0.1');
      socket.on('connect', () => { socket.destroy(); resolve(true); });
      socket.on('error', () => resolve(false));
    });
    const sockets = () => process.platform !== 'linux' ? 0
      : readdirSync('/proc/self/fd').filter((fd) => {
          try {
            return readlinkSync('/proc/self/fd/' + fd).startsWith('socket:');
          } catch {
            return false;
          }
        }).length;
    const before = sockets();
    const [first, port] = await start(true);
    console.log(await answers(port));
    await first.terminate();
    for (let i = 0; i < 100 && await answers(port); i += 1) await sleep(50);
    console.log(await answers(port));
    for (let i = 0; i < 6; i += 1) {
      const [each] = await start(false);
      await sleep(i * 2);
      await each.terminate();
    }
    for (let i = 0; i < 200 && sockets() > before; i += 1) await sleep(50);
    console.log(sockets() <= before);
  `;
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--input-type=module', '-e', code],
    { timeout: 90_000 },
  );
  assert.deepEqual(stdout.trim().split('\n'), ['true', 'false', 'true']);
});

test('a central server ends with its worker, whatever else the worker waits for', async () => {
  const where = folder();
  await write(where, POLICY);
  writeFileSync(join(where, 'clients.yaml'), CLIENTS);
  const given = { folder: where, ...files(), address: '127.0.0.1:0' };
  const listening = { ...files(), address: '127.0.0.1:0', acceptTimeoutMs: -1 };
  const module = pathToFileURL(join(import.meta.dirname, '../src/index.ts')).href;
  const worker = `
    import { parentPort } from 'node:worker_threads';
    const { CentralServer } = await import(${JSON.stringify(module)});
    const { Listener } = await import(${JSON.stringify(import.meta.resolve('kmipkit'))});
    const listener = await Listener.bind(${JSON.stringify(listening)});
    listener.accept().catch(() => {});
    parentPort.postMessage((await CentralServer.start(${JSON.stringify(given)})).port);
  `;
  const code = `
    import { connect } from 'node:net';
    import { setTimeout as sleep } from 'node:timers/promises';
    import { Worker } from 'node:worker_threads';
    const worker = new Worker(
      new URL('data:text/javascript,' + encodeURIComponent(${JSON.stringify(worker)})),
    );
    const port = await new Promise((resolve, reject) => {
      worker.on('error', reject).on('message', resolve);
    });
    const answers = () => new Promise((resolve) => {
      const socket = connect(port, '127.0.0.1');
      socket.on('connect', () => { socket.destroy(); resolve(true); });
      socket.on('error', () => resolve(false));
    });
    console.log(await answers());
    await worker.terminate();
    for (let i = 0; i < 100 && await answers(); i += 1) await sleep(50);
    console.log(await answers());
    process.exit();
  `;
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--input-type=module', '-e', code],
    { timeout: 60_000 },
  );
  assert.deepEqual(stdout.trim().split('\n'), ['true', 'false']);
});
