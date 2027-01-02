// Where the policies of `kmipkit-agility` are kept: in the KMS, in a folder and
// signed, and in a central server that this program starts on its own machine,
// with a certificate made here, and stops when the check ends. What is kept in
// the KMS has the prefix of the run, and is destroyed.
//
// The counterpart of verifications/runners/rust/src/checks/policy_places.rs: the same
// checks, in the same order, with the same rows, variants and texts.

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import { Attributes, DestroyRequest, Item, ObjectType, RegisterRequest, Tag } from 'kmipkit';
import type { Change, Guard } from 'kmipkit-agility';
import {
  AgilityError,
  CentralServer,
  ChangeKind,
  Mode,
  Policy,
  SigningKey,
  Source,
  Store,
  TrustedKey,
} from 'kmipkit-agility';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import * as kit from '../kit.ts';
import * as local from '../local.ts';
import { option } from '../options.ts';
import { checked, ensure, inFolder, need, Stop } from './envelope.ts';
import { guarded, make, ours, policyText, wrong } from './policies.ts';

// How long a check waits for what goes through a connection of its own, in seconds.
const WAIT = 60;

/** *Opaque Data Type* of a policy: of a vendor, since KMIP defines none. */
const POLICY_DATA_TYPE = 0x80000001;

/** The policy of the checks, with a name and a number of version. */
function version(name: string, serial: number, length: number): string {
  return policyText(length).replace('name: interop', `name: ${name}\nserial: ${serial}`);
}

/** A step of the package that is no request of the check: what it says is a wrong result. */
async function ofTheStore<T>(s: Session, name: string, call: () => T | Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (!(error instanceof AgilityError)) throw error;
    throw wrong(s, `${name}: ${error.message}`);
  }
}

async function under(s: Session, guard: Guard, body: () => Promise<void>): Promise<void> {
  if (!(await guarded(s, guard, body))) throw new Stop();
}

/** A key of the recipe `dek`, which must have `length` bits. */
async function keyOf(s: Session, guard: Guard, length: number): Promise<void> {
  const key = String((await make(s, guard, 'dek', s.newName())).uniqueIdentifier);
  const read = await kit.attribute(s, key, Tag.CRYPTOGRAPHIC_LENGTH);
  if (read instanceof kit.Failed) throw new Stop();
  ensure(
    s,
    read !== null && read.getInteger() === length,
    `the key has ${kit.itemLine(read)}, the policy says ${length}`,
  );
}

/** What the store did with the one policy that changed. */
function expectChange(s: Session, changes: readonly Change[], expected: ChangeKind): void {
  ensure(
    s,
    changes.length === 1 && changes[0]!.kind === expected,
    `the store says ${JSON.stringify(changes)}, not ${expected}`,
  );
}

/** Runs `body` with a store and its guard, closed at the end. */
async function withAStore<T>(
  s: Session,
  name: string,
  open: () => Store,
  body: (store: Store, guard: Guard) => Promise<T>,
): Promise<T> {
  const store = await ofTheStore(s, name, open);
  try {
    return await body(store, await ofTheStore(s, name, () => store.guard(Mode.ENFORCE)));
  } finally {
    await store.close();
  }
}

// ---- In the KMS --------------------------------------------------------------------

const inTheKms = checked(async (s) => {
  const name = s.newName();
  const first = await publish(s, name, version(name, 1, 128));
  // Without `everyMs` it is read again when the check says.
  const open = () => new Store(Source.kmip({ options: s.options() }, [name]));
  await withAStore(s, 'the store', open, async (store, guard) => {
    await under(s, guard, () => keyOf(s, guard, 128));
    // A name is of one object: the old one goes before.
    need(await s.go('Destroy', new DestroyRequest({ uniqueIdentifier: first })));
    await publish(s, name, version(name, 2, 256));
    expectChange(s, await store.refresh(), ChangeKind.APPLIED);
    await under(s, guard, () => keyOf(s, guard, 256));
  });
});

/** Keeps a policy in the server under exactly this name. */
async function publish(s: Session, name: string, text: string): Promise<string> {
  const policy = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, Buffer.from(text)),
  );
  // Not kit.register, which adds a name of its own.
  const kept = need(
    await s.go(
      'Register a policy',
      new RegisterRequest({
        objectType: ObjectType.OPAQUE_OBJECT,
        attributes: new Attributes().addName(name),
        object: policy,
      }),
    ),
  );
  s.track(kept.uniqueIdentifier);
  return String(kept.uniqueIdentifier);
}

// ---- Signed ------------------------------------------------------------------------

const signed = checked((s) =>
  inFolder(async (folder) => {
    const pair = generateKeyPairSync('ed25519');
    const key = new SigningKey(pair.privateKey.export({ format: 'pem', type: 'pkcs8' }));
    const trusted = new TrustedKey(pair.publicKey.export({ format: 'pem', type: 'spki' }));
    const write = (text: string) => writeFile(join(folder, 'interop.yaml'), text);
    const first = key.sign(version('interop', 1, 128));
    await write(first);
    const open = () => new Store(Source.folder(folder), { signedBy: [trusted] });
    await withAStore(s, 'the store', open, (store, guard) =>
      under(s, guard, async () => {
        await keyOf(s, guard, 128);
        // Changed by someone who has not the key.
        await write(first.replace('at_least: 128', 'at_least: 64'));
        expectChange(s, await store.refresh(), ChangeKind.INVALID);
        await write(key.sign(version('interop', 2, 256)));
        expectChange(s, await store.refresh(), ChangeKind.APPLIED);
        await keyOf(s, guard, 256);
        // The first one again: well signed, and older.
        await write(first);
        expectChange(s, await store.refresh(), ChangeKind.INVALID);
        await keyOf(s, guard, 256);
      }),
    );
  }),
);

const signedByTheUser = checked(async (s) => {
  const BEGIN = '-----BEGIN PUBLIC KEY-----';
  const path = need(option('policy'));
  const texts = readFileSync(need(option('policy-signers')), 'utf8')
    .split(BEGIN)
    .slice(1);
  const signers = await ofTheStore(s, 'a key of --policy-signers', () =>
    texts.map((text) => new TrustedKey(`${BEGIN}${text}`)),
  );
  if (!statSync(path).isDirectory()) {
    const text = readFileSync(path, 'utf8');
    await ofTheStore(s, 'the policy', () => Policy.fromSignedYaml(text, signers));
    return;
  }
  // None signs nothing: a store that asks for no signature is not this check.
  ensure(s, signers.length > 0, '--policy-signers has no public key');
  const open = () => new Store(Source.folder(path), { signedBy: signers });
  await withAStore(s, 'the policies', open, async (store) => {
    s.note(`${(await store.policies()).length} policies`);
  });
});

// ---- The central server ------------------------------------------------------------

async function waitFor(s: Session, why: string, done: () => boolean | Promise<boolean>) {
  const until = performance.now() + 1000 * WAIT;
  while (!(await done())) {
    ensure(s, performance.now() < until, why);
    await sleep(50);
  }
}

interface Central {
  readonly server: CentralServer;
  readonly store: Store;
  readonly guard: Guard;
  /** What the store was told since it listens. */
  readonly changes: readonly Change[];
}

/** Runs `body` with a central server of this program, on its own machine, and a store that listens to
 * it. */
async function withACentral(
  s: Session,
  folder: string,
  body: (central: Central) => Promise<void>,
): Promise<void> {
  const clients = 'format: 1\nclients:\n  - cn: "*"\n    policies: [interop]\n';
  await writeFile(join(folder, 'clients.yaml'), clients);
  const { certificate, key } = local.ofThisMachine();
  const identity = { certificatePem: certificate, keyPem: key, caPem: certificate };
  const server = await ofTheStore(s, 'the central server', () =>
    CentralServer.start({ folder, ...identity, address: '127.0.0.1:0', everyMs: 200 }),
  );
  try {
    const options = { host: '127.0.0.1', port: server.port, ...identity };
    const open = () => new Store(Source.central({ options }));
    await withAStore(s, 'the store of the central server', open, async (store, guard) => {
      // After the first version, which is no change.
      const changes: Change[] = [];
      store.onChange((change) => changes.push(change));
      await waitFor(s, 'the program does not listen to the central server', async () =>
        (await server.clients()).some(({ listening }) => listening),
      );
      await body({ server, store, guard, changes });
    });
  } finally {
    await server.close();
  }
}

const pushed = checked((s) =>
  inFolder(async (folder) => {
    const file = join(folder, 'interop.yaml');
    await writeFile(file, version('interop', 1, 128));
    await withACentral(s, folder, async ({ server, guard, changes }) => {
      await under(s, guard, async () => {
        await keyOf(s, guard, 128);
        // Whole at once: the server reads the folder by itself.
        const fresh = join(folder, '.interop.yaml.new');
        await writeFile(fresh, version('interop', 2, 256));
        await rename(fresh, file);
        await waitFor(
          s,
          `the new version did not arrive: nothing in ${WAIT} seconds`,
          () => changes.length > 0,
        );
        expectChange(s, changes, ChangeKind.APPLIED);
        await keyOf(s, guard, 256);
      });
      await waitFor(s, 'the central server has no answer of the program', async () =>
        (await server.clients()).some(({ deliveries }) =>
          deliveries.some(({ answer }) => answer === 'applied'),
        ),
      );
    });
  }),
);

const whatItCan = checked((s) =>
  inFolder(async (folder) => {
    await writeFile(join(folder, 'interop.yaml'), version('interop', 1, 256));
    await withACentral(s, folder, async ({ server, store }) => {
      await store.checkWith('this server', { options: s.options() });
      const answers = await ofTheStore(s, 'the question', () =>
        server.check(version('next', 1, 256), '*', 1000 * WAIT),
      );
      ensure(s, answers.length === 1, `${answers.length} programs answer`);
      const { state, connections, why } = answers[0]!.outcome;
      ensure(s, state === 'checked', `the program answers ${state}: ${why}`);
      ensure(s, connections.length === 1, `${connections.length} connections answer`);
      const { report, error } = connections[0]!;
      if (report === null) throw wrong(s, `the Query of the program: ${error}`);
      for (const { recipe, can, why } of report.recipes) s.note(`${recipe}: ${can} (${why})`);
      // What it says of each is compared with the server in the row
      // "Policy: whether the server can make its keys".
      ensure(
        s,
        report.recipes.length === 3,
        `it answers for ${report.recipes.length} recipes, not 3`,
      );
    });
  }),
);

export async function run(s: Session): Promise<void> {
  // [agility-store/a-policy-kept-in-the-kms-and-its-new]
  // A policy that is kept in the KMS is read from there by its name, and so is the one that takes
  // its place: each makes the keys it says.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="OpaqueObject"/>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <OpaqueObject>
  //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
  //       <OpaqueDataValue type="ByteString" value="(bytes)"/>
  //     </OpaqueObject>
  //   </RequestPayload>
  await ours(
    s,
    Area.STORE,
    'Store: a policy kept in the KMS, and its new version',
    'an Opaque Object, found by its Name',
    'Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); ' +
      'Destroy; Register (the new version); Locate and Get; Create (AES-256)',
    inTheKms,
  );
  // [agility-store/signed-policies-only]
  // Only policies signed by who may are taken: one that was changed without the key is refused, and
  // so is one older than the last.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="128"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString"
  //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
  //       </ApplicationSpecificInformation>
  //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
  //     </Attributes>
  //   </RequestPayload>
  await ours(
    s,
    Area.STORE,
    'Store: signed policies only',
    'a folder; one changed without the key, and an older one, are refused',
    'Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)',
    signed,
  );
  // [agility-store/the-policies-of-policy-are-signed]
  // The policies of --policy are signed with a key of --policy-signers.
  // No message here: nothing is sent.
  await s.check(
    Area.STORE,
    'Store: the policies of --policy are signed',
    'with a key of --policy-signers',
    'nothing',
    signedByTheUser,
    undefined,
    ['--policy', '--policy-signers'],
  );
  // [agility-central/a-policy-and-its-new-version-reach]
  // A program that takes its policies from a central server makes its keys as they say, and as the
  // new version says when the server sends it.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="128"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString"
  //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
  //       </ApplicationSpecificInformation>
  //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
  //     </Attributes>
  //   </RequestPayload>
  await ours(
    s,
    Area.CENTRAL,
    'Central: a policy and its new version reach the program',
    'a central server on this machine, which pushes the version',
    'Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the ' +
      'central server is not the KMS',
    pushed,
  );
  // [agility-central/what-the-kms-of-a-program-can-make]
  // The central server asks the program what its KMS can make, and has the answer for each recipe.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Query"/>
  //   <RequestPayload>
  //     <QueryFunction type="Enumeration" value="QueryOperations"/>
  //     <QueryFunction type="Enumeration" value="QueryObjects"/>
  //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
  //   </RequestPayload>
  await ours(
    s,
    Area.CENTRAL,
    'Central: what the KMS of a program can make',
    'asked by a central server on this machine',
    'Query, sent by the program when the central server asks it',
    whatItCan,
  );
}
