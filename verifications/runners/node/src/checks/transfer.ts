// Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved
// to a second server (docs/transfer.md). What moves is only what the check
// made, and its copies are destroyed in both servers.
//
// The counterpart of verifications/runners/rust/src/checks/transfer.rs: the same checks,
// in the same order, with the same rows, variants and texts.

import type { KeyObject } from 'node:crypto';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';

import {
  Attributes,
  BlockCipherMode,
  byok,
  Client,
  Cloud,
  CreateRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  HashingAlgorithm,
  type Id,
  KeyFormatType,
  KmipError,
  LocateRequest,
  ObjectType,
  Operation,
  QueryFunction,
  RegisterRequest,
  Tag,
  transfer,
  TransferMaterial,
  TransferOutcome,
} from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { destroyAll, Way } from '../harness.ts';
import * as kit from '../kit.ts';
import { CIPHER_USAGE } from '../kit.ts';
import * as local from '../local.ts';
import { option, profile } from '../options.ts';
import { checked, ensure, inFolder, need, step, Stop } from './envelope.ts';
import { passwordObject } from './objects.ts';
import { named, pair, withAKey } from './signing.ts';

const { AES, EC, RSA } = CryptographicAlgorithm;
/** A key identifier as those of Azure. It is only written in the file. */
const KEK_ID = 'https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef';

const TO_ANOTHER = ['--to-host', 'Get', 'Register'] as const;

function wrong(s: Session, what: string): Stop {
  s.failWrong(what);
  return new Stop();
}

function same(s: Session, got: Buffer, expected: Buffer): void {
  ensure(s, got.equals(expected), 'it is not the same key');
}

/** The name of a value as the report of a transfer writes it. */
function nameOf(values: Readonly<Record<string, number>>, value: number): string {
  const found = Object.entries(values).find(([, one]) => one === value);
  return found?.[0].toLowerCase() ?? String(value);
}

// ---- For a cloud -------------------------------------------------------------------

const symmetric = (cloud: Cloud) =>
  checked(async (s) => {
    const material = randomBytes(32);
    const key = need(await kit.registerSymmetric(s, AES, material, CIPHER_USAGE));
    const opened = await forCloud(s, key, cloud, true);
    if (opened !== null) same(s, opened, material);
  });

const ofAPair = (cloud: Cloud, algorithm: CryptographicAlgorithm, bits: number) =>
  checked((s) =>
    withAKey(s, algorithm, bits, async ({ privateKeyId, publicKey }) => {
      const opened = await forCloud(s, privateKeyId, cloud, false);
      if (opened === null) return;
      const read = local.privateKeyFromPkcs8(opened);
      if (read === null) throw wrong(s, 'what was wrapped is not a key in PKCS#8');
      ensure(
        s,
        local.publicOf(read).equals(publicKey),
        'what was wrapped is not the private key of the pair',
      );
    }),
  );

/** Has the server wrap a key for a cloud, and opens it as that cloud does; null with the key of a real one
 * (`--cloud-key`), that nobody here opens. */
async function forCloud(
  s: Session,
  key: string | Id,
  cloud: Cloud,
  direct: boolean,
): Promise<Buffer | null> {
  const theirs = option('cloud-key');
  const wrapping = theirs === null ? ofTheCloud() : keyOfTheUser(s, theirs);
  const bits = wrapping.asymmetricKeyDetails?.modulusLength ?? 0;
  if (theirs !== null && cloud === Cloud.GOOGLE && bits < 3072) {
    s.failNotRun(
      'Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key has fewer',
    );
    throw new Stop();
  }
  const der = need(local.ok(s, local.publicKeyToDer(wrapping)));
  const kekId = cloud === Cloud.AZURE ? KEK_ID : null;
  let wrapped = await step(s, 'Wrap the key for the cloud', (client) =>
    byok.wrap(client, key, cloud, der, kekId),
  );
  if (cloud === Cloud.AZURE) wrapped = ciphertext(s, wrapped);
  const first = Math.ceil(bits / 8);
  ensure(
    s,
    direct ? wrapped.length === first : wrapped.length > first,
    `${wrapped.length} bytes, with a wrapping key of ${first}: not that form`,
  );
  if (theirs !== null) {
    s.note('wrapped with the key of --cloud-key: only its form was looked at');
    return null;
  }
  const hashing = cloud === Cloud.AZURE ? HashingAlgorithm.SHA_1 : HashingAlgorithm.SHA_256;
  const middle = local.rsaDecrypt(ofTheCloud(), hashing, wrapped.subarray(0, first));
  if (middle === null) throw wrong(s, 'the private key of the cloud does not open it');
  if (direct) return middle;
  ensure(s, middle.length === 32, `the key in the middle has ${middle.length} bytes, not 32`);
  const opened = local.aesUnwrap(middle, wrapped.subarray(first), true);
  if (opened === null) throw wrong(s, 'the key in the middle does not open the private key');
  return opened;
}

function keyOfTheUser(s: Session, path: string): KeyObject {
  let file: Buffer;
  try {
    file = readFileSync(path);
  } catch (error) {
    throw wrong(s, `a file of this program: ${String(error)}`);
  }
  return need(local.ok(s, local.publicKeyFrom(file)));
}

let made: KeyObject | undefined;

/** The pair of a cloud, made here once for the whole run. */
function ofTheCloud(): KeyObject {
  made ??= generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey;
  return made;
}

/** What the file of Azure has wrapped. */
function ciphertext(s: Session, blob: Buffer): Buffer {
  const text = /"ciphertext": "([^"]*)"/.exec(blob.toString())?.[1];
  if (text === undefined) throw wrong(s, 'the file for Azure has no ciphertext');
  // Buffer.from leaves out what is not of the alphabet.
  if (!/^[\w-]*={0,2}$/.test(text)) {
    throw wrong(s, 'the ciphertext of the file for Azure is not base64url');
  }
  return Buffer.from(text, 'base64url');
}

// ---- To a server -------------------------------------------------------------------

/** Runs `body` with the file of a transfer, whose name no other check of any run has: it is also the name
 * of the source, since a target may remember what other runs had by it. */
function withAJournal<T>(s: Session, body: (journal: string) => Promise<T>): Promise<T> {
  return inFolder((folder) => body(join(folder, s.newName())));
}

/** A server that objects go to, and what the check made there. */
interface Target {
  readonly client: Client;
  readonly made: string[];
}

/** Moves `ids` from the server of the run to the one of `target`, and notes what that one has of them,
 * whatever happens after. */
async function moved(
  s: Session,
  target: Target,
  journal: string,
  ids: readonly string[],
  options: transfer.TransferOptions,
): Promise<transfer.TransferReport> {
  // As docs/transfer.md says: with a Digest that is not of the key, only its
  // use says that it is the same.
  const checkUse = (await encrypts(need(await s.client()))) && (await encrypts(target.client));
  const report = await step(s, 'Move the objects', (source) =>
    transfer.run(source, target.client, basename(journal), journal, {
      ...options,
      only: ids,
      checkUse,
    }),
  );
  const { objects, stopped } = report;
  for (const { outcome, targetId } of objects) {
    if (outcome !== TransferOutcome.ALREADY_THERE && targetId !== null) target.made.push(targetId);
  }
  for (const what of objects.flatMap(({ notCompared }) => notCompared)) {
    if (what.startsWith('Digest: it is another')) s.note(what);
  }
  if (stopped !== null) throw wrong(s, `the transfer stopped: ${stopped}`);
  const { NOT_MOVED, DIFFERS } = TransferOutcome;
  const bad = objects.find(({ outcome }) => outcome === NOT_MOVED || outcome === DIFFERS);
  if (bad !== undefined) {
    const why = bad.reason ?? 'it does not say why';
    throw wrong(s, `the ${bad.objectType ?? 'object'} is ${outcomeOf(bad)}: ${why}`);
  }
  ensure(s, objects.length === ids.length, `${objects.length} objects, of ${ids.length}`);
  return report;
}

const outcomeOf = ({ outcome }: transfer.TransferredObject) => nameOf(TransferOutcome, outcome);

/** Whether the server encrypts and decrypts, for its keys to be used; if it does not say what it does, it is
 * tried. */
async function encrypts(client: Client): Promise<boolean> {
  try {
    const { operations } = await client.query({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] });
    return [Operation.ENCRYPT, Operation.DECRYPT].every((one) => operations?.includes(one));
  } catch (error) {
    if (error instanceof KmipError) return true;
    throw error;
  }
}

/** The identifier in the target of what was moved, by that of the source. */
function inTarget(s: Session, { objects }: transfer.TransferReport, key: string): string {
  const id = objects.find(({ sourceId }) => sourceId === key)?.targetId ?? null;
  if (id === null) throw wrong(s, 'the report does not say where the key is');
  return id;
}

/** An AES key ready to use, with this name or with none. */
async function activeAes(s: Session, name: string | null): Promise<string> {
  const attributes = kit.keyAttributes(AES, 256, CIPHER_USAGE);
  if (name !== null) attributes.addName(name);
  const request = new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes });
  const { uniqueIdentifier } = need(await s.go('Create', request));
  s.track(uniqueIdentifier);
  await activated(s, String(uniqueIdentifier));
  return String(uniqueIdentifier);
}

async function activated(s: Session, key: string): Promise<void> {
  if (!(await kit.activate(s, key))) throw new Stop();
}

/** Runs `body` with another connection to the server of the run, where what is made is of the run. */
async function withinTheServer<T>(s: Session, body: (target: Target) => Promise<T>): Promise<T> {
  const client = await named(s, 'Connect again', s.anotherClient(s.way));
  const target: Target = { client, made: [] };
  try {
    return await body(target);
  } finally {
    for (const id of target.made) s.track(id);
    await client.close();
  }
}

const within = checked(async (s) => {
  // Without a name: the copy would have it too, and in a server no two objects
  // have the same one.
  const key = await activeAes(s, null);
  const options = { allowClearMaterial: true, registerOnly: true };
  const report = await withAJournal(s, (journal) =>
    withinTheServer(s, (target) => moved(s, target, journal, [key], options)),
  );
  const copy = inTarget(s, report, key);
  const material = need(await kit.getBytes(s, key));
  same(s, need(await kit.getBytes(s, copy)), material);
});

const rehearsal = checked(async (s) => {
  const name = s.newName();
  const key = await activeAes(s, name);
  const located = async () => {
    const request = new LocateRequest({ attributes: new Attributes().addName(name) });
    return (need(await s.go('Locate', request)).uniqueIdentifiers ?? []).map(String);
  };
  const before = await located();
  await withAJournal(s, (journal) =>
    withinTheServer(s, async (target) => {
      const options = { allowClearMaterial: true, dryRun: true };
      const [one] = (await moved(s, target, journal, [key], options)).objects;
      ensure(
        s,
        one!.outcome === TransferOutcome.WOULD_MOVE && target.made.length === 0,
        `the key is ${outcomeOf(one!)}`,
      );
      ensure(s, !existsSync(journal), 'the rehearsal wrote the journal');
    }),
  );
  const after = await located();
  ensure(
    s,
    [before, after].every((found) => found.length === 1 && found[0] === key),
    `${before.length} objects with that name before the rehearsal, and ${after.length} after it`,
  );
});

// ---- To another server -------------------------------------------------------------

/** Connects to the second server, in the newest version it speaks. */
function connected(s: Session): Promise<Client> {
  const port = option('to-port');
  return Client.connect({
    host: option('to-host') ?? '',
    ...(port === null ? {} : { port: Number(port) }),
    caFile: option('to-ca'),
    certificateFile: option('to-cert'),
    keyFile: option('to-key'),
    profile: s.way === Way.FLEXIBLE ? profile('to-profile') : null,
  });
}

/** Does `body` with the second server, and destroys there what was made, also after a failure. */
const withSecond = (body: (s: Session, second: Target) => Promise<void>) =>
  checked(async (s) => {
    const client = await named(s, 'Connect to --to-host', connected(s));
    const second: Target = { client, made: [] };
    try {
      await body(s, second);
    } finally {
      // eslint-disable-next-line prefer-const
      let { left, lost } = await destroyAll(client, second.made);
      await client.close();
      if (lost) {
        // Once more, on a new connection.
        const again = await connected(s).catch(() => null);
        if (again !== null) ({ left } = await destroyAll(again, second.made));
        await again?.close();
      }
      s.leftBehind.push(...left.map((id) => `${id} (in the server of --to-host)`));
    }
  });

/** The flexible way, with Register: for an Import that is not that of KMIP. */
const inClear = (s: Session) => ({
  allowClearMaterial: true,
  registerOnly: s.way === Way.FLEXIBLE,
});

/** The bytes of a key of the second server. */
async function materialThere(s: Session, client: Client, key: string): Promise<Buffer> {
  const { object } = await named(s, 'Get in --to-host', client.get(key));
  const block = kit.keyBlock(object);
  if (block === null || block.child(Tag.KEY_WRAPPING_DATA) !== null) {
    throw wrong(s, `Get in --to-host returned ${kit.describe(s, object)}`);
  }
  return need(kit.blockBytes(s, block));
}

const allKinds = withSecond(async (s, second) => {
  const key = need(await kit.activeAes(s, 256, CIPHER_USAGE));
  const [privateKey, publicKey] = await pair(s, EC, 256);
  const usage = new Attributes().addMask(
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    CryptographicUsageMask.DERIVE_KEY,
  );
  const password = passwordObject(KeyFormatType.RAW, Buffer.from('a secret that is not a key'));
  const secret = need(await kit.register(s, password, usage));
  const report = await withAJournal(s, (journal) =>
    moved(s, second, journal, [key, privateKey, publicKey, secret], inClear(s)),
  );
  for (const [id, kind] of [
    [key, ObjectType.SYMMETRIC_KEY],
    [secret, ObjectType.SECRET_DATA],
  ] as const) {
    const material = need(await kit.bytesOf(s, id, kind));
    same(s, await materialThere(s, second.client, inTarget(s, report, id)), material);
  }
});

const twice = withSecond(async (s, second) => {
  const key = need(await kit.activeAes(s, 256, CIPHER_USAGE));
  await withAJournal(s, async (journal) => {
    const first = await moved(s, second, journal, [key], inClear(s));
    const again = await moved(s, second, journal, [key], inClear(s));
    const one = again.objects[0]!;
    ensure(
      s,
      one.outcome === TransferOutcome.ALREADY_THERE &&
        inTarget(s, again, key) === inTarget(s, first, key),
      `the second time the key is ${outcomeOf(one)}`,
    );
  });
});

const wrapped = withSecond(async (s, second) => {
  const wrapping = kit.symmetricKey(randomBytes(32), AES, 256);
  const attributes = () =>
    kit
      .keyAttributes(AES, 256, kit.WRAP_USAGE)
      .addItem(kit.mode(AES, BlockCipherMode.AESKEYWRAPPADDING));
  const here = need(await kit.register(s, wrapping, attributes()));
  await activated(s, here);
  const request = new RegisterRequest({
    objectType: ObjectType.SYMMETRIC_KEY,
    attributes: attributes().addName(s.newName()),
    object: wrapping,
  });
  const registered = await named(s, 'Register in --to-host', second.client.send(request));
  const there = String(registered.uniqueIdentifier);
  second.made.push(there);
  await named(s, 'Activate in --to-host', second.client.activate(there));

  const key = need(await kit.activeAes(s, 256, CIPHER_USAGE));
  const options = {
    wrappingKey: { source: here, target: there },
    registerOnly: s.way === Way.FLEXIBLE,
  };
  const report = await withAJournal(s, (journal) => moved(s, second, journal, [key], options));
  const { material, compared } = report.objects[0]!;
  const how = material === null ? 'not told' : nameOf(TransferMaterial, material);
  ensure(s, material === TransferMaterial.WRAPPED, `the key went ${how}, not wrapped`);
  // Not with Get: a server may keep it wrapped, and give it so.
  ensure(
    s,
    compared.some((what) => what === 'Digest' || what === 'Use'),
    'nothing says that it is the same key',
  );
});

export async function run(s: Session): Promise<void> {
  for (const [row, cloud] of [
    ['Cloud: an AES key for AWS', Cloud.AWS],
    ['Cloud: an AES key for Google', Cloud.GOOGLE],
  ] as const) {
    // [transfer-cloud/aes]
    // The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the cloud, and
    // has the same bytes. No cloud is called.
    // It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
    // It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <PaddingMethod type="Enumeration" value="OAEP"/>
    //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //           <MaskGenerator type="Enumeration" value="MGF1"/>
    //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    await s.check(
      Area.CLOUD,
      row,
      'AES-256, RSA-OAEP with SHA-256',
      'Register; Activate; Register the key of the cloud; Get (wrapped with it)',
      symmetric(cloud),
      undefined,
      ['Get', 'Register'],
    );
  }
  for (const [row, cloud, hashing] of [
    ['Cloud: a private key for AWS', Cloud.AWS, 'SHA-256'],
    ['Cloud: a private key for Azure', Cloud.AZURE, 'SHA-1'],
    ['Cloud: a private key for Google', Cloud.GOOGLE, 'SHA-256'],
  ] as const) {
    for (const [kind, algorithm, bits] of [
      ['RSA-2048', RSA, 2048],
      ['EC P-256', EC, 256],
    ] as const) {
      // [transfer-cloud/private]
      // The private key goes wrapped by an AES key, and that one by the key of the cloud: OpenSSL
      // opens both, and has the key. No cloud is called.
      // It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with SHA-256 |
      // Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 | Cloud: a private
      // key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a private key for Azure: EC
      // P-256, RSA AES key wrap with SHA-1 | and more.
      // It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
      // SHA-256 (in the others change HashingAlgorithm, MaskGeneratorHashingAlgorithm):
      //   <Operation type="Enumeration" value="Get"/>
      //   <RequestPayload>
      //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
      //     <KeyWrappingSpecification>
      //       <WrappingMethod type="Enumeration" value="Encrypt"/>
      //       <EncryptionKeyInformation>
      //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
      //         <CryptographicParameters>
      //           <PaddingMethod type="Enumeration" value="OAEP"/>
      //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
      //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
      //           <MaskGenerator type="Enumeration" value="MGF1"/>
      //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
      //         </CryptographicParameters>
      //       </EncryptionKeyInformation>
      //       <EncodingOption type="Enumeration" value="NoEncoding"/>
      //     </KeyWrappingSpecification>
      //   </RequestPayload>
      await s.check(
        Area.CLOUD,
        row,
        `${kind}, RSA AES key wrap with ${hashing}`,
        'Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get ' +
          "(the pair's private key wrapped with the AES key, and that one with the cloud's)",
        ofAPair(cloud, algorithm, bits),
        undefined,
        ['Create Key Pair', 'Get', 'Register'],
      );
    }
  }
  // [transfer-servers/a-key-within-the-server]
  // A key is copied in the same server, and the copy has the same bytes.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.SERVERS,
    'Transfer: a key, within the server',
    'AES-256, in clear, with Register',
    'Create; Activate; Get; Register; Get of the copy',
    within,
    undefined,
    ['Get', 'Register'],
  );
  // [transfer-servers/a-rehearsal-writes-nothing]
  // A rehearsal says that the key would be moved, and writes nothing in the server or on the disk.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.SERVERS,
    'Transfer: a rehearsal writes nothing',
    'AES-256, within the server',
    'Create; Activate; Locate by its name; the rehearsal; Locate again',
    rehearsal,
    undefined,
    ['Get', 'Locate', 'Register'],
  );
  // [transfer-servers/a-key-a-pair-and-a-secret]
  // In the other server the key decrypts what it encrypted here, the pair signs what is verified
  // here, and the secret is the same.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Export"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.SERVERS,
    'Transfer: a key, a pair and a secret to another server',
    'AES-256, a pair of P-256 and a password, in clear, and used in both',
    'Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; ' +
      'here: Decrypt, Signature Verify',
    allKinds,
    undefined,
    ['--to-host', 'Create Key Pair', 'Get', 'Register'],
  );
  // [transfer-servers/a-second-run-makes-nothing-again]
  // A second run, with the journal of the first, makes no object again.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Export"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.SERVERS,
    'Transfer: a second run makes nothing again',
    'AES-256, in clear, with the same journal',
    'Create; Activate; Get; in the other: Import or Register; and all of it again',
    twice,
    undefined,
    TO_ANOTHER,
  );
  // [transfer-servers/a-key-that-goes-wrapped]
  // The key leaves this server wrapped with a key that both have, and never in clear.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Export"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <KeyWrappingSpecification>
  //       <WrappingMethod type="Enumeration" value="Encrypt"/>
  //       <EncryptionKeyInformation>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //         <CryptographicParameters>
  //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         </CryptographicParameters>
  //       </EncryptionKeyInformation>
  //       <EncodingOption type="Enumeration" value="NoEncoding"/>
  //     </KeyWrappingSpecification>
  //   </RequestPayload>
  await s.check(
    Area.SERVERS,
    'Transfer: a key that goes wrapped',
    'AES-256, with an AES-256 key that both servers have',
    'Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import ' +
      'or Register (wrapped)',
    wrapped,
    undefined,
    TO_ANOTHER,
  );
}
