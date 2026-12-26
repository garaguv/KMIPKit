// The package of crypto-agility, `kmipkit-agility`, against the server: the
// keys its recipes make, the requests its rules refuse, fill in or report, and
// what it does over time (rotation, migration, encrypting again, two
// signatures). `agility.ts` measures what the server does by itself; here the
// package does the work, and a check that does not pass says what a program
// with policies cannot do on this server.
//
// The central server is not here: it needs a certificate of a server, which a
// verification is not given (verifications/cosmian/agility-examples.sh runs it).
//
// The counterpart of verifications/rust/src/checks/policies.rs: the same
// checks, in the same order, with the same rows, variants and texts.

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Client } from 'kmipkit';
import {
  Attributes,
  CreateRequest,
  CryptographicAlgorithm,
  DecryptRequest,
  EncryptRequest,
  HashingAlgorithm,
  Item,
  KmipError,
  ObjectType,
  PaddingMethod,
  Refused,
  Tag,
} from 'kmipkit';
import type {
  Created,
  Encrypted,
  Finding,
  InventoryKey,
  KeySignature,
  Renewed,
  Rotated,
} from 'kmipkit-agility';
import {
  AgilityError,
  AgilityStatus,
  certificates,
  ChangeKind,
  encryptedOf,
  FindingKind,
  Guard,
  Mode,
  Policy,
  PUBLIC_SUFFIX,
  renewCertificate,
  SignatureState,
  Source,
  Store,
  TAG_NAMESPACE,
} from 'kmipkit-agility';
import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { isTransportFailure } from '../harness.ts';
import * as kit from '../kit.ts';
import { CIPHER_USAGE } from '../kit.ts';
import * as local from '../local.ts';
import {
  createAes,
  gcmRandomIv,
  idsLine,
  issued,
  locate,
  named,
  onlyId,
  x509Object,
} from './operations.ts';

// The plaintext the checks encrypt and sign.
const PLAINTEXT = Buffer.from('kmipkit crypto-agility');

const CONTACT = 'kmipkit-interop@example.com';

/**
 * The policy of the checks, with the length of its data keys. Its rules
 * are of *Create* only, so that what a check cleans up is never refused.
 */
function policyText(length: number): string {
  return (
    'format: 1\nname: interop\nrecipes:\n  dek:\n    object_type: Symmetric Key\n  ' +
    '  rotate_every: 90 days\n    attributes:\n      Cryptographic Algorithm: ' +
    `AES\n      Cryptographic Length: ${length}\n      Cryptographic Usage Mask: ` +
    '[Encrypt, Decrypt]\n  signing:\n    object_type: Key Pair\n    attributes: ' +
    '{Cryptographic Algorithm: RSA, Cryptographic Length: 2048}\n    ' +
    'private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n    ' +
    'public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n  ' +
    'signing-long:\n    object_type: Key Pair\n    attributes: {Cryptographic ' +
    'Algorithm: RSA, Cryptographic Length: 3072}\n    private_key_attributes: ' +
    '{Cryptographic Usage Mask: [Sign]}\n    public_key_attributes: {Cryptographic ' +
    'Usage Mask: [Verify]}\nrules:\n  - rule: length\n    operations: [Create]\n   ' +
    ' object_types: [Symmetric Key]\n    field: Cryptographic Length\n    allow: ' +
    `{at_least: ${length}}\n  - rule: contact\n    operations: [Create]\n    ` +
    `field: Contact Information\n    fill: ${CONTACT}\n`
  );
}

/** The check ends here: its failure is recorded in the session. */
class Stop extends Error {}

/** What a step of `kit` gave; the check ends if it failed. */
function need<T>(value: T | null): T {
  if (value === null) {
    throw new Stop();
  }
  return value;
}

function ensure(s: Session, condition: boolean, what: string): void {
  if (!s.ensure(condition, what)) {
    throw new Stop();
  }
}

function wrong(s: Session, what: string): Stop {
  s.failWrong(what);
  return new Stop();
}

/**
 * What a step of the package gave. What it says by itself, and is no
 * failure of a request, is a wrong result.
 */
async function step<T>(s: Session, step: string, call: (client: Client) => Promise<T>): Promise<T> {
  try {
    return await call(need(await s.client()));
  } catch (error) {
    if (error instanceof KmipError) {
      if (isTransportFailure(error.kind)) {
        await s.reconnect();
      }
      s.failStep(step, error);
    } else if (error instanceof AgilityError) {
      s.failWrong(`${step}: ${error.message}`);
    } else throw error;
  }
  throw new Stop();
}

/**
 * Runs `body` with every request of the connection under `guard`. The
 * connection is dropped afterwards, so that no other check has the guard.
 */
async function guarded(s: Session, guard: Guard, body: () => Promise<void>): Promise<boolean> {
  try {
    await need(await s.client()).setRequestHook(guard.hook);
    await body();
  } catch (error) {
    if (error instanceof Stop) {
      return false;
    } else if (error instanceof AgilityError) {
      return s.failWrong(error.message);
    } else throw error;
  } finally {
    await s.reconnect();
  }
  return true;
}

/** The same, under a guard of its own with the policy. */
async function underPolicy(
  s: Session,
  length: number,
  body: (s: Session, guard: Guard) => Promise<void>,
  mode: Mode = Mode.ENFORCE,
): Promise<boolean> {
  let guard: Guard;
  try {
    guard = new Guard(Policy.fromYaml(policyText(length)), mode);
  } catch (error) {
    if (!(error instanceof AgilityError)) throw error;
    return s.failWrong(`the policy cannot be read: ${error.message}`);
  }
  return await guarded(s, guard, () => body(s, guard));
}

/** A key made by a recipe. */
async function make(s: Session, guard: Guard, recipe: string, name: string): Promise<Created> {
  const made = await step(s, 'Create by recipe', (c) => guard.createKey(c, recipe, name));
  s.track(made.uniqueIdentifier);
  if (made.publicKey !== null) s.track(made.publicKey);
  return made;
}

/** The same, *Active*. */
async function makeActive(
  s: Session,
  guard: Guard,
  recipe: string,
  name: string,
): Promise<Created> {
  const made = await make(s, guard, recipe, name);
  for (const key of [made.uniqueIdentifier, made.publicKey]) {
    if (key !== null && !(await kit.activate(s, key))) {
      throw new Stop();
    }
  }
  return made;
}

async function expectName(s: Session, guard: Guard, name: string, key: string): Promise<void> {
  const found = await step(s, 'the key by its name', (c) => guard.key(c, name));
  ensure(s, found === key, `${name} leads to ${found}, not ${key}`);
}

/** What a rotation or a migration made, with nothing left to look at. */
async function replaced(s: Session, guard: Guard, name: string, done: Rotated): Promise<string> {
  const fresh = done.created.uniqueIdentifier;
  s.track(fresh);
  if (done.created.publicKey !== null) s.track(done.created.publicKey);
  for (const problem of done.problems) {
    s.note(`${problem.kind}: ${problem.message}`);
  }
  const kinds = done.problems.map((problem) => problem.kind).join(', ');
  ensure(s, done.problems.length === 0, `the new key was made, with problems: ${kinds}`);
  await expectName(s, guard, name, fresh);
  return fresh;
}

async function expectLength(s: Session, key: string, length: number): Promise<void> {
  const read = await kit.attribute(s, key, Tag.CRYPTOGRAPHIC_LENGTH);
  if (read instanceof kit.Failed) {
    throw new Stop();
  }
  ensure(
    s,
    read !== null && read.getInteger() === length,
    `the key has ${kit.itemLine(read)}, not ${length}`,
  );
}

async function encrypt(s: Session, key: string): Promise<Encrypted> {
  const request = new EncryptRequest({
    uniqueIdentifier: key,
    data: PLAINTEXT,
    cryptographicParameters: gcmRandomIv(),
  });
  const answer = need(await s.go('Encrypt', request));
  try {
    return encryptedOf(answer, { cryptographicParameters: gcmRandomIv() });
  } catch (error) {
    throw wrong(s, `Encrypt: ${error instanceof Error ? error.message : String(error)}`);
  }
}

async function expectDecrypts(s: Session, encrypted: Encrypted): Promise<void> {
  const request = new DecryptRequest({
    uniqueIdentifier: encrypted.uniqueIdentifier,
    data: encrypted.data,
    cryptographicParameters: gcmRandomIv(),
    ivCounterNonce: encrypted.ivCounterNonce,
    authenticatedEncryptionTag: encrypted.authenticatedEncryptionTag,
  });
  const answer = need(await s.go('Decrypt', request));
  ensure(
    s,
    answer.data?.equals(PLAINTEXT) === true,
    'Decrypt gave something else than what was encrypted',
  );
}

// ---- Recipes ------------------------------------------------------------------
async function keyByRecipe(s: Session, guard: Guard): Promise<void> {
  const name = s.newName();
  const key = (await make(s, guard, 'dek', name)).uniqueIdentifier;
  const read = need(
    await kit.attributes(s, key, [Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH]),
  );
  for (const expected of [
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
    Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  ]) {
    ensure(s, kit.itemsContain(read, expected), `the key does not have ${kit.itemLine(expected)}`);
  }
  const found = need(await locate(s, named(name)));
  ensure(s, onlyId(found.uniqueIdentifiers, key), 'Locate by its Name does not give the key alone');
}

async function pairByRecipe(s: Session, guard: Guard): Promise<void> {
  const name = s.newName();
  const made = await makeActive(s, guard, 'signing', name);
  if (made.publicKey === null) {
    throw wrong(s, 'no public key was given');
  }
  await expectName(s, guard, name, made.uniqueIdentifier);
  await expectName(s, guard, name + PUBLIC_SUFFIX, made.publicKey);
}

async function whetherItCan(s: Session, guard: Guard): Promise<void> {
  const [policy] = guard.policies();
  const report = await step(s, 'Query', (c) => policy!.check(c));
  for (const recipe of report.recipes) {
    s.note(`${recipe.recipe}: ${recipe.can} (${recipe.why})`);
    let made = true;
    try {
      await make(s, guard, recipe.recipe, s.newName());
    } catch (error) {
      if (!(error instanceof Stop)) throw error;
      if (!s.wasRefused()) {
        throw error;
      }
      s.forgive();
      made = false;
    }
    ensure(
      s,
      recipe.can === 'unknown' || (recipe.can === 'yes') === made,
      `the check says ${recipe.can} of ${recipe.recipe}, and the server ` +
        `${made ? 'made' : 'did not make'} it`,
    );
  }
}

// ---- Rules --------------------------------------------------------------------
async function refusedBeforeSent(s: Session): Promise<void> {
  const name = s.newName();
  const attributes = named(name);
  attributes.addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES);
  attributes.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 128);
  attributes.addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  const request = new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes });

  async function create(client: Client): Promise<string | null> {
    let made;
    try {
      made = await client.send(request);
    } catch (refusal) {
      if (!(refusal instanceof Refused)) throw refusal;
      return refusal.message;
    }
    s.track(made.uniqueIdentifier);
    return null;
  }

  const reason = await step(s, 'Create', create);
  if (reason === null) {
    throw wrong(s, 'the AES-128 key was made');
  }
  ensure(s, reason.includes('length'), `the refusal does not name the rule: ${reason}`);
  const found = need(await locate(s, named(name)));
  ensure(s, (found.uniqueIdentifiers ?? []).length === 0, 'the server has the refused key');
}

/** The *Contact Information* of a new AES-256 key. */
async function contact(s: Session): Promise<Item | null> {
  const key = need(await kit.createAes(s, 256, CIPHER_USAGE));
  const read = await kit.attribute(s, key, Tag.CONTACT_INFORMATION);
  if (read instanceof kit.Failed) {
    throw new Stop();
  }
  return read;
}

async function filledIn(s: Session): Promise<void> {
  const read = await contact(s);
  ensure(s, kit.itemText(read) === CONTACT, `the key has ${kit.itemLine(read)}`);
}

async function warned(s: Session, guard: Guard): Promise<void> {
  const seen: Finding[] = [];
  guard.onFinding((finding) => seen.push(finding));
  const read = await contact(s);
  ensure(s, read === null, `the key has ${kit.itemLine(read)}`);
  ensure(
    s,
    seen.some((found) => found.kind === FindingKind.FILLED && !found.enforced),
    `the rule was not reported: ${JSON.stringify(seen)}`,
  );
}

// ---- What the keys say --------------------------------------------------------
async function mark(s: Session, guard: Guard): Promise<void> {
  const key = (await make(s, guard, 'dek', s.newName())).uniqueIdentifier;
  const read = need(await kit.attributes(s, key, [Tag.APPLICATION_SPECIFIC_INFORMATION]));
  const marks = read
    .filter((item) => kit.childText(item, Tag.APPLICATION_NAMESPACE) === TAG_NAMESPACE)
    .map((item) => kit.childText(item, Tag.APPLICATION_DATA));
  const [mark] = marks;
  if (mark === undefined || mark === null) {
    throw wrong(s, 'the key has no mark');
  }
  ensure(s, mark.includes('"recipe":"dek"'), `the mark does not name the recipe: ${mark}`);
  const information = Item.structure(
    Tag.APPLICATION_SPECIFIC_INFORMATION,
    Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
    Item.text(Tag.APPLICATION_DATA, mark),
  );
  const found = need(await locate(s, new Attributes().addItem(information)));
  ensure(
    s,
    (found.uniqueIdentifiers ?? []).map(String).includes(key),
    `Locate by the mark does not find the key: ${idsLine(found.uniqueIdentifiers)}`,
  );
}

async function inventory(s: Session): Promise<boolean> {
  const old = await createAes(s, 128, null, null);
  if (old === null) {
    return false;
  }

  const body = async (s: Session, guard: Guard): Promise<void> => {
    const fresh = (await make(s, guard, 'dek', s.newName())).uniqueIdentifier;
    const inventory = await step(s, 'the inventory', (c) => guard.inventory(c));
    ensure(s, inventory.complete, 'the inventory is not complete');

    function of(identifier: string): InventoryKey {
      for (const key of inventory.keys) {
        if (key.uniqueIdentifier === identifier) {
          return key;
        }
      }
      throw wrong(s, `${identifier} is not in the inventory`);
    }

    const [made, unmarked] = [of(fresh), of(old)];
    ensure(
      s,
      made.madeUnder === 'in force' && made.today.rules === 'allowed',
      `the new key: ${made.madeUnder}, ${JSON.stringify(made.today)}`,
    );
    ensure(
      s,
      unmarked.madeUnder === 'unmarked' &&
        unmarked.today.rules === 'refused' &&
        unmarked.today.rule === 'length',
      `the AES-128 key: ${unmarked.madeUnder}, ${JSON.stringify(unmarked.today)}`,
    );
    ensure(
      s,
      made.quantumSafe === true && unmarked.quantumSafe === true,
      `quantum safe: AES-256 ${String(made.quantumSafe)}, AES-128 ${String(unmarked.quantumSafe)}`,
    );
    const [csv, cbom] = [inventory.csv(), inventory.cbom()];
    ensure(
      s,
      csv.split('\r\n').length === inventory.keys.length + 2 &&
        csv.includes(`${fresh},Symmetric Key,`),
      'the CSV has not a row for each key',
    );
    ensure(
      s,
      cbom.includes('"specVersion": "1.6"') && cbom.includes(`"bom-ref": "key:${fresh}"`),
      'the CBOM has not the key',
    );
  };

  return await underPolicy(s, 256, body);
}

// ---- A new version ------------------------------------------------------------
async function fromFolder(s: Session): Promise<boolean> {
  const folder = await mkdtemp(join(tmpdir(), 'kmipkit-verify-'));
  try {
    const file = join(folder, 'interop.yaml');
    await writeFile(file, policyText(128));
    // Without `everyMs` it is read again when the check says.
    const store = new Store(Source.folder(folder));
    try {
      const guard = await store.guard();
      async function body(): Promise<void> {
        for (const length of [128, 256]) {
          if (length === 256) {
            await writeFile(file, policyText(256));
            const changes = await store.refresh();
            ensure(
              s,
              changes.some((change) => change.kind === ChangeKind.APPLIED),
              `the new version was not applied: ${JSON.stringify(changes)}`,
            );
          }
          const key = (await make(s, guard, 'dek', s.newName())).uniqueIdentifier;
          await expectLength(s, key, length);
        }
      }

      return await guarded(s, guard, body);
    } catch (error) {
      if (!(error instanceof AgilityError)) throw error;
      return s.failWrong(`the store: ${error.message}`);
    } finally {
      await store.close();
    }
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

// ---- Rotation, migration, encrypting again --------------------------------------
async function rotated(s: Session, guard: Guard): Promise<void> {
  const name = s.newName();
  const old = (await makeActive(s, guard, 'dek', name)).uniqueIdentifier;
  const before = await encrypt(s, old);
  const rotated = await step(s, 'Re-key by policy', (c) => guard.rotate(c, 'dek', name));
  const fresh = await replaced(s, guard, name, rotated);
  await expectDecrypts(s, before);
  await expectDecrypts(s, await encrypt(s, fresh));
}

async function pairRotated(s: Session, guard: Guard): Promise<void> {
  const name = s.newName();
  await makeActive(s, guard, 'signing', name);
  const rotated = await step(s, 'Re-key Key Pair by policy', (c) =>
    guard.rotate(c, 'signing', name),
  );
  await replaced(s, guard, name, rotated);
}

async function notDue(s: Session, guard: Guard): Promise<void> {
  const name = s.newName();
  await makeActive(s, guard, 'dek', name);
  const due = await step(s, 'Re-key if due', (c) => guard.rotateIfDue(c, 'dek', name));
  if (due !== null) {
    s.track(due.created.uniqueIdentifier);
    throw wrong(s, 'a key just made was rotated');
  }
}

async function migrated(s: Session, guard: Guard): Promise<void> {
  const name = s.newName();
  const old = (await makeActive(s, guard, 'dek', name)).uniqueIdentifier;
  const before = await encrypt(s, old);
  guard.setPolicy(Policy.fromYaml(policyText(256)));
  const migrated = await step(s, 'the migration', (c) => guard.migrate(c, 'dek', name));
  if (migrated === null) {
    throw wrong(s, 'the AES-128 key was not migrated');
  }
  const fresh = await replaced(s, guard, name, migrated);
  await expectLength(s, fresh, 256);
  await expectDecrypts(s, before);
  const again = await step(s, 'the migration, again', (c) => guard.migrate(c, 'dek', name));
  if (again !== null) {
    s.track(again.created.uniqueIdentifier);
    throw wrong(s, 'it was migrated twice');
  }
}

function encryptedAgain(throughTheClient: boolean): (s: Session, guard: Guard) => Promise<void> {
  async function body(s: Session, guard: Guard): Promise<void> {
    const name = s.newName();
    const old = (await makeActive(s, guard, 'dek', name)).uniqueIdentifier;
    const before = await encrypt(s, old);
    const rotated = await step(s, 'Re-key by policy', (c) => guard.rotate(c, 'dek', name));
    const fresh = rotated.created.uniqueIdentifier;
    s.track(fresh);
    const moved = await step(s, 'encrypting again', (c) =>
      guard.reencrypt(c, 'dek', name, before, {
        cryptographicParameters: gcmRandomIv(),
        throughTheClient,
      }),
    );
    if (moved === null) {
      throw wrong(s, 'the data was taken for encrypted already');
    }
    ensure(
      s,
      moved.uniqueIdentifier === fresh,
      `it is under ${moved.uniqueIdentifier}, not ${fresh}`,
    );
    await expectDecrypts(s, moved);
  }

  return body;
}

// ---- Two signatures -----------------------------------------------------------
async function twoSignatures(s: Session, guard: Guard): Promise<void> {
  const parameters = kit.padded(
    CryptographicAlgorithm.RSA,
    PaddingMethod.PSS,
    HashingAlgorithm.SHA_256,
  );
  const [short, long] = [s.newName(), s.newName()];
  await makeActive(s, guard, 'signing', short);
  await makeActive(s, guard, 'signing-long', long);
  const keys = [
    { recipe: 'signing', name: short, cryptographicParameters: parameters },
    { recipe: 'signing-long', name: long, cryptographicParameters: parameters },
  ] as const;
  const signed = await step(s, 'two signatures', (c) => guard.signDual(c, keys, PLAINTEXT));
  await step(s, 'verifying the two', (c) => guard.verifyDual(c, PLAINTEXT, signed));

  const first = Buffer.from(signed[0].signature);
  first.writeUInt8(first.readUInt8(0) ^ 1, 0);
  const altered: [KeySignature, KeySignature] = [{ ...signed[0], signature: first }, signed[1]];

  async function verifyAltered(client: Client): Promise<boolean> {
    try {
      await guard.verifyDual(client, PLAINTEXT, altered);
    } catch (error) {
      if (!(error instanceof AgilityError)) throw error;
      if (error.status !== AgilityStatus.NOT_VERIFIED) {
        throw error;
      }
      return false;
    }
    return true;
  }

  if (await step(s, 'verifying one altered', verifyAltered)) {
    throw wrong(s, 'an altered signature was taken for valid');
  }
  const checks = await step(s, 'verifying one altered, if one is enough', (c) =>
    guard.verifyDual(c, PLAINTEXT, altered, { oneIsEnough: true }),
  );
  ensure(
    s,
    checks[0].state !== SignatureState.VALID && checks[1].state === SignatureState.VALID,
    `the checks are ${JSON.stringify(checks)}`,
  );
}

/** A check that needs no policy, and may stop. */
function unlessStopped(check: (s: Session) => Promise<boolean>): (s: Session) => Promise<boolean> {
  return async (s) => {
    try {
      return await check(s);
    } catch (error) {
      if (error instanceof Stop) return false;
      throw error;
    }
  };
}

/** The certificates that end soon (docs/certificates.md): no policy is needed. */
async function certificateEndsSoon(s: Session): Promise<boolean> {
  const der = need(local.ok(s, local.certificate(local.rsaKey(), s.newName())));
  const identifier = need(await kit.register(s, x509Object(der)));
  const days = 60 * 24 * 60 * 60 * 1000;
  const listed = await step(s, 'the certificates', (c) => certificates(c, days));
  ensure(s, listed.complete, 'the list is not complete');
  const one = listed.certificates.find((each) => each.uniqueIdentifier === identifier);
  if (one === undefined) return s.failWrong(`${identifier} is not in the list`);
  return s.ensure(
    one.expiring === true && one.notAfter !== null,
    `whether it ends soon: ${one.expiring}, its date: ${one.notAfter?.toISOString()}, ${one.error}`,
  );
}

/** The renewal, and if the server refuses it, again with a PKCS#10 request made here. */
async function renew(s: Session, old: string, commonName: string): Promise<Renewed> {
  try {
    return await step(s, 'the renewal', (c) => renewCertificate(c, old));
  } catch (error) {
    if (!(error instanceof Stop) || !s.wasRefused()) throw error;
  }
  const refusal = s.setAside();
  const certificateRequest = need(
    local.ok(s, local.certificateRequest(local.rsaKey(), commonName)),
  );
  let renewed: Renewed;
  try {
    renewed = await step(s, 'the renewal with a certificate request', (c) =>
      renewCertificate(c, old, { certificateRequest }),
    );
  } catch (error) {
    if (error instanceof Stop) {
      s.forgive();
      s.putBack(refusal);
    }
    throw error;
  }
  s.note('the server renews the certificate with its request sent again');
  return renewed;
}

async function certificateIssuedAgain(s: Session): Promise<boolean> {
  const commonName = s.newName();
  const old = need(await issued(s, commonName));
  // Whether the server activates certificates or not does not matter.
  if (!(await kit.activate(s, old))) s.forgive();
  const { created, replaced, problems } = await renew(s, old, commonName);
  const fresh = created.uniqueIdentifier;
  s.track(fresh);
  for (const { kind, message } of problems) s.note(`${kind}: ${message}`);
  // Issued one after the other, the two can end at the same time.
  const kinds = problems.map(({ kind }) => kind).filter((kind) => kind !== 'dates');
  const by = replaced.replacedBy;
  return (
    s.ensure(
      kinds.length === 0,
      `the new certificate was made, with problems: ${kinds.join(', ')}`,
    ) &&
    s.ensure(
      fresh !== old && by === fresh,
      `${old} is replaced by ${by}, and the new one is ${fresh}`,
    )
  );
}

export async function run(s: Session): Promise<void> {
  async function check(
    area: Area,
    row: string,
    variant: string,
    sent: string,
    body: (s: Session, guard: Guard) => Promise<void>,
    { length = 256, mode = Mode.ENFORCE }: { length?: number; mode?: Mode } = {},
  ): Promise<void> {
    await s.check(area, row, variant, sent, (s) => underPolicy(s, length, body, mode));
  }

  await check(
    Area.POLICIES,
    'Policy: a key by recipe',
    'AES-256, named by the program',
    'Create (as the recipe says); Get Attributes (Cryptographic Algorithm, ' +
      'Cryptographic Length); Locate (Name)',
    keyByRecipe,
  );
  await check(
    Area.POLICIES,
    'Policy: a key pair by recipe',
    'RSA-2048, each key with its Name',
    'Create Key Pair (as the recipe says); Activate both; the key by its name, of ' + 'each',
    pairByRecipe,
  );
  await check(
    Area.POLICIES,
    'Policy: whether the server can make its keys',
    'what the check says, and what the server does',
    'Query; Create and Create Key Pair (as each recipe says)',
    whetherItCan,
  );
  await check(
    Area.POLICIES,
    'Policy: what a rule refuses is not sent',
    'an AES-128 key, where the policy asks for 256 bits',
    'Create (AES-128, refused before it is sent); Locate (Name)',
    refusedBeforeSent,
  );
  await check(
    Area.POLICIES,
    'Policy: a field a rule fills in',
    'Contact Information',
    'Create (AES-256, the rule adds the attribute); Get Attributes (Contact ' + 'Information)',
    filledIn,
  );
  await check(
    Area.POLICIES,
    'Policy: warn mode sends and reports',
    'a field it would fill in',
    'Create (AES-256, sent as it is); Get Attributes (Contact Information)',
    warned,
    { mode: Mode.WARN },
  );
  await check(
    Area.POLICIES,
    'Policy: the mark of the policies in a key',
    'Application Specific Information',
    'Create (as the recipe says, marked); Get Attributes (Application Specific ' +
      'Information); Locate (by it)',
    mark,
  );
  await s.check(
    Area.INVENTORY,
    'Policy: the inventory',
    'a key made under the policy, and one the policy would refuse today; whether ' +
      'each resists a quantum computer; the inventory as CSV and as a CBOM',
    'Create (as the recipe says); Create (AES-128, without the policy); Locate and ' +
      'Get Attributes of every key',
    inventory,
  );
  await s.check(
    Area.STORE,
    'Policy: a new version while the program runs',
    'from a folder',
    'Create (as the recipe says: AES-128); the policy changes; Create (as the ' +
      'recipe says: AES-256); Get Attributes (Cryptographic Length)',
    fromFolder,
  );
  await check(
    Area.ROTATE,
    'Policy: a key rotated by its name',
    'AES-256, with what the old key encrypted',
    'Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; ' +
      'Decrypt with the old key; Encrypt and Decrypt with the new one',
    rotated,
  );
  await check(
    Area.ROTATE,
    'Policy: a key pair rotated by its name',
    'RSA-2048',
    'Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key ' +
      'by its name',
    pairRotated,
  );
  await check(
    Area.ROTATE,
    'Policy: a key that is not due is not rotated',
    'just made, with rotate_every 90 days',
    'Create (as the recipe says); Activate; Get Attributes (its dates)',
    notDue,
  );
  await check(
    Area.MIGRATE,
    'Policy: a key migrated to what the recipe says now',
    'AES-128 to AES-256, with what the old key encrypted',
    'Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; ' +
      'Create (AES-256); the links, the Name and Activate; the key by its name; ' +
      'Decrypt with the old key',
    migrated,
    { length: 128 },
  );
  for (const [row, variant, throughTheClient] of [
    [
      'Policy: data encrypted again inside the server',
      'in one batch, without giving the plaintext',
      false,
    ],
    ['Policy: data encrypted again through the program', 'the plaintext comes and goes back', true],
  ] as const) {
    await check(
      Area.MIGRATE,
      row,
      variant,
      'Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old ' +
        'key and Encrypt with the new one; Decrypt',
      encryptedAgain(throughTheClient),
    );
  }
  await check(
    Area.MIGRATE,
    'Policy: two signatures of a document',
    'RSA-2048 and RSA-3072, PSS with SHA-256',
    'Create Key Pair (as two recipes say); Activate; Sign with both; Signature ' +
      'Verify of both; the same with one altered',
    twoSignatures,
  );
  await s.check(
    Area.CERTIFICATES,
    'Certificates: the one that ends soon',
    'of 30 days, asked for those that end within 60',
    'Register (a self-signed certificate made here); Locate, and Get Attributes and Get of ' +
      'every certificate',
    unlessStopped(certificateEndsSoon),
  );
  await s.check(
    Area.CERTIFICATES,
    'Certificates: one issued again',
    'a certificate the server issued',
    'Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the ' +
      'server refuses without one; Get and Get Attributes of both; their links',
    unlessStopped(certificateIssuedAgain),
  );
}
