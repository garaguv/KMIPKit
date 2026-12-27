// What changing keys and algorithms over time needs of a server: where the
// Name of a key goes when it is re-keyed, whether the old key still opens what
// it encrypted, how the key in use is found again, whether a batch can
// re-encrypt without the plaintext leaving the server, and the attributes
// that say how safe a key must be. Each row measures something a later choice
// of the library depends on
// (docs/decisions/0036-crypto-agility-a-package-of-its-own.md).
//
// The counterpart of verifications/rust/src/checks/agility.rs: the same
// checks, in the same order, with the same rows, variants and texts.

import {
  Attributes,
  Batch,
  CreateKeyPairRequest,
  CreateRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  Data,
  DataSource,
  DecryptRequest,
  EncryptRequest,
  EncryptResponse,
  Item,
  KmipError,
  LinkType,
  LocateRequest,
  ObjectType,
  ProtectionLevel,
  RotateNameType,
  State,
  Status,
  Tag,
  Version,
} from 'kmipkit';
import { setTimeout as sleep } from 'node:timers/promises';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { isTransportFailure } from '../harness.ts';
import * as kit from '../kit.ts';
import { CIPHER_USAGE } from '../kit.ts';
import { OPAQUE_DATA_TYPE } from './attributes.ts';
import {
  addAttribute,
  clearConstraints,
  createAes,
  expectLink,
  gcmRandomIv,
  idsLine,
  onlyId,
  quoted,
  setConstraints,
} from './operations.ts';
import { since } from './versions.ts';

const AREA = Area.AGILITY;

// The plaintext the checks encrypt.
const PLAINTEXT = Buffer.from('kmipkit crypto-agility');

/**
 * What Encrypt returns that Decrypt needs back: the ciphertext, and the
 * IV and the tag the server chose (the server's default mode may be GCM).
 */
interface Sealed {
  data: Buffer;
  iv: Buffer | null;
  tag: Buffer | null;
}

/** A Decrypt of it with `identifier`. */
function decryptOf(sealed: Sealed, identifier: string): DecryptRequest {
  return new DecryptRequest({
    uniqueIdentifier: identifier,
    cryptographicParameters: gcmRandomIv(),
    data: sealed.data,
    ivCounterNonce: sealed.iv,
    authenticatedEncryptionTag: sealed.tag,
  });
}

function sealedOf(s: Session, encrypted: EncryptResponse): Sealed | null {
  if (encrypted.data === null) {
    s.failWrong('Encrypt returned no data');
    return null;
  }
  return {
    data: encrypted.data,
    iv: encrypted.ivCounterNonce,
    tag: encrypted.authenticatedEncryptionTag,
  };
}

function encrypt(identifier: string): EncryptRequest {
  return new EncryptRequest({
    uniqueIdentifier: identifier,
    cryptographicParameters: gcmRandomIv(),
    data: PLAINTEXT,
  });
}

/** An Active AES key and what it encrypted. */
async function keyWithCiphertext(s: Session, bits: number): Promise<[string, Sealed] | null> {
  const identifier = await kit.activeAes(s, bits, CIPHER_USAGE);
  if (identifier === null) {
    return null;
  }
  const encrypted = await s.go('Encrypt', encrypt(identifier));
  if (encrypted === null) {
    return null;
  }
  const sealed = sealedOf(s, encrypted);
  if (sealed === null) {
    return null;
  }
  return [identifier, sealed];
}

async function decrypt(
  s: Session,
  step: string,
  identifier: string,
  sealed: Sealed,
): Promise<Buffer | null> {
  const decrypted = await s.go(step, decryptOf(sealed, identifier));
  if (decrypted === null) {
    return null;
  }
  if (decrypted.data === null) {
    s.failWrong(`${step} returned no data`);
    return null;
  }
  return decrypted.data;
}

/** The names of an object, as text. */
async function namesOf(s: Session, identifier: string): Promise<string[] | null> {
  const found = await kit.attributes(s, identifier, [Tag.NAME]);
  if (found === null) {
    return null;
  }
  return found.map(kit.nameText).filter((name) => name !== null);
}

// ---- Re-key -------------------------------------------------------------------
async function nameMoves(s: Session): Promise<boolean> {
  const old = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (old === null) {
    return false;
  }
  const names = await namesOf(s, old);
  if (names === null) {
    return false;
  }
  if (names.length === 0) {
    return s.failWrong('the key has no Name before Re-key');
  }
  const name = names[0]!;
  const fresh = await kit.reKey(s, old);
  if (fresh === null) {
    return false;
  }
  const onNew = await namesOf(s, fresh);
  const onOld = onNew !== null ? await namesOf(s, old) : null;
  if (onNew === null || onOld === null) {
    return false;
  }
  s.note(`Names of the new key: ${quoted(onNew)}; of the old key: ${quoted(onOld)}`);
  // 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of the
  // existing key; all name attributes are removed from the existing key".
  return (
    s.ensure(onNew.includes(name), `the new key does not have the Name ${name}`) &&
    s.ensure(onOld.length === 0, `the old key still has the Name: ${quoted(onOld)}`)
  );
}

async function oldKeyDecrypts(s: Session): Promise<boolean> {
  const found = await keyWithCiphertext(s, 256);
  if (found === null) {
    return false;
  }
  const [old, ciphertext] = found;
  if ((await kit.reKey(s, old)) === null) {
    return false;
  }
  const state = await kit.state(s, old);
  if (state === null) {
    return false;
  }
  s.note(`State of the old key after Re-key: ${s.enumName(Tag.STATE, state)}`);
  const opened = await decrypt(s, 'Decrypt with the old key', old, ciphertext);
  if (opened === null) {
    return false;
  }
  return s.ensure(opened.equals(PLAINTEXT), 'the old key decrypted to something else');
}

async function newLength(s: Session): Promise<boolean> {
  const old = await kit.activeAes(s, 128, CIPHER_USAGE);
  if (old === null) {
    return false;
  }
  const fresh = await kit.reKey(
    s,
    old,
    undefined,
    new Attributes().addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  );
  if (fresh === null) {
    return false;
  }
  const key = await kit.getBytes(s, fresh);
  if (key === null) {
    return false;
  }
  return s.ensure(key.length === 32, `the new key has ${key.length * 8} bits`);
}

async function reKey(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Re-key: the Name moves to the new key',
    'an Active AES key with a Name',
    'Create (with a Name); Activate; Re-key; Get Attributes (Name) of both',
    nameMoves,
  );
  await s.check(
    AREA,
    'Re-key: the old key still decrypts',
    'what it encrypted before',
    'Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; ' +
      'Decrypt with it',
    oldKeyDecrypts,
  );
  await s.check(
    AREA,
    'Re-key: a new Cryptographic Length',
    'AES-128 to AES-256',
    'Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); ' +
      'Get the new key',
    newLength,
  );
}

// ---- Finding the key in use -------------------------------------------------------
/**
 * A Rotate Name: a structure with a value and a type in KMIP 2.x, like
 * Name; KMIP 3.0 made it a Text String.
 */
function rotateNameItem(s: Session, value: string): Item {
  if (s.version >= Version.V3_0) {
    return Item.text(Tag.ROTATE_NAME, value);
  }
  return Item.structure(
    Tag.ROTATE_NAME,
    Item.text(Tag.ROTATE_NAME_VALUE, value),
    Item.enumeration(Tag.ROTATE_NAME_TYPE, RotateNameType.UNINTERPRETED_TEXT_STRING),
  );
}

async function locateTheOne(
  s: Session,
  attributes: Attributes,
  fresh: string,
  what: string,
): Promise<boolean> {
  const found = await s.go('Locate', new LocateRequest({ attributes }));
  if (found === null) {
    return false;
  }
  return s.ensure(
    onlyId(found.uniqueIdentifiers, fresh),
    `Locate found ${idsLine(found.uniqueIdentifiers)}; ${what} is ${fresh}`,
  );
}

async function byNameAndState(s: Session): Promise<boolean> {
  const name = s.newName();
  const old = await createAes(s, 256, name, null);
  if (old === null || !(await kit.activate(s, old))) {
    return false;
  }
  const fresh = await kit.reKey(s, old);
  if (fresh === null) {
    return false;
  }
  const wanted = new Attributes().addName(name, 0).addEnumeration(Tag.STATE, State.ACTIVE);
  return await locateTheOne(s, wanted, fresh, 'the key in use');
}

async function byRotateName(s: Session): Promise<boolean> {
  // The library refuses it too, in other words: the check says it as the
  // Rust one does.
  if (!since(s, Version.V2_1, 'Rotate Name')) {
    return false;
  }
  // As the test case TC-REKEY-4: Rotate Latest is the server's to keep for a
  // key that rotates (2.1 Table 134), and with no interval the server
  // rotates nothing itself.
  const rotateName = s.newName();
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    .addItem(rotateNameItem(s, rotateName))
    .addBoolean(Tag.ROTATE_AUTOMATIC, true);
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return false;
  }
  const old = String(created.uniqueIdentifier);
  s.track(old);
  if (!(await kit.activate(s, old))) {
    return false;
  }
  const fresh = await kit.reKey(s, old);
  if (fresh === null) {
    return false;
  }
  const wanted = new Attributes()
    .addItem(rotateNameItem(s, rotateName))
    .addBoolean(Tag.ROTATE_LATEST, true);
  return await locateTheOne(s, wanted, fresh, 'the latest key');
}

async function findingTheKeyInUse(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Locate by Name and State: the key in use after Re-key',
    'Name and State Active',
    'Create (with a Name); Activate; Re-key; Locate (Name, State Active)',
    byNameAndState,
  );
  await s.check(
    AREA,
    'Locate by Rotate Name and Rotate Latest',
    'after Re-key',
    'Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; ' +
      'Re-key; Locate (Rotate Name, Rotate Latest true)',
    byRotateName,
  );
}

// ---- Re-encrypting ------------------------------------------------------------------
async function ephemeralBatch(s: Session): Promise<boolean> {
  let results;
  let cameBack;
  let rewrapped;
  const found = await keyWithCiphertext(s, 256);
  if (found === null) {
    return false;
  }
  const [old, ciphertext] = found;
  const fresh = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (fresh === null) {
    return false;
  }
  const client = await s.client();
  if (client === null) {
    return false;
  }
  const batch = client.batch();
  const decrypted = batch.add(decryptOf(ciphertext, old));
  const encrypted = batch.add(
    new EncryptRequest({
      uniqueIdentifier: fresh,
      cryptographicParameters: gcmRandomIv(),
      data: DataSource.outputOf(Data.DECRYPT),
    }),
  );
  batch.ephemeral(decrypted);
  try {
    results = await client.sendBatch(batch);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    // As s.go() settles a request: a failure of the transport makes the
    // next request open another connection.
    if (isTransportFailure(error.kind)) {
      await s.reconnect();
    }
    return s.failStep('Batch', error);
  }
  try {
    cameBack = results.get(decrypted).data;
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    return s.failStep('Decrypt (Ephemeral)', error);
  }
  try {
    rewrapped = sealedOf(s, results.get(encrypted));
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    return s.failStep('Encrypt (the output of the Decrypt)', error);
  }
  if (rewrapped === null) {
    return false;
  }
  if (!s.ensure(cameBack === null, 'the server returned the plaintext of the ephemeral Decrypt')) {
    return false;
  }
  const opened = await decrypt(s, 'Decrypt with the new key', fresh, rewrapped);
  if (opened === null) {
    return false;
  }
  return s.ensure(
    opened.equals(PLAINTEXT),
    `the new key decrypted to ${opened.length} bytes, not the ${PLAINTEXT.length} ` +
      `of the plaintext: ${kit.hexOf(opened.subarray(0, 32))}`,
  );
}

async function reEncrypting(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Batch: Decrypt with Ephemeral, then Encrypt of its output',
    'from one AES key to another',
    'Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: ' +
      'the output of the Decrypt) with another; Decrypt with that one',
    ephemeralBatch,
  );
}

// ---- Replacing --------------------------------------------------------------------
async function replacementLinks(s: Session): Promise<boolean> {
  const old = await kit.createAes(s, 256, CIPHER_USAGE);
  if (old === null) {
    return false;
  }
  const fresh = await kit.createAes(s, 256, CIPHER_USAGE);
  if (fresh === null) {
    return false;
  }
  for (const [source, linkType, target] of [
    [old, LinkType.REPLACEMENT_OBJECT_LINK, fresh],
    [fresh, LinkType.REPLACED_OBJECT_LINK, old],
  ] as const) {
    if (!(await addAttribute(s, source, kit.makeLinkAttribute(s, linkType, target)))) {
      return false;
    }
  }
  return (
    (await expectLink(s, old, LinkType.REPLACEMENT_OBJECT_LINK, fresh)) &&
    (await expectLink(s, fresh, LinkType.REPLACED_OBJECT_LINK, old))
  );
}

/** The objects `identifier` links to as its replacement. */
async function replacementsOf(s: Session, identifier: string): Promise<string[] | null> {
  const found = await kit.attributes(s, identifier, [
    kit.linkTag(s, LinkType.REPLACEMENT_OBJECT_LINK),
  ]);
  if (found === null) {
    return null;
  }
  const linked: string[] = [];
  for (const item of found) {
    if (item.tag === Tag.LINK) {
      if (kit.childEnumeration(item, Tag.LINK_TYPE) === LinkType.REPLACEMENT_OBJECT_LINK) {
        const text = kit.childText(item, Tag.LINKED_OBJECT_IDENTIFIER);
        if (text !== null) {
          linked.push(text);
        }
      }
    } else if (item.tag === Tag.REPLACEMENT_OBJECT_LINK && item.getText() !== null) {
      linked.push(String(item.getText()));
    }
  }
  return linked;
}

async function rotateAutomatic(s: Session): Promise<boolean> {
  if (!since(s, Version.V2_1, 'Rotate Automatic')) {
    return false;
  }
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    .addBoolean(Tag.ROTATE_AUTOMATIC, true)
    .addInterval(Tag.ROTATE_INTERVAL, 3);
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return false;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);
  if (!(await kit.activate(s, identifier))) {
    return false;
  }
  await sleep(4_000);
  // A key the server rotated links to its replacement (2.1 §4.48: Rotate
  // Automatic). The replacement rotates in turn (Re-key copies Rotate
  // Automatic and Rotate Interval), so every generation is followed and
  // destroyed with the rest; with an interval of 3 seconds the next is not
  // due before the cleanup.
  const replacements = await replacementsOf(s, identifier);
  if (replacements === null) {
    return false;
  }
  const pending = [...replacements];
  const seen = [identifier];
  for (let following = pending.pop(); following !== undefined; following = pending.pop()) {
    if (seen.includes(following)) {
      continue;
    }
    s.track(following);
    const more = await replacementsOf(s, following);
    if (more === null) {
      return false;
    }
    pending.push(...more);
    seen.push(following);
  }
  const generation = await kit.attribute(s, identifier, Tag.ROTATE_GENERATION);
  if (generation instanceof kit.Failed) {
    return false;
  }
  s.note(
    `Rotate Generation of the key: ${kit.itemLine(generation)}; its replacements: ` +
      quoted(replacements),
  );
  // More than the key itself, which it may link to.
  return s.ensure(seen.length > 1, 'the key has no replacement 4 seconds later');
}

async function replacing(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Replacement links written by the client',
    'Replacement Object and Replaced Object',
    'Create two AES keys; Add Attribute (Link: Replacement Object) to the first ' +
      'and (Link: Replaced Object) to the second; Get Attributes (Link)',
    replacementLinks,
  );
  await s.check(
    AREA,
    'Rotate Automatic: a short interval rotates the key',
    'Rotate Interval of 3 seconds, 4 seconds later',
    'Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; ' +
      'Get Attributes (Link: Replacement Object, Rotate Generation) of it and of ' +
      'each replacement',
    rotateAutomatic,
  );
}

// ---- Protection ---------------------------------------------------------------------
/**
 * Create: an AES-128 key that must stay safe for 13 years at Protection
 * Level High, with Quantum Safe true or without it.
 */
function protectedKey(quantumSafe: boolean): CreateRequest {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 128)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    .addEnumeration(Tag.PROTECTION_LEVEL, ProtectionLevel.HIGH)
    .addInterval(Tag.PROTECTION_PERIOD, 409_968_000);
  if (quantumSafe) {
    attributes.addBoolean(Tag.QUANTUM_SAFE, true);
  }
  return new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes });
}

async function quantumSafe(s: Session): Promise<boolean> {
  let created;
  // The same request without Quantum Safe first: a refusal of the second is
  // then about Quantum Safe, not about how it was written.
  const control = await s.go('Create without Quantum Safe', protectedKey(false));
  if (control === null) {
    return false;
  }
  s.track(String(control.uniqueIdentifier));
  const client = await s.client();
  if (client === null) {
    return false;
  }
  try {
    created = await client.send(protectedKey(true));
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.kind !== Status.SERVER) {
      if (isTransportFailure(error.kind)) {
        await s.reconnect();
      }
      return s.failStep('Create', error);
    }
    const reason = s.enumName(Tag.RESULT_REASON, error.resultReason);
    s.note(`refused: ${reason} ${JSON.stringify(error.resultMessage)}`);
    return true;
  }
  s.track(String(created.uniqueIdentifier));
  return s.failWrong(
    'the server created a 128-bit key that must stay safe for 13 years against a ' +
      'quantum computer',
  );
}

async function protection(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Quantum Safe: AES-128 for 13 years is refused (QS-M-2)',
    'Protection Level High, Protection Period 409968000 seconds, Quantum Safe true',
    'Create (AES-128, Protection Level High, Protection Period 13 years), which ' +
      'must work; the same with Quantum Safe true: the test case QS-M-2 expects ' +
      'Operation Failed',
    quantumSafe,
  );
}

// ---- Policy objects -----------------------------------------------------------------
async function lastChange(s: Session, identifier: string): Promise<bigint | kit.Failed | null> {
  const found = await kit.attribute(s, identifier, Tag.LAST_CHANGE_DATE);
  if (found === null || found instanceof kit.Failed) {
    return found;
  }
  return found.getDateTime();
}

async function opaqueLastChange(s: Session): Promise<boolean> {
  const value = kit.kitBytes(42, 64);
  const opaque = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, OPAQUE_DATA_TYPE),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, value),
  );
  const identifier = await kit.register(s, opaque);
  if (identifier === null) {
    return false;
  }
  const got = await kit.get(s, identifier);
  if (got === null) {
    return false;
  }
  if (got.tag !== Tag.OPAQUE_OBJECT) {
    return s.failWrong(`Get returned ${kit.describe(s, got)}`);
  }
  if (
    !s.ensure(
      kit.childBytes(got, Tag.OPAQUE_DATA_VALUE)?.equals(value) === true,
      'Get returned other bytes',
    )
  ) {
    return false;
  }
  const digest = await kit.attribute(s, identifier, Tag.DIGEST);
  if (digest instanceof kit.Failed) {
    return false;
  }
  s.note(`Digest: ${digest === null ? 'absent' : 'present'}`);
  const before = await lastChange(s, identifier);
  if (before instanceof kit.Failed) {
    return false;
  }
  // 2.1 Table 87: it "SHALL always have a value", set at Register.
  if (before === null) {
    return s.failWrong('Register left no Last Change Date');
  }
  await sleep(1_100);
  if (!(await addAttribute(s, identifier, kit.makeName(s.newName())))) {
    return false;
  }
  const after = await lastChange(s, identifier);
  if (after instanceof kit.Failed) {
    return false;
  }
  s.note(`Last Change Date before: ${before}; after: ${maybe(after)}`);
  return s.ensure(
    after !== null && after > before,
    'Last Change Date did not move after the change',
  );
}

/** A number that may be absent, as Rust prints an Option: Some(1) or null. */
function maybe(value: bigint | null): string {
  return value === null ? 'None' : `Some(${value})`;
}

async function policyObjects(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Opaque Object: Last Change Date follows a change',
    'a Name added',
    'Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add ' +
      'Attribute (Name); Get Attributes (Last Change Date)',
    opaqueLastChange,
  );
}

// ---- Enforcing ----------------------------------------------------------------------
/**
 * Create: an AES key that Encrypts and Decrypts, with a Protect Stop Date
 * (null: none).
 */
function aes(bits: number, protectStopDate: number | null = null): CreateRequest {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  if (protectStopDate !== null) {
    attributes.addDateTime(Tag.PROTECT_STOP_DATE, protectStopDate);
  }
  return new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes });
}

/** Passes the check if the server refused; otherwise records the failure. */
async function refused(s: Session, step: string, error: KmipError): Promise<boolean> {
  if (error.kind !== Status.SERVER) {
    if (isTransportFailure(error.kind)) {
      await s.reconnect();
    }
    return s.failStep(step, error);
  }
  const reason = s.enumName(Tag.RESULT_REASON, error.resultReason);
  s.note(`refused: ${reason} ${JSON.stringify(error.resultMessage)}`);
  return true;
}

async function protectStopDate(s: Session): Promise<boolean> {
  const created = await s.go('Create', aes(256, Math.floor(Date.now() / 1000) + 5));
  if (created === null) {
    return false;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);
  if (!(await kit.activate(s, identifier))) {
    return false;
  }
  const request = encrypt(identifier);
  if ((await s.go('Encrypt before the date', request)) === null) {
    return false;
  }
  // The margins allow the clocks of the two sides to differ by a second or
  // two.
  await sleep(7_000);
  const client = await s.client();
  if (client === null) {
    return false;
  }
  // 2.1 §4.41: after it the key "SHALL NOT be used for applying
  // cryptographic protection (e.g., encryption or wrapping)".
  try {
    await client.send(request);
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    return await refused(s, 'Encrypt after the date', error);
  }
  return s.failWrong('the server encrypted after the Protect Stop Date');
}

/**
 * Create sent as it is: the identifier, the error, or null if there is
 * no connection.
 */
async function sendCreate(s: Session, bits: number): Promise<string | KmipError | null> {
  let created;
  const client = await s.client();
  if (client === null) {
    return null;
  }
  try {
    created = await client.send(aes(bits));
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (isTransportFailure(error.kind)) {
      await s.reconnect();
    }
    return error;
  }
  return String(created.uniqueIdentifier);
}

async function createOutsideConstraints(s: Session): Promise<boolean> {
  // Without the constraints first: the refusal is then theirs.
  if ((await kit.createAes(s, 128, CIPHER_USAGE)) === null) {
    return false;
  }
  const constraints = Item.structure(
    Tag.CONSTRAINTS,
    Item.structure(
      Tag.CONSTRAINT,
      Item.structure(Tag.OBJECT_TYPES, Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)),
      Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
    ),
  );
  if (!(await setConstraints(s, 'Set Constraints', constraints))) {
    return false;
  }
  // 2.1 §6.1.52 says what the constraints are, not how a server applies
  // them: this row measures whether it refuses a Create that does not meet
  // them.
  const outside = await sendCreate(s, 128);
  const inside = outside !== null ? await sendCreate(s, 256) : null;
  // Whatever happened, the server must not keep the constraints.
  const cleared = await clearConstraints(s);
  for (const created of [outside, inside]) {
    if (typeof created === 'string') {
      s.track(created);
    }
  }
  if (!cleared || outside === null || inside === null) {
    return false;
  }
  if (inside instanceof KmipError) {
    return s.failStep('Create (AES-256)', inside);
  }
  if (outside instanceof KmipError) {
    return await refused(s, 'Create (AES-128)', outside);
  }
  return s.failWrong('the server created an AES-128 key under a constraint of 256 bits');
}

async function enforcing(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Protect Stop Date: past it, Encrypt is refused',
    '5 seconds after Create, 7 seconds later',
    'Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 ' + 'seconds; Encrypt',
    protectStopDate,
  );
  await s.check(
    AREA,
    'Set Constraints: a Create outside them is refused',
    'symmetric keys of 256 bits only',
    'Create (AES-128), which must work; Set Constraints (Object Types: Symmetric ' +
      'Key; Attributes: Cryptographic Length 256); Create (AES-128); Create ' +
      '(AES-256); Set Constraints (none, or else empty)',
    createOutsideConstraints,
  );
}

// ---- Marks --------------------------------------------------------------------------
// The namespace of the marks the checks write: the one of the package
// `kmipkit-agility`, which writes in each object the policies it was made
// under (docs/agility.md).
const NAMESPACE = 'kmipkit-agility';

function information(namespace: string, data: string): Item {
  return Item.structure(
    Tag.APPLICATION_SPECIFIC_INFORMATION,
    Item.text(Tag.APPLICATION_NAMESPACE, namespace),
    Item.text(Tag.APPLICATION_DATA, data),
  );
}

function mark(data: string): Item {
  return information(NAMESPACE, data);
}

/**
 * The Application Data of each Application Specific Information of the
 * object, of any namespace, as Get Attributes returns them.
 */
async function marksOf(s: Session, identifier: string): Promise<string[] | null> {
  const found = await kit.attributes(s, identifier, [Tag.APPLICATION_SPECIFIC_INFORMATION]);
  if (found === null) {
    return null;
  }
  return found
    .filter((item) => item.tag === Tag.APPLICATION_SPECIFIC_INFORMATION)
    .map(
      (item) =>
        `${kit.childText(item, Tag.APPLICATION_NAMESPACE) || ''}: ` +
        (kit.childText(item, Tag.APPLICATION_DATA) || ''),
    );
}

async function hasMark(
  s: Session,
  identifier: string,
  data: string,
  which: string,
): Promise<boolean> {
  const found = await marksOf(s, identifier);
  if (found === null) {
    return false;
  }
  s.note(`${which}: ${quoted(found)}`);
  return s.ensure(
    found.includes(`${NAMESPACE}: ${data}`),
    `${which} does not have the Application Specific Information written`,
  );
}

/** Create: an AES-256 key that Encrypts and Decrypts, with `marks`. */
async function createMarked(s: Session, ...marks: Item[]): Promise<string | null> {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  for (const mark of marks) {
    attributes.addItem(mark);
  }
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return null;
  }
  const identifier = String(created.uniqueIdentifier);
  s.track(identifier);
  return identifier;
}

async function twoInstances(s: Session): Promise<boolean> {
  const identifier = await createMarked(
    s,
    mark('one'),
    information('kmipkit-verify', "the program's"),
  );
  if (identifier === null) {
    return false;
  }
  const found = await marksOf(s, identifier);
  if (found === null) {
    return false;
  }
  s.note(quoted(found));
  return s.ensure(
    found.includes(`${NAMESPACE}: one`) && found.includes("kmipkit-verify: the program's"),
    'the key does not have both instances',
  );
}

async function longData(s: Session): Promise<boolean> {
  const data = '{"policies":[],"pad":"' + 'x'.repeat(1024 - 24) + '"}';
  const identifier = await createMarked(s, mark(data));
  if (identifier === null) {
    return false;
  }
  const found = await marksOf(s, identifier);
  if (found === null) {
    return false;
  }
  return s.ensure(
    found.includes(`${NAMESPACE}: ${data}`),
    'the Application Data read back is not the one written: ' +
      `[${found.map((one) => one.length).join(', ')}]`,
  );
}

async function inKeyPair(s: Session): Promise<boolean> {
  const name = s.newName();
  const common = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048)
    .addItem(mark('pair'));
  const privateAttributes = new Attributes()
    .addName(`${name}-private`)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN);
  const publicAttributes = new Attributes()
    .addName(`${name}-public`)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY);
  const pair = await s.go(
    'Create Key Pair',
    new CreateKeyPairRequest({
      commonAttributes: common,
      privateKeyAttributes: privateAttributes,
      publicKeyAttributes: publicAttributes,
    }),
  );
  if (pair === null) {
    return false;
  }
  s.track(pair.publicKeyUniqueIdentifier);
  s.track(pair.privateKeyUniqueIdentifier);
  return (
    (await hasMark(s, String(pair.privateKeyUniqueIdentifier), 'pair', 'the private key')) &&
    (await hasMark(s, String(pair.publicKeyUniqueIdentifier), 'pair', 'the public key'))
  );
}

async function keptByRegister(s: Session): Promise<boolean> {
  const key = kit.symmetricKey(kit.kitBytes(7, 32), CryptographicAlgorithm.AES, 256);
  const attributes = kit
    .keyAttributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE)
    .addItem(mark('registered'));
  const identifier = await kit.register(s, key, attributes);
  if (identifier === null) {
    return false;
  }
  return await hasMark(s, identifier, 'registered', 'the key');
}

async function reKeyMarks(s: Session): Promise<boolean> {
  const identifier = await createMarked(s, mark('rotated'));
  if (identifier === null || !(await kit.activate(s, identifier))) {
    return false;
  }
  const fresh = await kit.reKey(s, identifier);
  if (fresh === null) {
    return false;
  }
  // 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key Pair
  // and Re-certify.
  return await hasMark(s, fresh, 'rotated', 'the new key');
}

/**
 * Where the mark of the policies can go, past the one instance in a
 * Create the table of attributes measures: what the package
 * `kmipkit-agility` writes, and where a server may lose it.
 */
async function marks(s: Session): Promise<void> {
  await s.check(
    AREA,
    'Application Specific Information: two instances in one Create',
    'two namespaces',
    'Create (AES-256, two Application Specific Information); Get Attributes',
    twoInstances,
  );
  await s.check(
    AREA,
    'Application Specific Information: 1024 characters of Application Data',
    'a JSON text of 1024 characters',
    'Create (AES-256, Application Specific Information); Get Attributes',
    longData,
  );
  await s.check(
    AREA,
    'Application Specific Information: in the common attributes of Create Key Pair',
    'RSA-2048',
    'Create Key Pair (Application Specific Information in the common attributes); ' +
      'Get Attributes of both keys',
    inKeyPair,
  );
  await s.check(
    AREA,
    'Application Specific Information: kept by Register',
    'an AES-256 key',
    'Register (Symmetric Key, Application Specific Information); Get Attributes',
    keptByRegister,
  );
  await s.check(
    AREA,
    'Application Specific Information: Re-key gives it to the new key',
    'an Active AES key with one',
    'Create (Application Specific Information); Activate; Re-key; Get Attributes ' +
      'of the new key',
    reKeyMarks,
  );
}

export async function run(s: Session): Promise<void> {
  await reKey(s);
  await findingTheKeyInUse(s);
  await reEncrypting(s);
  await replacing(s);
  await protection(s);
  await policyObjects(s);
  await enforcing(s);
  await marks(s);
}
