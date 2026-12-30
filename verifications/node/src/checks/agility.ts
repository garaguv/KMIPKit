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
  createAes,
  expectLink,
  gcmRandomIv,
  idsLine,
  onlyId,
  quoted,
  keepingConstraints,
  OF_THE_SERVER,
  setConstraints,
} from './operations.ts';
import { since } from './versions.ts';

const AREA = Area.ROTATION;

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
  // [rotation/re-key-the-name-moves-to-the-new-key]
  // After a Re-key the new key has the Name, and the old one has none.
  // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ReKey"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Re-key: the Name moves to the new key',
    'an Active AES key with a Name',
    'Create (with a Name); Activate; Re-key; Get Attributes (Name) of both',
    nameMoves,
  );
  // [rotation/re-key-the-old-key-still-decrypts]
  // What the old key encrypted before the Re-key can still be decrypted with it.
  // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
  // 6.1.16 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Decrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <RandomIV type="Boolean" value="true"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(22 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Re-key: the old key still decrypts',
    'what it encrypted before',
    'Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; ' +
      'Decrypt with it',
    oldKeyDecrypts,
  );
  // [rotation/re-key-a-new-cryptographic-length]
  // A Re-key that asks for another length gives a key of that length: 32 bytes in place of 16.
  // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Cryptographic Length (4.15 in 2.0
  // and 2.1, 4.17 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ReKey"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Attributes>
  //       <CryptographicLength type="Integer" value="256"/>
  //     </Attributes>
  //   </RequestPayload>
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
  // [rotation/locate-by-name-and-state-the-key-in-use]
  // After a Re-key, the Name and the State Active find the new key and nothing else.
  // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Locate (6.1.27 in 2.0, 6.1.28 in
  // 2.1, 6.1.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <State type="Enumeration" value="Active"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Locate by Name and State: the key in use after Re-key',
    'Name and State Active',
    'Create (with a Name); Activate; Re-key; Locate (Name, State Active)',
    byNameAndState,
  );
  // [rotation/locate-by-rotate-name-and-rotate-latest]
  // After a Re-key, the Rotate Name and Rotate Latest find the new key and nothing else.
  // KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0); Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Locate
  // (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <RotateName>
  //         <RotateNameValue type="TextString" value="$NAME_0"/>
  //         <RotateNameType type="Enumeration" value="UninterpretedTextString"/>
  //       </RotateName>
  //       <RotateLatest type="Boolean" value="true"/>
  //     </Attributes>
  //   </RequestPayload>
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
  // [rotation/batch-decrypt-with-ephemeral-then]
  // Data go from one key to another without leaving the server: the Decrypt, which is Ephemeral,
  // does not give them, and the Encrypt of the same message takes them.
  // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in
  // 3.0); Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Data Enumeration (11.13).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <BatchCount type="Integer" value="2"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Decrypt"/>
  //       <Ephemeral type="Boolean" value="true"/>
  //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
  //       <RequestPayload>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //         <CryptographicParameters>
  //           <BlockCipherMode type="Enumeration" value="GCM"/>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <RandomIV type="Boolean" value="true"/>
  //           <TagLength type="Integer" value="16"/>
  //         </CryptographicParameters>
  //         <Data type="ByteString" value="(22 bytes)"/>
  //         <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //         <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
  //       </RequestPayload>
  //     </BatchItem>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Encrypt"/>
  //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
  //       <RequestPayload>
  //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //         <CryptographicParameters>
  //           <BlockCipherMode type="Enumeration" value="GCM"/>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <RandomIV type="Boolean" value="true"/>
  //           <TagLength type="Integer" value="16"/>
  //         </CryptographicParameters>
  //         <Data type="Enumeration" value="Decrypt"/>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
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

/** The objects `identifier` links to as its replacement, or as the one it replaced. */
async function linksOf(s: Session, identifier: string, kind: number): Promise<string[] | null> {
  const tag = kit.linkTag(s, kind);
  const found = await kit.attributes(s, identifier, [tag]);
  if (found === null) {
    return null;
  }
  const linked: string[] = [];
  for (const item of found) {
    if (item.tag === Tag.LINK) {
      if (kit.childEnumeration(item, Tag.LINK_TYPE) === kind) {
        const text = kit.childText(item, Tag.LINKED_OBJECT_IDENTIFIER);
        if (text !== null) {
          linked.push(text);
        }
      }
    } else if (item.tag === tag && item.getText() !== null) {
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
  // A server that has rotated a key links both ways, and only then is it of this check.
  const replacements = await linksOf(s, identifier, LinkType.REPLACEMENT_OBJECT_LINK);
  if (replacements === null) {
    return false;
  }
  const pending = replacements.map((one) => ({ before: identifier, following: one }));
  const seen = [identifier];
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { before, following } = next;
    if (seen.includes(following)) {
      continue;
    }
    const replaced = await linksOf(s, following, LinkType.REPLACED_OBJECT_LINK);
    if (replaced === null) {
      return false;
    }
    if (!replaced.includes(before)) {
      s.note(`${following} has no Link to ${before}, which it would replace: it is left as it was`);
      continue;
    }
    s.track(following);
    const more = await linksOf(s, following, LinkType.REPLACEMENT_OBJECT_LINK);
    if (more === null) {
      return false;
    }
    pending.push(...more.map((one) => ({ before: following, following: one })));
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
  // [rotation/replacement-links-written-by-the-client]
  // The server keeps the links that a client writes between a key and the one that takes its place.
  // KMIP: Link (4.31 in 2.0 and 2.1); Add Attribute (6.1.2).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="AddAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <NewAttribute>
  //       <Link>
  //         <LinkType type="Enumeration" value="ReplacementObjectLink"/>
  //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
  //       </Link>
  //     </NewAttribute>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Replacement links written by the client',
    'Replacement Object and Replaced Object',
    'Create two AES keys; Add Attribute (Link: Replacement Object) to the first ' +
      'and (Link: Replaced Object) to the second; Get Attributes (Link)',
    replacementLinks,
  );
  // [rotation/rotate-automatic-a-short-interval]
  // The server makes a new key by itself when the interval has passed, and links it to the old one.
  // KMIP: Rotate Automatic (4.48 in 2.1, 4.54 in 3.0); Rotate Interval (4.51 in 2.1, 4.57 in 3.0);
  // Rotate Generation (4.50 in 2.1, 4.56 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <RotateAutomatic type="Boolean" value="true"/>
  //       <RotateInterval type="Interval" value="3"/>
  //     </Attributes>
  //   </RequestPayload>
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
  // [rotation/quantum-safe-aes-128-for-13-years]
  // Asked for a key that a quantum computer must not break in 13 years, the server refuses one of
  // 128 bits, as the test case QS-M-2 of the KMIP Profiles expects. Without that, it makes it.
  // KMIP: Quantum Safe (4.45 in 2.0 and 2.1, 4.51 in 3.0); Protection Level (4.42 in 2.0 and 2.1,
  // 4.48 in 3.0); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="128"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ProtectionLevel type="Enumeration" value="High"/>
  //       <ProtectionPeriod type="Interval" value="409968000"/>
  //       <QuantumSafe type="Boolean" value="true"/>
  //     </Attributes>
  //   </RequestPayload>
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
  // [rotation/opaque-object-last-change-date-follows]
  // An object has a later Last Change Date after a Name is added to it.
  // KMIP: Last Change Date (4.29 in 2.0 and 2.1, 4.33 in 3.0); Opaque Object (2.3 in 2.0 and 2.1,
  // 2.2.3 in 3.0).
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
  //       <OpaqueDataValue type="ByteString" value="(64 bytes)"/>
  //     </OpaqueObject>
  //   </RequestPayload>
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
  s.track(created.uniqueIdentifier);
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
  const sent = await keepingConstraints(s, async () => {
    if (!(await setConstraints(s, 'Set Constraints', constraints))) return null;
    // 2.1 §6.1.52 says what the constraints are, not how a server applies
    // them: this row measures whether it refuses a Create that does not meet
    // them.
    return [await sendCreate(s, 128), await sendCreate(s, 256)] as const;
  });
  if (sent === null) {
    return false;
  }
  const [outside, inside] = sent;
  if (outside === null || inside === null) {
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
  // [rotation/protect-stop-date-past-it-encrypt]
  // A key encrypts before its Protect Stop Date, and is refused after it.
  // KMIP: Protect Stop Date (4.41 in 2.0 and 2.1, 4.47 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
  // 6.1.23 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ProtectStopDate type="DateTime" value="$NOW+10"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Protect Stop Date: past it, Encrypt is refused',
    '5 seconds after Create, 7 seconds later',
    'Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 ' + 'seconds; Encrypt',
    protectStopDate,
  );
  // [rotation/set-constraints-a-create-outside-them]
  // With a constraint of 256 bits, a Create of 128 is refused and one of 256 is done. Only with
  // --server-settings: it changes what every client gets.
  // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Constraints (7.7 in 2.1 and 3.0); Create
  // (6.1.8).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SetConstraints"/>
  //   <RequestPayload>
  //     <Constraints>
  //       <Constraint>
  //         <ObjectTypes>
  //           <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         </ObjectTypes>
  //         <Attributes>
  //           <CryptographicLength type="Integer" value="256"/>
  //         </Attributes>
  //       </Constraint>
  //     </Constraints>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Set Constraints: a Create outside them is refused',
    'symmetric keys of 256 bits only',
    'Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: ' +
      'Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create ' +
      '(AES-256); Set Constraints (those of before, none or else empty); Get Constraints',
    createOutsideConstraints,
    undefined,
    OF_THE_SERVER,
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
  // [rotation/application-specific-information-two]
  // A key keeps two of them, of two namespaces, given in one Create.
  // KMIP: Application Specific Information (4.4); Create (6.1.8).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString" value="one"/>
  //       </ApplicationSpecificInformation>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-verify"/>
  //         <ApplicationData type="TextString" value="the program's"/>
  //       </ApplicationSpecificInformation>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Application Specific Information: two instances in one Create',
    'two namespaces',
    'Create (AES-256, two Application Specific Information); Get Attributes',
    twoInstances,
  );
  // [rotation/application-specific-information-1024]
  // The server keeps 1024 characters of Application Data, whole.
  // KMIP: Application Specific Information (4.4); Create (6.1.8).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString"
  //             value="{&quot;policies&quot;:[],&quot;pad&quot;:&quot;xxx... (1054 characters)"/>
  //       </ApplicationSpecificInformation>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Application Specific Information: 1024 characters of Application Data',
    'a JSON text of 1024 characters',
    'Create (AES-256, Application Specific Information); Get Attributes',
    longData,
  );
  // [rotation/application-specific-information]
  // Given in the attributes that both keys share, both keys have it.
  // KMIP: Application Specific Information (4.4); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="CreateKeyPair"/>
  //   <RequestPayload>
  //     <CommonAttributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString" value="pair"/>
  //       </ApplicationSpecificInformation>
  //     </CommonAttributes>
  //     <PrivateKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-private"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Sign"/>
  //     </PrivateKeyAttributes>
  //     <PublicKeyAttributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0-public"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //     </PublicKeyAttributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Application Specific Information: in the common attributes of Create Key Pair',
    'RSA-2048',
    'Create Key Pair (Application Specific Information in the common attributes); ' +
      'Get Attributes of both keys',
    inKeyPair,
  );
  // [rotation/application-specific-information-kept]
  // A key that is registered with one keeps it.
  // KMIP: Application Specific Information (4.4); Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString" value="registered"/>
  //       </ApplicationSpecificInformation>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SymmetricKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         <CryptographicLength type="Integer" value="256"/>
  //       </KeyBlock>
  //     </SymmetricKey>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Application Specific Information: kept by Register',
    'an AES-256 key',
    'Register (Symmetric Key, Application Specific Information); Get Attributes',
    keptByRegister,
  );
  // [rotation/application-specific-information-re-key]
  // The key that takes the place of another has the one of the old key.
  // KMIP: Application Specific Information (4.4); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
  //         <ApplicationData type="TextString" value="rotated"/>
  //       </ApplicationSpecificInformation>
  //     </Attributes>
  //   </RequestPayload>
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
