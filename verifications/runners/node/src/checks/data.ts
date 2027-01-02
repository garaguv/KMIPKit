// What a program does with the envelope besides sealing: the columns of a
// database, the index to find them by (docs/field-encryption.md,
// docs/blind-index.md), and a secret of its configuration read from the server
// (docs/config-secrets.md).
//
// The counterpart of verifications/runners/rust/src/checks/data.rs: the same checks, in
// the same order, with the same rows, variants and texts.

import type { Client, Envelope } from 'kmipkit';
import {
  Attributes,
  BlindIndex,
  CryptographicUsageMask,
  KeyFormatType,
  LocateRequest,
  ObjectType,
  RegisterRequest,
  RevocationReasonCode,
  State,
  Tag,
} from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import * as kit from '../kit.ts';
import { checked, ensure, kmsKey, need, NEEDS, refused, step, Stop } from './envelope.ts';
import { passwordObject } from './objects.ts';

const COLUMN = Buffer.from('users.iban');
const IBAN = Buffer.from('ES9121000418450200051332');

// ---- Columns -------------------------------------------------------------------

const oneColumn = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  const sealed = await step(s, 'Seal', (c) => envelope.seal(c, IBAN, COLUMN));
  const opened = await step(s, 'Open', (c) => envelope.open(c, sealed, COLUMN));
  ensure(s, opened.equals(IBAN), 'the value read is not the one written');
  await refused(s, 'Open in another column', (c) =>
    envelope.open(c, sealed, Buffer.from('users.phone')),
  );
});

const columnMoved = checked(async (s, envelopeWith) => {
  const [oldKey, newKey] = [await kmsKey(s), await kmsKey(s)];
  // While they are moved, the program reads both and writes the new.
  const [before, during, after] = [
    envelopeWith(oldKey),
    envelopeWith(newKey, { accept: [oldKey] }),
    envelopeWith(newKey),
  ];
  const sealed = await step(s, 'Seal', (c) => before.seal(c, IBAN, COLUMN));
  let opened = await step(s, 'Open with either key', (c) => during.open(c, sealed, COLUMN));
  ensure(s, opened.equals(IBAN), 'the value read is not the one written');
  const moved = await step(s, 'Rewrap', (c) => before.rewrap(c, sealed, newKey));
  opened = await step(s, 'Open with the new key', (c) => after.open(c, moved, COLUMN));
  ensure(s, opened.equals(IBAN), 'the value moved is not the one written');
});

// ---- The blind index -------------------------------------------------------------

function openIndex(s: Session, envelope: Envelope, sealed: Buffer): Promise<BlindIndex> {
  return step(s, 'Open the key of the index', (c) => BlindIndex.open(envelope, c, sealed, COLUMN));
}

const indexTwice = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  const sealed = await step(s, 'Make the key of the index', (c) =>
    BlindIndex.newKeyForAnyColumn(envelope, c),
  );
  using one = await openIndex(s, envelope, sealed);
  using again = await openIndex(s, envelope, sealed);
  const bytes = Buffer.from([0x61, 0, 0xff]);
  const value = one.fingerprint(bytes);
  ensure(s, value.length === 64, `a fingerprint of ${value.length} characters, not 64`);
  ensure(s, again.fingerprint(bytes) === value, 'the same value has two fingerprints');
  ensure(s, one.fingerprint('a') !== value, 'two values have the same fingerprint');
});

const indexMoved = checked(async (s, envelopeWith) => {
  const [oldKey, newKey] = [await kmsKey(s), await kmsKey(s)];
  const [old, fresh] = [envelopeWith(oldKey), envelopeWith(newKey)];
  const sealed = await step(s, 'Make the key of the index', (c) =>
    BlindIndex.newKeyForAnyColumn(old, c),
  );
  const moved = await step(s, 'Rewrap', (c) => old.rewrap(c, sealed, newKey));
  using before = await openIndex(s, old, sealed);
  using after = await openIndex(s, fresh, moved);
  ensure(
    s,
    before.fingerprint(IBAN) === after.fingerprint(IBAN),
    'the fingerprint is another with the key moved',
  );
});

// ---- Secrets -----------------------------------------------------------------------

const PASSWORD = Buffer.from('contraseña de la base de datos');

/** A password in the server, and its name. */
async function secret(s: Session): Promise<[identifier: string, name: string]> {
  const name = s.newName();
  const request = new RegisterRequest({
    objectType: ObjectType.SECRET_DATA,
    attributes: new Attributes()
      .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
      .addName(name),
    object: passwordObject(KeyFormatType.RAW, PASSWORD),
  });
  const { uniqueIdentifier } = need(await s.go('Register', request));
  s.track(uniqueIdentifier);
  return [String(uniqueIdentifier), name];
}

async function isThePassword(s: Session, identifier: string): Promise<void> {
  const read = need(await kit.bytesOf(s, identifier, ObjectType.SECRET_DATA));
  ensure(s, read.equals(PASSWORD), 'the secret read is not the one registered');
}

const byName = checked(async (s) => {
  const [, name] = await secret(s);
  const request = new LocateRequest({ attributes: new Attributes().addName(name) });
  const found = need(await s.go('Locate', request)).uniqueIdentifiers ?? [];
  ensure(s, found.length === 1, `Locate found ${found.length} objects of a name that one has`);
  await isThePassword(s, String(found[0]));
});

const byIdentifier = checked(async (s) => {
  const [identifier] = await secret(s);
  await isThePassword(s, identifier);
});

/** The secret cannot be used, and why. */
class Unusable extends Error {}

/** What docs/node/keys.md gives to copy, but for what is of the text. */
async function readAsTheGuide(client: Client, name: string): Promise<Buffer> {
  const ids = (await client.locate({ name })).uniqueIdentifiers ?? [];
  if (ids.length !== 1) throw new Unusable(`the KMS has ${ids.length} objects with that name`);
  const read = await client.getAttributes(ids[0]!, { attributeReferences: [Tag.STATE] });
  if (read.unreadAttributes.some(({ tag }) => tag === Tag.STATE)) {
    throw new Unusable('its state cannot be read');
  }
  const state = read.attributes.get(Tag.STATE)?.getEnumeration();
  if (state !== undefined && state !== State.PRE_ACTIVE && state !== State.ACTIVE) {
    throw new Unusable('it was revoked or destroyed');
  }
  return (await client.get(ids[0]!)).object.keyBytes(client.version);
}

const revoked = checked(async (s) => {
  const [identifier, name] = await secret(s);
  const reason = RevocationReasonCode.CESSATION_OF_OPERATION;
  if (!(await kit.activate(s, identifier)) || !(await kit.revoke(s, identifier, reason))) {
    throw new Stop();
  }
  try {
    await step(s, 'read the secret', (c) => readAsTheGuide(c, name));
  } catch (error) {
    if (!(error instanceof Unusable)) throw error;
    ensure(
      s,
      error.message.includes('revoked'),
      `it is refused, and not for being revoked: ${error.message}`,
    );
    return;
  }
  s.failWrong('the secret that was revoked was read');
  throw new Stop();
});

export async function run(s: Session): Promise<void> {
  // [data-field-encryption/a-value-opens-in-its-column-and-in-no]
  // A value that is encrypted for a column is decrypted for it, and is refused if it is moved to
  // another one.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    Area.FIELDS,
    'Columns: a value opens in its column and in no other',
    'a text in users.iban',
    'Create; Activate; Encrypt; Decrypt (twice)',
    oneColumn,
    undefined,
    NEEDS,
  );
  // [data-field-encryption/values-moved-to-another-kms-key]
  // Values of the old key and of the new one are decrypted after the column moves to another key of
  // the KMS.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    Area.FIELDS,
    'Columns: values moved to another KMS key',
    'a value of the old key, and one of the new',
    'Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt',
    columnMoved,
    undefined,
    NEEDS,
  );
  // [data-blind-index/a-new-key-opened-twice]
  // The same value has the same fingerprint when the key of the index is opened again, and another
  // value has another.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    Area.BLIND_INDEX,
    'Blind index: a new key, opened twice',
    'the bytes 61 00 ff, and 61',
    'Create; Activate; Encrypt; Decrypt (twice)',
    indexTwice,
    undefined,
    NEEDS,
  );
  // [data-blind-index/its-key-moved-to-another-kms-key]
  // The fingerprints do not change when the key of the index is protected by another key of the
  // KMS.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    Area.BLIND_INDEX,
    'Blind index: its key moved to another KMS key',
    'the fingerprints do not change',
    'Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt ' +
      '(twice)',
    indexMoved,
    undefined,
    NEEDS,
  );
  // [data-secrets/one-by-its-name]
  // A setting that names a secret by its Name has the value of the KMS.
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
    Area.SECRETS,
    'Secrets: one by its Name',
    'a password',
    'Register (Secret Data, Name); Locate (Name); Get',
    byName,
    undefined,
    ['Register', 'Locate', 'Get'],
  );
  // [data-secrets/one-by-its-identifier]
  // A setting that names a secret by its identifier has the value of the KMS.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.SECRETS,
    'Secrets: one by its identifier',
    'a password',
    'Register (Secret Data, Name); Get',
    byIdentifier,
    undefined,
    ['Register', 'Get'],
  );
  // [data-secrets/a-revoked-one-is-refused]
  // A secret that was revoked is not given, and the error says why.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="State"/>
  //   </RequestPayload>
  await s.check(
    Area.SECRETS,
    'Secrets: a revoked one is refused',
    'a password',
    'Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)',
    revoked,
    undefined,
    ['Register', 'Activate', 'Revoke', 'Locate', 'Get Attributes'],
  );
}
