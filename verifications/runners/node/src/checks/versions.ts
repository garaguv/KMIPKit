// What each KMIP version defines of its own.
//
// The counterpart of verifications/runners/rust/src/checks/versions.rs: the same
// checks, in the same order, with the same rows, variants and texts.
//
// Every other check runs in each version too, in the forms of that version (a
// Name is a structure in 2.x and a Text String in 3.0; the library writes the
// one that is due). Here is what those do not say:
//
// - every version: that what the server says in a version is of that version,
//   and the two things KMIP does with other means since 3.0, the links and the
//   groups;
// - since 2.1: the requests a client leaves pending, the defaults read back and
//   what a rotation does to the key it replaces. The other additions of 2.1
//   (Ping, Set Constraints, the Rotate attributes) are with their operation or
//   attribute;
// - 3.0: the seven operations it adds, users, groups and credentials, its
//   attributes, references by name and key encapsulation.
//
// In a version that does not have a thing the check sends nothing, and its
// outcome is "not in this version".

import {
  cryptographicParameters,
  AsynchronousIndicator,
  Attributes,
  CertificateType,
  CreateCredentialRequest,
  CreateGroupRequest,
  CreateKeyPairRequest,
  CreateRequest,
  CreateUserRequest,
  CredentialType,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  DeactivateRequest,
  DeactivationReasonCode,
  DecapsulateRequest,
  EncapsulateRequest,
  EncryptRequest,
  GetAttributesRequest,
  GetRequest,
  HashingAlgorithm,
  Id,
  Item,
  ItemType,
  KemAlgorithm,
  KeyFormatType,
  KmipError,
  LinkType,
  LocateRequest,
  ObjectClass,
  ObjectType,
  ObliterateRequest,
  Operation,
  OtpAlgorithm,
  PaddingMethod,
  PollRequest,
  ProcessRequest,
  QueryAsynchronousRequestsRequest,
  QueryFunction,
  SignRequest,
  SignatureVerifyRequest,
  State,
  Status,
  Tag,
  ValidityIndicator,
  Version,
} from 'kmipkit';
import { setTimeout as sleep } from 'node:timers/promises';
import * as kit from '../kit.ts';
import * as local from '../local.ts';

import { Area } from '../catalogue.ts';
import { type Session, versionLabel } from '../harness.ts';
import { CIPHER_USAGE } from '../kit.ts';
import { serverSignature, SPKI, validityText } from './algorithms.ts';
import {
  createAes,
  expectInvalid,
  expectLink,
  gcm,
  keepingDefaults,
  OF_THE_SERVER,
  query,
  setDefaults,
} from './operations.ts';

const AREA = Area.VERSION;
const OP = Area.OPERATION;
const SIGN = CryptographicUsageMask.SIGN;
const VERIFY = CryptographicUsageMask.VERIFY;

/**
 * Ends the check in a version before `first`, which does not have
 * `what`.
 */
export function since(s: Session, first: number, what: string): boolean {
  if (s.version < first) {
    return s.failNotInVersion(`${what} does not exist in KMIP ${versionLabel(s.version)}`);
  }
  return true;
}

// ---- Every version --------------------------------------------------------------
const SINCE_2_1 = [
  Operation.PING,
  Operation.PROCESS,
  Operation.QUERY_ASYNCHRONOUS_REQUESTS,
  Operation.SET_CONSTRAINTS,
  Operation.GET_CONSTRAINTS,
  Operation.SET_DEFAULTS,
];
const SINCE_3_0 = [
  Operation.CREATE_CREDENTIAL,
  Operation.CREATE_GROUP,
  Operation.CREATE_USER,
  Operation.DEACTIVATE,
  Operation.DECAPSULATE,
  Operation.ENCAPSULATE,
  Operation.OBLITERATE,
];
const OBJECT_TYPES_SINCE_3_0: readonly number[] = [
  ObjectType.USER,
  ObjectType.GROUP,
  ObjectType.PASSWORD_CREDENTIAL,
  ObjectType.DEVICE_CREDENTIAL,
  ObjectType.ONE_TIME_PASSWORD_CREDENTIAL,
  ObjectType.HASHED_PASSWORD_CREDENTIAL,
];

async function operationsOfTheVersion(s: Session): Promise<boolean> {
  const answer = await query(s, 'Query', [QueryFunction.QUERY_OPERATIONS]);
  if (answer === null) {
    return false;
  }
  const later: Operation[] = [];
  if (s.version < Version.V2_1) {
    later.push(...SINCE_2_1);
  }
  if (s.version < Version.V3_0) {
    later.push(...SINCE_3_0);
  }
  const listed = answer.operations || [];
  const wrong = listed
    .filter((one) => later.includes(one))
    .map((one) => s.enumName(Tag.OPERATION, one));
  s.note(`${listed.length} operations listed`);
  return (
    s.ensure(listed.length > 0, 'no operations') &&
    s.ensure(
      wrong.length === 0,
      `lists operations KMIP ${versionLabel(s.version)} does not have: ` + wrong.join(', '),
    )
  );
}

async function objectTypesOfTheVersion(s: Session): Promise<boolean> {
  const answer = await query(s, 'Query', [QueryFunction.QUERY_OBJECTS]);
  if (answer === null) {
    return false;
  }
  const later = s.version < Version.V3_0 ? OBJECT_TYPES_SINCE_3_0 : [];
  const listed = answer.objectTypes || [];
  const wrong = listed
    .filter((one) => later.includes(one))
    .map((one) => s.enumName(Tag.OBJECT_TYPE, one));
  s.note(`${listed.length} object types listed`);
  return (
    s.ensure(listed.length > 0, 'no object types') &&
    s.ensure(
      wrong.length === 0,
      `lists object types KMIP ${versionLabel(s.version)} does not have: ` + wrong.join(', '),
    )
  );
}

async function attributesOfTheVersion(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const answer = await s.go(
    'Get Attributes',
    new GetAttributesRequest({ uniqueIdentifier: identifier }),
  );
  if (answer === null) {
    return false;
  }
  if (answer.unreadAttributes.length > 0) {
    const unread = answer.unreadAttributes.map((item) => s.tagLabel(item.tag)).join(', ');
    s.note(`could not be read: ${unread}`);
  }
  const count = answer.attributes.length;
  s.note(`${count} attributes read`);
  return s.ensure(count > 0, 'Get Attributes returns no attribute');
}

async function linksOfAPair(s: Session): Promise<boolean> {
  const pair = await kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  return (
    (await expectLink(s, private_, LinkType.PUBLIC_KEY_LINK, public_)) &&
    (await expectLink(s, public_, LinkType.PRIVATE_KEY_LINK, private_))
  );
}

async function objectsOfAGroup(s: Session): Promise<boolean> {
  let group: Item;
  if (s.version >= Version.V3_0) {
    const created = await createGroup(s);
    if (created === null) {
      return false;
    }
    group = Item.reference(Tag.GROUP_LINK, created);
  } else {
    group = Item.text(Tag.OBJECT_GROUP, s.newName());
  }
  const members = [];
  for (const _ of [...Array(2).keys()]) {
    const member = await createAes(s, 256, null, group);
    if (member === null) {
      return false;
    }
    members.push(member);
  }
  const outside = await kit.createAes(s, 256, CIPHER_USAGE);
  if (outside === null) {
    return false;
  }
  const located = await s.go('Locate', new LocateRequest({ attributes: new Attributes(group) }));
  if (located === null) {
    return false;
  }
  const found = (located.uniqueIdentifiers || []).map((one) => String(one));
  return s.ensure(
    found.length === 2 && members.every((one) => found.includes(one)) && !found.includes(outside),
    `Locate (the group) found ${found.length} objects, not the 2 in it`,
  );
}

async function getByName(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Name Reference')) {
    return false;
  }
  const name = s.newName();
  const identifier = await createAes(s, 256, name, null);
  if (identifier === null) {
    return false;
  }
  const got = await s.go('Get', new GetRequest({ uniqueIdentifier: Id.byName(name) }));
  if (got === null) {
    return false;
  }
  return s.ensure(
    got.uniqueIdentifier === identifier,
    `Get returned ${String(got.uniqueIdentifier)} for the Name of ${identifier}`,
  );
}

async function everyVersion(s: Session): Promise<void> {
  // [versions/query-operations-only-operations]
  // The server says only operations that exist in the version of KMIP of the request.
  // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Query"/>
  //   <RequestPayload>
  //     <QueryFunction type="Enumeration" value="QueryOperations"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Query Operations: only operations of the version',
    'the answer in this version',
    'Query (Query Operations)',
    operationsOfTheVersion,
  );
  // [versions/query-objects-only-object-types]
  // The server says only types of object that exist in the version of KMIP of the request.
  // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Query"/>
  //   <RequestPayload>
  //     <QueryFunction type="Enumeration" value="QueryObjects"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Query Objects: only object types of the version',
    'the answer in this version',
    'Query (Query Objects)',
    objectTypesOfTheVersion,
  );
  // The standard way, the library refuses an answer with an attribute the
  // version does not have, or has otherwise; the flexible way, it keeps
  // those apart and the check says which they are.
  // [versions/get-attributes-every-attribute-as]
  // Every attribute that the server gives of a key exists in the version of KMIP of the request,
  // and has the type that KMIP says.
  // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Get Attributes: every attribute as the version defines it',
    'all those of a symmetric key',
    'Create (AES-256); Get Attributes with no Attribute Reference',
    attributesOfTheVersion,
  );
  // [versions/links-link-2-0-2-1-an-attribute]
  // Each key of a pair says which is the other: with a Link in KMIP 2.x, and in 3.0 with an
  // attribute for each type of link.
  // KMIP: Link (4.31 in 2.0 and 2.1); Private Key Link (4.35.15 in 3.0); Public Key Link (4.35.16
  // in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="Link"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Links: Link (2.0, 2.1), an attribute for each type (3.0)',
    'between the keys of a pair',
    'Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)',
    linksOfAPair,
  );
  // [versions/groups-object-group-2-0-2-1-group-link-3]
  // Locate finds the two keys of a group and not the third: by an Object Group in KMIP 2.x, and in
  // 3.0 by a Group Link to a group that exists.
  // KMIP: Object Group (4.35 in 2.0 and 2.1); Group Link (4.35.7 in 3.0); Locate (6.1.27 in 2.0,
  // 6.1.28 in 2.1, 6.1.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <ObjectGroup type="TextString" value="$NAME_0"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Groups: Object Group (2.0, 2.1), Group Link (3.0)',
    'Locate finds the objects of a group',
    'Create two keys in a group and another outside (in 3.0, Create Group first); ' +
      'Locate (the group)',
    objectsOfAGroup,
  );
  // [versions/unique-identifier-a-name-reference-3-0]
  // In KMIP 3.0 an object can be asked for by its Name in the place of its identifier: Get gives
  // that object.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="NameReference" value="$NAME_0"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Unique Identifier: a Name Reference (3.0)',
    'Get of an object by its Name',
    'Create (AES-256, Name); Get (Unique Identifier: a Name Reference)',
    getByName,
  );
}

// ---- Since KMIP 2.1 -------------------------------------------------------------
/**
 * Create with the Asynchronous Indicator Mandatory: the name of the key
 * and the Asynchronous Correlation Value of the pending request.
 */
async function pendingCreate(s: Session): Promise<[string, Buffer] | null> {
  let created;
  const client = await s.client();
  if (client === null) {
    return null;
  }
  const name = s.newName();
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addName(name)
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  const request = new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes });
  // An answer Operation Pending is what the check wants: it does not go
  // through Session.go().
  try {
    created = await client.send(request, { asynchronous: AsynchronousIndicator.MANDATORY });
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.kind === Status.PENDING) {
      return [name, error.correlationValue];
    }
    if (error.isConnectionFailure) {
      await s.reconnect();
    }
    s.failStep('Create (asynchronous)', error);
    return null;
  }
  s.track(created.uniqueIdentifier);
  s.failWrong(
    'the server performed the request synchronously, with no Asynchronous ' + 'Correlation Value',
  );
  return null;
}

/**
 * Waits for a pending Create with Poll and tracks its key, found by its
 * name, whatever Poll says. The last answer must be that of the Create
 * (KMIP 2.1 §6.1.38), with the same key. Gives how many times Poll said it
 * was still pending.
 */
export async function finish(
  s: Session,
  name: string,
  correlation: Buffer,
): Promise<number | null> {
  let pending = 0;
  let unfinished = false;
  let created: [number, string] | null = null;
  for (;;) {
    const client = await s.client();
    if (client === null) break;
    try {
      const fields =
        (await client.send(new PollRequest({ asynchronousCorrelationValue: correlation })))
          .fields || [];
      const made = kit.itemsGet(fields, Tag.OBJECT_TYPE);
      const objectType = made !== null ? made.getEnumeration() : null;
      const identifier = kit.itemText(kit.itemsGet(fields, Tag.UNIQUE_IDENTIFIER));
      if (objectType !== null && identifier !== null) {
        created = [objectType, identifier];
      } else {
        s.failLibrary(
          'Poll',
          'the response is not that of the Create: it has no Object Type or no Unique ' +
            'Identifier',
        );
      }
      break;
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      if (error.kind !== Status.PENDING || pending >= 20) {
        unfinished = error.kind === Status.PENDING;
        if (error.isConnectionFailure) {
          await s.reconnect();
        }
        s.failStep('Poll', error);
        break;
      }
    }
    pending += 1;
    await sleep(250);
  }
  const found = await s.go(
    'Locate',
    new LocateRequest({ attributes: new Attributes().addName(name) }),
  );
  if (unfinished || found === null) {
    // The key may be there, or be made later: it is reported as left
    // behind, by its name.
    s.leave(name);
  }
  if (found === null) {
    return null;
  }
  const identifiers = found.uniqueIdentifiers || [];
  const own = await kit.trackNamed(s, identifiers.map(String), name);
  if (
    created === null ||
    !s.ensure(
      identifiers.length === 1,
      `Poll ended, and Locate finds ${identifiers.length} keys with the Name`,
    )
  ) {
    return null;
  }
  const [objectType, identifier] = created;
  if (
    !s.ensure(
      objectType === ObjectType.SYMMETRIC_KEY && identifier === identifiers[0]!,
      `Poll answers with the ${s.enumName(Tag.OBJECT_TYPE, objectType)} ${identifier}, ` +
        `and the key created is ${String(identifiers[0])}`,
    )
  ) {
    return null;
  }
  if (
    !s.ensure(
      own.includes(identifier),
      'Get Attributes does not give the key that Poll answers with the Name it was created with',
    )
  ) {
    return null;
  }
  return pending;
}

async function pendingCreateIsListed(s: Session): Promise<boolean> {
  if (!since(s, Version.V2_1, 'Query Asynchronous Requests')) {
    return false;
  }
  const made = await pendingCreate(s);
  if (made === null) {
    return false;
  }
  const [name, correlation] = made;
  const wanted = Item.structure(
    Tag.ASYNCHRONOUS_CORRELATION_VALUES,
    Item.bytes(Tag.ASYNCHRONOUS_CORRELATION_VALUE, correlation),
  );
  const listed = await s.go(
    'Query Asynchronous Requests',
    new QueryAsynchronousRequestsRequest({ asynchronousCorrelationValues: wanted }),
  );
  // The Create is finished whatever happened, and a failure there counts
  // before that of the query.
  const failure = s.setAside();
  if ((await finish(s, name, correlation)) === null) {
    return false;
  }
  if (!s.putBack(failure) || listed === null) {
    return false;
  }
  const requests = listed.asynchronousRequests || [];
  const found =
    requests.find((one) =>
      local.same(kit.childBytes(one, Tag.ASYNCHRONOUS_CORRELATION_VALUE), correlation),
    ) ?? null;
  return s.ensure(
    kit.childEnumeration(found, Tag.OPERATION) === Operation.CREATE,
    `${requests.length} requests are listed, none of them the pending Create`,
  );
}

async function processPendingCreate(s: Session): Promise<boolean> {
  if (!since(s, Version.V2_1, 'Process')) {
    return false;
  }
  const made = await pendingCreate(s);
  if (made === null) {
    return false;
  }
  const [name, correlation] = made;
  await s.go('Process', new ProcessRequest({ asynchronousCorrelationValue: correlation }));
  // As above: a failure to finish counts first.
  const failure = s.setAside();
  const pending = await finish(s, name, correlation);
  if (pending === null || !s.putBack(failure)) {
    return false;
  }
  return s.ensure(pending === 0, 'Poll answers Operation Pending after Process');
}

async function defaultsAreReturned(s: Session): Promise<boolean> {
  const length = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256);
  const defaults = Item.structure(
    Tag.DEFAULTS_INFORMATION,
    Item.structure(
      Tag.OBJECT_DEFAULTS,
      Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
      Item.structure(Tag.ATTRIBUTES, length),
    ),
  );
  const answer = await keepingDefaults(s, async () =>
    (await setDefaults(s, 'Set Defaults', defaults))
      ? query(s, 'Query', [QueryFunction.QUERY_DEFAULTS_INFORMATION])
      : null,
  );
  if (answer === null) {
    return false;
  }
  const information = answer.defaultsInformation;
  let found = false;
  for (const one of information !== null ? information.children(Tag.OBJECT_DEFAULTS) : []) {
    const attributes = one.child(Tag.ATTRIBUTES);
    const several = one.child(Tag.OBJECT_TYPES);
    const types = [
      ...one.children(Tag.OBJECT_TYPE),
      ...(several !== null ? several.children(Tag.OBJECT_TYPE) : []),
    ];
    found =
      found ||
      (types.some((of) => of.getEnumeration() === ObjectType.SYMMETRIC_KEY) &&
        attributes !== null &&
        kit.itemsContain([...attributes], length));
  }
  return s.ensure(found, 'Query Defaults Information does not return the default that was set');
}

async function replacedKeyIsNotTheLatest(s: Session): Promise<boolean> {
  if (!since(s, Version.V2_1, 'Rotate Latest')) {
    return false;
  }
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const replacement = await kit.reKey(s, identifier);
  if (replacement === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.ROTATE_LATEST);
  if (found instanceof kit.Failed) {
    return false;
  }
  if (found !== null) {
    s.note('the replaced key has the attribute');
  } else {
    s.note('the replaced key has no Rotate Latest');
  }
  if (
    !s.ensure(
      found === null || found.getBoolean() !== true,
      'Rotate Latest is true on a key that has a replacement',
    )
  ) {
    return false;
  }
  // A server without the attribute does not say which is the latest.
  const latest = await kit.attribute(s, replacement, Tag.ROTATE_LATEST);
  if (latest instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    latest !== null && latest.getBoolean() === true,
    'Rotate Latest is not true on the replacement either',
  );
}

async function since21(s: Session): Promise<void> {
  // [operations/query-asynchronous-requests/a-pending-create-is-listed]
  // A Create that the server left for later is in its list, by the value it gave, and Poll gives
  // its answer.
  // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0); Poll (6.1.36 in 2.0, 6.1.38
  // in 2.1, 6.1.45 in 3.0).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Create"/>
  //       <RequestPayload>
  //         <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         <Attributes>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <CryptographicLength type="Integer" value="256"/>
  //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //           <Name>
  //             <NameValue type="TextString" value="$NAME_0"/>
  //             <NameType type="Enumeration" value="UninterpretedTextString"/>
  //           </Name>
  //         </Attributes>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    OP,
    'Query Asynchronous Requests',
    'a pending Create is listed',
    'Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its ' +
      'Asynchronous Correlation Value); Poll, whose answer must be that of the Create',
    pendingCreateIsListed,
  );
  // [operations/process/a-pending-create]
  // A Create that the server left for later is done when Process asks for it: Poll gives its answer
  // at once.
  // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Create"/>
  //       <RequestPayload>
  //         <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         <Attributes>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <CryptographicLength type="Integer" value="256"/>
  //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //           <Name>
  //             <NameValue type="TextString" value="$NAME_0"/>
  //             <NameType type="Enumeration" value="UninterpretedTextString"/>
  //           </Name>
  //         </Attributes>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    OP,
    'Process',
    'a pending Create',
    'Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must ' +
      'be that of the Create, and not Operation Pending',
    processPendingCreate,
  );
  // [operations/set-defaults/query-defaults-information-returns]
  // Query says the default that was set, and after the check those of before. Only with
  // --server-settings: it changes what every client gets.
  // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47
  // in 3.0); Defaults Information (7.7 in 2.0, 7.11 in 2.1, 7.12 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SetDefaults"/>
  //   <RequestPayload>
  //     <DefaultsInformation>
  //       <ObjectDefaults>
  //         <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         <Attributes>
  //           <CryptographicLength type="Integer" value="256"/>
  //         </Attributes>
  //       </ObjectDefaults>
  //     </DefaultsInformation>
  //   </RequestPayload>
  await s.check(
    OP,
    'Set Defaults',
    'Query Defaults Information returns them',
    'Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, ' +
      'Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of ' +
      'before, or none); Query (Query Defaults Information)',
    defaultsAreReturned,
    undefined,
    OF_THE_SERVER,
  );
  // [attributes/rotate-latest]
  // After a Re-key, Rotate Latest is true on the new key and not on the one it takes the place of.
  // KMIP: Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="RotateLatest"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Rotate Latest',
    'not true on the key that was replaced',
    'Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key',
    replacedKeyIsNotTheLatest,
  );
}

// ---- KMIP 3.0: Deactivate, Obliterate -------------------------------------------
async function queryCredentialInformation(s: Session): Promise<boolean> {
  return (
    since(s, Version.V3_0, 'Query Credential Information') &&
    (await query(s, 'Query', [QueryFunction.QUERY_CREDENTIAL_INFORMATION])) !== null
  );
}

async function deactivateActive(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Deactivate')) {
    return false;
  }
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  if (
    (await s.go('Deactivate', new DeactivateRequest({ uniqueIdentifier: identifier }))) === null
  ) {
    return false;
  }
  return await kit.expectState(s, identifier, State.DEACTIVATED);
}

async function deactivationReasonIsKept(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Deactivation Reason')) {
    return false;
  }
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const reason = Item.structure(
    Tag.DEACTIVATION_REASON,
    Item.enumeration(Tag.DEACTIVATION_REASON_CODE, DeactivationReasonCode.USAGE_LIMIT),
    Item.text(Tag.DEACTIVATION_MESSAGE, 'kmipkit interoperability test'),
  );
  const request = new DeactivateRequest({
    uniqueIdentifier: identifier,
    deactivationReason: reason,
  });
  if ((await s.go('Deactivate', request)) === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.DEACTIVATION_REASON);
  if (found instanceof kit.Failed) {
    return false;
  }
  const code = kit.childEnumeration(found, Tag.DEACTIVATION_REASON_CODE);
  return s.ensure(
    code === DeactivationReasonCode.USAGE_LIMIT,
    'Get Attributes does not return the Deactivation Reason that was given',
  );
}

async function obliteratePreActive(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Obliterate')) {
    return false;
  }
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  if (
    (await s.go('Obliterate', new ObliterateRequest({ uniqueIdentifier: identifier }))) === null
  ) {
    return false;
  }
  if (!((await kit.attribute(s, identifier, Tag.STATE)) instanceof kit.Failed)) {
    return s.failWrong('Get Attributes still answers for the object after Obliterate');
  }
  if (!s.wasRefused()) {
    return false;
  }
  // The refusal is what the check expects.
  const reason = s.refusalReason();
  s.forgive();
  s.note(`Get Attributes after Obliterate: ${reason}`);
  return s.ensure(
    reason === 'Object Not Found' || reason === 'Item Not Found',
    `the object is refused with ${reason}, not as one that is not there`,
  );
}

async function retirement(s: Session): Promise<void> {
  // [operations/query/query-credential-information]
  // The server says which credentials it takes.
  // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Query"/>
  //   <RequestPayload>
  //     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Query',
    'Query Credential Information',
    'Query with Query Credential Information',
    queryCredentialInformation,
  );
  // [operations/deactivate/an-active-key]
  // An Active key is Deactivated after it, with no reason given.
  // KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Deactivate"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Deactivate',
    'an Active key',
    'Create; Activate; Deactivate with no Deactivation Reason; Get Attributes ' + '(State)',
    deactivateActive,
  );
  // [attributes/deactivation-reason]
  // The key keeps the reason that the Deactivate gave.
  // KMIP: Deactivation Reason (4.21 in 3.0); Deactivate (6.1.14 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Deactivate"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <DeactivationReason>
  //       <DeactivationReasonCode type="Enumeration" value="UsageLimit"/>
  //       <DeactivationMessage type="TextString" value="kmipkit interoperability test"/>
  //     </DeactivationReason>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Deactivation Reason',
    'set by the server: the one Deactivate gave',
    'Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get ' +
      'Attributes (Deactivation Reason)',
    deactivationReasonIsKept,
  );
  // [operations/obliterate/a-pre-active-key]
  // After it nothing is left of the key: Get Attributes does not find it, as it finds the record of
  // one that was destroyed.
  // KMIP: Obliterate (6.1.41 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Obliterate"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Obliterate',
    'a Pre-Active key',
    'Create; Obliterate; Get Attributes (State), which must not find the object',
    obliteratePreActive,
  );
}

// ---- KMIP 3.0: credentials, users, groups ---------------------------------------
/** Create Credential. */
async function createCredential(
  s: Session,
  credentialType: number,
  credential: Item,
): Promise<string | null> {
  const created = await s.go(
    'Create Credential',
    new CreateCredentialRequest({ credentialType, credential }),
  );
  if (created === null) {
    return null;
  }
  s.trackSystem(created.uniqueIdentifier);
  return String(created.uniqueIdentifier);
}

/**
 * Create Credential: a password nobody else has, of no use after the
 * check.
 */
async function createPassword(s: Session): Promise<string | null> {
  return await createCredential(
    s,
    CredentialType.PASSWORD,
    Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, s.newName())),
  );
}

/** Create Group, with a name. */
async function createGroup(s: Session): Promise<string | null> {
  const attributes = new Attributes().addName(s.newName());
  const created = await s.go('Create Group', new CreateGroupRequest({ attributes }));
  if (created === null) {
    return null;
  }
  s.trackSystem(created.uniqueIdentifier);
  return String(created.uniqueIdentifier);
}

/** Create User, with a name and this credential. */
async function createUser(s: Session, credential: string): Promise<string | null> {
  const link = Item.reference(Tag.CREDENTIAL_LINK, credential);
  const attributes = new Attributes().addName(s.newName()).addItem(link);
  const created = await s.go('Create User', new CreateUserRequest({ attributes }));
  if (created === null) {
    return null;
  }
  s.trackSystem(created.uniqueIdentifier);
  return String(created.uniqueIdentifier);
}

/** Fails unless the Object Type of `identifier` is `expected`. */
async function expectType(s: Session, identifier: string, expected: number): Promise<boolean> {
  const found = await kit.attribute(s, identifier, Tag.OBJECT_TYPE);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    found !== null && found.getEnumeration() === expected,
    `the Object Type is not ${s.enumName(Tag.OBJECT_TYPE, expected)}`,
  );
}

/** One kind of credential, and how to build one. */
interface Credential {
  row: string;
  variant: string;
  credentialType: number;
  objectType: number;
  build: () => Item;
}

function passwordCredential(): Item {
  // Not a credential of anybody: the server destroys it with the check.
  return Item.structure(
    Tag.PASSWORD_CREDENTIAL,
    Item.text(Tag.PASSWORD, 'kmipkit-interop-password'),
  );
}

// NOSONAR
function deviceCredential(): Item {
  return Item.structure(
    Tag.DEVICE_CREDENTIAL,
    Item.text(Tag.DEVICE_SERIAL_NUMBER, 'kmipkit-interop-serial'),
    Item.text(Tag.DEVICE_IDENTIFIER, 'kmipkit-interop-device'),
    Item.text(Tag.NETWORK_IDENTIFIER, 'kmipkit-interop-network'),
    Item.text(Tag.MACHINE_IDENTIFIER, 'kmipkit-interop-machine'),
    Item.text(Tag.MEDIA_IDENTIFIER, 'kmipkit-interop-media'),
  );
}

function otpCredential(): Item {
  return Item.structure(
    Tag.OTP_CREDENTIAL,
    Item.enumeration(Tag.OTP_ALGORITHM, OtpAlgorithm.TOTP),
    Item.enumeration(Tag.OTP_DIGEST, CryptographicAlgorithm.HMAC_SHA1),
    Item.text(Tag.OTP_SERIAL, 'kmipkit-interop-otp'),
    Item.bytes(Tag.OTP_SEED, kit.kitBytes(40, 20)),
    Item.interval(Tag.OTP_INTERVAL, 30),
    Item.integer(Tag.OTP_DIGITS, 6),
  );
}

function hashedPasswordCredential(): Item {
  return Item.structure(
    Tag.HASHED_PASSWORD_CREDENTIAL,
    Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    Item.bytes(Tag.HASHED_USERNAME_PASSWORD, kit.kitBytes(41, 32)),
    Item.bytes(Tag.HASHED_PASSWORD_USERNAME, kit.kitBytes(42, 32)),
  );
}

const CREDENTIALS = [
  {
    row: 'Password Credential',
    variant: 'a password',
    credentialType: CredentialType.PASSWORD,
    objectType: ObjectType.PASSWORD_CREDENTIAL,
    build: passwordCredential,
  },
  {
    row: 'Device Credential',
    variant: 'a device',
    credentialType: CredentialType.DEVICE,
    objectType: ObjectType.DEVICE_CREDENTIAL,
    build: deviceCredential,
  },
  {
    row: 'One Time Password Credential',
    variant: 'a one time password (TOTP)',
    credentialType: CredentialType.ONE_TIME_PASSWORD,
    objectType: ObjectType.ONE_TIME_PASSWORD_CREDENTIAL,
    build: otpCredential,
  },
  {
    row: 'Hashed Password Credential',
    variant: 'a hashed password',
    credentialType: CredentialType.HASHED_PASSWORD,
    objectType: ObjectType.HASHED_PASSWORD_CREDENTIAL,
    build: hashedPasswordCredential,
  },
];

async function createOneCredential(s: Session, credential: Credential): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Create Credential')) {
    return false;
  }
  const identifier = await createCredential(s, credential.credentialType, credential.build());
  return identifier !== null && (await expectType(s, identifier, credential.objectType));
}

async function createCertificateCredential(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Create Credential')) {
    return false;
  }
  const der = local.ok(s, local.certificate(local.rsaKey(), 'kmipkit-interop-user'));
  if (der === null) {
    return false;
  }
  const certificate = Item.structure(
    Tag.CERTIFICATE,
    Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
    Item.bytes(Tag.CERTIFICATE_VALUE, der),
  );
  const identifier = await createCredential(s, CredentialType.CERTIFICATE, certificate);
  return identifier !== null && (await expectType(s, identifier, ObjectType.CERTIFICATE));
}

async function credentials(s: Session): Promise<void> {
  for (const credential of CREDENTIALS) {
    // [operations/create-credential/a-value]
    // The server makes the credential, which is an object of that type.
    // It makes 8 checks: Create Credential: a password | Password Credential: a password | Create
    // Credential: a device | Device Credential: a device | and more.
    // KMIP: Create Credential (6.1.9 in 3.0).
    // It sends, in KMIP 3.0, for Create Credential: a password (in the others change
    // CredentialType, DeviceCredential, DeviceIdentifier, DeviceSerialNumber,
    // HashedPasswordCredential and more):
    //   <Operation type="Enumeration" value="CreateCredential"/>
    //   <RequestPayload>
    //     <CredentialType type="Enumeration" value="Password"/>
    //     <Attributes/>
    //     <PasswordCredential>
    //       <Password type="TextString" value="kmipkit-interop-password"/>
    //     </PasswordCredential>
    //   </RequestPayload>
    await s.check(
      OP,
      'Create Credential',
      credential.variant,
      `Create Credential (${credential.row}); Get Attributes (Object Type)`,
      createOneCredential,
      credential,
    );
    s.also(Area.OBJECT_TYPE, credential.row);
  }
  // [operations/create-credential/a-certificate]
  // The server makes a credential of a certificate, which is an object.
  // KMIP: Create Credential (6.1.9 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="CreateCredential"/>
  //   <RequestPayload>
  //     <CredentialType type="Enumeration" value="Certificate"/>
  //     <Attributes/>
  //     <Certificate>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <CertificateValue type="ByteString" value="(bytes)"/>
  //     </Certificate>
  //   </RequestPayload>
  await s.check(
    OP,
    'Create Credential',
    'a certificate',
    'Create Credential (Certificate: X.509); Get Attributes (Object Type)',
    createCertificateCredential,
  );
}

async function userWithPassword(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Create User')) {
    return false;
  }
  const credential = await createPassword(s);
  const user = credential !== null ? await createUser(s, credential) : null;
  return user !== null && (await expectType(s, user, ObjectType.USER));
}

async function credentialLinkIsKept(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Credential Link')) {
    return false;
  }
  const credential = await createPassword(s);
  const user = credential !== null ? await createUser(s, credential) : null;
  if (user === null) {
    return false;
  }
  const found = await kit.attribute(s, user, Tag.CREDENTIAL_LINK);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    found !== null && found.getText() === credential,
    'Get Attributes does not return the link to the credential',
  );
}

async function groupWithName(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Create Group')) {
    return false;
  }
  const group = await createGroup(s);
  return group !== null && (await expectType(s, group, ObjectType.GROUP));
}

async function groupLinkIsKept(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Group Link')) {
    return false;
  }
  const group = await createGroup(s);
  if (group === null) {
    return false;
  }
  const key = await createAes(s, 256, null, Item.reference(Tag.GROUP_LINK, group));
  if (key === null) {
    return false;
  }
  const found = await kit.attribute(s, key, Tag.GROUP_LINK);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    found !== null && found.getText() === group,
    'Get Attributes does not return the link to the group',
  );
}

async function usersAndGroups(s: Session): Promise<void> {
  // [operations/create-user/with-a-password]
  // The server makes a user with that credential, which is an object of the type User.
  // It makes 2 checks: Create User | User.
  // KMIP: Create User (6.1.13 in 3.0).
  // It sends, in KMIP 3.0, for Create User:
  //   <Operation type="Enumeration" value="CreateUser"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <Name type="TextString" value="$NAME_0"/>
  //       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Create User',
    'with a password',
    'Create Credential (Password Credential); Create User (Name, Credential Link); ' +
      'Get Attributes (Object Type)',
    userWithPassword,
  );
  s.also(Area.OBJECT_TYPE, 'User');
  // [attributes/credential-link]
  // A user has the link to the credential it was made with.
  // KMIP: Create User (6.1.13 in 3.0); Credential Link (4.35.4 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="CreateUser"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <Name type="TextString" value="$NAME_0"/>
  //       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Credential Link',
    'set by the client when a user is created',
    'Create Credential (Password Credential); Create User (Name, Credential Link); ' +
      'Get Attributes (Credential Link)',
    credentialLinkIsKept,
  );
  // [operations/create-group/with-a-name]
  // The server makes a group, which is an object of the type Group.
  // It makes 2 checks: Create Group | Group.
  // KMIP: Create Group (6.1.10 in 3.0).
  // It sends, in KMIP 3.0, for Create Group:
  //   <Operation type="Enumeration" value="CreateGroup"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <Name type="TextString" value="$NAME_0"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Create Group',
    'with a Name',
    'Create Group (Name); Get Attributes (Object Type)',
    groupWithName,
  );
  s.also(Area.OBJECT_TYPE, 'Group');
  // [attributes/group-link]
  // A key has the link to the group it was made in.
  // KMIP: Group Link (4.35.7 in 3.0); Create Group (6.1.10 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <GroupLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Group Link',
    'set by the client when a key is created',
    'Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)',
    groupLinkIsKept,
  );
}

// ---- KMIP 3.0: attributes -------------------------------------------------------
/** Fails unless the counter `tag` of `identifier` is `expected`. */
async function expectCount(
  s: Session,
  identifier: string,
  tag: number,
  expected: number,
): Promise<boolean> {
  const found = await kit.attribute(s, identifier, tag);
  if (found instanceof kit.Failed) {
    return false;
  }
  const count = found !== null ? found.getLongInteger() : null;
  if (count === null) {
    return s.failWrong('Get Attributes does not return the attribute, which a key always has');
  }
  return s.ensure(count === BigInt(expected), `the count is ${count}, expected ${expected}`);
}

/** The parameters of RSA PKCS#1 v1.5 with SHA-256. */
function pkcs1(): Item {
  return kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_256);
}

/** An RSA-2048 key pair, active. */
async function rsaPair(s: Session): Promise<[string, string] | null> {
  return await kit.keyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
}

/** Sign: the signature. */
async function sign(
  s: Session,
  private_: string,
  data: Buffer,
  parameters: Item,
): Promise<Buffer | null> {
  const answer = await s.go(
    'Sign',
    new SignRequest({ uniqueIdentifier: private_, cryptographicParameters: parameters, data }),
  );
  if (answer === null) {
    return null;
  }
  if (answer.signatureData === null) {
    s.failWrong('no Signature Data');
  }
  return answer.signatureData;
}

/** Signature Verify: the Validity Indicator. */
async function signatureVerify(
  s: Session,
  step: string,
  public_: string,
  data: Buffer,
  signature: Buffer,
  parameters: Item,
): Promise<number | null> {
  const request = new SignatureVerifyRequest({
    uniqueIdentifier: public_,
    cryptographicParameters: parameters,
    data,
    signatureData: signature,
  });
  const answer = await s.go(step, request);
  return answer !== null ? answer.validityIndicator : null;
}

async function objectClassIsUser(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Object Class')) {
    return false;
  }
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.OBJECT_CLASS);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    found !== null && found.getEnumeration() === ObjectClass.USER,
    'the Object Class is not User',
  );
}

async function encryptIsCounted(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Encrypt Counter')) {
    return false;
  }
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null || !(await expectCount(s, identifier, Tag.ENCRYPT_COUNTER, 0))) {
    return false;
  }
  for (const [nonce, count] of [
    [46, 1],
    [47, 2],
  ] as const) {
    const request = new EncryptRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: gcm(),
      data: kit.kitBytes(43, 16),
      ivCounterNonce: kit.kitBytes(nonce, 12),
    });
    if (
      (await s.go('Encrypt', request)) === null ||
      !(await expectCount(s, identifier, Tag.ENCRYPT_COUNTER, count))
    ) {
      return false;
    }
  }
  return true;
}

async function decryptCounterStartsAt0(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Decrypt Counter')) {
    return false;
  }
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  return identifier !== null && (await expectCount(s, identifier, Tag.DECRYPT_COUNTER, 0));
}

async function signIsCounted(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Sign Counter')) {
    return false;
  }
  const pair = await rsaPair(s);
  if (pair === null || !(await expectCount(s, pair[0], Tag.SIGN_COUNTER, 0))) {
    return false;
  }
  if ((await sign(s, pair[0], kit.kitBytes(44, 32), pkcs1())) === null) {
    return false;
  }
  return await expectCount(s, pair[0], Tag.SIGN_COUNTER, 1);
}

async function signatureVerifyIsCounted(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Signature Verify Counter')) {
    return false;
  }
  const pair = await rsaPair(s);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;
  const data = kit.kitBytes(44, 32);
  const signature = await sign(s, private_, data, pkcs1());
  if (signature === null || !(await expectCount(s, public_, Tag.SIGNATURE_VERIFY_COUNTER, 0))) {
    return false;
  }
  const validity = await signatureVerify(s, 'Signature Verify', public_, data, signature, pkcs1());
  if (
    validity === null ||
    !s.ensure(validity === ValidityIndicator.VALID, `the signature is ${validityText(validity)}`)
  ) {
    return false;
  }
  return await expectCount(s, public_, Tag.SIGNATURE_VERIFY_COUNTER, 1);
}

async function certifyCounterStartsAt0(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Certify Counter')) {
    return false;
  }
  // KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
  const pair = await kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
  return pair !== null && (await expectCount(s, pair[1], Tag.CERTIFY_COUNTER, 0));
}

async function securityCategoryOfMlDsa(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'NIST Security Category')) {
    return false;
  }
  // The client says it: KMIP 3.0, 4.39 lets a server that was not told have
  // none.
  const pair = await s.go(
    'Create Key Pair',
    new CreateKeyPairRequest({
      commonAttributes: new Attributes().addEnumeration(
        Tag.CRYPTOGRAPHIC_ALGORITHM,
        CryptographicAlgorithm.ML_DSA_65,
      ),
      privateKeyAttributes: new Attributes()
        .addName(s.newName())
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, SIGN)
        .addInteger(Tag.NIST_SECURITY_CATEGORY, 3),
      publicKeyAttributes: new Attributes()
        .addName(s.newName())
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, VERIFY),
    }),
  );
  if (pair === null) {
    return false;
  }
  s.track(pair.publicKeyUniqueIdentifier);
  s.track(pair.privateKeyUniqueIdentifier);
  const private_ = String(pair.privateKeyUniqueIdentifier);
  const found = await kit.attribute(s, private_, Tag.NIST_SECURITY_CATEGORY);
  if (found instanceof kit.Failed) {
    return false;
  }
  const category = found?.getInteger() ?? null;
  const came = category === null ? 'None' : `Some(NistSecurityCategory(${category}))`;
  return s.ensure(category === 3, `Get Attributes returns ${came}, not the category 3`);
}

async function attributes(s: Session): Promise<void> {
  // [attributes/object-class]
  // A key made without an Object Class is of the class User.
  // KMIP: Object Class (4.40 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="ObjectClass"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Object Class',
    'User, for a key created without it',
    'Create (AES-256); Get Attributes (Object Class)',
    objectClassIsUser,
  );
  // [attributes/encrypt-counter]
  // The count is 0 for a new key, and goes up by one with each Encrypt.
  // KMIP: Encrypt Counter (4.13.3 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="EncryptCounter"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Encrypt Counter',
    'goes up with each Encrypt',
    'Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) ' +
      'twice; Get Attributes (Encrypt Counter) before and after each: 0, 1, 2',
    encryptIsCounted,
  );
  // [attributes/decrypt-counter]
  // The count is 0 for a key that decrypted nothing.
  // KMIP: Decrypt Counter (4.13.2 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="DecryptCounter"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Decrypt Counter',
    '0 for a key never used',
    'Create (AES-256); Get Attributes (Decrypt Counter)',
    decryptCounterStartsAt0,
  );
  // [attributes/sign-counter]
  // The count is 0 for a new key, and 1 after a Sign.
  // KMIP: Sign Counter (4.13.4 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="SignCounter"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Sign Counter',
    'goes up with each Sign',
    'Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign ' +
      'Counter) before and after: 0, 1',
    signIsCounted,
  );
  // [attributes/signature-verify-counter]
  // The count is 0 for a new key, and 1 after a Signature Verify.
  // KMIP: Signature Verify Counter (4.13.5 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Signature Verify Counter',
    'goes up with each Signature Verify',
    'Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); ' +
      'Get Attributes (Signature Verify Counter) before and after: 0, 1',
    signatureVerifyIsCounted,
  );
  // [attributes/certify-counter]
  // The count is 0 for a key that certified nothing.
  // KMIP: Certify Counter (4.13.1 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="CertifyCounter"/>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'Certify Counter',
    '0 for a key never used',
    'Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key',
    certifyCounterStartsAt0,
  );
  // [attributes/nist-security-category]
  // An ML-DSA-65 key says that it is of category 3, as it was made.
  // KMIP: NIST Security Category (4.39 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="CreateKeyPair"/>
  //   <RequestPayload>
  //     <CommonAttributes>
  //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
  //     </CommonAttributes>
  //     <PrivateKeyAttributes>
  //       <Name type="TextString" value="$NAME_0"/>
  //       <CryptographicUsageMask type="Integer" value="Sign"/>
  //       <NISTSecurityCategory type="Integer" value="3"/>
  //     </PrivateKeyAttributes>
  //     <PublicKeyAttributes>
  //       <Name type="TextString" value="$NAME_1"/>
  //       <CryptographicUsageMask type="Integer" value="Verify"/>
  //     </PublicKeyAttributes>
  //   </RequestPayload>
  await s.check(
    Area.ATTRIBUTE,
    'NIST Security Category',
    '3, for ML-DSA-65',
    'Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes ' +
      '(NIST Security Category) of the private key',
    securityCategoryOfMlDsa,
  );
}

// ---- KMIP 3.0: key encapsulation and post-quantum keys --------------------------
/**
 * One way of encapsulating a key: the key pair, the KEM Algorithm and the
 * bytes sent to the peer.
 */
interface Mechanism {
  variant: string;
  algorithm: number;
  bits: number;
  kem: number;
  length: number;
}

// The bytes each mechanism sends are fixed: FIPS 203, table 3, and the RSA
// modulus (SP 800-56B, 7.2.1.2).
const MECHANISMS = [
  {
    variant: 'ML-KEM-768',
    algorithm: CryptographicAlgorithm.ML_KEM_768,
    bits: 0,
    kem: KemAlgorithm.MLKEM,
    length: 1088,
  },
  {
    variant: 'RSA-2048, RSASVE',
    algorithm: CryptographicAlgorithm.RSA,
    bits: 2048,
    kem: KemAlgorithm.RSASVE,
    length: 256,
  },
];

/**
 * The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what
 * RSASVE gives, KMIP does not say how long.
 */
async function sharedSecret(s: Session, identifier: string, kem: number): Promise<Buffer | null> {
  const secret = await kit.bytesOf(s, identifier, ObjectType.SECRET_DATA);
  if (secret === null) {
    return null;
  }
  const right = kem === KemAlgorithm.MLKEM ? secret.length === 32 : secret.length > 0;
  return s.ensure(right, `a secret of ${secret.length} bytes`) ? secret : null;
}

/** Create Key Pair and Activate, for key encapsulation. */
async function kemPair(
  s: Session,
  algorithm: number,
  bits: number,
): Promise<[string, string] | null> {
  return await kit.keyPair(s, algorithm, bits, 0, ...kit.KEM_USAGE);
}

function kemParameters(kem: number): Item {
  return cryptographicParameters({ kemAlgorithm: kem });
}

/** Encapsulate: the new secret and what is sent to the peer. */
async function encapsulate(
  s: Session,
  public_: string,
  kem: number,
): Promise<[string, Buffer] | null> {
  const answer = await s.go(
    'Encapsulate',
    new EncapsulateRequest({
      uniqueIdentifier: public_,
      cryptographicParameters: kemParameters(kem),
    }),
  );
  if (answer === null) {
    return null;
  }
  s.track(answer.uniqueIdentifier);
  return [String(answer.uniqueIdentifier), answer.data];
}

async function encapsulateNewSecret(s: Session, mechanism: Mechanism): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Encapsulate')) {
    return false;
  }
  const pair = await kemPair(s, mechanism.algorithm, mechanism.bits);
  if (pair === null) {
    return false;
  }
  const made = await encapsulate(s, pair[1], mechanism.kem);
  if (made === null) {
    return false;
  }
  const [identifier, data] = made;
  s.note(`${data.length} bytes encapsulated`);
  if (
    !s.ensure(
      data.length === mechanism.length,
      `${data.length} bytes of Data, expected ${mechanism.length}`,
    )
  ) {
    return false;
  }
  return (await sharedSecret(s, identifier, mechanism.kem)) !== null;
}

async function decapsulateTheSameSecret(s: Session, mechanism: Mechanism): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Decapsulate')) {
    return false;
  }
  const pair = await kemPair(s, mechanism.algorithm, mechanism.bits);
  if (pair === null) {
    return false;
  }
  return await decapsulates(s, ...pair, mechanism.kem);
}

/** Encapsulate and Decapsulate with the keys of a pair: the same secret. */
async function decapsulates(
  s: Session,
  private_: string,
  public_: string,
  kem: number,
): Promise<boolean> {
  const made = await encapsulate(s, public_, kem);
  if (made === null) {
    return false;
  }
  const [identifier, data] = made;
  const answer = await s.go(
    'Decapsulate',
    new DecapsulateRequest({
      uniqueIdentifier: private_,
      cryptographicParameters: kemParameters(kem),
      data,
    }),
  );
  if (answer === null) {
    return false;
  }
  s.track(answer.uniqueIdentifier);
  const recovered = String(answer.uniqueIdentifier);
  if (!s.ensure(identifier !== recovered, 'Decapsulate answers with the object Encapsulate made')) {
    return false;
  }
  const sent = await sharedSecret(s, identifier, kem);
  if (sent === null) {
    return false;
  }
  const received = await sharedSecret(s, recovered, kem);
  return (
    received !== null &&
    s.ensure(
      local.same(sent, received),
      'Decapsulate recovers another secret than Encapsulate made',
    )
  );
}

/** The bytes of a SubjectPublicKeyInfo of these before the key. */
const PUBLIC_HEADER = 22;

/** A key pair that everybody has, for Register (verifications/fixtures/post-quantum/README.md). */
class Known {
  readonly name: string;
  readonly algorithm: CryptographicAlgorithm;
  /** What FIPS 203 and 204 say that the seed of a private key has. */
  readonly seedLength: number;
  readonly usage: readonly [number, number];

  constructor(
    name: string,
    algorithm: CryptographicAlgorithm,
    seedLength: number,
    usage: readonly [number, number],
  ) {
    this.name = name;
    this.algorithm = algorithm;
    this.seedLength = seedLength;
    this.usage = usage;
  }

  /** PKCS#8, with the seed and the key; or SubjectPublicKeyInfo. */
  info(private_: boolean): Buffer {
    return local.postQuantum(`${this.name.toLowerCase()}.${private_ ? 'key' : 'pub'}.der`);
  }

  seed(): Buffer {
    return this.info(true).subarray(30, 30 + this.seedLength);
  }

  key(): Buffer {
    return this.info(true).subarray(30 + this.seedLength + 4);
  }

  /** The sizes of FIPS 203 and 204, in bits. */
  bits(private_: boolean): number {
    return 8 * (private_ ? this.key().length : this.info(false).length - PUBLIC_HEADER);
  }

  block(formatType: number, private_: boolean): Item {
    if (formatType === KeyFormatType.SEED_PRIVATE_KEY) {
      // KMIP 3.0, 3.4: with both, more servers take it.
      const material = Item.structure(
        Tag.KEY_MATERIAL,
        Item.bytes(Tag.SEED, this.seed()),
        Item.bytes(Tag.KEY, this.key()),
      );
      return kit.makeTransparentBlock(formatType, material, this.algorithm, this.bits(private_));
    }
    const info = this.info(private_);
    const data = formatType === KeyFormatType.RAW ? info.subarray(PUBLIC_HEADER) : info;
    return kit.makeKeyBlock(formatType, data, this.algorithm, this.bits(private_));
  }

  /** Whether what came back is this key: a server may write it in another of the ways its format has, with
   * the seed, the key or both. */
  isIn(block: Item, private_: boolean): boolean {
    const material = kit.keyMaterial(block);
    if (material === null) return false;
    if (material.type === ItemType.BYTE_STRING) {
      const der = material.getBytes() ?? Buffer.alloc(0);
      if (!private_) return local.same(der, this.info(false));
      return der.includes(this.seed()) || der.includes(this.key());
    }
    const seed = kit.childBytes(material, Tag.SEED);
    const key = kit.childBytes(material, Tag.KEY);
    return (
      (seed === null || local.same(seed, this.seed())) &&
      (key === null || local.same(key, this.key()))
    );
  }
}

/** A key of a post-quantum pair in a format of KMIP 3.0. */
interface PostQuantumFormat {
  readonly row: string;
  readonly known: Known;
  readonly private_: boolean;
  readonly keyFormatType: KeyFormatType;
  readonly title: string;
}

const ML_KEM = new Known('ML-KEM-768', CryptographicAlgorithm.ML_KEM_768, 64, kit.KEM_USAGE);
const ML_DSA = new Known('ML-DSA-65', CryptographicAlgorithm.ML_DSA_65, 32, [SIGN, VERIFY]);
const IN_SEED = {
  private_: true,
  keyFormatType: KeyFormatType.SEED_PRIVATE_KEY,
  title: 'Seed Private Key',
};
const IN_PKCS_8 = { private_: true, keyFormatType: KeyFormatType.PKCS_8, title: 'PKCS#8' };
const IN_X_509 = { private_: false, keyFormatType: KeyFormatType.X_509, title: 'X.509' };

const POST_QUANTUM_FORMATS: readonly PostQuantumFormat[] = [
  { row: 'ML-KEM Private Key: Seed Private Key', known: ML_KEM, ...IN_SEED },
  { row: 'ML-KEM Private Key: PKCS#8', known: ML_KEM, ...IN_PKCS_8 },
  { row: 'ML-KEM Public Key: X.509', known: ML_KEM, ...IN_X_509 },
  { row: 'ML-DSA Private Key: Seed Private Key', known: ML_DSA, ...IN_SEED },
  { row: 'ML-DSA Private Key: PKCS#8', known: ML_DSA, ...IN_PKCS_8 },
  { row: 'ML-DSA Public Key: X.509', known: ML_DSA, ...IN_X_509 },
];

function expectFormat(s: Session, block: Item, formatType: number): boolean {
  const came = kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE);
  return s.ensure(came === formatType, `the key came as ${s.enumName(Tag.KEY_FORMAT_TYPE, came)}`);
}

/** Whether a key block has a key of this kind: the Seed or the Key of a Seed Private Key, a PrivateKeyInfo
 * of the algorithm, or its SubjectPublicKeyInfo. */
function isThatKey(s: Session, block: Item, wanted: PostQuantumFormat): boolean {
  const material = kit.keyMaterial(block);
  if (
    wanted.keyFormatType === KeyFormatType.SEED_PRIVATE_KEY &&
    material?.type === ItemType.STRUCTURE
  ) {
    const seed = kit.childBytes(material, Tag.SEED);
    return s.ensure(
      seed === null
        ? (kit.childBytes(material, Tag.KEY)?.length ?? 0) > 0
        : seed.length === wanted.known.seedLength,
      'the Seed Private Key has neither a Seed as long as the standard says nor a Key',
    );
  }
  const der = kit.blockBytes(s, block);
  if (der === null) return false;
  const [start, length] = SPKI.get(wanted.known.algorithm)!;
  if (!wanted.private_) {
    return s.ensure(
      der.subarray(0, start.length).equals(start) && der.length === start.length + length,
      'it is not a SubjectPublicKeyInfo of the algorithm',
    );
  }
  // SEQUENCE, its length, the version, and the same AlgorithmIdentifier as in
  // the public key.
  return s.ensure(
    der[0] === 0x30 && der.subarray(0, 28).includes(start.subarray(4, 17)),
    'it is not a PrivateKeyInfo of the algorithm',
  );
}

async function keyInFormat(s: Session, wanted: PostQuantumFormat): Promise<boolean> {
  const { known, private_, keyFormatType } = wanted;
  if (!since(s, Version.V3_0, known.name)) return false;
  const pair = await kit.keyPair(s, known.algorithm, 0, 0, ...known.usage);
  if (pair === null) return false;
  const block = await kit.getBlock(s, pair[private_ ? 0 : 1], keyFormatType);
  return block !== null && expectFormat(s, block, keyFormatType) && isThatKey(s, block, wanted);
}

/** Registers one key of a known pair, for what it is for. */
async function registerKnown(
  s: Session,
  known: Known,
  formatType: number,
  private_: boolean,
): Promise<string | null> {
  return await kit.register(
    s,
    kit.makeKey(private_ ? Tag.PRIVATE_KEY : Tag.PUBLIC_KEY, known.block(formatType, private_)),
    kit.keyAttributes(known.algorithm, known.bits(private_), known.usage[private_ ? 0 : 1]),
  );
}

/**
 * Uses a registered private key of a known pair with its public key, which
 * is registered apart: only the right one fits.
 */
async function used(s: Session, known: Known, private_: string): Promise<boolean> {
  let public_ = await registerKnown(s, known, KeyFormatType.X_509, false);
  if (public_ === null && s.wasRefused()) {
    s.forgive();
    public_ = await registerKnown(s, known, KeyFormatType.RAW, false);
  }
  if (public_ === null || !(await kit.activate(s, private_)) || !(await kit.activate(s, public_))) {
    return false;
  }
  return known === ML_KEM
    ? await decapsulates(s, private_, public_, KemAlgorithm.MLKEM)
    : await serverSignature(s, private_, public_, null, false);
}

async function registeredInFormat(s: Session, wanted: PostQuantumFormat): Promise<boolean> {
  const { known, private_, keyFormatType } = wanted;
  if (!since(s, Version.V3_0, known.name)) return false;
  const identifier = await registerKnown(s, known, keyFormatType, private_);
  if (identifier === null) return false;
  const block = await kit.getBlock(s, identifier, keyFormatType);
  if (block === null) {
    // What a server may do, and says nothing of the format: that it read the
    // key is told by using it.
    if (!private_ || s.refusalReason() !== 'Not Extractable') return false;
    s.forgive();
    if (!(await used(s, known, identifier))) return false;
    s.note('the key does not leave the server: proved by its use');
    return true;
  }
  return (
    expectFormat(s, block, keyFormatType) &&
    s.ensure(known.isIn(block, private_), 'Get returned another key than the one registered')
  );
}

async function signWithContext(s: Session): Promise<boolean> {
  if (!since(s, Version.V3_0, 'Context String')) {
    return false;
  }
  const pair = await kit.keyPair(s, CryptographicAlgorithm.ML_DSA_65, 0, 0, SIGN, VERIFY);
  if (pair === null) {
    return false;
  }
  const [private_, public_] = pair;

  function parameters(context: Buffer): Item {
    return cryptographicParameters({
      cryptographicAlgorithm: CryptographicAlgorithm.ML_DSA_65,
      contextString: context,
    });
  }

  const data = kit.kitBytes(45, 32);
  const signature = await sign(s, private_, data, parameters(Buffer.from('kmipkit')));
  if (signature === null) {
    return false;
  }
  const same = await signatureVerify(
    s,
    'Signature Verify',
    public_,
    data,
    signature,
    parameters(Buffer.from('kmipkit')),
  );
  if (same === null) {
    return false;
  }
  if (!s.ensure(same === ValidityIndicator.VALID, `the signature is ${validityText(same)}`)) {
    return false;
  }
  const what = 'Signature Verify (another Context String)';
  const other = await signatureVerify(
    s,
    what,
    public_,
    data,
    signature,
    parameters(Buffer.from('another')),
  );
  return expectInvalid(s, what, other !== null, other || 0);
}

async function encapsulation(s: Session): Promise<void> {
  for (const mechanism of MECHANISMS) {
    // [operations/encapsulate/each-algorithm]
    // With a public key the server makes a new secret, which it keeps, and the data that give it to
    // who has the private one, with the length of that algorithm.
    // It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
    // KMIP: Encapsulate (6.1.22 in 3.0).
    // It sends, in KMIP 3.0, for RSA-2048, RSASVE:
    //   <Operation type="Enumeration" value="Encapsulate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
    //     </CryptographicParameters>
    //   </RequestPayload>
    await s.check(
      OP,
      'Encapsulate',
      mechanism.variant,
      `Create Key Pair (${mechanism.variant}); Activate; Encapsulate with the public ` +
        `key (${mechanism.length} bytes of Data); Get the new Secret Data`,
      encapsulateNewSecret,
      mechanism,
    );
    // [operations/decapsulate/each-algorithm]
    // From the data of an Encapsulate, the private key gives the same secret, in another object.
    // It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
    // KMIP: Decapsulate (6.1.15 in 3.0); Encapsulate (6.1.22 in 3.0).
    // It sends, in KMIP 3.0, for RSA-2048, RSASVE:
    //   <Operation type="Enumeration" value="Decapsulate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    await s.check(
      OP,
      'Decapsulate',
      mechanism.variant,
      `Create Key Pair (${mechanism.variant}); Activate; Encapsulate; Decapsulate ` +
        'with the private key; Get both Secret Data, which must be two objects with ' +
        'the same secret',
      decapsulateTheSameSecret,
      mechanism,
    );
  }
  for (const wanted of POST_QUANTUM_FORMATS) {
    const { row, known, private_, title } = wanted;
    const of = private_ ? 'private' : 'public';
    // [key-formats/post-quantum/generated]
    // Get gives a key of a pair that the server made in that format, and its bytes are those of a
    // key of that algorithm.
    // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 | ML-KEM
    // Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others change
    // KeyFormatType):
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
    //   </RequestPayload>
    await s.check(
      Area.KEY_FORMAT,
      row,
      'generated by the server',
      `Create Key Pair (${known.name}); Get the ${of} key (Key Format Type: ${title})`,
      keyInFormat,
      wanted,
    );
    const proof =
      known === ML_KEM
        ? 'Encapsulate with its public key and Decapsulate with it'
        : 'Sign with it and Signature Verify with its public key';
    const otherwise = private_ ? `; if it does not leave the server, ${proof}` : '';
    // [key-formats/post-quantum/registered]
    // The server takes a key made elsewhere in that format, and gives it back the same, or uses it
    // as that key if it does not let it out.
    // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 | ML-KEM
    // Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key, KeyFormatType and
    // more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
    //       <CryptographicLength type="Integer" value="19200"/>
    //       <CryptographicUsageMask type="Integer" value="Decrypt UnwrapKey"/>
    //       <Name type="TextString" value="$NAME_0"/>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <Seed type="ByteString" value="(64 bytes)"/>
    //             <Key type="ByteString" value="(2400 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
    //         <CryptographicLength type="Integer" value="19200"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
    await s.check(
      Area.KEY_FORMAT,
      row,
      'registered',
      `Register (a ${of} key of ${known.name}, ${title}); Get (the same)${otherwise}`,
      registeredInFormat,
      wanted,
    );
  }
  // [signatures/ml-dsa-65]
  // A signature made with a Context String is Valid with the same one, and is not with another.
  // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
  // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
  // It sends, in KMIP 3.0:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
  //       <ContextString type="ByteString" value="6B6D69706B6974"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    Area.SIGNATURE,
    'ML-DSA-65',
    'with a Context String',
    'Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature ' +
      'Verify with the same Context String (valid), then with another',
    signWithContext,
  );
}

export async function run(s: Session): Promise<void> {
  await everyVersion(s);
  await since21(s);
  await retirement(s);
  await credentials(s);
  await usersAndGroups(s);
  await attributes(s);
  await encapsulation(s);
}
