// One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
// server says it does not support included. Those KMIP 3.0 adds are in
// versions.py.
//
// The counterpart of verifications/runners/c/checks_operations.c and
// verifications/runners/rust/src/checks/operations.rs: the same checks, in the same
// order, with the same rows, variants and texts.

import {
  cryptographicParameters,
  AddAttributeRequest,
  AdjustAttributeRequest,
  AdjustmentType,
  AlternativeNameType,
  ArchiveRequest,
  Attributes,
  BlockCipherMode,
  CancelRequest,
  CertificateRequestType,
  CertificateType,
  CertifyRequest,
  CheckRequest,
  Cosmian,
  CreateRequest,
  CreateSplitKeyRequest,
  CredentialType,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  DeactivateRequest,
  DecryptRequest,
  DelegatedLoginRequest,
  DeleteAttributeRequest,
  DerivationMethod,
  DeriveKeyRequest,
  DestroyRequest,
  DiscoverVersionsRequest,
  EncryptRequest,
  EndpointRole,
  ExportRequest,
  GetAttributeListRequest,
  GetConstraintsRequest,
  GetUsageAllocationRequest,
  HashRequest,
  HashingAlgorithm,
  Id,
  ImportRequest,
  ImportResponse,
  InteropFunction,
  InteropRequest,
  Item,
  JoinSplitKeyRequest,
  KeyFormatType,
  LinkType,
  LocateRequest,
  LocateResponse,
  LogRequest,
  LoginRequest,
  LogoutRequest,
  MacRequest,
  MacVerifyRequest,
  ModifyAttributeRequest,
  NotifyRequest,
  ObjectType,
  ObtainLeaseRequest,
  Operation,
  PaddingMethod,
  PingRequest,
  Pkcs11Function,
  Pkcs11Request,
  PollRequest,
  ProcessRequest,
  PutFunction,
  PutRequest,
  QueryAsynchronousRequestsRequest,
  QueryFunction,
  QueryRequest,
  QueryResponse,
  ReCertifyRequest,
  ReKeyKeyPairRequest,
  RecoverRequest,
  RevocationReasonCode,
  RevokeRequest,
  RngRetrieveRequest,
  RngSeedRequest,
  SecretDataType,
  SetAttributeRequest,
  SetConstraintsRequest,
  SetDefaultsRequest,
  SetEndpointRoleRequest,
  SignRequest,
  SignatureVerifyRequest,
  SplitKeyMethod,
  State,
  Tag,
  UsageLimitsUnit,
  ValidateRequest,
  ValidityIndicator,
  Version,
  maskDescribe,
  tagName,
  KmipError,
} from 'kmipkit';
import type { Client } from 'kmipkit';
import type { KeyObject, X509Certificate } from 'node:crypto';
import * as kit from '../kit.ts';
import { publicOf } from './objects.ts';
import * as local from '../local.ts';
import * as settings from '../settings.ts';

import { Area } from '../catalogue.ts';
import { ALL_VERSIONS, classify, Kind, type Session, versionLabel, Way } from '../harness.ts';
import { CIPHER_USAGE, MAC_USAGE } from '../kit.ts';

const OP = Area.OPERATION;

// ---- What the checks of this file share ------------------------------------
/** The text of an identifier a server gave; null if it has none. */
export function text(identifier: string | Id | null): string | null {
  if (identifier === null || typeof identifier === 'string') {
    return identifier;
  }
  return identifier.text;
}

/** The texts of the identifiers of a response. */
function texts(ids: readonly (string | Id)[] | null): (string | null)[] {
  return (ids || []).map((one) => text(one));
}

/** The value of the Integer `tag` directly inside `parent`; 0 if none. */
function childInteger(parent: Item | null, tag: number): number {
  const child = parent !== null ? parent.child(tag) : null;
  const value = child !== null ? child.getInteger() : null;
  return value || 0;
}

/** A list of texts as Rust prints one for debugging: ["a", "b"]. */
export function quoted(names: readonly string[]): string {
  return '[' + names.map((name) => `"${name}"`).join(', ') + ']';
}

/**
 * The identifiers of a response as the Rust verifier prints them:
 * [Id("a"), Id("b")].
 */
export function idsLine(ids: readonly (string | Id)[] | null): string {
  return (
    '[' +
    texts(ids)
      .map((one) => `Id("${one || ''}")`)
      .join(', ') +
    ']'
  );
}

/** Whether the identifiers are this one and no other. */
export function onlyId(ids: readonly (string | Id)[] | null, identifier: string): boolean {
  const found = texts(ids);
  return found.length === 1 && found[0] === identifier;
}

/** An item that may be absent, as Rust prints an Option: Some(...) or null. */
function maybeLine(item: Item | null): string {
  return item === null ? 'None' : `Some(${kit.itemLine(item)})`;
}

/** An enumeration value that may be absent (0), the same way. */
function maybeEnum(s: Session, tag: number, value: number): string {
  return value === 0 ? 'None' : `Some(${s.enumName(tag, value)})`;
}

/** Whether the items are this one and no other. */
function onlyItem(items: readonly Item[], item: Item): boolean {
  return items.length === 1 && kit.itemEqual(items[0]!, item);
}

/** The parameters of AES in GCM. */
export function gcm(): Item {
  return kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0);
}

/**
 * AES-GCM with an IV the server chooses: some servers refuse to choose
 * the parameters, or the IV, without being asked.
 */
export function gcmRandomIv(): Item {
  return cryptographicParameters({
    ...kit.modeFields(CryptographicAlgorithm.AES, BlockCipherMode.GCM),
    randomIv: true,
  });
}

/**
 * Create: an AES key that Encrypts and Decrypts, with `name` (null: none)
 * and one more attribute (null: none). The attributes go in the order the
 * Rust verifier sends them.
 */
export async function createAes(
  s: Session,
  bits: number,
  name: string | null,
  extra: Item | null,
): Promise<string | null> {
  const attributes = new Attributes();
  attributes.addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES);
  attributes.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits);
  if (name !== null) {
    attributes.addName(name, 0);
  }
  attributes.addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  if (extra !== null) {
    attributes.addItem(extra);
  }
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return null;
  }
  s.track(text(created.uniqueIdentifier));
  return text(created.uniqueIdentifier);
}

/** Query with these functions. */
export async function query(
  s: Session,
  step: string,
  functions: readonly number[],
): Promise<QueryResponse | null> {
  return await s.go(step, new QueryRequest({ queryFunctions: [...functions] }));
}

// ---- Discover Versions, Query, Ping, Log ----------------------------------------
/** "2.1" for a Protocol Version structure. */
function protocolVersionLabel(version: Item): string {
  const major = childInteger(version, Tag.PROTOCOL_VERSION_MAJOR);
  const minor = childInteger(version, Tag.PROTOCOL_VERSION_MINOR);
  return `${major}.${minor}`;
}

/** The major and minor numbers of the Protocol Versions of a response: "(2, 1)". */
function versionPairs(versions: readonly Item[] | null): string[] {
  return (versions ?? []).map((one) => {
    const major = childInteger(one, Tag.PROTOCOL_VERSION_MAJOR);
    return `(${major}, ${childInteger(one, Tag.PROTOCOL_VERSION_MINOR)})`;
  });
}

async function discoverWithoutList(s: Session): Promise<boolean> {
  const answer = await s.go('Discover Versions', new DiscoverVersionsRequest());
  if (answer === null) {
    return false;
  }
  const version = versionLabel(s.version);
  const listed = (answer.protocolVersions || []).map((one) => protocolVersionLabel(one));
  const among = listed.includes(version);
  s.note(`versions: ${listed.join(', ')}`);
  return s.ensure(among, `${version} is not among ${quoted(listed)}`);
}

async function discoverWithList(s: Session): Promise<boolean> {
  // Every version the library speaks, the newest first.
  const versions = [];
  for (const one of [...ALL_VERSIONS].reverse()) {
    const [major, minor] = versionLabel(one).split('.').map(Number) as [number, number];
    versions.push(
      Item.structure(
        Tag.PROTOCOL_VERSION,
        Item.integer(Tag.PROTOCOL_VERSION_MAJOR, major),
        Item.integer(Tag.PROTOCOL_VERSION_MINOR, minor),
      ),
    );
  }
  const answer = await s.go(
    'Discover Versions',
    new DiscoverVersionsRequest({ protocolVersions: versions }),
  );
  if (answer === null) {
    return false;
  }
  const listed = versionPairs(answer.protocolVersions);
  // Those of the list the server also says it has without one.
  const everything = await s.go('Discover Versions', new DiscoverVersionsRequest());
  if (everything === null) {
    return false;
  }
  const asked = versionPairs(versions);
  const shared = versionPairs(everything.protocolVersions).filter((one) => asked.includes(one));
  return s.ensure(
    listed.length > 0 && listed.join() === shared.join(),
    `the server answered [${listed.join(', ')}], expected the versions shared: [${shared.join(', ')}]`,
  );
}

async function queryMain(s: Session): Promise<boolean> {
  const functions = [
    QueryFunction.QUERY_OPERATIONS,
    QueryFunction.QUERY_OBJECTS,
    QueryFunction.QUERY_SERVER_INFORMATION,
  ];
  const answer = await query(s, 'Query', functions);
  if (answer === null) {
    return false;
  }
  const operations = answer.operations || [];
  const objectTypes = answer.objectTypes || [];
  s.note('operations: ' + operations.map((one) => s.enumName(Tag.OPERATION, one)).join(', '));
  s.note('object types: ' + objectTypes.map((one) => s.enumName(Tag.OBJECT_TYPE, one)).join(', '));
  if (answer.vendorIdentification !== null) {
    s.note(`vendor: Some("${answer.vendorIdentification}")`);
  } else {
    s.note('vendor: None');
  }
  return (
    s.ensure(operations.length > 0, 'no operations') &&
    s.ensure(objectTypes.length > 0, 'no object types') &&
    s.ensure(answer.serverInformation !== null, 'no Server Information')
  );
}

/**
 * One of the other things Query can be asked, and the base object its
 * answer carries (null: none of the catalogue).
 */
interface QueryFunctionAsked {
  function: number;
  label: string;
  baseObject: string | null;
}

const OTHER_QUERIES = [
  {
    function: QueryFunction.QUERY_APPLICATION_NAMESPACES,
    label: 'Query Application Namespaces',
    baseObject: null,
  },
  {
    function: QueryFunction.QUERY_EXTENSION_LIST,
    label: 'Query Extension List',
    baseObject: 'Extension Information',
  },
  {
    function: QueryFunction.QUERY_EXTENSION_MAP,
    label: 'Query Extension Map',
    baseObject: 'Extension Information',
  },
  {
    function: QueryFunction.QUERY_ATTESTATION_TYPES,
    label: 'Query Attestation Types',
    baseObject: null,
  },
  { function: QueryFunction.QUERY_RNGS, label: 'Query RNGs', baseObject: 'RNG Parameters' },
  {
    function: QueryFunction.QUERY_VALIDATIONS,
    label: 'Query Validations',
    baseObject: 'Validation Information',
  },
  {
    function: QueryFunction.QUERY_PROFILES,
    label: 'Query Profiles',
    baseObject: 'Profile Information',
  },
  {
    function: QueryFunction.QUERY_CAPABILITIES,
    label: 'Query Capabilities',
    baseObject: 'Capability Information',
  },
  {
    function: QueryFunction.QUERY_CLIENT_REGISTRATION_METHODS,
    label: 'Query Client Registration Methods',
    baseObject: null,
  },
  {
    function: QueryFunction.QUERY_DEFAULTS_INFORMATION,
    label: 'Query Defaults Information',
    baseObject: null,
  },
  {
    function: QueryFunction.QUERY_STORAGE_PROTECTION_MASKS,
    label: 'Query Storage Protection Masks',
    baseObject: null,
  },
];

async function queryOther(s: Session, asked: QueryFunctionAsked): Promise<boolean> {
  return (await query(s, 'Query', [asked.function])) !== null;
}

async function queryBaseObject(s: Session, asked: QueryFunctionAsked): Promise<boolean> {
  const answer = await query(s, 'Query', [asked.function]);
  if (answer === null) {
    return false;
  }
  let found: readonly Item[] | null;
  if (
    asked.function === QueryFunction.QUERY_EXTENSION_LIST ||
    asked.function === QueryFunction.QUERY_EXTENSION_MAP
  ) {
    found = answer.extensionInformation;
  } else if (asked.function === QueryFunction.QUERY_RNGS) {
    found = answer.rngParameters;
  } else if (asked.function === QueryFunction.QUERY_VALIDATIONS) {
    found = answer.validationInformation;
  } else if (asked.function === QueryFunction.QUERY_PROFILES) {
    found = answer.profileInformation;
  } else {
    found = answer.capabilityInformation;
  }
  // It may have none to tell of, which is an answer.
  return (found ?? []).length > 0 || s.failNotRun(`the server offers no ${asked.baseObject}`);
}

async function pingPlain(s: Session): Promise<boolean> {
  return (await s.go('Ping', new PingRequest())) !== null;
}

async function logMessage(s: Session): Promise<boolean> {
  const request = new LogRequest({ logMessage: "kmipkit-interop: a line for the server's log" });
  return (await s.go('Log', request)) !== null;
}

async function discovery(s: Session): Promise<void> {
  // [operations/discover-versions/without-a-list]
  // The server says every version it has, and that of this connection is one of them.
  // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DiscoverVersions"/>
  //   <RequestPayload/>
  await s.check(
    OP,
    'Discover Versions',
    'without a list',
    'Discover Versions with no Protocol Version',
    discoverWithoutList,
  );
  // [operations/discover-versions/with-the-client-s-list]
  // Asked for three versions, the server answers with those of the three that it has, in its order
  // of preference, and no other.
  // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DiscoverVersions"/>
  //   <RequestPayload>
  //     <ProtocolVersion>
  //       <ProtocolVersionMajor type="Integer" value="3"/>
  //       <ProtocolVersionMinor type="Integer" value="0"/>
  //     </ProtocolVersion>
  //     <ProtocolVersion>
  //       <ProtocolVersionMajor type="Integer" value="2"/>
  //       <ProtocolVersionMinor type="Integer" value="1"/>
  //     </ProtocolVersion>
  //     <ProtocolVersion>
  //       <ProtocolVersionMajor type="Integer" value="2"/>
  //       <ProtocolVersionMinor type="Integer" value="0"/>
  //     </ProtocolVersion>
  //   </RequestPayload>
  await s.check(
    OP,
    'Discover Versions',
    "with the client's list",
    'Discover Versions with Protocol Version 3.0, 2.1, 2.0',
    discoverWithList,
  );

  // [operations/query/operations-objects-server]
  // The server says its operations, its types of object and who it is: none of the three may be
  // missing.
  // It makes 2 checks: Query | Server Information.
  // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in 2.0,
  // 7.37 in 2.1, 7.38 in 3.0).
  // It sends, in KMIP 2.1, for Query:
  //   <Operation type="Enumeration" value="Query"/>
  //   <RequestPayload>
  //     <QueryFunction type="Enumeration" value="QueryOperations"/>
  //     <QueryFunction type="Enumeration" value="QueryObjects"/>
  //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Query',
    'operations, objects, server information',
    'Query with Query Operations, Query Objects, Query Server Information',
    queryMain,
  );
  s.also(Area.BASE_OBJECT, 'Server Information');

  for (const asked of OTHER_QUERIES) {
    const sent = `Query with ${asked.label}`;
    // The operation works when the server answers; the base object
    // counts as supported only if the answer carries it.
    // [operations/query/other-functions]
    // The server answers each of the other functions of Query. What it answers is looked at in the
    // base objects.
    // It makes 11 checks: Query Application Namespaces | Query Extension List | Query Extension Map
    // | Query Attestation Types | and more.
    // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
    // It sends, in KMIP 2.1, for Query Application Namespaces (in the others change QueryFunction):
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
    //   </RequestPayload>
    await s.check(OP, 'Query', asked.label, sent, queryOther, asked);
    if (asked.baseObject !== null) {
      // [base-objects/of-query]
      // The answer to that function has the structure it asks for. One of a server that has nothing
      // to tell of is not run, and is no failure.
      // It makes 6 checks: Extension Information: returned by Query Extension List | Extension
      // Information: returned by Query Extension Map | RNG Parameters: returned by Query RNGs |
      // Validation Information: returned by Query Validations | and more.
      // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
      // It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
      //   <Operation type="Enumeration" value="Query"/>
      //   <RequestPayload>
      //     <QueryFunction type="Enumeration" value="QueryRNGs"/>
      //   </RequestPayload>
      await s.check(
        Area.BASE_OBJECT,
        asked.baseObject,
        `returned by ${asked.label}`,
        sent,
        queryBaseObject,
        asked,
      );
    }
  }

  // [operations/ping/plain]
  // The server answers a request that has nothing in it.
  // KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Ping"/>
  //   <RequestPayload/>
  await s.check(OP, 'Ping', 'plain', 'Ping', pingPlain);
  // [operations/log/a-message]
  // The server takes a line for its log.
  // KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Log"/>
  //   <RequestPayload>
  //     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
  //   </RequestPayload>
  await s.check(OP, 'Log', 'a message', 'Log with a Log Message', logMessage);
}

// ---- Create, Activate, Revoke, Destroy, Locate, Check ----------------------------
async function createAes256(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const key = await kit.getBytes(s, identifier);
  if (key === null) {
    return false;
  }
  if (!s.ensure(key.length === 32, `the key has ${key.length} bytes`)) {
    return false;
  }
  return await kit.expectState(s, identifier, State.PRE_ACTIVE);
}

/**
 * Get of a key that was revoked: with which reason, and the State it
 * leaves.
 */
interface RevokedGet {
  reason: number;
  state: number;
}

const GET_DEACTIVATED = {
  reason: RevocationReasonCode.CESSATION_OF_OPERATION,
  state: State.DEACTIVATED,
};
const GET_COMPROMISED = { reason: RevocationReasonCode.KEY_COMPROMISE, state: State.COMPROMISED };

async function getRevoked(s: Session, how: RevokedGet): Promise<boolean> {
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (
    identifier === null ||
    !(how.state === State.DEACTIVATED && s.version >= Version.V3_0
      ? (await s.go('Deactivate', new DeactivateRequest({ uniqueIdentifier: identifier }))) !== null
      : await kit.revoke(s, identifier, how.reason)) ||
    !(await kit.expectState(s, identifier, how.state))
  ) {
    return false;
  }
  const key = await kit.getBytes(s, identifier);
  if (key === null) {
    return false;
  }
  return s.ensure(key.length === 32, `the key has ${key.length} bytes`);
}

async function activatePreActive(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  return (
    identifier !== null &&
    (await kit.activate(s, identifier)) &&
    (await kit.expectState(s, identifier, State.ACTIVE))
  );
}

async function revokeCessation(s: Session): Promise<boolean> {
  // KMIP 3.0 (6.1.51): Compromised, whatever the reason is.
  const state = s.version >= Version.V3_0 ? State.COMPROMISED : State.DEACTIVATED;
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  return (
    identifier !== null &&
    (await kit.revoke(s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION)) &&
    (await kit.expectState(s, identifier, state))
  );
}

async function revokeCompromiseDate(s: Session): Promise<boolean> {
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  // The reason alone, with no message.
  const reason = Item.structure(
    Tag.REVOCATION_REASON,
    Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE),
  );
  const request = new RevokeRequest({
    uniqueIdentifier: identifier,
    revocationReason: reason,
    compromiseOccurrenceDate: 1700000000,
  });
  if ((await s.go('Revoke', request)) === null) {
    return false;
  }
  return await kit.expectState(s, identifier, State.COMPROMISED);
}

/** Destroy. */
async function destroy(s: Session, identifier: string): Promise<boolean> {
  return (await s.go('Destroy', new DestroyRequest({ uniqueIdentifier: identifier }))) !== null;
}

async function destroyPreActive(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  // Without this, a server that refuses every Get would pass.
  if ((await kit.getBytes(s, identifier)) === null || !(await destroy(s, identifier))) {
    return false;
  }
  if ((await kit.get(s, identifier)) !== null) {
    return s.failWrong('Get returns the key after Destroy');
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`Get after Destroy: ${s.refusalReason()}`);
  s.forgive();

  const state = await kit.state(s, identifier);
  if (state !== null) {
    return s.ensure(
      state === State.DESTROYED,
      `the State after Destroy is ${s.enumName(Tag.STATE, state)}`,
    );
  }
  // A server may forget a destroyed object altogether, and says so.
  if (!kit.wasGone(s)) {
    return false;
  }
  s.note(`Get Attributes after Destroy: ${s.refusalReason()}`);
  s.forgive();
  return true;
}

async function destroyActive(s: Session): Promise<boolean> {
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  if (await destroy(s, identifier)) {
    return s.failWrong('an Active key was destroyed');
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`refused with ${s.refusalReason()}`);
  s.forgive();
  return true;
}

/** Locate the objects that have these attributes. */
export async function locate(
  s: Session,
  attributes: Attributes,
  maximumItems: number | null = null,
  offsetItems: number | null = null,
): Promise<LocateResponse | null> {
  const request = new LocateRequest({ maximumItems, offsetItems, attributes });
  return await s.go('Locate', request);
}

/** A list of attributes that starts with this Name. */
export function named(name: string): Attributes {
  return new Attributes().addName(name, 0);
}

async function locateByName(s: Session): Promise<boolean> {
  const name = s.newName();
  const identifier = await createAes(s, 128, name, null);
  if (identifier === null) {
    return false;
  }
  const found = await locate(s, named(name));
  if (found === null) {
    return false;
  }
  return s.ensure(
    onlyId(found.uniqueIdentifiers, identifier),
    `Locate found ${idsLine(found.uniqueIdentifiers)}, expected [${identifier}]`,
  );
}

async function locateBySeveral(s: Session): Promise<boolean> {
  const name = s.newName();
  const identifier = await createAes(s, 192, name, null);
  if (identifier === null) {
    return false;
  }
  const every = named(name);
  every.addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY);
  every.addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES);
  every.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 192);
  const found = await locate(s, every);
  if (found === null) {
    return false;
  }
  if (
    !s.ensure(
      onlyId(found.uniqueIdentifiers, identifier),
      `Locate found ${idsLine(found.uniqueIdentifiers)}, expected [${identifier}]`,
    )
  ) {
    return false;
  }
  for (const other of [
    Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SECRET_DATA),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.TRIPLE_DES),
    Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  ]) {
    const none = await locate(s, named(name).addItem(other));
    if (
      none === null ||
      !s.ensure(
        (none.uniqueIdentifiers ?? []).length === 0,
        `Locate with ${kit.itemLine(other)} still found ` + idsLine(none.uniqueIdentifiers),
      )
    ) {
      return false;
    }
  }
  return true;
}

/** Whether the two lists have the same identifiers, in any order. */
function sameIds(found: readonly (string | null)[], expected: readonly string[]): boolean {
  return found.length === expected.length && expected.every((one) => found.includes(one));
}

async function locatePages(s: Session): Promise<boolean> {
  // What marks the three keys is an attribute a client makes up and every
  // version has. An Object Group, which this used, is on some servers a
  // group somebody has to create first.
  const namespace = s.newName();

  function group(): Item {
    return Item.structure(
      Tag.APPLICATION_SPECIFIC_INFORMATION,
      Item.text(Tag.APPLICATION_NAMESPACE, namespace),
      Item.text(Tag.APPLICATION_DATA, 'paging'),
    );
  }

  const ids: string[] = [];
  for (const _ of [...Array(3).keys()]) {
    const made = await createAes(s, 128, null, group());
    if (made === null) {
      return false;
    }
    ids.push(made);
  }

  function byGroup(): Attributes {
    return new Attributes().addItem(group());
  }

  const every = await locate(s, byGroup());
  if (every === null) {
    return false;
  }
  if (
    !s.ensure(
      sameIds(texts(every.uniqueIdentifiers), ids),
      `Locate (the attribute) found ${idsLine(every.uniqueIdentifiers)}, expected ` + idsLine(ids),
    )
  ) {
    return false;
  }
  const first = await locate(s, byGroup(), 2);
  if (first === null) {
    return false;
  }
  const firstIds = texts(first.uniqueIdentifiers);
  if (!s.ensure(firstIds.length === 2, `Maximum Items 2 returned ${firstIds.length}`)) {
    return false;
  }
  if (first.locatedItems !== null) {
    s.note(`Located Items: Some(${first.locatedItems})`);
  } else {
    s.note('Located Items: None');
  }
  const rest = await locate(s, byGroup(), 2, 2);
  if (rest === null) {
    return false;
  }
  const restIds = texts(rest.uniqueIdentifiers);
  if (!s.ensure(restIds.length === 1, `Offset Items 2 returned ${restIds.length}`)) {
    return false;
  }
  const pages = [...firstIds, ...restIds].map((one) => one ?? '');
  return s.ensure(
    sameIds(pages, ids),
    `the two pages are ${idsLine(pages)}, expected ${idsLine(ids)}`,
  );
}

async function locateServerLimit(s: Session): Promise<boolean> {
  const every = await locate(s, new Attributes());
  if (every === null) {
    return false;
  }
  const firstIds = texts(every.uniqueIdentifiers);
  const returned = firstIds.length;
  if (every.locatedItems === null) {
    s.note(
      `${returned} identifiers, without Located Items: a limit of the server cannot ` + 'be seen',
    );
    return true;
  }
  const located = every.locatedItems;
  if (
    !s.ensure(located >= 0, `Located Items is ${located}`) ||
    !s.ensure(
      located >= returned,
      `Located Items is ${located}, and ${returned} identifiers came back`,
    )
  ) {
    return false;
  }
  if (located === returned) {
    s.note(`every object came back: ${returned}`);
    return true;
  }
  s.note(`without Maximum Items the server returns ${returned} of ${located} (Located ` + 'Items)');
  const following = await locate(s, new Attributes(), null, returned);
  if (following === null) {
    return false;
  }
  const nextIds = texts(following.uniqueIdentifiers);
  if (!s.ensure(nextIds.length > 0, `Offset Items ${returned} returned nothing, of ${located}`)) {
    return false;
  }
  const first = new Set(firstIds.filter((one) => one !== null));
  const repeated = nextIds.some((one) => one !== null && first.has(one));
  return s.ensure(!repeated, 'Offset Items returned identifiers of the first answer');
}

async function locateByState(s: Session): Promise<boolean> {
  const name = s.newName();
  const identifier = await createAes(s, 128, name, null);
  if (identifier === null || !(await kit.activate(s, identifier))) {
    return false;
  }
  const inActive = named(name);
  inActive.addEnumeration(Tag.STATE, State.ACTIVE);
  const active = await locate(s, inActive);
  if (active === null) {
    return false;
  }
  if (
    !s.ensure(
      onlyId(active.uniqueIdentifiers, identifier),
      `Locate (Active) found ${idsLine(active.uniqueIdentifiers)}`,
    )
  ) {
    return false;
  }
  const inPreActive = named(name);
  inPreActive.addEnumeration(Tag.STATE, State.PRE_ACTIVE);
  const pre = await locate(s, inPreActive);
  if (pre === null) {
    return false;
  }
  return s.ensure(
    (pre.uniqueIdentifiers ?? []).length === 0,
    `Locate (Pre-Active) found ${idsLine(pre.uniqueIdentifiers)}`,
  );
}

async function checkUsageMask(s: Session): Promise<boolean> {
  const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const allowed = await s.go(
    'Check',
    new CheckRequest({
      uniqueIdentifier: identifier,
      cryptographicUsageMask: CryptographicUsageMask.ENCRYPT,
    }),
  );
  if (allowed === null) {
    return false;
  }
  const answered = text(allowed.uniqueIdentifier);
  if (
    !s.ensure(
      answered !== null && answered === identifier,
      `Check answered for ${answered !== null ? answered : ''}`,
    )
  ) {
    return false;
  }
  // KMIP 2.1 §6.1.8: if the client may not use the object so, the server
  // does not return the Unique Identifier, and returns the attribute that
  // caused the denial.
  const answer = await s.go(
    'Check',
    new CheckRequest({
      uniqueIdentifier: identifier,
      cryptographicUsageMask: CryptographicUsageMask.SIGN,
    }),
  );
  if (answer !== null) {
    if (answer.cryptographicUsageMask !== null) {
      const bits = maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, answer.cryptographicUsageMask);
      s.note(
        `Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask Some(${bits !== null ? bits : ''})`,
      );
    } else {
      s.note('Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None');
    }
    return s.ensure(
      answer.uniqueIdentifier === null && answer.cryptographicUsageMask !== null,
      'Check allows Sign on a key that cannot sign',
    );
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`Check (Sign) refused with ${s.refusalReason()}`);
  s.forgive();
  return true;
}

async function lifeCycle(s: Session): Promise<void> {
  // [operations/create/aes-256-symmetric-key]
  // The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
  // Activation Date was asked for.
  // KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Create',
    'AES-256 symmetric key',
    'Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes ' + '(State)',
    createAes256,
  );

  // [operations/get/a-deactivated-key]
  // The server still gives a key that is Deactivated: somebody may have to decrypt what it
  // encrypted.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get',
    'a Deactivated key',
    'Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get',
    getRevoked,
    GET_DEACTIVATED,
  );
  // [operations/get/a-compromised-key]
  // The server still gives a key that is Compromised: somebody may have to decrypt what it
  // encrypted.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get',
    'a Compromised key',
    'Create; Activate; Revoke (Key Compromise); Get',
    getRevoked,
    GET_COMPROMISED,
  );

  // [operations/activate/a-pre-active-key]
  // A key that is Pre-Active is Active after it.
  // KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Activate"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Activate',
    'a Pre-Active key',
    'Create; Activate; Get Attributes (State)',
    activatePreActive,
  );

  // [operations/revoke/cessation-of-operation]
  // An Active key that is revoked because it is no longer used stops being Active: it is
  // Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
  // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in 2.0 and
  // 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Revoke"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <RevocationReason>
  //       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
  //       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
  //     </RevocationReason>
  //   </RequestPayload>
  await s.check(
    OP,
    'Revoke',
    'Cessation of Operation',
    'Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)',
    revokeCessation,
  );
  // [operations/revoke/key-compromise-with-a-compromise]
  // An Active key that is revoked because somebody else may have it is Compromised, and the server
  // takes the date since when.
  // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date (4.11);
  // State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Revoke"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <RevocationReason>
  //       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
  //     </RevocationReason>
  //     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Revoke',
    'Key Compromise with a Compromise Occurrence Date',
    'Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get ' +
      'Attributes (State)',
    revokeCompromiseDate,
  );

  // [operations/destroy/a-pre-active-key]
  // After it, Get of the key fails; if the server still has its record, the State is Destroyed.
  // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Destroy"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Destroy',
    'a Pre-Active key',
    'Create; Get; Destroy; Get (must fail); Get Attributes (State)',
    destroyPreActive,
  );
  // [operations/destroy/an-active-key-is-refused]
  // An Active key cannot be destroyed: the server refuses. That is what passes.
  // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Destroy"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Destroy',
    'an Active key is refused',
    'Create; Activate; Destroy (must fail)',
    destroyActive,
  );

  // [operations/locate/by-name]
  // Locate by a Name gives the one object that has it.
  // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in
  // 3.0).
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
  await s.check(OP, 'Locate', 'by Name', 'Create with a Name; Locate (Name)', locateByName);
  // [operations/locate/by-several-attributes]
  // Every attribute has to match: Locate finds the key by four of them, and nothing when any of the
  // last three has another value.
  // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <Attributes>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <ObjectType type="Enumeration" value="SymmetricKey"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="192"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Locate',
    'by several attributes',
    'Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic ' +
      'Length); Locate (Name and another value of each of the other three in turn, ' +
      'which must find nothing)',
    locateBySeveral,
  );
  // [operations/locate/maximum-items-and-offset-items]
  // Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left: together,
  // the three.
  // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <MaximumItems type="Integer" value="2"/>
  //     <Attributes>
  //       <ApplicationSpecificInformation>
  //         <ApplicationNamespace type="TextString" value="$NAME_0"/>
  //         <ApplicationData type="TextString" value="paging"/>
  //       </ApplicationSpecificInformation>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Locate',
    'Maximum Items and Offset Items',
    'Create three keys with one Application Specific Information; Locate (the ' +
      'attribute) with Maximum Items 2, then Offset Items 2',
    locatePages,
  );
  // [operations/locate/without-maximum-items-the-server-s]
  // A server that gives fewer objects than it says it found gives others from the Offset Items on.
  // Located Items is never less than what it gave.
  // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Locate"/>
  //   <RequestPayload>
  //     <Attributes/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Locate',
    "without Maximum Items: the server's own limit, and Offset Items past it",
    'Locate (no attributes, no Maximum Items); if fewer than Located Items came ' +
      'back, Locate again with Offset Items',
    locateServerLimit,
  );
  // [operations/locate/by-state]
  // An Active key is found by its Name and the State Active, and not by the State Pre-Active.
  // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
  // 4.67 in 3.0).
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
    OP,
    'Locate',
    'by State',
    'Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)',
    locateByState,
  );

  // [operations/check/cryptographic-usage-mask]
  // A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives the
  // mask that is not met and no identifier.
  // KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Check"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicUsageMask type="Integer" value="Encrypt"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Check',
    'Cryptographic Usage Mask',
    'Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, ' +
      'or return a mask and no Unique Identifier)',
    checkUsageMask,
  );
}

// ---- Register, Get, Export, Import ------------------------------------------------
async function registerAes256(s: Session): Promise<boolean> {
  const material = kit.kitBytes(1, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const got = await kit.getBytes(s, identifier);
  if (got === null) {
    return false;
  }
  return s.ensure(local.same(got, material), 'Get returned other key material');
}

// Export of a symmetric key with its attributes: the argument says whether
// the response is read tolerantly.
const AS_THE_LIBRARY_READS = false;
const TOLERANT = true;

async function exportSymmetric(s: Session, tolerant: boolean): Promise<boolean> {
  const material = kit.kitBytes(2, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const request = new ExportRequest({ uniqueIdentifier: identifier });
  let exportedObject: Item | null;
  let attributes: readonly Item[];
  if (tolerant) {
    const out = await kit.export_(s, request);
    if (out === null) {
      return false;
    }
    exportedObject = out.object;
    attributes = out.attributes;
  } else {
    const answer = await s.go('Export', request);
    if (answer === null) {
      return false;
    }
    exportedObject = answer.object;
    attributes = [...answer.attributes];
  }
  const key = kit.keyBytes(s, exportedObject);
  if (
    !s.ensure(
      key !== null && local.same(key, material),
      `Export returned ${kit.describe(s, exportedObject)}`,
    )
  ) {
    return false;
  }
  const expected = [
    Tag.STATE,
    Tag.CRYPTOGRAPHIC_ALGORITHM,
    Tag.CRYPTOGRAPHIC_LENGTH,
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    Tag.NAME,
  ];
  const missing = expected
    .filter((tag) => kit.itemsGet(attributes, tag) === null)
    .map((tag) => s.tagLabel(tag));
  return s.ensure(missing.length === 0, `the exported attributes lack ${missing.join(', ')}`);
}

/** Import: stores `item` under the identifier `identifier`. */
async function importObject(
  s: Session,
  step: string,
  identifier: string,
  item: Item,
  attributes: Attributes,
  replaceExisting: boolean | null,
): Promise<ImportResponse | null> {
  const request = new ImportRequest({
    uniqueIdentifier: identifier,
    objectType: kit.objectType(item),
    replaceExisting,
    attributes,
    object: item,
  });
  return await s.go(step, request);
}

async function importExported(s: Session): Promise<boolean> {
  const material = kit.kitBytes(3, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const out = await kit.export_(s, new ExportRequest({ uniqueIdentifier: identifier }));
  if (out === null) {
    return false;
  }
  const newId = s.newName();
  // The attributes that describe the object, not the ones that
  // identify the original.
  const attributes = new Attributes();
  for (const one of out.attributes) {
    if (
      one.tag === Tag.CRYPTOGRAPHIC_ALGORITHM ||
      one.tag === Tag.CRYPTOGRAPHIC_LENGTH ||
      one.tag === Tag.CRYPTOGRAPHIC_USAGE_MASK ||
      one.tag === Tag.STATE ||
      one.tag === Tag.ACTIVATION_DATE
    ) {
      attributes.addItem(one.clone());
    }
  }
  const imported = await importObject(s, 'Import', newId, out.object, attributes, null);
  if (imported === null) {
    return false;
  }
  const stored = text(imported.uniqueIdentifier);
  s.track(stored);
  if (
    !s.ensure(
      stored !== null && stored === newId,
      `Import stored the object as ${stored !== null ? stored : ''} instead of ` + newId,
    )
  ) {
    return false;
  }
  const got = await kit.getBytes(s, newId);
  if (got === null) {
    return false;
  }
  if (!s.ensure(local.same(got, material), 'Get returned other key material')) {
    return false;
  }
  return await kit.expectState(s, newId, State.ACTIVE);
}

/** An AES-256 key whose bytes come from `seed`. */
function seededKey(seed: number): Item {
  return kit.symmetricKey(kit.kitBytes(seed, 32), CryptographicAlgorithm.AES, 256);
}

/** The attributes to import an AES-256 key with. */
function aes256Attributes(): Attributes {
  return kit.keyAttributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE);
}

/** What marks an object as that of another server (docs/transfer.md). */
function alternativeName(value: string): Item {
  return Item.structure(
    Tag.ALTERNATIVE_NAME,
    Item.text(Tag.ALTERNATIVE_NAME_VALUE, value),
    Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING),
  );
}

function aes256With(given: readonly Item[]): Attributes {
  const attributes = aes256Attributes();
  for (const item of given) attributes.addItem(item);
  return attributes;
}

/** Whether the object has these attributes as they were given. */
async function kept(
  s: Session,
  step: string,
  identifier: string,
  given: readonly Item[],
): Promise<boolean> {
  const tags = given.map(({ tag }) => tag);
  const found = await kit.attributes(s, identifier, tags);
  if (found === null) {
    return false;
  }
  const lost = given.filter((item) => !kit.itemsContain(found, item));
  const names = lost.map(({ tag }) => s.tagLabel(tag)).join(', ');
  return s.ensure(lost.length === 0, `${step} did not keep ${names}`);
}

async function importOfAnotherServer(s: Session): Promise<boolean> {
  const newId = s.newName();
  const given = [
    Item.enumeration(Tag.STATE, State.DEACTIVATED),
    Item.dateTime(Tag.INITIAL_DATE, 1_500_000_000),
    Item.dateTime(Tag.ACTIVATION_DATE, 1_500_000_100),
    Item.dateTime(Tag.DEACTIVATION_DATE, 1_600_000_000),
    alternativeName(s.newName()),
  ];
  const imported = await importObject(s, 'Import', newId, seededKey(6), aes256With(given), null);
  if (imported === null) {
    return false;
  }
  const stored = text(imported.uniqueIdentifier);
  s.track(stored);
  return await kept(s, 'Import', stored ?? '', given);
}

async function registerOfAnotherServer(s: Session): Promise<boolean> {
  const mark = alternativeName(s.newName());
  const given = [
    Item.dateTime(Tag.ACTIVATION_DATE, 1_500_000_100),
    Item.dateTime(Tag.ORIGINAL_CREATION_DATE, 1_500_000_000),
    mark,
  ];
  const identifier = await kit.register(s, seededKey(7), aes256With(given));
  if (identifier === null || !(await kept(s, 'Register', identifier, given))) {
    return false;
  }
  const found = await locate(s, new Attributes().addItem(mark));
  if (found === null) {
    return false;
  }
  // Others found with it are the fault of Locate, whose own checks say so.
  return s.ensure(
    texts(found.uniqueIdentifiers).includes(identifier),
    `Locate did not find [${identifier}]`,
  );
}

async function importReplaceExisting(s: Session): Promise<boolean> {
  const newId = s.newName();
  const first = await importObject(s, 'Import', newId, seededKey(4), aes256Attributes(), null);
  if (first === null) {
    return false;
  }
  s.track(text(first.uniqueIdentifier));
  const again = await importObject(
    s,
    'Import again without Replace Existing',
    newId,
    seededKey(5),
    aes256Attributes(),
    null,
  );
  if (again !== null) {
    return s.failWrong('Import over an existing identifier without Replace Existing succeeded');
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`a second Import without Replace Existing: ${s.refusalReason()}`);
  s.forgive();

  const replaced = await importObject(
    s,
    'Import with Replace Existing',
    newId,
    seededKey(5),
    aes256Attributes(),
    true,
  );
  if (replaced === null) {
    return false;
  }
  const got = await kit.getBytes(s, text(first.uniqueIdentifier) || '');
  if (got === null) {
    return false;
  }
  return s.ensure(
    local.same(got, kit.kitBytes(5, 32)),
    'Get returned the material of the first Import',
  );
}

async function storing(s: Session): Promise<void> {
  // [operations/register/aes-256-symmetric-key]
  // Get gives the same bytes that were registered.
  // It makes 4 checks: Register | Get | Key Block | Key Value.
  // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
  // It sends, in KMIP 2.1, for Register:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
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
    OP,
    'Register',
    'AES-256 symmetric key',
    'Register (Symmetric Key, Raw key block); Get',
    registerAes256,
  );
  s.also(OP, 'Get');
  s.also(Area.BASE_OBJECT, 'Key Block');
  s.also(Area.BASE_OBJECT, 'Key Value');

  // Cosmian KMS sends Short Unique Identifier as a Text String, which the
  // library rejects; the second variant reads the response accepting it,
  // to check the rest.
  // [operations/export/attributes]
  // Export gives the bytes of the key and its attributes. The second check takes a Short Unique
  // Identifier that comes as text, which KMIP does not say, so that the rest can be read.
  // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
  // key with its attributes, accepting a Text String as Short Unique Identifier.
  // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0, 4.56
  // in 2.1, 4.62 in 3.0).
  // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
  //   <Operation type="Enumeration" value="Export"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Export',
    'a symmetric key with its attributes, as the library reads it',
    'Register (AES-256); Activate; Export',
    exportSymmetric,
    AS_THE_LIBRARY_READS,
  );
  // [operations/export/attributes]
  // Export gives the bytes of the key and its attributes. The second check takes a Short Unique
  // Identifier that comes as text, which KMIP does not say, so that the rest can be read.
  // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
  // key with its attributes, accepting a Text String as Short Unique Identifier.
  // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0, 4.56
  // in 2.1, 4.62 in 3.0).
  // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
  //   <Operation type="Enumeration" value="Export"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Export',
    'a symmetric key with its attributes, accepting a Text String as Short Unique ' + 'Identifier',
    'Register (AES-256); Activate; Export',
    exportSymmetric,
    TOLERANT,
  );

  // [operations/import/what-export-returned-under-a-new]
  // What Export gave can be imported under an identifier that the client chooses: the new object
  // has the same bytes, and is Active as the first.
  // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and 2.1,
  // 6.1.24 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Import"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <State type="Enumeration" value="Active"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ActivationDate type="DateTime" value="$NOW"/>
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
    OP,
    'Import',
    'what Export returned, under a new identifier',
    'Register; Export (read accepting a Text String as Short Unique Identifier); ' +
      'Import (new Unique Identifier, the exported object and attributes); Get; Get ' +
      'Attributes',
    importExported,
  );
  // [operations/import/replace-existing]
  // A second Import over the same identifier is refused without Replace Existing, and with it the
  // object has the new bytes.
  // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Import"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <ReplaceExisting type="Boolean" value="true"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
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
    OP,
    'Import',
    'Replace Existing',
    'Import (new identifier); Import again with Replace Existing and other ' + 'material; Get',
    importReplaceExisting,
  );
  // What moving the keys of a server to another needs (docs/transfer.md).
  // [operations/import/a-deactivated-key-of-another-server]
  // The server keeps the State and the dates that the key had in the server it comes from, and its
  // Alternative Name.
  // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
  // 4.67 in 3.0); Alternative Name (4.2).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Import"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <State type="Enumeration" value="Deactivated"/>
  //       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
  //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
  //       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
  //       <AlternativeName>
  //         <AlternativeNameValue type="TextString" value="$NAME_1"/>
  //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
  //       </AlternativeName>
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
    OP,
    'Import',
    'a Deactivated key of another server, with its dates',
    'Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation ' +
      'Date; Alternative Name); Get Attributes',
    importOfAnotherServer,
  );
  // [operations/register/a-key-of-another-server-with-its]
  // The server keeps an Activation Date in the past, the Original Creation Date and the Alternative
  // Name, and Locate finds the key by the last one.
  // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date (4.38 in
  // 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
  //       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
  //       <AlternativeName>
  //         <AlternativeNameValue type="TextString" value="$NAME_0"/>
  //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
  //       </AlternativeName>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_1"/>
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
    OP,
    'Register',
    'a key of another server, with its dates and an Alternative Name',
    'Register (AES-256; Activation Date in the past, Original Creation Date, Alternative ' +
      'Name); Get Attributes; Locate (Alternative Name)',
    registerOfAnotherServer,
  );
}

// ---- Attribute operations -----------------------------------------------------------
async function getNamedAttributes(s: Session): Promise<boolean> {
  const name = s.newName();
  const identifier = await createAes(s, 256, name, null);
  if (identifier === null) {
    return false;
  }
  const wanted = [
    Tag.STATE,
    Tag.CRYPTOGRAPHIC_ALGORITHM,
    Tag.CRYPTOGRAPHIC_LENGTH,
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    Tag.NAME,
    Tag.OBJECT_TYPE,
  ];
  const found = await kit.attributes(s, identifier, wanted);
  if (found === null) {
    return false;
  }
  const expected = [
    Item.enumeration(Tag.STATE, State.PRE_ACTIVE),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
    Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE),
    kit.makeName(name),
    Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
  ];
  for (const one of expected) {
    if (
      !s.ensure(
        kit.itemsContain(found, one),
        `${kit.itemLine(one)} is not among ${kit.itemsLine(found)}`,
      )
    ) {
      return false;
    }
  }
  return s.ensure(
    found.length === wanted.length,
    `asked for ${wanted.length} attributes, received ${found.length}: ` + kit.itemsLine(found),
  );
}

async function getAllAttributes(s: Session, tolerant: boolean): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const found = tolerant
    ? await kit.allAttributes(s, identifier)
    : await kit.attributes(s, identifier);
  if (found === null) {
    return false;
  }
  // What is not an attribute of KMIP is, here, what has no name in the
  // specification: the ABI gives every attribute as an item, the ones the
  // Rust library keeps as Attribute::Other included.
  const names = found.map((one) => s.tagLabel(one.tag));
  const others = found.filter((one) => tagName(one.tag) === null).map((one) => s.tagLabel(one.tag));
  s.note(`attributes: ${names.join(', ')}`);
  if (others.length > 0) {
    s.note(`not KMIP attributes: ${others.join(', ')}`);
  }
  return s.ensure(kit.itemsGet(found, Tag.STATE) !== null, `no State among ${quoted(names)}`);
}

async function getAttributeList(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const listed = await s.go(
    'Get Attribute List',
    new GetAttributeListRequest({ uniqueIdentifier: identifier }),
  );
  if (listed === null) {
    return false;
  }
  const references = listed.attributeReferences || [];
  // An Attribute Reference is the tag of a standard attribute, or a
  // structure naming a vendor's.
  const names = [];
  for (const reference of references) {
    const tag = reference.getEnumeration();
    if (tag !== null) {
      names.push(s.tagLabel(tag));
    } else {
      const vendor = kit.childText(reference, Tag.VENDOR_IDENTIFICATION);
      const attribute = kit.childText(reference, Tag.ATTRIBUTE_NAME);
      names.push(`${vendor || ''}:${attribute || ''}`);
    }
  }
  s.note(`attributes: ${names.join(', ')}`);
  for (const expected of [Tag.STATE, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.NAME]) {
    const isListed = references.some((reference) => reference.getEnumeration() === expected);
    if (!s.ensure(isListed, `${s.tagLabel(expected)} is not in the list ${quoted(names)}`)) {
      return false;
    }
  }
  return true;
}

/** Add Attribute. */
export async function addAttribute(
  s: Session,
  identifier: string,
  attribute: Item,
): Promise<boolean> {
  const request = new AddAttributeRequest({
    uniqueIdentifier: identifier,
    newAttribute: attribute,
  });
  return (await s.go('Add Attribute', request)) !== null;
}

/** Set Attribute. */
async function setAttribute(s: Session, identifier: string, attribute: Item): Promise<boolean> {
  const request = new SetAttributeRequest({
    uniqueIdentifier: identifier,
    newAttribute: attribute,
  });
  return (await s.go('Set Attribute', request)) !== null;
}

/** Modify Attribute; `current` is null when the attribute has one value. */
async function modifyAttribute(
  s: Session,
  identifier: string,
  current: Item | null,
  newValue: Item,
): Promise<boolean> {
  const request = new ModifyAttributeRequest({
    uniqueIdentifier: identifier,
    currentAttribute: current,
    newAttribute: newValue,
  });
  return (await s.go('Modify Attribute', request)) !== null;
}

/** Delete Attribute, by one of the two ways of naming it. */
async function deleteAttribute(
  s: Session,
  identifier: string,
  current: Item | null,
  reference: Item | null,
): Promise<boolean> {
  const request = new DeleteAttributeRequest({
    uniqueIdentifier: identifier,
    currentAttribute: current,
    attributeReference: reference,
  });
  return (await s.go('Delete Attribute', request)) !== null;
}

async function addSingleValued(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const comment = Item.text(Tag.COMMENT, 'added by kmipkit');
  if (!(await addAttribute(s, identifier, comment))) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.COMMENT);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(kit.itemEqual(found, comment), `Get Attributes returned ${maybeLine(found)}`);
}

/**
 * Create with a Name and Add Attribute of a second one, read back: the
 * key and both names.
 */
async function withTwoNames(s: Session): Promise<[string, Item, Item] | null> {
  const name = s.newName();
  const identifier = await createAes(s, 256, name, null);
  if (identifier === null) {
    return null;
  }
  const [first, second] = [kit.makeName(name), kit.makeName(s.newName())];
  if (!(await addAttribute(s, identifier, second))) {
    return null;
  }
  const names = await kit.attributes(s, identifier, [Tag.NAME]);
  if (names === null) {
    return null;
  }
  for (const one of [first, second]) {
    if (
      !s.ensure(
        kit.itemsContain(names, one),
        `${kit.itemLine(one)} is not among ${kit.itemsLine(names)}`,
      )
    ) {
      return null;
    }
  }
  return [identifier, first, second];
}

async function addMultiValued(s: Session): Promise<boolean> {
  return (await withTwoNames(s)) !== null;
}

async function setAttributeTwice(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (
    identifier === null ||
    !(await setAttribute(s, identifier, Item.text(Tag.DESCRIPTION, 'first')))
  ) {
    return false;
  }
  const second = Item.text(Tag.DESCRIPTION, 'second');
  if (!(await setAttribute(s, identifier, second))) {
    return false;
  }
  const found = await kit.attributes(s, identifier, [Tag.DESCRIPTION]);
  if (found === null) {
    return false;
  }
  return s.ensure(onlyItem(found, second), `Get Attributes returned ${kit.itemsLine(found)}`);
}

async function modifySingleValued(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (
    identifier === null ||
    !(await addAttribute(s, identifier, Item.text(Tag.COMMENT, 'before')))
  ) {
    return false;
  }
  const after = Item.text(Tag.COMMENT, 'after');
  if (!(await modifyAttribute(s, identifier, null, after))) {
    return false;
  }
  const found = await kit.attributes(s, identifier, [Tag.COMMENT]);
  if (found === null) {
    return false;
  }
  return s.ensure(onlyItem(found, after), `Get Attributes returned ${kit.itemsLine(found)}`);
}

async function modifyMultiValued(s: Session): Promise<boolean> {
  const made = await withTwoNames(s);
  if (made === null) {
    return false;
  }
  const [identifier, first, second] = made;
  const third = kit.makeName(s.newName());
  if (!(await modifyAttribute(s, identifier, first, third))) {
    return false;
  }
  const found = await kit.attributes(s, identifier, [Tag.NAME]);
  if (found === null) {
    return false;
  }
  return s.ensure(
    found.length === 2 && kit.itemsContain(found, second) && kit.itemsContain(found, third),
    `Get Attributes returned ${kit.itemsLine(found)}, expected ` +
      `${kit.itemLine(second)} and ${kit.itemLine(third)}`,
  );
}

async function deleteByReference(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  const comment = Item.text(Tag.COMMENT, 'to delete');
  if (identifier === null || !(await addAttribute(s, identifier, comment))) {
    return false;
  }
  const added = await kit.attribute(s, identifier, Tag.COMMENT);
  if (
    added instanceof kit.Failed ||
    !s.ensure(
      kit.itemEqual(added, comment),
      `after Add Attribute, Get Attributes returned ${maybeLine(added)}`,
    )
  ) {
    return false;
  }
  if (!(await deleteAttribute(s, identifier, null, kit.makeReference(Tag.COMMENT)))) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.COMMENT);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(found === null, `the Comment is still there: ${maybeLine(found)}`);
}

async function deleteByCurrent(s: Session): Promise<boolean> {
  const made = await withTwoNames(s);
  if (made === null) {
    return false;
  }
  const [identifier, first, second] = made;
  if (!(await deleteAttribute(s, identifier, second, null))) {
    return false;
  }
  const found = await kit.attributes(s, identifier, [Tag.NAME]);
  if (found === null) {
    return false;
  }
  return s.ensure(onlyItem(found, first), `Get Attributes returned ${kit.itemsLine(found)}`);
}

async function adjustInterval(s: Session): Promise<boolean> {
  const identifier = await createAes(s, 256, null, Item.interval(Tag.PROTECTION_PERIOD, 100));
  if (identifier === null) {
    return false;
  }
  const request = new AdjustAttributeRequest({
    uniqueIdentifier: identifier,
    attributeReference: kit.makeReference(Tag.PROTECTION_PERIOD),
    adjustmentType: AdjustmentType.INCREMENT,
    adjustmentValue: Item.interval(Tag.ADJUSTMENT_VALUE, 5),
  });
  if ((await s.go('Adjust Attribute', request)) === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.PROTECTION_PERIOD);
  if (found instanceof kit.Failed) {
    return false;
  }
  const expected = Item.interval(Tag.PROTECTION_PERIOD, 105);
  return s.ensure(kit.itemEqual(found, expected), `Get Attributes returned ${maybeLine(found)}`);
}

async function attributes(s: Session): Promise<void> {
  // [operations/get-attributes/named-attributes]
  // The server gives the six attributes that were asked for, with the values of the Create, and no
  // other.
  // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="State"/>
  //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
  //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
  //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
  //     <AttributeReference type="Enumeration" value="Name"/>
  //     <AttributeReference type="Enumeration" value="ObjectType"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get Attributes',
    'named attributes',
    'Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, ' +
      'Cryptographic Usage Mask, Name, Object Type)',
    getNamedAttributes,
  );
  // [operations/get-attributes/all]
  // Asked for no attribute in particular, the server gives them all: the State at least. The second
  // check takes a Short Unique Identifier that comes as text, which KMIP does not say, so that the
  // rest can be read.
  // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a Text
  // String as Short Unique Identifier.
  // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
  // 2.0, 4.56 in 2.1, 4.62 in 3.0).
  // It sends, in KMIP 2.1, for all attributes, as the library reads them:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get Attributes',
    'all attributes, as the library reads them',
    'Create; Get Attributes with no Attribute Reference',
    getAllAttributes,
    AS_THE_LIBRARY_READS,
  );
  // [operations/get-attributes/all]
  // Asked for no attribute in particular, the server gives them all: the State at least. The second
  // check takes a Short Unique Identifier that comes as text, which KMIP does not say, so that the
  // rest can be read.
  // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a Text
  // String as Short Unique Identifier.
  // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
  // 2.0, 4.56 in 2.1, 4.62 in 3.0).
  // It sends, in KMIP 2.1, for all attributes, as the library reads them:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get Attributes',
    'all attributes, accepting a Text String as Short Unique Identifier',
    'Create; Get Attributes with no Attribute Reference',
    getAllAttributes,
    TOLERANT,
  );

  // [operations/get-attribute-list/a-symmetric-key]
  // The server says which attributes the key has: those it always has are in the list.
  // KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributeList"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get Attribute List',
    'a symmetric key',
    'Create; Get Attribute List',
    getAttributeList,
  );

  // [operations/add-attribute/a-single-valued-attribute-not-yet]
  // A Comment that the key did not have is there afterwards.
  // KMIP: Add Attribute (6.1.2); Comment (4.9).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="AddAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <NewAttribute>
  //       <Comment type="TextString" value="added by kmipkit"/>
  //     </NewAttribute>
  //   </RequestPayload>
  await s.check(
    OP,
    'Add Attribute',
    'a single-valued attribute not yet set',
    'Create; Add Attribute (Comment); Get Attributes (Comment)',
    addSingleValued,
  );
  // [operations/add-attribute/another-instance-of-a-multi-valued]
  // A second Name is there afterwards, beside the first.
  // KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="AddAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <NewAttribute>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </NewAttribute>
  //   </RequestPayload>
  await s.check(
    OP,
    'Add Attribute',
    'another instance of a multi-valued attribute',
    'Create with a Name; Add Attribute (a second Name); Get Attributes (Name)',
    addMultiValued,
  );

  // [operations/set-attribute/replace-the-value-of-an-attribute]
  // The second value takes the place of the first: the key has one Description.
  // KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in 2.0 and
  // 2.1, 4.22 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SetAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <NewAttribute>
  //       <Description type="TextString" value="first"/>
  //     </NewAttribute>
  //   </RequestPayload>
  await s.check(
    OP,
    'Set Attribute',
    'replace the value of an attribute',
    'Create; Set Attribute (Description) twice; Get Attributes (Description)',
    setAttributeTwice,
  );

  // [operations/modify-attribute/a-single-valued-attribute]
  // The new Comment takes the place of the one there was.
  // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ModifyAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <NewAttribute>
  //       <Comment type="TextString" value="after"/>
  //     </NewAttribute>
  //   </RequestPayload>
  await s.check(
    OP,
    'Modify Attribute',
    'a single-valued attribute',
    'Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); ' +
      'Get Attributes',
    modifySingleValued,
  );
  // [operations/modify-attribute/one-instance-of-a-multi-valued]
  // Of two Names, the one given as Current Attribute changes, and the other stays.
  // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0 and
  // 2.1, 4.36 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ModifyAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CurrentAttribute>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </CurrentAttribute>
  //     <NewAttribute>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_1"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </NewAttribute>
  //   </RequestPayload>
  await s.check(
    OP,
    'Modify Attribute',
    'one instance of a multi-valued attribute',
    'Create with a Name; Add Attribute (a second Name); Get Attributes; Modify ' +
      'Attribute (Current Attribute: the first Name, New Attribute: a third Name); ' +
      'Get Attributes',
    modifyMultiValued,
  );

  // [operations/delete-attribute/by-attribute-reference]
  // The Comment, named by its tag, is no longer there.
  // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DeleteAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="Comment"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Delete Attribute',
    'by Attribute Reference',
    'Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute ' +
      'Reference: Comment); Get Attributes',
    deleteByReference,
  );
  // [operations/delete-attribute/by-current-attribute]
  // Of two Names, the one given with its value is no longer there, and the other stays.
  // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
  // in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DeleteAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CurrentAttribute>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </CurrentAttribute>
  //   </RequestPayload>
  await s.check(
    OP,
    'Delete Attribute',
    'by Current Attribute',
    'Create with a Name; Add Attribute (a second Name); Get Attributes; Delete ' +
      'Attribute (Current Attribute: the second Name); Get Attributes',
    deleteByCurrent,
  );

  // [operations/adjust-attribute/increment-an-interval]
  // A Protection Period of 100 seconds that is incremented by 5 is of 105.
  // KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="AdjustAttribute"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
  //     <AdjustmentType type="Enumeration" value="Increment"/>
  //     <AdjustmentValue type="Interval" value="5"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Adjust Attribute',
    'increment an Interval',
    'Create (Protection Period 100); Adjust Attribute (Protection Period, ' +
      'Increment, 5); Get Attributes',
    adjustInterval,
  );
}

// ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG --------
async function encryptGcm(s: Session): Promise<boolean> {
  const material = kit.kitBytes(6, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const plaintext = Buffer.from('a message for one reader');
  // Random IV is how a client asks the server for the IV (KMIP 2.1, section
  // 4.16): without it a server may refuse.
  const request = new EncryptRequest({
    uniqueIdentifier: identifier,
    cryptographicParameters: gcmRandomIv(),
    data: plaintext,
  });
  const encrypted = await s.go('Encrypt', request);
  if (encrypted === null) {
    return false;
  }
  if (encrypted.data === null) {
    return s.failWrong('no Data');
  }
  if (encrypted.ivCounterNonce === null) {
    return s.failWrong('no IV/Counter/Nonce in the response');
  }
  if (encrypted.authenticatedEncryptionTag === null) {
    return s.failWrong('no Authenticated Encryption Tag in the response');
  }
  if (!kit.isSealed(s, encrypted.ivCounterNonce, encrypted.authenticatedEncryptionTag)) {
    return false;
  }
  const opened = local.openAead(
    local.aesGcm(material),
    material,
    encrypted.ivCounterNonce,
    Buffer.alloc(0),
    encrypted.data,
    encrypted.authenticatedEncryptionTag,
  );
  const same = opened !== null && local.same(opened, plaintext);
  return s.ensure(same, 'OpenSSL cannot decrypt what the server encrypted');
}

async function decryptGcm(s: Session): Promise<boolean> {
  const material = kit.kitBytes(7, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CIPHER_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const plaintext = Buffer.from('a message for one reader');
  const iv = kit.kitBytes(8, 12);
  const sealed = local.ok(
    s,
    local.seal(local.aesGcm(material), material, iv, Buffer.alloc(0), plaintext),
  );
  if (sealed === null) {
    return false;
  }
  const [ciphertext, tag] = sealed;
  const request = new DecryptRequest({
    uniqueIdentifier: identifier,
    cryptographicParameters: gcm(),
    data: ciphertext,
    ivCounterNonce: iv,
    authenticatedEncryptionTag: tag,
  });
  const decrypted = await s.go('Decrypt', request);
  if (decrypted === null) {
    return false;
  }
  return s.ensure(
    decrypted.data !== null && local.same(decrypted.data, plaintext),
    'Decrypt returned other data',
  );
}

/** The parameters of RSASSA-PSS with SHA-256. */
function pssSha256(): Item {
  return kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PSS, HashingAlgorithm.SHA_256);
}

async function signPss(s: Session): Promise<boolean> {
  const pair = await kit.keyPair(
    s,
    CryptographicAlgorithm.RSA,
    2048,
    0,
    CryptographicUsageMask.SIGN,
    CryptographicUsageMask.VERIFY,
  );
  if (pair === null) {
    return false;
  }
  const [privateId, publicId] = pair;
  const data = Buffer.from('signed by the server');
  const request = new SignRequest({
    uniqueIdentifier: privateId,
    cryptographicParameters: pssSha256(),
    data,
  });
  const signedData = await s.go('Sign', request);
  if (signedData === null) {
    return false;
  }
  if (signedData.signatureData === null) {
    return s.failWrong('no Signature Data');
  }
  const spki = await kit.publicKeyInfo(s, publicId);
  if (spki === null) {
    return false;
  }
  const key = local.ok(s, local.publicKeyFromDer(spki));
  if (key === null) {
    return false;
  }
  const valid = local.ok(
    s,
    local.verify(
      key,
      HashingAlgorithm.SHA_256,
      local.RsaScheme.PSS,
      data,
      signedData.signatureData,
    ),
  );
  if (valid === null) {
    return false;
  }
  return s.ensure(valid, "OpenSSL does not accept the server's signature");
}

/**
 * Settles a verification that must not say Valid: the server may answer
 * Invalid or refuse. `answered` is whether the request succeeded, and
 * `indicator` the Validity Indicator of its response (0: none).
 */
export function expectInvalid(
  s: Session,
  what: string,
  answered: boolean,
  indicator: number,
): boolean {
  if (answered) {
    return s.ensure(
      indicator === ValidityIndicator.INVALID,
      `${what} gives ${maybeEnum(s, Tag.VALIDITY_INDICATOR, indicator)}, expected ` + 'Invalid',
    );
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`${what}: refused with ${s.refusalReason()} instead of answering Invalid`);
  s.forgive();
  return true;
}

async function signatureVerifyPss(s: Session): Promise<boolean> {
  const key = local.rsaKey();
  const spki = local.ok(s, local.publicKeyToDer(key));
  if (spki === null) {
    return false;
  }
  const item = kit.makeKey(
    Tag.PUBLIC_KEY,
    kit.makeKeyBlock(KeyFormatType.X_509, spki, CryptographicAlgorithm.RSA, 2048),
  );
  const publicId = await kit.register(
    s,
    item,
    kit.keyAttributes(CryptographicAlgorithm.RSA, 2048, CryptographicUsageMask.VERIFY),
  );
  if (publicId === null || !(await kit.activate(s, publicId))) {
    return false;
  }
  const data = Buffer.from('signed by the client');
  const signature = local.ok(
    s,
    local.sign(key, HashingAlgorithm.SHA_256, local.RsaScheme.PSS, data),
  );
  if (signature === null) {
    return false;
  }
  const verified = await s.go(
    'Signature Verify',
    new SignatureVerifyRequest({
      uniqueIdentifier: publicId,
      cryptographicParameters: pssSha256(),
      data,
      signatureData: signature,
    }),
  );
  if (verified === null) {
    return false;
  }
  if (
    !s.ensure(
      verified.validityIndicator === ValidityIndicator.VALID,
      'a valid signature gives ' + maybeEnum(s, Tag.VALIDITY_INDICATOR, verified.validityIndicator),
    )
  ) {
    return false;
  }
  const altered = await s.go(
    'Signature Verify of altered data',
    new SignatureVerifyRequest({
      uniqueIdentifier: publicId,
      cryptographicParameters: pssSha256(),
      data: Buffer.from('signed by someone else'),
      signatureData: signature,
    }),
  );
  return expectInvalid(
    s,
    'Signature Verify of altered data',
    altered !== null,
    altered !== null ? altered.validityIndicator : 0,
  );
}

/** The parameters that name HMAC-SHA256 and nothing else. */
function hmacSha256(): Item {
  return kit.padded(CryptographicAlgorithm.HMAC_SHA256, 0, 0);
}

async function macHmac(s: Session): Promise<boolean> {
  const material = kit.kitBytes(9, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.HMAC_SHA256,
    material,
    MAC_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const data = Buffer.from('authenticated by the server');
  const request = new MacRequest({
    uniqueIdentifier: identifier,
    cryptographicParameters: hmacSha256(),
    data,
  });
  const mac = await s.go('MAC', request);
  if (mac === null) {
    return false;
  }
  // Absent on one side and present on the other is different too.
  const expected = local.hmac(HashingAlgorithm.SHA_256, material, data);
  return s.ensure(
    local.same(mac.macData, expected),
    `MAC Data is ${kit.hexOf(mac.macData || Buffer.alloc(0))}, OpenSSL computes ` +
      kit.hexOf(expected || Buffer.alloc(0)),
  );
}

async function macVerifyHmac(s: Session): Promise<boolean> {
  const material = kit.kitBytes(10, 32);
  const identifier = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.HMAC_SHA256,
    material,
    MAC_USAGE,
  );
  if (identifier === null) {
    return false;
  }
  const data = Buffer.from('authenticated by the client');
  const mac = local.ok(s, local.hmac(HashingAlgorithm.SHA_256, material, data));
  if (mac === null) {
    return false;
  }
  const verified = await s.go(
    'MAC Verify',
    new MacVerifyRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: hmacSha256(),
      data,
      macData: mac,
    }),
  );
  if (verified === null) {
    return false;
  }
  if (
    !s.ensure(
      verified.validityIndicator === ValidityIndicator.VALID,
      'a valid MAC gives ' + maybeEnum(s, Tag.VALIDITY_INDICATOR, verified.validityIndicator),
    )
  ) {
    return false;
  }
  const altered = await s.go(
    'MAC Verify of altered data',
    new MacVerifyRequest({
      uniqueIdentifier: identifier,
      cryptographicParameters: hmacSha256(),
      data: Buffer.from('something else'),
      macData: mac,
    }),
  );
  return expectInvalid(
    s,
    'MAC Verify of altered data',
    altered !== null,
    altered !== null ? altered.validityIndicator : 0,
  );
}

async function hashSha256(s: Session): Promise<boolean> {
  const data = Buffer.from('abc');
  const parameters = cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
  const hashed = await s.go('Hash', new HashRequest({ cryptographicParameters: parameters, data }));
  if (hashed === null) {
    return false;
  }
  const expected = local.ok(s, local.hashed(HashingAlgorithm.SHA_256, data));
  if (expected === null) {
    return false;
  }
  return s.ensure(
    hashed.data !== null && local.same(hashed.data, expected),
    'the digest is not SHA-256 of the data',
  );
}

async function rngRetrieveTwice(s: Session): Promise<boolean> {
  const first = await s.go('RNG Retrieve', new RngRetrieveRequest({ dataLength: 32 }));
  if (first === null) {
    return false;
  }
  const second = await s.go('RNG Retrieve', new RngRetrieveRequest({ dataLength: 32 }));
  if (second === null) {
    return false;
  }
  if (
    !s.ensure(
      first.data.length === 32 && second.data.length === 32,
      `the server returned ${first.data.length} and ${second.data.length} bytes`,
    )
  ) {
    return false;
  }
  return s.ensure(!local.same(first.data, second.data), 'two requests returned the same bytes');
}

async function rngSeed32(s: Session): Promise<boolean> {
  const seeded = await s.go('RNG Seed', new RngSeedRequest({ data: kit.kitBytes(11, 32) }));
  if (seeded === null) {
    return false;
  }
  s.note(`Data Length in the response: ${seeded.dataLength}`);
  return s.ensure(
    0 <= seeded.dataLength && seeded.dataLength <= 32,
    `the server says it used ${seeded.dataLength} of 32 bytes`,
  );
}

async function cryptography(s: Session): Promise<void> {
  // [operations/encrypt/aes-256-gcm-iv-from-the-server]
  // The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
  // OpenSSL opens the result with the key that was registered.
  // It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
  // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0 and
  // 2.1, 4.18 in 3.0).
  // It sends, in KMIP 2.1, for Encrypt:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <RandomIV type="Boolean" value="true"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(24 bytes)"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Encrypt',
    'AES-256-GCM, IV from the server',
    'Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here ' + 'with OpenSSL',
    encryptGcm,
  );
  s.also(Area.BASE_OBJECT, 'Data');
  s.also(Area.BASE_OBJECT, 'Authenticated Encryption Tag');
  // [operations/decrypt/aes-256-gcm-encrypted-here]
  // What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV and
  // the tag it is given.
  // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and
  // 2.1, 4.18 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Decrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(24 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
  //     <AuthenticatedEncryptionTag type="ByteString" value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Decrypt',
    'AES-256-GCM, encrypted here',
    'Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)',
    decryptGcm,
  );

  // [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
  // OpenSSL verifies the signature with the public key of the pair that the server made.
  // It makes 2 checks: Sign | Signature Data.
  // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in 2.0
  // and 2.1, 4.18 in 3.0).
  // It sends, in KMIP 2.1, for Sign:
  //   <Operation type="Enumeration" value="Sign"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="PSS"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <SaltLength type="Integer" value="32"/>
  //       <MaskGenerator type="Enumeration" value="MGF1"/>
  //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(20 bytes)"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Sign',
    'RSA-2048, RSASSA-PSS with SHA-256',
    'Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the ' +
      'public key; verify here with OpenSSL',
    signPss,
  );
  s.also(Area.BASE_OBJECT, 'Signature Data');
  // [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
  // A signature made by OpenSSL is Valid for its data, and is not for other data.
  // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SignatureVerify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <PaddingMethod type="Enumeration" value="PSS"/>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <SaltLength type="Integer" value="32"/>
  //       <MaskGenerator type="Enumeration" value="MGF1"/>
  //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(20 bytes)"/>
  //     <SignatureData type="ByteString" value="(bytes)"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Signature Verify',
    'RSA-2048, RSASSA-PSS with SHA-256, signed here',
    'Register an RSA public key (X.509); Activate; sign here with OpenSSL; ' +
      'Signature Verify (valid, then altered data)',
    signatureVerifyPss,
  );

  // [operations/mac/hmac-sha256]
  // The MAC is the one that OpenSSL computes with the same key.
  // It makes 2 checks: MAC | MAC Data.
  // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
  // It sends, in KMIP 2.1, for MAC:
  //   <Operation type="Enumeration" value="MAC"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(27 bytes)"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'MAC',
    'HMAC-SHA256',
    'Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL',
    macHmac,
  );
  s.also(Area.BASE_OBJECT, 'MAC Data');
  // [operations/mac-verify/hmac-sha256-computed-here]
  // A MAC computed by OpenSSL is Valid for its data, and is not for other data.
  // KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="MACVerify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(27 bytes)"/>
  //     <MACData type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'MAC Verify',
    'HMAC-SHA256, computed here',
    'Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)',
    macVerifyHmac,
  );

  // [operations/hash/sha-256]
  // The hash is the one that OpenSSL computes.
  // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Hash"/>
  //   <RequestPayload>
  //     <CryptographicParameters>
  //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="616263"/>
  //   </RequestPayload>
  await s.check(OP, 'Hash', 'SHA-256', 'Hash (SHA-256); compare with OpenSSL', hashSha256);

  // [operations/rng-retrieve/32-bytes]
  // The server gives 32 random bytes, and others the second time.
  // It makes 2 checks: RNG Retrieve | Data Length.
  // KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
  // It sends, in KMIP 2.1, for RNG Retrieve:
  //   <Operation type="Enumeration" value="RNGRetrieve"/>
  //   <RequestPayload>
  //     <DataLength type="Integer" value="32"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'RNG Retrieve',
    '32 bytes',
    'RNG Retrieve (Data Length 32), twice',
    rngRetrieveTwice,
  );
  s.also(Area.BASE_OBJECT, 'Data Length');
  // [operations/rng-seed/32-bytes]
  // The server takes a seed, and says how many of its 32 bytes it used.
  // KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="RNGSeed"/>
  //   <RequestPayload>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //   </RequestPayload>
  await s.check(OP, 'RNG Seed', '32 bytes', 'RNG Seed (Data: 32 bytes)', rngSeed32);
}

// ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair -------------------------
async function createKeyPairRsa(s: Session): Promise<boolean> {
  const pair = await kit.createKeyPair(
    s,
    CryptographicAlgorithm.RSA,
    2048,
    0,
    CryptographicUsageMask.SIGN,
    CryptographicUsageMask.VERIFY,
  );
  if (pair === null) {
    return false;
  }
  const [privateId, publicId] = pair;
  const privateObject = await kit.get(s, privateId);
  if (privateObject === null) {
    return false;
  }
  if (
    !s.ensure(
      kit.objectType(privateObject) === ObjectType.PRIVATE_KEY,
      `the private key is a ${kit.describe(s, privateObject)}`,
    )
  ) {
    return false;
  }
  const publicObject = await kit.get(s, publicId);
  if (publicObject === null) {
    return false;
  }
  if (
    !s.ensure(
      kit.objectType(publicObject) === ObjectType.PUBLIC_KEY,
      `the public key is a ${kit.describe(s, publicObject)}`,
    )
  ) {
    return false;
  }
  return (
    (await expectLink(s, privateId, LinkType.PUBLIC_KEY_LINK, publicId)) &&
    (await expectLink(s, publicId, LinkType.PRIVATE_KEY_LINK, privateId))
  );
}

async function deriveKeyPbkdf2(s: Session): Promise<boolean> {
  // Not a credential: the input of the PBKDF2 check, known on both sides
  // so that the key the server derives can be compared. SonarCloud S2068.
  const password = Buffer.from('correct horse battery staple');
  // NOSONAR
  const base = await registerPassword(s, password);
  if (base === null) {
    return false;
  }
  const salt = kit.kitBytes(12, 16);
  const parameters = Item.structure(
    Tag.DERIVATION_PARAMETERS,
    cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 }),
    Item.bytes(Tag.SALT, salt),
    Item.integer(Tag.ITERATION_COUNT, 1000),
  );
  const request = new DeriveKeyRequest({
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: [base],
    derivationMethod: DerivationMethod.PBKDF2,
    derivationParameters: parameters,
    attributes: aes256Attributes(),
  });
  const derived = await s.go('Derive Key', request);
  if (derived === null) {
    return false;
  }
  const derivedId = text(derived.uniqueIdentifier);
  s.track(derivedId);
  const key = await kit.getBytes(s, derivedId || '');
  if (key === null) {
    return false;
  }
  const expected = local.pbkdf2(HashingAlgorithm.SHA_256, password, salt, 1000, 32);
  const same = expected !== null && local.same(key, expected);
  return s.ensure(same, 'the derived key is not PBKDF2-HMAC-SHA256 of the password');
}

async function reKeyActive(s: Session): Promise<boolean> {
  const old = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (old === null) {
    return false;
  }
  // Before Re-key: after it a server may have deactivated the old key, and
  // not let Get read it.
  const oldKey = await kit.getBytes(s, old);
  if (oldKey === null) {
    return false;
  }
  const newId = await kit.reKey(s, old);
  if (newId === null) {
    return false;
  }
  const newKey = await kit.getBytes(s, newId);
  if (newKey === null) {
    return false;
  }
  const state = await kit.state(s, old);
  if (state === null) {
    return false;
  }
  s.note(`State of the old key: ${s.enumName(Tag.STATE, state)}`);
  const different = !local.same(newKey, oldKey);
  if (!s.ensure(newKey.length === 32 && different, 'the new key is not a different 256-bit key')) {
    return false;
  }
  return (
    (await expectLink(s, newId, LinkType.REPLACED_OBJECT_LINK, old)) &&
    (await expectLink(s, old, LinkType.REPLACEMENT_OBJECT_LINK, newId))
  );
}

async function reKeyWithOffset(s: Session): Promise<boolean> {
  const old = await kit.activeAes(s, 256, CIPHER_USAGE);
  if (old === null) {
    return false;
  }
  const newId = await kit.reKey(s, old, 3600);
  if (newId === null) {
    return false;
  }
  const state = await kit.state(s, newId);
  if (state === null) {
    return false;
  }
  const stateName = s.enumName(Tag.STATE, state);
  s.note(`State of the new key: ${stateName}`);
  // Activation Date = Initial Date + Offset, so the key is not
  // active yet (2.1 §6.1.40).
  if (
    !s.ensure(
      state === State.PRE_ACTIVE,
      `the new key is ${stateName}; with an Offset in the future it must be ` + 'Pre-Active',
    )
  ) {
    return false;
  }
  const dates = await kit.attributes(s, newId, [Tag.INITIAL_DATE, Tag.ACTIVATION_DATE]);
  if (dates === null) {
    return false;
  }
  const [initial, activation] = ([Tag.INITIAL_DATE, Tag.ACTIVATION_DATE] as const).map(
    (tag) => kit.itemsGet(dates, tag)?.getDateTime() ?? null,
  ) as [bigint | null, bigint | null];
  // A few seconds: the server may read its clock twice.
  return s.ensure(
    initial !== null && activation !== null && Math.abs(Number(activation - initial) - 3600) <= 5,
    `Initial Date ${maybeNumber(initial)} and Activation Date ` +
      `${maybeNumber(activation)} are not 3600 seconds apart`,
  );
}

/** A number that may be absent, as Rust prints an Option. */
function maybeNumber(number: number | bigint | null): string {
  return number === null ? 'None' : `Some(${number})`;
}

async function reKeyKeyPairRsa(s: Session): Promise<boolean> {
  const pair = await kit.keyPair(
    s,
    CryptographicAlgorithm.RSA,
    2048,
    0,
    CryptographicUsageMask.SIGN,
    CryptographicUsageMask.VERIFY,
  );
  if (pair === null) {
    return false;
  }
  const [privateId, publicId] = pair;
  const answer = await s.go(
    'Re-key Key Pair',
    new ReKeyKeyPairRequest({ privateKeyUniqueIdentifier: privateId }),
  );
  if (answer === null) {
    return false;
  }
  const newPrivate = text(answer.privateKeyUniqueIdentifier) || '';
  const newPublic = text(answer.publicKeyUniqueIdentifier) || '';
  s.track(newPublic);
  s.track(newPrivate);
  if (!s.ensure(newPrivate !== privateId, 'Re-key Key Pair returned the same private key')) {
    return false;
  }
  if (!s.ensure(newPublic !== publicId, 'Re-key Key Pair returned the same public key')) {
    return false;
  }
  return (
    (await expectLink(s, newPrivate, LinkType.PUBLIC_KEY_LINK, newPublic)) &&
    (await expectLink(s, newPrivate, LinkType.REPLACED_OBJECT_LINK, privateId)) &&
    (await expectLink(s, privateId, LinkType.REPLACEMENT_OBJECT_LINK, newPrivate))
  );
}

async function keyDerivationAndRotation(s: Session): Promise<void> {
  // [operations/create-key-pair/rsa-2048]
  // Get gives a private and a public key, and each has a Link to the other.
  // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="CreateKeyPair"/>
  //   <RequestPayload>
  //     <CommonAttributes>
  //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
  //       <CryptographicLength type="Integer" value="2048"/>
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
    OP,
    'Create Key Pair',
    'RSA-2048',
    'Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)',
    createKeyPairRsa,
  );

  // [operations/derive-key/pbkdf2-with-hmac-sha256]
  // The key derived from a password is the one that OpenSSL derives with the same salt and
  // iterations.
  // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
  // 7.12 in 2.1, 7.13 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DeriveKey"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
  //     <DerivationParameters>
  //       <CryptographicParameters>
  //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
  //       </CryptographicParameters>
  //       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
  //       <IterationCount type="Integer" value="1000"/>
  //     </DerivationParameters>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Derive Key',
    'PBKDF2 with HMAC-SHA256',
    'Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, ' +
      'SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL',
    deriveKeyPbkdf2,
  );

  // [operations/re-key/an-active-aes-key]
  // The new key is another object with other bytes, and is linked to the old one, which stays.
  // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ReKey"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Re-key',
    'an Active AES key',
    'Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both',
    reKeyActive,
  );
  // [operations/re-key/with-an-offset]
  // With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour after
  // its Initial Date.
  // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1); Initial Date
  // (4.25 in 2.0 and 2.1, 4.28 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ReKey"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Offset type="Interval" value="3600"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Re-key',
    'with an Offset',
    'Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, ' +
      'Activation Date)',
    reKeyWithOffset,
  );

  // [operations/re-key-key-pair/an-active-rsa-2048-pair]
  // Both keys of the new pair are other objects, linked to the old ones.
  // KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0 and
  // 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
  //   <RequestPayload>
  //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Re-key Key Pair',
    'an Active RSA-2048 pair',
    'Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new ' +
      'and old private keys',
    reKeyKeyPairRsa,
  );
}

/** Registers and activates a password as Secret Data to derive keys from. */
export async function registerPassword(s: Session, password: Buffer): Promise<string | null> {
  // A Raw key block with its length and no algorithm.
  const bits = password.length * 8;
  const secret = Item.structure(
    Tag.SECRET_DATA,
    Item.enumeration(Tag.SECRET_DATA_TYPE, SecretDataType.PASSWORD),
    kit.makeKeyBlock(KeyFormatType.RAW, password, 0, bits),
  );
  const attributes = new Attributes().addMask(
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    CryptographicUsageMask.DERIVE_KEY,
  );
  const identifier = await kit.register(s, secret, attributes);
  if (identifier === null || !(await kit.activate(s, identifier))) {
    return null;
  }
  return identifier;
}

/** Fails unless `source` has a Link of `linkType` to `target`. */
export async function expectLink(
  s: Session,
  source: string,
  linkType: number,
  target: string,
): Promise<boolean> {
  const links = await kit.attributes(s, source, [kit.linkTag(s, linkType)]);
  if (links === null) {
    return false;
  }
  const wanted = kit.makeLinkAttribute(s, linkType, target);
  return s.ensure(
    kit.itemsContain(links, wanted),
    `${source} has no ${s.enumName(Tag.LINK_TYPE, linkType)} to ${target}; its ` +
      `links: ${kit.itemsLine(links)}`,
  );
}

// ---- Certify, Re-certify, Validate --------------------------------------------------
/**
 * Adds the attributes of a certificate subject, as KMIP 2.x defines them:
 * one attribute each.
 */
function addSubjectAttributes(attributes: Attributes, commonName: string): void {
  attributes.addText(Tag.CERTIFICATE_SUBJECT_CN, commonName);
  attributes.addText(Tag.CERTIFICATE_SUBJECT_O, 'KMIPKit interoperability');
  attributes.addText(Tag.CERTIFICATE_SUBJECT_C, 'ES');
}

/**
 * The same subject inside the structure Cosmian KMS reads: Certificate
 * Attributes, with the first extension tag after the reserved one. null if
 * the library does not know the tag.
 */
function cosmianSubject(commonName: string): Item {
  return Cosmian.certificateAttributes({
    subjectCn: commonName,
    subjectO: 'KMIPKit interoperability',
    subjectC: 'ES',
  });
}

/** An RSA-2048 pair that can sign certificates, both keys Active. */
async function certifyingPair(s: Session): Promise<[string, string] | null> {
  return await kit.keyPair(
    s,
    CryptographicAlgorithm.RSA,
    2048,
    0,
    CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
    CryptographicUsageMask.VERIFY,
  );
}

// What a refusal of Certify or Re-certify often means: the server signs with a
// certificate authority of its own, and has none, or the user may not use it.
const CERTIFY_NEEDS =
  'Certify and Re-certify sign with a certificate authority of the server: a ' +
  'refusal can mean it has none, or this user may not use it';

/**
 * Adds CERTIFY_NEEDS as a note if the server refused Certify or
 * Re-certify as not allowed or not supported.
 */
function certifying(s: Session): void {
  const reason = s.refusalReason();
  if (reason === 'Permission Denied' || reason.endsWith('Not Supported')) {
    s.note(CERTIFY_NEEDS);
  }
}

/**
 * Certify the public key `publicId` (null: the request says which) with
 * these attributes.
 */
export async function certify(
  s: Session,
  step: string,
  publicId: string | null,
  certificateRequestType: number,
  certificateRequest: Buffer | null,
  attributes: Attributes | null,
): Promise<string | null> {
  const request = new CertifyRequest({
    uniqueIdentifier: publicId,
    certificateRequestType,
    certificateRequestValue: certificateRequest,
    attributes,
  });
  const certified = await s.go(step, request);
  if (certified === null) {
    certifying(s);
    return null;
  }
  const certificate = text(certified.uniqueIdentifier);
  s.track(certificate);
  return certificate || '';
}

/**
 * Certify a new RSA public key, self-signed: (certificate, private key,
 * public key).
 */
export async function selfSigned(
  s: Session,
  commonName: string,
): Promise<[string, string, string] | null> {
  // INTEROP (2026-12-27, Cosmian KMS 5.31.0)
  // Change: the subject in the structure of the product, only the flexible way.
  // Reason: it does not read the subject from the attributes of KMIP.
  // Standard: KMIP 2.1, 4.9 (Certificate Attributes).
  const ofCosmian = s.way === Way.FLEXIBLE && s.serverIs('cosmian');
  if (ofCosmian) s.note('the subject is in the structure of the vendor');
  return await certifiedWith(s, commonName, ofCosmian);
}

/** The same, with the subject as KMIP says or as Cosmian KMS does. */
async function certifiedWith(
  s: Session,
  commonName: string,
  ofCosmian: boolean,
): Promise<[string, string, string] | null> {
  const pair = await certifyingPair(s);
  if (pair === null) {
    return null;
  }
  const [privateId, publicId] = pair;
  const attributes = new Attributes().addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509);
  if (ofCosmian) {
    attributes.addItem(cosmianSubject(commonName));
  } else {
    addSubjectAttributes(attributes, commonName);
  }
  const certificate = await certify(s, 'Certify', publicId, 0, null, attributes);
  if (certificate === null) {
    return null;
  }
  return [certificate, privateId, publicId];
}

/**
 * A certificate the server issued, for a check that needs one and does
 * not care how it was asked for: `selfSigned`, and if the server refuses to
 * certify a public key from attributes, a PKCS#10 request made here, which
 * the server signs with an authority of its own.
 */
export async function issued(s: Session, commonName: string): Promise<string | null> {
  const made = await selfSigned(s, commonName);
  if (made !== null) {
    return made[0];
  }
  if (!s.wasRefused()) {
    return null;
  }
  s.forgive();
  const certificate = await certifyARequest(s, commonName);
  if (certificate === null) {
    return null;
  }
  s.note(
    'the server did not certify a public key from attributes: the certificate is ' +
      'of a PKCS#10 request, signed by an authority of the server',
  );
  return certificate;
}

/**
 * Certify of a PKCS#10 request made here, with nothing else: the server
 * chooses who signs. The certificate.
 */
async function certifyARequest(s: Session, commonName: string): Promise<string | null> {
  const request = local.ok(s, local.certificateRequest(local.rsaKey(), commonName));
  if (request === null) {
    return null;
  }
  return await certify(
    s,
    'Certify a certificate request',
    null,
    CertificateRequestType.PKCS_10,
    request,
    null,
  );
}

/** Get of a certificate. */
export async function getCertificate(
  s: Session,
  identifier: string,
): Promise<X509Certificate | null> {
  const item = await kit.get(s, identifier);
  if (
    item === null ||
    !s.ensure(item.tag === Tag.CERTIFICATE, `Get returned a ${kit.describe(s, item)}`)
  ) {
    return null;
  }
  return local.ok(s, local.x509FromDer(kit.childBytes(item, Tag.CERTIFICATE_VALUE)));
}

/** A certificate, in DER. */
export function certificateDer(certificate: X509Certificate): Buffer {
  return certificate.raw;
}

/**
 * Get of a certificate, which must have the subject the checks ask for
 * with this common name, and this public key (or that of this private key).
 */
async function expectCertificate(
  s: Session,
  identifier: string,
  commonName: string,
  key: KeyObject,
): Promise<X509Certificate | null> {
  const certificate = await getCertificate(s, identifier);
  if (certificate === null) {
    return null;
  }
  const subject = local.nameText(certificate, 'subject');
  const names = local.nameOf(certificate, 'subject');
  s.note(`subject: ${subject}`);
  for (const [type, label, expected] of [
    ['commonName', 'CN', commonName],
    ['organizationName', 'O', 'KMIPKit interoperability'],
    ['countryName', 'C', 'ES'],
  ] as const) {
    const found = names.filter(([one]) => one === type);
    if (
      !s.ensure(
        found.length === 1 && found[0]![1] === expected,
        `the ${label} of the subject ${subject} is not ${expected}`,
      )
    ) {
      return null;
    }
  }
  const theirs = local.ok(s, local.publicKeyToDer(certificate.publicKey));
  if (
    theirs === null ||
    !s.ensure(
      local.same(theirs, local.publicKeyToDer(key)),
      'the certificate has another public key',
    )
  ) {
    return null;
  }
  return certificate;
}

/** The same, with the key of a public key of the server. */
async function expectCertificateOf(
  s: Session,
  identifier: string,
  commonName: string,
  publicId: string,
): Promise<boolean> {
  const block = await kit.getBlock(s, publicId);
  const key = block !== null ? publicOf(s, block) : null;
  return key !== null && (await expectCertificate(s, identifier, commonName, key)) !== null;
}

async function certifyKmipSubject(s: Session): Promise<boolean> {
  const pair = await certifyingPair(s);
  if (pair === null) {
    return false;
  }
  const [, publicId] = pair;
  const commonName = s.newName();
  const attributes = new Attributes().addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509);
  addSubjectAttributes(attributes, commonName);
  const certificate = await certify(s, 'Certify', publicId, 0, null, attributes);
  if (certificate === null) {
    return false;
  }
  return (
    (await expectCertificateOf(s, certificate, commonName, publicId)) &&
    (await expectLink(s, certificate, LinkType.PUBLIC_KEY_LINK, publicId)) &&
    (await expectLink(s, publicId, LinkType.CERTIFICATE_LINK, certificate))
  );
}

async function certifyCosmianSubject(s: Session): Promise<boolean> {
  const commonName = s.newName();
  const made = await certifiedWith(s, commonName, true);
  if (made === null) {
    return false;
  }
  const [certificate, , publicId] = made;
  return (
    (await expectCertificateOf(s, certificate, commonName, publicId)) &&
    (await expectLink(s, certificate, LinkType.PUBLIC_KEY_LINK, publicId)) &&
    (await expectLink(s, publicId, LinkType.CERTIFICATE_LINK, certificate))
  );
}

/** The certificate that Certify of a new public key makes with one of Cosmian's vendor attributes. */
async function certifiedByVendor(
  s: Session,
  name: readonly [string, string],
  value: number | Buffer,
): Promise<X509Certificate | null> {
  const pair = await certifyingPair(s);
  if (pair === null) return null;
  const attributes = new Attributes()
    .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .addItem(cosmianSubject(s.newName()))
    .addVendorAttribute(name, value);
  const certificate = await certify(s, 'Certify', pair[1], 0, null, attributes);
  return certificate === null ? null : await getCertificate(s, certificate);
}

async function certifyForDays(s: Session): Promise<boolean> {
  const made = await certifiedByVendor(s, Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 7);
  if (made === null) return false;
  const lasts = Date.parse(made.validTo) - Date.parse(made.validFrom);
  const days = Math.floor(lasts / 86_400_000);
  return s.ensure(days === 7, `the certificate lasts ${days} days`);
}

async function certifyWithExtension(s: Session): Promise<boolean> {
  const asked = Buffer.from('[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n');
  // Basic Constraints in DER: critical, an authority, with a path length of 0.
  const wanted = Buffer.from('30120603551D130101FF040830060101FF020100', 'hex');
  const made = await certifiedByVendor(s, Cosmian.Attribute.X509_EXTENSION, asked);
  return (
    made !== null &&
    s.ensure(
      made.raw.includes(wanted),
      'the certificate does not have the Basic Constraints asked for',
    )
  );
}

async function certifyRequest(s: Session): Promise<boolean> {
  const issuerName = s.newName();
  const issuerMade = await selfSigned(s, issuerName);
  if (issuerMade === null) {
    return false;
  }
  const [issuerCertificate, issuerPrivate] = issuerMade;
  const commonName = s.newName();
  const request = local.ok(s, local.certificateRequest(local.rsaKey(), commonName));
  if (request === null) {
    return false;
  }
  const attributes = new Attributes().addItem(
    kit.makeLinkAttribute(s, LinkType.PRIVATE_KEY_LINK, issuerPrivate),
  );
  const certificate = await certify(
    s,
    'Certify a certificate request',
    null,
    CertificateRequestType.PKCS_10,
    request,
    attributes,
  );
  if (certificate === null) {
    return false;
  }
  const issued = await expectCertificate(s, certificate, commonName, local.rsaKey());
  if (issued === null) {
    return false;
  }
  const issuer = await getCertificate(s, issuerCertificate);
  if (issuer === null) {
    return false;
  }
  // true: the signature is the issuer's; false: it is not; null: it could
  // not be checked.
  const verified = local.ok(s, local.signedByKeyOf(issued, issuer));
  if (verified === null) {
    return false;
  }
  return s.ensure(verified, 'the certificate is not signed by the issuer');
}

async function certifyRequestAlone(s: Session): Promise<boolean> {
  const commonName = s.newName();
  const certificate = await certifyARequest(s, commonName);
  if (certificate === null) {
    return false;
  }
  const issued = await expectCertificate(s, certificate, commonName, local.rsaKey());
  if (issued === null) {
    return false;
  }
  s.note(`issuer: ${local.nameText(issued, 'issuer')}`);
  return true;
}

async function reCertifyIssued(s: Session): Promise<boolean> {
  const commonName = s.newName();
  const certificate = await issued(s, commonName);
  if (certificate === null) {
    return false;
  }
  const original = await getCertificate(s, certificate);
  if (original === null) {
    return false;
  }
  let key = original.publicKey;
  // Whether the server activates certificates or not does not matter.
  if (!(await kit.activate(s, certificate))) {
    s.forgive();
  }
  let answer = await s.go('Re-certify', new ReCertifyRequest({ uniqueIdentifier: certificate }));
  // A server that does not keep the request a certificate came from has
  // nothing to renew it with: the request goes again.
  if (answer === null && s.wasRefused()) {
    const refusal = s.setAside();
    const request = local.ok(s, local.certificateRequest(local.rsaKey(), commonName));
    if (request === null) {
      return false;
    }
    answer = await s.go(
      'Re-certify with a certificate request',
      new ReCertifyRequest({
        uniqueIdentifier: certificate,
        certificateRequestType: CertificateRequestType.PKCS_10,
        certificateRequestValue: request,
      }),
    );
    if (answer !== null) {
      s.note('the server renews the certificate with its request sent again');
      key = local.rsaKey();
    } else {
      s.forgive();
      s.putBack(refusal);
    }
  }
  if (answer === null) {
    certifying(s);
    return false;
  }
  const renewed = text(answer.uniqueIdentifier) || '';
  s.track(renewed);
  if (!s.ensure(renewed !== certificate, 'Re-certify returned the same Unique Identifier')) {
    return false;
  }
  const fresh = await expectCertificate(s, renewed, commonName, key);
  if (fresh === null) {
    return false;
  }
  return (
    s.ensure(
      !local.same(certificateDer(fresh), certificateDer(original)),
      'Re-certify returned the same certificate',
    ) &&
    (await expectLink(s, renewed, LinkType.REPLACED_OBJECT_LINK, certificate)) &&
    (await expectLink(s, certificate, LinkType.REPLACEMENT_OBJECT_LINK, renewed))
  );
}

/** Validate of one certificate: what the server says of it. */
async function validate(
  s: Session,
  step: string,
  request: ValidateRequest,
): Promise<number | null> {
  const answer = await s.go(step, request);
  if (answer === null) {
    return null;
  }
  const indicator = s.enumName(Tag.VALIDITY_INDICATOR, answer.validityIndicator);
  s.note(`Validity Indicator: ${indicator}`);
  return answer.validityIndicator;
}

/** The Certificate object with this X.509 certificate. */
export function x509Object(der: Buffer): Item {
  return Item.structure(
    Tag.CERTIFICATE,
    Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
    Item.bytes(Tag.CERTIFICATE_VALUE, der),
  );
}

/** Validate of one X.509 certificate sent in the request. */
async function validateValue(s: Session, step: string, der: Buffer): Promise<number | null> {
  return await validate(s, step, new ValidateRequest({ certificates: [x509Object(der)] }));
}

/** Validate of one certificate of the server. */
async function validateStored(s: Session, identifier: string): Promise<number | null> {
  return await validate(s, 'Validate', new ValidateRequest({ uniqueIdentifiers: [identifier] }));
}

/** A certificate with the last byte of its signature changed. */
function altered(der: Buffer): Buffer {
  return Buffer.concat([der.subarray(0, -1), Buffer.from([der.at(-1)! ^ 1])]);
}

/**
 * Settles a validation that must not say Valid: the server may say
 * anything else, or refuse the certificate. `indicator` is what it said;
 * null if a step failed.
 */
async function expectNotValid(s: Session, indicator: number | null): Promise<boolean> {
  // INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
  // connection after it answers Invalid, without saying so. HTTP allows
  // it; what comes next is not what this looks at.
  await s.reconnect();
  if (indicator !== null) {
    return s.ensure(
      indicator !== ValidityIndicator.VALID,
      'a certificate with its signature altered is Valid',
    );
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`the altered certificate: ${s.refusalStep()} refused with ${s.refusalReason()}`);
  s.forgive();
  return true;
}

async function validateInRequest(s: Session): Promise<boolean> {
  let der = local.ok(
    s,
    local.certificate(local.ecKey(local.Curve.P256), 'kmipkit-interop-validate'),
  );
  if (der === null) {
    return false;
  }
  let indicator = await validateValue(s, 'Validate', der);
  if (indicator === null) {
    return false;
  }
  if (indicator === ValidityIndicator.VALID) {
    return await expectNotValid(
      s,
      await validateValue(s, 'Validate of an altered certificate', altered(der)),
    );
  }
  // Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and nothing
  // makes it trust a certificate no authority it knows signed: one it
  // issued, sent back by value, it has to.
  s.note(
    'the server does not hold valid a self-signed certificate it does not know, ' +
      'which KMIP leaves to its policy: the certificate sent is one the server ' +
      'issued, read with Get',
  );
  const commonName = s.newName();
  const certificate = await issued(s, commonName);
  if (certificate === null) {
    return false;
  }
  const read = await getCertificate(s, certificate);
  if (read === null) {
    return false;
  }
  der = certificateDer(read);
  indicator = await validateValue(s, 'Validate a certificate the server issued', der);
  if (indicator === null) {
    return false;
  }
  const name = s.enumName(Tag.VALIDITY_INDICATOR, indicator);
  if (
    !s.ensure(
      indicator === ValidityIndicator.VALID,
      `a certificate the server issued, sent in the request, is ${name}`,
    )
  ) {
    return false;
  }
  return await expectNotValid(
    s,
    await validateValue(s, 'Validate of an altered certificate', altered(der)),
  );
}

async function validateOnServer(s: Session): Promise<boolean> {
  const commonName = s.newName();
  const certificate = await issued(s, commonName);
  if (certificate === null) {
    return false;
  }
  const indicator = await validateStored(s, certificate);
  if (
    indicator === null ||
    !s.ensure(
      indicator === ValidityIndicator.VALID,
      'a certificate the server issued is ' + s.enumName(Tag.VALIDITY_INDICATOR, indicator),
    )
  ) {
    return false;
  }
  const read = await getCertificate(s, certificate);
  if (read === null) {
    return false;
  }
  const changed = await kit.register(s, x509Object(altered(certificateDer(read))));
  return await expectNotValid(s, changed !== null ? await validateStored(s, changed) : null);
}

async function certificates(s: Session): Promise<void> {
  // [operations/certify/a-public-key-subject-as-kmip]
  // The certificate has the subject that was asked for in the Certificate Attributes and the public
  // key of the pair, and a Link to it.
  // KMIP: Certify (6.1.6); Certificate Attributes (4.6).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Certify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Attributes>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
  //       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
  //       <CertificateSubjectC type="TextString" value="ES"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Certify',
    'a public key, subject as KMIP attributes',
    'Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; ' +
      'Certificate Subject CN, O, C); Get of the certificate and of the public key; ' +
      'compare the subject and the key',
    certifyKmipSubject,
  );
  // [vendor-cosmian/certify-the-subject-in-its-certificate]
  // Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate has
  // that subject and the public key of the pair.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Certify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Attributes>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <TTLV tag="0x540001">
  //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
  //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
  //         <CertificateSubjectOU type="TextString" value=""/>
  //         <CertificateSubjectEmail type="TextString" value=""/>
  //         <CertificateSubjectC type="TextString" value="ES"/>
  //         <CertificateSubjectST type="TextString" value=""/>
  //         <CertificateSubjectL type="TextString" value=""/>
  //         <CertificateSubjectUID type="TextString" value=""/>
  //         <CertificateSubjectSerialNumber type="TextString" value=""/>
  //         <CertificateSubjectTitle type="TextString" value=""/>
  //         <CertificateSubjectDC type="TextString" value=""/>
  //         <CertificateSubjectDNQualifier type="TextString" value=""/>
  //         <CertificateIssuerCN type="TextString" value=""/>
  //         <CertificateIssuerO type="TextString" value=""/>
  //         <CertificateIssuerOU type="TextString" value=""/>
  //         <CertificateIssuerEmail type="TextString" value=""/>
  //         <CertificateIssuerC type="TextString" value=""/>
  //         <CertificateIssuerST type="TextString" value=""/>
  //         <CertificateIssuerL type="TextString" value=""/>
  //         <CertificateIssuerUID type="TextString" value=""/>
  //         <CertificateIssuerSerialNumber type="TextString" value=""/>
  //         <CertificateIssuerTitle type="TextString" value=""/>
  //         <CertificateIssuerDC type="TextString" value=""/>
  //         <CertificateIssuerDNQualifier type="TextString" value=""/>
  //       </TTLV>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.VENDOR_COSMIAN,
    'Certify: the subject in its Certificate Attributes',
    'a public key',
    'Create Key Pair (RSA 2048); Certify (public key; subject inside a structure ' +
      "with Cosmian's extension tag); Get of the certificate and of the public key; " +
      'compare the subject and the key',
    certifyCosmianSubject,
  );
  // [vendor-cosmian/vendor-attribute-requested-validity-days]
  // A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
  // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Certify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Attributes>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <TTLV tag="0x540001">
  //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
  //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
  //         <CertificateSubjectOU type="TextString" value=""/>
  //         <CertificateSubjectEmail type="TextString" value=""/>
  //         <CertificateSubjectC type="TextString" value="ES"/>
  //         <CertificateSubjectST type="TextString" value=""/>
  //         <CertificateSubjectL type="TextString" value=""/>
  //         <CertificateSubjectUID type="TextString" value=""/>
  //         <CertificateSubjectSerialNumber type="TextString" value=""/>
  //         <CertificateSubjectTitle type="TextString" value=""/>
  //         <CertificateSubjectDC type="TextString" value=""/>
  //         <CertificateSubjectDNQualifier type="TextString" value=""/>
  //         <CertificateIssuerCN type="TextString" value=""/>
  //         <CertificateIssuerO type="TextString" value=""/>
  //         <CertificateIssuerOU type="TextString" value=""/>
  //         <CertificateIssuerEmail type="TextString" value=""/>
  //         <CertificateIssuerC type="TextString" value=""/>
  //         <CertificateIssuerST type="TextString" value=""/>
  //         <CertificateIssuerL type="TextString" value=""/>
  //         <CertificateIssuerUID type="TextString" value=""/>
  //         <CertificateIssuerSerialNumber type="TextString" value=""/>
  //         <CertificateIssuerTitle type="TextString" value=""/>
  //         <CertificateIssuerDC type="TextString" value=""/>
  //         <CertificateIssuerDNQualifier type="TextString" value=""/>
  //       </TTLV>
  //       <Attribute>
  //         <VendorIdentification type="TextString" value="cosmian"/>
  //         <AttributeName type="TextString" value="requested_validity_days"/>
  //         <AttributeValue type="Integer" value="7"/>
  //       </Attribute>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.VENDOR_COSMIAN,
    'Vendor Attribute: requested_validity_days',
    '7 days',
    'Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of ' +
      'the certificate, which must last 7 days',
    certifyForDays,
  );
  // [vendor-cosmian/vendor-attribute-x509-extension]
  // A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
  // Constraints that were asked for.
  // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Certify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <Attributes>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <TTLV tag="0x540001">
  //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
  //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
  //         <CertificateSubjectOU type="TextString" value=""/>
  //         <CertificateSubjectEmail type="TextString" value=""/>
  //         <CertificateSubjectC type="TextString" value="ES"/>
  //         <CertificateSubjectST type="TextString" value=""/>
  //         <CertificateSubjectL type="TextString" value=""/>
  //         <CertificateSubjectUID type="TextString" value=""/>
  //         <CertificateSubjectSerialNumber type="TextString" value=""/>
  //         <CertificateSubjectTitle type="TextString" value=""/>
  //         <CertificateSubjectDC type="TextString" value=""/>
  //         <CertificateSubjectDNQualifier type="TextString" value=""/>
  //         <CertificateIssuerCN type="TextString" value=""/>
  //         <CertificateIssuerO type="TextString" value=""/>
  //         <CertificateIssuerOU type="TextString" value=""/>
  //         <CertificateIssuerEmail type="TextString" value=""/>
  //         <CertificateIssuerC type="TextString" value=""/>
  //         <CertificateIssuerST type="TextString" value=""/>
  //         <CertificateIssuerL type="TextString" value=""/>
  //         <CertificateIssuerUID type="TextString" value=""/>
  //         <CertificateIssuerSerialNumber type="TextString" value=""/>
  //         <CertificateIssuerTitle type="TextString" value=""/>
  //         <CertificateIssuerDC type="TextString" value=""/>
  //         <CertificateIssuerDNQualifier type="TextString" value=""/>
  //       </TTLV>
  //       <Attribute>
  //         <VendorIdentification type="TextString" value="cosmian"/>
  //         <AttributeName type="TextString" value="x509-extension"/>
  //         <AttributeValue type="ByteString" value="(52 bytes)"/>
  //       </Attribute>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.VENDOR_COSMIAN,
    'Vendor Attribute: x509-extension',
    'Basic Constraints',
    'Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a ' +
      'Basic Constraints that is critical and has a path length of 0); Get of the ' +
      'certificate, which must have it',
    certifyWithExtension,
  );
  // [operations/certify/a-pkcs-10-certificate-request-signed]
  // The certificate has the subject and the public key of a request made here, and the issuer named
  // by the Link signed it.
  // KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Certify"/>
  //   <RequestPayload>
  //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
  //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
  //     <Attributes>
  //       <Link>
  //         <LinkType type="Enumeration" value="PrivateKeyLink"/>
  //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //       </Link>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Certify',
    'a PKCS#10 certificate request, signed by an issuer on the server',
    'Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, ' +
      "Certificate Request Value; Link to the issuer's private key); Get; the " +
      'subject and the public key are those of the request; verify the signature ' +
      "with the issuer's certificate",
    certifyRequest,
  );

  // [operations/certify/a-pkcs-10-certificate-request-signed-2]
  // The certificate has the subject and the public key of a request made here. The server chooses
  // the authority: one that has none refuses.
  // KMIP: Certify (6.1.6).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Certify"/>
  //   <RequestPayload>
  //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
  //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Certify',
    'a PKCS#10 certificate request, signed by an authority of the server',
    'Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing ' +
      'else); Get; the subject and the public key are those of the request',
    certifyRequestAlone,
  );

  // [operations/re-certify/a-certificate-the-server-issued]
  // The new certificate is another one, of the same subject and public key, and is linked to the
  // old one. A server that refuses is asked again with a certificate request.
  // KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and 2.1).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ReCertify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Re-certify',
    'a certificate the server issued',
    'Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server ' +
      'refuses without one; Get (another certificate with the same subject and ' +
      "public key, or the request's); Get Attributes (Link)",
    reCertifyIssued,
  );

  // [operations/validate/a-certificate-in-the-request]
  // A good certificate is Valid. The same with its signature altered is not.
  // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Validate"/>
  //   <RequestPayload>
  //     <Certificate>
  //       <CertificateType type="Enumeration" value="X_509"/>
  //       <CertificateValue type="ByteString" value="(bytes)"/>
  //     </Certificate>
  //   </RequestPayload>
  await s.check(
    OP,
    'Validate',
    'a certificate in the request',
    'Validate (Certificate: self-signed, made here, or else one the server ' +
      'issued); Validate of the same with its signature altered (must not be Valid)',
    validateInRequest,
  );
  // [operations/validate/a-certificate-on-the-server]
  // A certificate that the server issued is Valid by its identifier. The same with its signature
  // altered, registered, is not.
  // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Validate"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Validate',
    'a certificate on the server',
    'Certify; Validate (Unique Identifier); Get; Register the certificate with its ' +
      'signature altered; Validate (its Unique Identifier; must not be Valid)',
    validateOnServer,
  );
}

// ---- Create Split Key, Join Split Key ------------------------------------------------
/** A way of splitting a key, and into how many parts the checks split. */
interface SplitMethod {
  method: number;
  label: string;
  parts: number;
  threshold: number;
}

// XOR needs every part.
const SPLIT_METHODS = [
  { method: SplitKeyMethod.XOR, label: 'XOR', parts: 3, threshold: 3 },
  {
    method: SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8,
    label: 'Polynomial Sharing GF(2^8)',
    parts: 5,
    threshold: 3,
  },
  {
    method: SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_16,
    label: 'Polynomial Sharing GF(2^16)',
    parts: 5,
    threshold: 3,
  },
  {
    method: SplitKeyMethod.POLYNOMIAL_SHARING_PRIME_FIELD,
    label: 'Polynomial Sharing Prime Field',
    parts: 5,
    threshold: 3,
  },
];

/** Create Split Key: AES-256 parts of a new key, or of the key `of`. */
async function createSplitKey(
  s: Session,
  how: SplitMethod,
  of: string | null,
): Promise<string[] | null> {
  // No Name: it would be one Name on every part, which a server may refuse
  // as not unique.
  const attributes = aes256Attributes();
  const request = new CreateSplitKeyRequest({
    objectType: ObjectType.SPLIT_KEY,
    uniqueIdentifier: of,
    splitKeyParts: how.parts,
    splitKeyThreshold: how.threshold,
    splitKeyMethod: how.method,
    attributes,
  });
  const created = await s.go('Create Split Key', request);
  if (created === null) {
    return null;
  }
  const ids = texts(created.uniqueIdentifiers).map((one) => one || '');
  for (const one of ids) {
    s.track(one);
  }
  if (
    !s.ensure(
      ids.length === how.parts && new Set(ids).size === ids.length,
      `the server returned ${idsLine(ids)} for ${how.parts} parts`,
    )
  ) {
    return null;
  }
  return ids;
}

async function createSplitKeyNew(s: Session, how: SplitMethod): Promise<boolean> {
  return await expectSplitParts(s, await createSplitKey(s, how, null));
}

async function createSplitKeyExisting(s: Session, how: SplitMethod): Promise<boolean> {
  const original = await kit.createAes(s, 256, CIPHER_USAGE);
  if (original === null) {
    return false;
  }
  return await expectSplitParts(s, await createSplitKey(s, how, original));
}

/** Each part is a Split Key. */
async function expectSplitParts(s: Session, ids: string[] | null): Promise<boolean> {
  if (ids === null) {
    return false;
  }
  const splitKey = Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SPLIT_KEY);
  for (const [i, one] of [...ids].entries()) {
    const found = await kit.attribute(s, one, Tag.OBJECT_TYPE);
    if (found instanceof kit.Failed) {
      return false;
    }
    if (
      !s.ensure(
        kit.itemEqual(found, splitKey),
        `the Object Type of part ${i + 1} is ${maybeLine(found)}`,
      )
    ) {
      return false;
    }
  }
  return true;
}

async function getSplitKeyParts(s: Session, how: SplitMethod): Promise<boolean> {
  const original = await kit.createAes(s, 256, CIPHER_USAGE);
  if (original === null) {
    return false;
  }
  const ids = await createSplitKey(s, how, original);
  if (ids === null) {
    return false;
  }
  const numbers = [];
  for (const [i, one] of [...ids].entries()) {
    const item = await kit.get(s, one);
    if (item === null) {
      return false;
    }
    if (item.tag !== Tag.SPLIT_KEY) {
      return s.failWrong(`part ${i + 1} is a ${kit.describe(s, item)}`);
    }
    const parts = childInteger(item, Tag.SPLIT_KEY_PARTS);
    const threshold = childInteger(item, Tag.SPLIT_KEY_THRESHOLD);
    const method = kit.childEnumeration(item, Tag.SPLIT_KEY_METHOD);
    if (
      !s.ensure(
        parts === how.parts && threshold === how.threshold && method === how.method,
        `part ${i + 1} says ${parts} parts, threshold ${threshold}, ` +
          s.enumName(Tag.SPLIT_KEY_METHOD, method),
      )
    ) {
      return false;
    }
    numbers.push(childInteger(item, Tag.KEY_PART_IDENTIFIER));
  }
  numbers.sort((one, other) => one - other);
  return s.ensure(numbers.join() === '1,2,3', `the Key Part Identifiers are ${numbers.join(', ')}`);
}

async function joinSplitKey(s: Session, how: SplitMethod): Promise<boolean> {
  const material = kit.kitBytes(13, 32);
  const original = await kit.registerSymmetric(
    s,
    CryptographicAlgorithm.AES,
    material,
    CIPHER_USAGE,
  );
  if (original === null) {
    return false;
  }
  const ids = await createSplitKey(s, how, original);
  if (ids === null) {
    return false;
  }
  // The last parts, the last one first: as many as the threshold.
  const count = Math.min(how.threshold, ids.length);
  const chosen: (string | Id)[] = [...Array(count).keys()].map((i) => ids[ids.length - 1 - i]!);
  const request = new JoinSplitKeyRequest({
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: chosen,
    attributes: aes256Attributes(),
  });
  const joinedKey = await s.go('Join Split Key', request);
  if (joinedKey === null) {
    return false;
  }
  const joinedId = text(joinedKey.uniqueIdentifier);
  s.track(joinedId);
  const key = await kit.getBytes(s, joinedId || '');
  if (key === null) {
    return false;
  }
  return s.ensure(local.same(key, material), 'the joined key is not the key that was split');
}

async function splitKeys(s: Session): Promise<void> {
  for (const how of SPLIT_METHODS) {
    // [operations/create-split-key/new-key]
    // The server makes a key and gives an identifier for each part: every one is a Split Key.
    // It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new key,
    // Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
    // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and 2.1,
    // 2.2.8 in 3.0).
    // It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
    // SplitKeyParts):
    //   <Operation type="Enumeration" value="CreateSplitKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SplitKey"/>
    //     <SplitKeyParts type="Integer" value="3"/>
    //     <SplitKeyThreshold type="Integer" value="3"/>
    //     <SplitKeyMethod type="Enumeration" value="XOR"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(
      OP,
      'Create Split Key',
      `a new key, ${how.label}`,
      `Create Split Key (${how.parts} parts, threshold ${how.threshold}, ${how.label}, ` +
        'AES-256); Get Attributes (Object Type) of each part',
      createSplitKeyNew,
      how,
    );
    if (how.method === SplitKeyMethod.XOR) {
      // [operations/create-split-key/an-existing-key-xor]
      // The server splits a key that it has, and gives an identifier for each part: every one is a
      // Split Key.
      // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and
      // 2.1, 2.2.8 in 3.0).
      // It sends, in KMIP 2.1:
      //   <Operation type="Enumeration" value="CreateSplitKey"/>
      //   <RequestPayload>
      //     <ObjectType type="Enumeration" value="SplitKey"/>
      //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
      //     <SplitKeyParts type="Integer" value="3"/>
      //     <SplitKeyThreshold type="Integer" value="3"/>
      //     <SplitKeyMethod type="Enumeration" value="XOR"/>
      //     <Attributes>
      //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
      //       <CryptographicLength type="Integer" value="256"/>
      //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
      //     </Attributes>
      //   </RequestPayload>
      await s.check(
        OP,
        'Create Split Key',
        'an existing key, XOR',
        'Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, ' +
          'XOR); Get Attributes of each part (Object Type)',
        createSplitKeyExisting,
        how,
      );
      // [managed-objects/split-key/get-a-part-that-create-split-key]
      // Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and 3.
      // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
      // 3.0).
      // It sends, in KMIP 2.1:
      //   <Operation type="Enumeration" value="Get"/>
      //   <RequestPayload>
      //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
      //   </RequestPayload>
      await s.check(
        Area.OBJECT_TYPE,
        'Split Key',
        'Get a part that Create Split Key made',
        'Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part',
        getSplitKeyParts,
        how,
      );
    }
    // [operations/join-split-key/threshold]
    // As many parts as the threshold says make the key that was split, with the same bytes.
    // It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold of the
    // parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the parts of an
    // existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of an existing key,
    // Polynomial Sharing Prime Field.
    // KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
    // It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
    //   <Operation type="Enumeration" value="JoinSplitKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(
      OP,
      'Join Split Key',
      `the threshold of the parts of an existing key, ${how.label}`,
      `Register (AES-256); Create Split Key (of that key, ${how.parts} parts, ` +
        `threshold ${how.threshold}, ${how.label}); Join Split Key (${how.threshold} ` +
        'parts); Get; compare',
      joinSplitKey,
      how,
    );
  }
}

// ---- Login, Logout, constraints, defaults -------------------------------------------
/** The Credential that is a Ticket. */
function ticketCredential(ticket: Item): Item {
  return Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
    Item.structure(Tag.CREDENTIAL_VALUE, ticket.clone()),
  );
}

/**
 * Create on a new connection whose requests carry `ticket` and not the
 * credential of the run, if it has one.
 */
async function createWithTicket(s: Session, ticket: Item | null): Promise<boolean> {
  await s.reach({ noCredential: true });
  const worked =
    (ticket === null || (await s.withCredential(ticketCredential(ticket)))) &&
    (await kit.createAes(s, 256, CIPHER_USAGE)) !== null;
  await s.reach({});
  return worked;
}

/** Logout. */
async function logout(s: Session, ticket: Item): Promise<boolean> {
  return (await s.go('Logout', new LogoutRequest({ ticket }))) !== null;
}

async function loginTicket(s: Session): Promise<boolean> {
  if (await createWithTicket(s, null)) {
    s.note(
      'the server also does it without a Credential (it knows the client by its TLS ' +
        'certificate, or asks for none): that it reads the ticket is not proved',
    );
  }
  s.forgive();
  const request = new LoginRequest({
    leaseTime: Item.interval(Tag.LEASE_TIME, 60),
    requestCount: 5,
  });
  const answer = await s.go('Login', request);
  if (answer === null) {
    return false;
  }
  // A copy: the ticket outlives the connection it came on.
  const ticket = answer.ticket.clone();
  s.note(
    'ticket of ' + `${(kit.childBytes(ticket, Tag.TICKET_VALUE) ?? Buffer.alloc(0)).length} bytes`,
  );
  const worked = await createWithTicket(s, ticket);
  // Whether Logout works is another check's business.
  if (!(await logout(s, ticket)) && worked) {
    s.forgive();
  }
  return worked;
}

async function logoutTicket(s: Session): Promise<boolean> {
  const answer = await s.go('Login', new LoginRequest());
  if (answer === null) {
    return false;
  }
  const ticket = answer.ticket.clone();
  if (!(await createWithTicket(s, ticket)) || !(await logout(s, ticket))) {
    return false;
  }
  if (await createWithTicket(s, ticket)) {
    return s.failWrong('the ticket still works after Logout');
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`after Logout the ticket is refused with ${s.refusalReason()}`);
  s.forgive();
  return true;
}

async function delegatedLogin(s: Session): Promise<boolean> {
  // Rights: one Right, over the operation Get.
  const rights = Item.structure(
    Tag.RIGHTS,
    Item.structure(
      Tag.RIGHT,
      Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.GET)),
    ),
  );
  return (await s.go('Delegated Login', new DelegatedLoginRequest({ rights }))) !== null;
}

/** Set Constraints; null clears them. */
export async function setConstraints(
  s: Session,
  step: string,
  constraints: Item | null,
): Promise<boolean> {
  return (await s.go(step, new SetConstraintsRequest({ constraints }))) !== null;
}

// What a check that changes the settings of the whole server needs: nobody runs it
// by accident where there are other clients.
export const OF_THE_SERVER = ['--server-settings'] as const;

/** What an error of the settings says; any other goes on. */
function said(error: unknown): string {
  if (error instanceof KmipError) return error.message || 'no details';
  if (error instanceof settings.Unread) return error.message;
  throw error;
}

/**
 * Runs `body`, which changes a setting of the whole server, and leaves the
 * server with the one it had, whatever happened in between. What `body`
 * gives, or null if the check failed.
 *
 * It is read and compared the standard way, always: the flexible one reads an
 * answer without what it does not understand, and that would be put back
 * without it. What cannot be read cannot be put back, and then nothing is
 * changed. It is put back on a connection of its own, since the one of the
 * check may be what failed.
 */
async function keeping<T>(
  s: Session,
  what: string,
  read: (client: Client) => Promise<Item | null>,
  write: (client: Client, had: Item | null) => Promise<unknown>,
  body: () => Promise<T>,
): Promise<T | null> {
  const now = async (): Promise<Item | null> => {
    await using client = await s.anotherClient(Way.STANDARD);
    return await read(client);
  };
  let had: Item | null;
  try {
    had = await now();
  } catch (error) {
    let why = said(error);
    if (error instanceof KmipError) {
      const outcome = classify(`read the ${what}`, error);
      if (outcome.kind === Kind.NOT_IN_VERSION) {
        s.failStep(`read the ${what}`, error);
        return null;
      }
      why = outcome.text;
    }
    s.failNotRun(
      `the ${what} of the server cannot be read, so they could not be put back (${why})`,
    );
    return null;
  }
  let done: T;
  try {
    done = await body();
  } finally {
    let left = '';
    // The second time, in case the server takes only that.
    for (const way of [Way.STANDARD, Way.FLEXIBLE]) {
      left = '';
      try {
        await using client = await s.anotherClient(way);
        await write(client, had);
      } catch (error) {
        left = said(error);
      }
      try {
        if (kit.itemEqual(await now(), had)) {
          left = '';
          break;
        }
        left ||= 'the server says others';
      } catch (error) {
        left ||= said(error);
      }
    }
    if (left !== '') {
      // Said even if the body failed: somebody has to look at the server.
      s.leftBehind.push(`the ${what} of before, not put back (${left})`);
      s.failWrong(`the ${what} of before were not put back: ${left}`);
    }
  }
  return s.failed ? null : done;
}

/**
 * Runs `body` and puts the constraints back. With none, they are taken away
 * as the test cases TC-MD-22 to 24 do (no Constraints) and, if a server
 * refuses that, with an empty Constraints (2.1 Table 325 has the field
 * REQUIRED).
 */
export function keepingConstraints<T>(s: Session, body: () => Promise<T>): Promise<T | null> {
  const write = async (client: Client, had: Item | null): Promise<void> => {
    try {
      await client.setConstraints({ constraints: had });
    } catch (error) {
      if (had !== null || !(error instanceof KmipError)) throw error;
      await client.setConstraints({ constraints: Item.structure(Tag.CONSTRAINTS) });
    }
  };
  return keeping(s, 'constraints', settings.constraints, write, body);
}

/** The same with the defaults, which Query says. */
export function keepingDefaults<T>(s: Session, body: () => Promise<T>): Promise<T | null> {
  return keeping(
    s,
    'defaults',
    settings.defaults,
    (client, had) => client.setDefaults({ defaultsInformation: had }),
    body,
  );
}

/** Get Constraints: the Constraints (null: none); kit.FAILED if it failed. */
async function getConstraints(s: Session): Promise<Item | kit.Failed | null> {
  const answer = await s.go('Get Constraints', new GetConstraintsRequest());
  if (answer === null) {
    return kit.FAILED;
  }
  return answer.constraints;
}

async function setConstraintsOfBefore(s: Session): Promise<boolean> {
  const objectTypes = [
    ObjectType.CERTIFICATE,
    ObjectType.SYMMETRIC_KEY,
    ObjectType.PUBLIC_KEY,
    ObjectType.PRIVATE_KEY,
    ObjectType.SPLIT_KEY,
    ObjectType.SECRET_DATA,
    ObjectType.OPAQUE_OBJECT,
    ObjectType.PGP_KEY,
    ObjectType.CERTIFICATE_REQUEST,
  ];
  const types = Item.structure(Tag.OBJECT_TYPES);
  for (const one of objectTypes) {
    types.add(Item.enumeration(Tag.OBJECT_TYPE, one));
  }
  const constraints = Item.structure(Tag.CONSTRAINTS, Item.structure(Tag.CONSTRAINT, types));

  const wereSet = await keepingConstraints(s, async () =>
    (await setConstraints(s, 'Set Constraints', constraints)) ? getConstraints(s) : kit.FAILED,
  );
  if (s.failed || wereSet instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    kit.itemEqual(wereSet, constraints),
    `Get Constraints returned ${maybeLine(wereSet)}`,
  );
}

async function getNoConstraints(s: Session): Promise<boolean> {
  // KMIP 3.0, 6.1.28: the constraints being applied, which may be the
  // server's own: any it says.
  const answer = await getConstraints(s);
  if (answer instanceof kit.Failed) {
    return false;
  }
  if (answer !== null) {
    s.note(`${answer.length} constraints of the server`);
  }
  return true;
}

/** Set Defaults; null returns the server to its own. */
export async function setDefaults(
  s: Session,
  step: string,
  defaults: Item | null,
): Promise<boolean> {
  return (await s.go(step, new SetDefaultsRequest({ defaultsInformation: defaults }))) !== null;
}

async function setDefaultLength(s: Session): Promise<boolean> {
  const defaults = Item.structure(
    Tag.DEFAULTS_INFORMATION,
    Item.structure(
      Tag.OBJECT_DEFAULTS,
      Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
      Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
    ),
  );
  const set = await keepingDefaults(s, () => setDefaults(s, 'Set Defaults', defaults));
  return set === true;
}

async function sessions(s: Session): Promise<void> {
  // [operations/login/a-ticket-that-authenticates-later]
  // A Create with the Ticket of the Login as its only Credential is done.
  // It makes 2 checks: Login | Credential.
  // KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
  // 7.40 in 3.0).
  // It sends, in KMIP 2.1, for Login:
  //   <Operation type="Enumeration" value="Login"/>
  //   <RequestPayload>
  //     <LeaseTime type="Interval" value="60"/>
  //     <RequestCount type="Integer" value="5"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Login',
    'a ticket that authenticates later requests',
    'Create without a Credential, to see if the server needs one; Login (Lease ' +
      'Time 60 s, Request Count 5); Create with the Ticket as the only Credential',
    loginTicket,
  );
  s.also(Area.BASE_OBJECT, 'Credential');
  // [operations/logout/the-ticket-stops-working]
  // After the Logout, a Create with the same Ticket is refused.
  // KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
  // 7.40 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Logout"/>
  //   <RequestPayload>
  //     <Ticket>
  //       <TicketType type="Enumeration" value="Login"/>
  //       <TicketValue type="ByteString" value="(32 bytes)"/>
  //     </Ticket>
  //   </RequestPayload>
  await s.check(
    OP,
    'Logout',
    'the ticket stops working',
    'Login; Create with the Ticket as the only Credential; Logout (Ticket); the ' +
      'same Create (must fail)',
    logoutTicket,
  );
  // [operations/delegated-login/rights-over-one-operation]
  // The server gives a Ticket for somebody else, with the right to one operation.
  // KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35 in 2.1,
  // 7.36 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DelegatedLogin"/>
  //   <RequestPayload>
  //     <Rights>
  //       <Right>
  //         <Operations>
  //           <Operation type="Enumeration" value="Get"/>
  //         </Operations>
  //       </Right>
  //     </Rights>
  //   </RequestPayload>
  await s.check(
    OP,
    'Delegated Login',
    'rights over one operation',
    'Delegated Login (Rights: Operations [Get])',
    delegatedLogin,
  );

  // [operations/set-constraints/a-constraint-every-object-of-this]
  // The server gives back the constraint that was set, and after the check has those of before.
  // Only with --server-settings: it changes what every client gets.
  // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1, 6.1.28 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SetConstraints"/>
  //   <RequestPayload>
  //     <Constraints>
  //       <Constraint>
  //         <ObjectTypes>
  //           <ObjectType type="Enumeration" value="Certificate"/>
  //           <ObjectType type="Enumeration" value="SymmetricKey"/>
  //           <ObjectType type="Enumeration" value="PublicKey"/>
  //           <ObjectType type="Enumeration" value="PrivateKey"/>
  //           <ObjectType type="Enumeration" value="SplitKey"/>
  //           <ObjectType type="Enumeration" value="SecretData"/>
  //           <ObjectType type="Enumeration" value="OpaqueObject"/>
  //           <ObjectType type="Enumeration" value="PGPKey"/>
  //           <ObjectType type="Enumeration" value="CertificateRequest"/>
  //         </ObjectTypes>
  //       </Constraint>
  //     </Constraints>
  //   </RequestPayload>
  await s.check(
    OP,
    'Set Constraints',
    'a constraint every object of this suite satisfies, then those of before',
    'Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; ' +
      'Set Constraints (those of before, none or else empty); Get Constraints',
    setConstraintsOfBefore,
    undefined,
    OF_THE_SERVER,
  );
  // [operations/get-constraints/with-no-constraints-set]
  // The server answers, with its constraints or with none.
  // KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetConstraints"/>
  //   <RequestPayload/>
  await s.check(
    OP,
    'Get Constraints',
    'with no constraints set by the client',
    'Get Constraints',
    getNoConstraints,
  );

  // [operations/set-defaults/a-default-cryptographic-length]
  // The server takes a default length for the symmetric keys, and after the check has the defaults
  // of before. Only with --server-settings: it changes what every client gets.
  // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in
  // 2.1, 7.12 in 3.0).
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
    'a default Cryptographic Length for symmetric keys',
    'Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, ' +
      'Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query ' +
      'Defaults Information)',
    setDefaultLength,
    undefined,
    OF_THE_SERVER,
  );
}

// ---- Operations the server is expected to refuse --------------------------------------
async function archive(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  return (await s.go('Archive', new ArchiveRequest({ uniqueIdentifier: identifier }))) !== null;
}

async function recoverKey(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  // Recover is for an object that is archived (KMIP 2.1, section 6.1.42):
  // of one that is not, a server may say it has nothing to recover.
  if ((await s.go('Archive', new ArchiveRequest({ uniqueIdentifier: identifier }))) === null) {
    return false;
  }
  if ((await s.go('Recover', new RecoverRequest({ uniqueIdentifier: identifier }))) === null) {
    return false;
  }
  return (await kit.get(s, identifier)) !== null;
}

async function obtainLease(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  return (
    (await s.go('Obtain Lease', new ObtainLeaseRequest({ uniqueIdentifier: identifier }))) !== null
  );
}

async function getUsageAllocation(s: Session): Promise<boolean> {
  // Usage Limits: 1000 objects in total, no count.
  const limits = Item.structure(
    Tag.USAGE_LIMITS,
    Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 1000),
    Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT),
  );
  const identifier = await createAes(s, 256, null, limits);
  if (identifier === null) {
    return false;
  }
  // An allocation is of the use of the key, and a key is used once it is
  // Active: a server may refuse it before.
  if (!(await kit.activate(s, identifier))) {
    return false;
  }
  const request = new GetUsageAllocationRequest({
    uniqueIdentifier: identifier,
    usageLimitsCount: 10,
  });
  return (await s.go('Get Usage Allocation', request)) !== null;
}

/**
 * The answer to a request about an asynchronous request nobody made. A
 * server that has the operation either answers or says the value is not one
 * of its own (Invalid Asynchronous Correlation Value, the reason KMIP gives
 * the operation for that): both pass. Any other refusal does not.
 */
function unknownValue(s: Session, answered: boolean): boolean {
  if (answered) {
    return true;
  }
  if (s.refusalReason() === 'Invalid Asynchronous Correlation Value') {
    s.forgive();
    s.note('the server says the value is not one of its own, as KMIP has it say');
    return true;
  }
  return false;
}

async function cancelUnknown(s: Session): Promise<boolean> {
  const request = new CancelRequest({ asynchronousCorrelationValue: kit.kitBytes(14, 8) });
  return unknownValue(s, (await s.go('Cancel', request)) !== null);
}

async function pollUnknown(s: Session): Promise<boolean> {
  const request = new PollRequest({ asynchronousCorrelationValue: kit.kitBytes(14, 8) });
  return unknownValue(s, (await s.go('Poll', request)) !== null);
}

async function processUnknown(s: Session): Promise<boolean> {
  const request = new ProcessRequest({ asynchronousCorrelationValue: kit.kitBytes(14, 8) });
  return unknownValue(s, (await s.go('Process', request)) !== null);
}

async function queryAsynchronousRequests(s: Session): Promise<boolean> {
  const request = new QueryAsynchronousRequestsRequest();
  return (await s.go('Query Asynchronous Requests', request)) !== null;
}

async function notifyFromClient(s: Session): Promise<boolean> {
  const attributes = new Attributes().addEnumeration(Tag.STATE, State.ACTIVE);
  const request = new NotifyRequest({ uniqueIdentifier: 'kmipkit-interop-notify', attributes });
  return (await s.go('Notify', request)) !== null;
}

async function putFromClient(s: Session): Promise<boolean> {
  const request = new PutRequest({
    uniqueIdentifier: 'kmipkit-interop-put',
    putFunction: PutFunction.NEW,
    object: kit.symmetricKey(kit.kitBytes(15, 16), CryptographicAlgorithm.AES, 128),
  });
  return (await s.go('Put', request)) !== null;
}

async function setEndpointRole(s: Session): Promise<boolean> {
  const request = new SetEndpointRoleRequest({ endpointRole: EndpointRole.SERVER });
  const agreed = (await s.go('Set Endpoint Role', request)) !== null;
  // If the server agreed, the connection is now the other way
  // round.
  await s.reconnect();
  return agreed;
}

async function pkcs11Initialize(s: Session): Promise<boolean> {
  // C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1
  // section 11.38). The input is the version of the interface: what the
  // profile sends (PKCS11-M-1).
  const request = new Pkcs11Request({
    function: Pkcs11Function.C_INITIALIZE,
    inputParameters: Buffer.from([0x01]),
  });
  return (await s.go('PKCS#11', request)) !== null;
}

async function interopBegin(s: Session): Promise<boolean> {
  const request = new InteropRequest({
    interopFunction: InteropFunction.BEGIN,
    interopIdentifier: 'kmipkit-interop',
  });
  return (await s.go('Interop', request)) !== null;
}

async function unsupported(s: Session): Promise<void> {
  // [operations/archive/a-key]
  // The server takes a key to its archive.
  // KMIP: Archive (6.1.4).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Archive"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(OP, 'Archive', 'a key', 'Create; Archive', archive);
  // [operations/recover/a-key]
  // A key that was archived can be read again after it.
  // KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Recover"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(OP, 'Recover', 'a key', 'Create; Archive; Recover; Get', recoverKey);
  // [operations/obtain-lease/a-key]
  // The server says for how long the client may keep the key.
  // KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0 and
  // 2.1, 4.34 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="ObtainLease"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(OP, 'Obtain Lease', 'a key', 'Create; Obtain Lease', obtainLease);
  // [operations/get-usage-allocation/a-key-with-usage-limits]
  // The server lets the client use ten of the thousand objects that the key may protect.
  // KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits (4.52 in
  // 2.0, 4.59 in 2.1, 4.69 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetUsageAllocation"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <UsageLimitsCount type="LongInteger" value="10"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Get Usage Allocation',
    'a key with Usage Limits',
    'Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)',
    getUsageAllocation,
  );
  // [operations/cancel/an-unknown-asynchronous-correlation]
  // The server answers, or says that the value is not one of its own: both pass, because nobody
  // made that request.
  // KMIP: Cancel (6.1.5).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Cancel"/>
  //   <RequestPayload>
  //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Cancel',
    'an unknown Asynchronous Correlation Value',
    'Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says ' +
      'the value is not one of its own',
    cancelUnknown,
  );
  // [operations/poll/an-unknown-asynchronous-correlation]
  // The server answers, or says that the value is not one of its own: both pass, because nobody
  // made that request.
  // KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Poll"/>
  //   <RequestPayload>
  //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Poll',
    'an unknown Asynchronous Correlation Value',
    'Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says ' +
      'the value is not one of its own',
    pollUnknown,
  );
  // [operations/process/an-unknown-asynchronous-correlation]
  // The server answers, or says that the value is not one of its own: both pass, because nobody
  // made that request.
  // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Process"/>
  //   <RequestPayload>
  //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Process',
    'an unknown Asynchronous Correlation Value',
    'Process (Asynchronous Correlation Value: 8 bytes); the server answers, or ' +
      'says the value is not one of its own',
    processUnknown,
  );
  // [operations/query-asynchronous-requests/all-requests]
  // The server says which asynchronous requests it has, or that it has none.
  // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
  //   <RequestPayload/>
  await s.check(
    OP,
    'Query Asynchronous Requests',
    'all requests',
    'Query Asynchronous Requests with no filter',
    queryAsynchronousRequests,
  );
  // [operations/notify/sent-by-the-client]
  // Notify is a request of a server. The check says what this one does when a client sends it.
  // KMIP: Notify (6.2.2).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Notify"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
  //     <Attributes>
  //       <State type="Enumeration" value="Active"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    OP,
    'Notify',
    'sent by the client',
    'Notify (Unique Identifier, Attributes: State) as a client request',
    notifyFromClient,
  );
  // [operations/put/sent-by-the-client]
  // Put is a request of a server. The check says what this one does when a client sends it.
  // KMIP: Put (6.2.3).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Put"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
  //     <PutFunction type="Enumeration" value="New"/>
  //     <SymmetricKey>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
  //         </KeyValue>
  //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //         <CryptographicLength type="Integer" value="128"/>
  //       </KeyBlock>
  //     </SymmetricKey>
  //   </RequestPayload>
  await s.check(
    OP,
    'Put',
    'sent by the client',
    'Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request',
    putFromClient,
  );
  // [operations/set-endpoint-role/the-client-asks-to-be-the-server]
  // The server agrees to change places with the client in this connection, so that it can send
  // requests.
  // KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="SetEndpointRole"/>
  //   <RequestPayload>
  //     <EndpointRole type="Enumeration" value="Server"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'Set Endpoint Role',
    'the client asks to be the server',
    'Set Endpoint Role (Server)',
    setEndpointRole,
  );
  // [operations/pkcs-11/c-initialize]
  // The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return code.
  // KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="PKCS_11"/>
  //   <RequestPayload>
  //     <PKCS_11Function type="Enumeration" value="0x00000001"/>
  //     <PKCS_11InputParameters type="ByteString" value="01"/>
  //   </RequestPayload>
  await s.check(
    OP,
    'PKCS#11',
    'C_Initialize',
    'PKCS#11 (Function 1, C_Initialize)',
    pkcs11Initialize,
  );
  // [operations/interop/begin]
  // The server takes the mark of the beginning of an interoperability test.
  // KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Interop"/>
  //   <RequestPayload>
  //     <InteropFunction type="Enumeration" value="Begin"/>
  //     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
  //   </RequestPayload>
  await s.check(OP, 'Interop', 'Begin', 'Interop (Begin, an identifier)', interopBegin);
  // Never sent, whatever the options: the server that does it makes invalid the
  // credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
  // [operations/re-provision/never-sent]
  // Never sent, with any option: a server that does it takes away the credential of whoever asks.
  // KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
  // No message here: it is not sent.
  s.notRun(
    OP,
    'Re-Provision',
    'never sent',
    'nothing',
    'it would make the credential of this run invalid',
  );
}

export async function run(s: Session): Promise<void> {
  await discovery(s);
  await lifeCycle(s);
  await storing(s);
  await attributes(s);
  await cryptography(s);
  await keyDerivationAndRotation(s);
  await certificates(s);
  await splitKeys(s);
  await sessions(s);
  await unsupported(s);
}
