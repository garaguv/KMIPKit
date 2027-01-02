// The machinery of the suite: connecting, running one check without letting
// it stop the run, recording what happened, and cleaning up.
//
// The counterpart of verifications/runners/c/harness.c and
// verifications/runners/rust/src/harness.rs.
//
// HOW A CHECK IS WRITTEN
//
// A check is a function `body(s, argument)` given to `Session.check()`, which
// resolves to true if the check passes. Every step that can fail gives false
// (or null where it would give something) after recording why in the session
// (the first failure is the one that counts), so a body is a chain of
//
//     const created = await s.go('Create', new CreateRequest({ ... }));
//     if (created === null) return false;

import { readFileSync } from 'node:fs';

import type { Call, Identifier, Options, Request, Response } from 'kmipkit';
import {
  Client,
  Connection,
  Encoding,
  EnumerationNames,
  ExtensionNames,
  Item,
  KmipError,
  MaskNames,
  QueryFunction,
  ResultReason,
  revocationReason,
  RevocationReasonCode,
  State,
  Status,
  Tag,
  tagName,
  UnreadableAttributes,
  valueName,
  Version,
} from 'kmipkit';

import type { Area } from './catalogue.ts';
import { asks, asksRow, option, PROGRAM, profile, vendorIs } from './options.ts';

// ---- KMIP versions --------------------------------------------------------

// The versions KMIPKit speaks, oldest first.
export const ALL_VERSIONS: readonly Version[] = [Version.V2_0, Version.V2_1, Version.V3_0];
const LABELS = new Map<number, string>([
  [Version.V2_0, '2.0'],
  [Version.V2_1, '2.1'],
  [Version.V3_0, '3.0'],
]);

/** "2.0", "2.1", "3.0". */
export function versionLabel(version: number): string {
  return LABELS.get(version) ?? '?';
}

/** The version with that label, or 0. */
export function versionFromLabel(label: string): number {
  return ALL_VERSIONS.find((version) => versionLabel(version) === label) ?? 0;
}

/** Ends the program: the run cannot say anything true about a server it did not reach as asked. */
export function fatal(message: string): never {
  console.error(`${PROGRAM}: ${message}`);
  process.exit(1);
}

// ---- Transports and configurations ----------------------------------------

/** How messages travel to the server. */
export interface Transport {
  readonly label: string;
  /** The name of the transport in --transports. */
  readonly key: string;
}

export const TTLV_TLS: Transport = { label: 'TTLV/TLS', key: 'ttlv-tls' };
const TTLV_HTTPS: Transport = { label: 'TTLV/HTTPS', key: 'ttlv-https' };
export const JSON_HTTPS: Transport = { label: 'JSON/HTTPS', key: 'json-https' };
export const XML_HTTPS: Transport = { label: 'XML/HTTPS', key: 'xml-https' };
export const TRANSPORTS: readonly Transport[] = [TTLV_TLS, TTLV_HTTPS, JSON_HTTPS, XML_HTTPS];

/** The port the transport uses in this run. */
export function portOf(transport: Transport): number {
  if (transport === TTLV_TLS) return numberOption('tls-port', 5696);
  return numberOption('https-port', 5696);
}

/** The port and, over HTTPS, the path the transport uses in this run. */
export function addressOf(transport: Transport): string {
  const port = `port ${portOf(transport)}`;
  return transport === TTLV_TLS ? port : `${port}, path \`${httpsPath()}\``;
}

function numberOption(
  name: string,
  fallback: number,
  maximum = 65535,
  what = 'a port is a number',
) {
  const value = option(name);
  if (value === null) return fallback;
  if (!/^[0-9]+$/.test(value) || Number(value) > maximum) fatal(`--${name} ${value}: ${what}`);
  return Number(value);
}

function httpsPath(): string {
  return option('https-path') ?? '/kmip';
}

/** How the library behaves in a check. Every check is tried the standard way first, and the flexible way
 * only if that does not pass. */
export const Way = {
  /** The library as it is by default: what KMIP says and nothing else. */
  STANDARD: 0,
  /** With the options it has to adapt to a server turned on: enumerations in hexadecimal in JSON and XML,
   * the attributes of a response that cannot be read kept instead of failing, and the items of the product
   * --vendor names, by name. With --profile, the settings of that profile instead. */
  FLEXIBLE: 1,
} as const;
export type Way = (typeof Way)[keyof typeof Way];

/** One way of talking to the server: every check runs once per configuration. */
export interface Config {
  readonly version: Version;
  readonly transport: Transport;
}

/** "2.1 TTLV/TLS". */
export function configLabel({ version, transport }: Config): string {
  return `${versionLabel(version)} ${transport.label}`;
}

/** How a check about the connection itself reaches the server: the options of the run, changed. */
export interface Reach {
  /** The oldest TLS accepted. */
  minimumTls?: number;
  /** The newest TLS offered. */
  maximumTls?: number;
  /** Another address of the server. Its certificate is still checked against --server-name or --host. */
  address?: string;
  /** Another port than that of the transport. */
  port?: number;
  /** No credential in the requests, even if --username gives one. */
  noCredential?: boolean;
  /** The TLS key exchange groups to offer, in OpenSSL's syntax. */
  groups?: string;
}

/** How to connect as the options of the run say, changed as `reach` says, over `transport`, in `version`
 * (0: the one the library negotiates), with the library behaving the `way` asked. */
export function transportOptions(
  transport: Transport,
  version: Version,
  way: Way,
  reach: Reach = {},
): Options {
  const host = option('host') ?? '';
  const settings: Options = {
    host: reach.address ?? host,
    minimumTlsVersion: reach.minimumTls,
    maximumTlsVersion: reach.maximumTls,
    caFile: option('ca'),
    // The certificate is still checked against the name of --host.
    serverName: option('server-name') ?? (reach.address === undefined ? null : host),
    cipherList: option('cipher-list'),
    groups: reach.groups,
    insecureSkipVerification: option('insecure') !== null,
    allowCommonName: option('allow-common-name') !== null,
    connection:
      option('connection') === 'per-request' ? Connection.PER_REQUEST : Connection.PERSISTENT,
  };
  const [certificate, key, archive] = [option('cert'), option('key'), option('pkcs12')];
  if (certificate !== null && key !== null) {
    settings.certificateFile = certificate;
    settings.keyFile = key;
  }
  if (archive !== null) {
    try {
      settings.pkcs12 = readFileSync(archive);
    } catch {
      fatal(`${archive} cannot be read`);
    }
    settings.pkcs12Password = option('pkcs12-password') ?? '';
  }
  if (option('timeout') !== null) {
    settings.timeoutMs = 1000 * numberOption('timeout', 30, 86400, 'a number of seconds');
  }
  if (version !== 0) settings.version = version;
  settings.port = reach.port ?? portOf(transport);
  if (transport !== TTLV_TLS) {
    settings.https = true;
    settings.httpsPath = httpsPath();
  }
  if (transport === JSON_HTTPS) settings.encoding = Encoding.JSON;
  else if (transport === XML_HTTPS) settings.encoding = Encoding.XML;
  if (way === Way.FLEXIBLE) {
    const [chosen, vendor] = [profile(), option('vendor')];
    if (vendor !== null) settings.vendors = [vendor];
    if (chosen !== null) settings.profile = chosen;
    else {
      settings.enumerationNames = EnumerationNames.HEXADECIMAL;
      settings.maskNames = MaskNames.NUMBER;
      settings.unreadableAttributes = UnreadableAttributes.KEEP;
      if (vendor !== null) settings.extensionNames = ExtensionNames.BY_NAME;
    }
  }
  if (option('username') !== null && !reach.noCredential) {
    settings.username = option('username');
    settings.password = option('password');
  }
  return settings;
}

/** Connects as `transportOptions` says. */
export function transportConnect(
  transport: Transport,
  version: Version,
  way: Way,
  reach: Reach = {},
): Promise<Client> {
  return Client.connect(transportOptions(transport, version, way, reach));
}

// ---- Outcomes and records -------------------------------------------------

/** What a check found, with the short name the report gives it. */
export const Kind = {
  /** The server did it and the result is right. */
  PASS: 'pass',
  /** The server refused or failed: Result Status other than Success. */
  REFUSED: 'server refuses',
  /** The library could not write the request or read the response. */
  LIBRARY: 'library error',
  /** Everything was exchanged, and the result is not what it must be. */
  WRONG: 'wrong result',
  /** The library says the request does not exist in this KMIP version. */
  NOT_IN_VERSION: 'not in this version',
  /** The message could not be exchanged. */
  TRANSPORT: 'transport error',
  /** The check passes only the flexible way; `text` keeps the outcome of the standard way. */
  FLEXIBLE: 'pass, flexible only',
  /** Nothing was tried, and why: an option of the run, or something of the server, that the check needs and
   * is not there. It is no failure. */
  NOT_RUN: 'not run',
} as const;
export type Kind = (typeof Kind)[keyof typeof Kind];

export interface Outcome {
  readonly kind: Kind;
  /** The outcome in one line, as the report shows it. */
  readonly text: string;
  /** The step that failed (REFUSED, LIBRARY, TRANSPORT). */
  readonly step?: string;
  /** The name of the Result Reason (REFUSED). */
  readonly reason?: string;
}

/** Whether the check passes, the standard way or the flexible one. */
export function isPass({ kind }: Outcome): boolean {
  return kind === Kind.PASS || kind === Kind.FLEXIBLE;
}

/** Whether it says something of the server: neither what was not run nor what the version of KMIP does not
 * have is in a total. */
export function counts({ kind }: Outcome): boolean {
  return kind !== Kind.NOT_RUN && kind !== Kind.NOT_IN_VERSION;
}

function notRun(why: string): Outcome {
  return { kind: Kind.NOT_RUN, text: `not run: ${why}` };
}

function wrong(what: string): Outcome {
  return { kind: Kind.WRONG, text: `wrong result: ${what}` };
}

function at(kind: Kind, step: string, what: string, error: string): Outcome {
  return { kind, text: `${what} at ${step}: ${error}`, step };
}

// The one reason that says whose it is (KMIP 2.1, 11.48.2).
const OF_A_CONSTRAINT = ' (a constraint set in the server, and not a fault of it)';

/** The server refused `step`: `reason` is its Result Reason (0: none) and `said` its Result Message. */
function refused(step: string, reason: number, said: string | null): Outcome {
  const name = reason === 0 ? 'no Result Reason' : enumName(Tag.RESULT_REASON, reason);
  const whose = name === 'Constraint Violation' ? OF_A_CONSTRAINT : '';
  return {
    kind: Kind.REFUSED,
    text: `server refuses ${step}: ${name}: ${said ?? ''}${whose}`,
    step,
    reason: name,
  };
}

const TRANSPORT_FAILURES: readonly number[] = [
  Status.CONNECTION,
  Status.TIMEOUT,
  Status.TLS,
  Status.HTTP,
];

/** Whether `status` is a failure of the transport: the message could not be exchanged. */
export function isTransportFailure(status: number): boolean {
  return TRANSPORT_FAILURES.includes(status);
}

/** What a failed call means for the check that made it. */
export function classify(step: string, error: KmipError): Outcome {
  const message = error.message || 'no details';
  if (error.kind === Status.SERVER) return refused(step, error.resultReason, error.resultMessage);
  if (error.kind === Status.INVALID_REQUEST && error.isNotInVersion) {
    return { kind: Kind.NOT_IN_VERSION, text: `not in this version: ${message}` };
  }
  if (isTransportFailure(error.kind)) return at(Kind.TRANSPORT, step, 'transport error', message);
  // What the library cannot do with what it has: a public key it cannot read.
  if (error.kind === Status.CONFIGURATION) return at(Kind.LIBRARY, step, 'library error', message);
  if (error.kind === Status.INVALID_REQUEST || error.kind === Status.INVALID_ARGUMENT) {
    // Nothing was sent.
    return at(Kind.LIBRARY, step, 'library error', `the request cannot be encoded: ${message}`);
  }
  // The detail says where in the answer, and what was found.
  const where = error.detail === null ? '' : ` (${error.detail})`;
  const what = `the response cannot be read: ${message}${where}`;
  return at(Kind.LIBRARY, step, 'library error', what);
}

/** One check, in one configuration. */
export interface Record {
  readonly area: Area;
  /** The row of the table: an operation, an algorithm... */
  readonly row: string;
  /** What is tried for that row. */
  readonly variant: string;
  /** The requests of the check, for the detail list. */
  readonly sent: string;
  readonly config: Config;
  readonly outcome: Outcome;
  /** Facts worth showing. */
  readonly notes: readonly string[];
}

/** The name the specification gives to `value` of the enumeration that tag `tag` holds ("Operation Not
 * Supported"), or the number as 0x00000000 when the value has no name. This is how the Rust library prints
 * an enumeration value. */
export function enumName(tag: number, value: number): string {
  return valueName(tag, value) ?? hexadecimal(value, 8);
}

/** A number as 0x and so many digits. */
export function hexadecimal(value: number, digits: number): string {
  return `0x${value.toString(16).toUpperCase().padStart(digits, '0')}`;
}

// ---- The session ------------------------------------------------------------

/** The error of a call if it failed; null if it did not. Any other error than one of KMIP goes on. */
export async function failure(call: Promise<unknown>): Promise<KmipError | null> {
  try {
    await call;
    return null;
  } catch (error) {
    if (error instanceof KmipError) return error;
    throw error;
  }
}

/** Destroy; an archived object is not destroyed until it is recovered. */
async function destroy(client: Client, identifier: string): Promise<KmipError | null> {
  const refusal = await failure(client.destroy(identifier));
  if (refusal?.kind !== Status.SERVER) return refusal;
  if ((await failure(client.recover({ uniqueIdentifier: identifier }))) !== null) return refusal;
  return failure(client.destroy(identifier));
}

/** Whether a server says with this error that it does not have the object. */
function isNotThere(error: KmipError): boolean {
  const gone: readonly (number | null)[] = [
    ResultReason.ITEM_NOT_FOUND,
    ResultReason.OBJECT_NOT_FOUND,
    ResultReason.OBJECT_DESTROYED,
  ];
  return error.kind === Status.SERVER && gone.includes(error.resultReason);
}

/** Whether the server still has an object it did not destroy: it answers for it with a State other than
 * the destroyed ones, or does not say that it has it no more. */
async function exists(client: Client, identifier: string): Promise<boolean> {
  try {
    const answer = await client.getAttributes(identifier, { attributeReferences: [Tag.STATE] });
    const state = answer.attributes.get(Tag.STATE)?.getEnumeration();
    return state !== State.DESTROYED && state !== State.DESTROYED_COMPROMISED;
  } catch (error) {
    if (error instanceof KmipError) return !isNotThere(error);
    throw error;
  }
}

/** Destroys what a check made in the server of `client`, the last one first and whatever state it is in:
 * what it still has, and whether the connection was lost before the end. */
export async function destroyAll(
  client: Client,
  made: readonly string[],
): Promise<{ left: string[]; lost: boolean }> {
  const left: string[] = [];
  const reason = revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
  for (let i = made.length - 1; i >= 0; i -= 1) {
    const identifier = made[i]!;
    // Only an active object needs revoking; the result does not matter.
    await failure(client.revoke(identifier, reason));
    const error = await destroy(client, identifier);
    if (error === null) continue;
    // Nor were the ones before it destroyed.
    if (error.kind !== Status.SERVER)
      return { left: [...left, ...made.slice(0, i + 1)], lost: true };
    // Destroyed already, with its key pair or by the check, or refused and
    // still there. Some servers still answer for the record of what they
    // destroyed.
    if (isNotThere(error)) continue;
    if (await exists(client, identifier)) left.push(identifier);
  }
  return { left, lost: false };
}

export type Body<T> = (s: Session, argument: T) => boolean | Promise<boolean>;

/** A connection in one configuration, and what the checks did with it. */
export class Session {
  readonly config: Config;
  readonly records: Record[] = [];
  /** Objects that could not be destroyed. */
  readonly leftBehind: string[] = [];
  /** How the library behaves in the running attempt. */
  way: Way = Way.STANDARD;
  /** Null until a step needs it. */
  #client: Client | null = null;
  /** How the running check reaches the server; null: as the run. */
  #reach: Reach | null = null;
  /** Objects to destroy when the check ends. */
  #created: string[] = [];
  /** Users, groups and credentials (KMIP 3.0), destroyed after the rest. */
  #system: string[] = [];
  /** Of the running check. */
  #notes: string[] = [];
  /** For names. */
  #counter = 0;
  /** Whether the last check ran (--suite and --only skip some). */
  #ran = false;
  /** The operations the server lists in Query, once asked; empty if it does not say. */
  #operations: string[] | null = null;
  /** Of the running attempt. */
  #failure: Outcome | null = null;

  constructor(config: Config) {
    this.config = config;
  }

  /** Closes the connection. */
  async close(): Promise<void> {
    const client = this.#client;
    this.#client = null;
    await client?.close();
  }

  /** The KMIP version of the session. */
  get version(): Version {
    return this.config.version;
  }

  /** Whether --vendor says the server is this product ("cosmian"). */
  serverIs(product: string): boolean {
    return vendorIs(product);
  }

  // ---- The connection ---------------------------------------------------

  /** The client, connecting first if there is no connection. Null, with the failure recorded, if it cannot
   * connect. */
  async client(): Promise<Client | null> {
    if (this.#client === null) {
      const { transport, version } = this.config;
      try {
        this.#client = await transportConnect(transport, version, this.way, this.#reach ?? {});
      } catch (error) {
        if (!(error instanceof KmipError)) throw error;
        // A check that reaches the server in another way may fail to connect
        // without the server being out of reach.
        const step = this.#reach === null ? 'connect' : 'connect as the check asks';
        const said = error.message || 'no details';
        this.#setFailure(at(Kind.TRANSPORT, step, 'transport error', said));
      }
    }
    return this.#client;
  }

  /** Another connection, that no check inherits. */
  anotherClient(way: Way): Promise<Client> {
    return transportConnect(this.config.transport, this.config.version, way);
  }

  /** How this check connects, for one that wants a pool or says more of the connection. */
  options(): Options {
    return transportOptions(this.config.transport, this.config.version, this.way);
  }

  /** Forgets the connection, so that the next request opens a clean one. */
  reconnect(): Promise<void> {
    return this.close();
  }

  /** Reaches the server as `reach` says until the check ends, on a new connection. */
  reach(reach: Reach): Promise<void> {
    this.#reach = reach;
    return this.close();
  }

  /** Sends every request from now on with `credential` (a Credential structure) too, on a new connection
   * that the next check does not inherit. */
  async withCredential(credential: Item): Promise<boolean> {
    await this.close();
    const client = await this.client();
    if (client === null) return false;
    const error = await failure(client.addCredential(credential));
    return error === null || this.failStep('Credential', error);
  }

  // ---- Sending ---------------------------------------------------------------

  /** Sends one operation and settles its result: the response if the server did it. If it is null the
   * failure is recorded, with `step` naming the request. */
  async go<R extends Response>(step: string, request: Request<R>, call?: Call): Promise<R | null> {
    const client = await this.client();
    if (client === null) return null;
    try {
      return await client.send(request, call);
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      // The connection may be unusable: the next request opens another.
      if (isTransportFailure(error.kind)) await this.close();
      this.failStep(step, error);
      return null;
    }
  }

  // ---- Failures --------------------------------------------------------------

  /** Records the failure of the running attempt. Only the first one counts: what comes after it is its
   * consequence. */
  #setFailure(failure: Outcome): false {
    this.#failure ??= failure;
    return false;
  }

  /** Records what a failed call means, for the checks that talk to the client themselves (batches). */
  failStep(step: string, error: KmipError): false {
    return this.#setFailure(classify(step, error));
  }

  /** Records that the server refused `step` with this Result Reason (0: none) and Result Message, for the
   * checks that read the response message themselves. */
  failRefused(step: string, reason: number, message: string | null): false {
    return this.#setFailure(refused(step, reason, message));
  }

  /** Fails the check: everything was exchanged and the result is not what it must be. */
  failWrong(what: string): false {
    return this.#setFailure(wrong(what));
  }

  /** Fails the check: the library cannot read what `step` answered. */
  failLibrary(step: string, what: string): false {
    return this.#setFailure(at(Kind.LIBRARY, step, 'library error', what));
  }

  /** Fails the check: what it sends does not exist in the KMIP version of the session. */
  failNotInVersion(what: string): false {
    return this.#setFailure({ kind: Kind.NOT_IN_VERSION, text: `not in this version: ${what}` });
  }

  /** Ends a check that finds, once it began, that it cannot be done. */
  failNotRun(why: string): false {
    return this.#setFailure(notRun(why));
  }

  /** Fails the check with failWrong() unless `condition` holds; returns `condition`. */
  ensure(condition: boolean, what: string): boolean {
    return condition || this.failWrong(what);
  }

  /** Whether the running attempt has a failure. */
  get failed(): boolean {
    return this.#failure !== null;
  }

  #refusal(): Outcome | null {
    return this.#failure?.kind === Kind.REFUSED ? this.#failure : null;
  }

  /** Whether the running attempt failed because the server refused a request. */
  wasRefused(): boolean {
    return this.#refusal() !== null;
  }

  /** Whether it failed because its KMIP version does not have what it asks. */
  wasNotInVersion(): boolean {
    return this.#failure?.kind === Kind.NOT_IN_VERSION;
  }

  /** The step of that refusal. */
  refusalStep(): string {
    return this.#refusal()?.step ?? '';
  }

  /** The name of the Result Reason of that refusal. */
  refusalReason(): string {
    return this.#refusal()?.reason ?? '';
  }

  /** The Result Message of that refusal. */
  refusalMessage(): string {
    const refusal = this.#refusal();
    if (refusal === null) return '';
    // The text of a refusal is "server refuses <step>: <reason>: <message>".
    const said = refusal.text.slice(
      `server refuses ${refusal.step ?? ''}: ${refusal.reason ?? ''}: `.length,
    );
    return said.endsWith(OF_A_CONSTRAINT) ? said.slice(0, -OF_A_CONSTRAINT.length) : said;
  }

  /** Whether the running attempt failed in the library, not at the server. */
  wasLibraryError(): boolean {
    return this.#failure?.kind === Kind.LIBRARY;
  }

  /** Forgets the failure of the running attempt: a check that expected it goes on. */
  forgive(): void {
    this.#failure = null;
  }

  /** Forgets the failure of the running attempt and gives it, for a check that has something to finish
   * first; `putBack()` records it. */
  setAside(): Outcome | null {
    const failure = this.#failure;
    this.#failure = null;
    return failure;
  }

  /** Records again a failure `setAside()` gave, unless there is another by now. Returns true if it was
   * null: there was no failure. */
  putBack(failure: Outcome | null): boolean {
    return failure === null || this.#setFailure(failure);
  }

  // ---- Names and notes -------------------------------------------------------

  /** A name no other object of this run has. */
  newName(): string {
    // The label without what a name is better without: "21TTLVTLS".
    const label = configLabel(this.config).replaceAll(/[ /.]/g, '');
    this.#counter += 1;
    return `kmipkit-interop-${process.pid}-${label}-${this.#counter}`;
  }

  /** Remembers an object to destroy when the check ends. */
  track(identifier: Identifier | null | undefined): void {
    if (typeof identifier === 'string') this.#created.push(identifier);
  }

  /** Remembers a user, a group or a credential to remove when the check ends. The standard does not say
   * that Destroy does it, so where it is refused Obliterate is tried; one that neither removes is reported
   * as left on the server, because it may let somebody in. */
  trackSystem(identifier: Identifier | null | undefined): void {
    if (typeof identifier === 'string') this.#system.push(identifier);
  }

  /** Says that the server may have something, by a name: nothing is done to it, since what has that name
   * was not seen. */
  leave(name: string): void {
    this.leftBehind.push(name);
  }

  /** Adds a fact to the record of the running check. */
  note(text: string): void {
    this.#notes.push(text);
  }

  // ---- Running checks --------------------------------------------------------

  /** Destroys the objects of the check that just ended, whatever state they are in. */
  async #cleanUp(): Promise<void> {
    const [created, system] = [this.#created, this.#system];
    this.#created = [];
    this.#system = [];
    if (created.length === 0 && system.length === 0) return;
    // A check may have left credentials on the connection, or broken it.
    if (this.#client === null) {
      try {
        const { transport, version } = this.config;
        this.#client = await transportConnect(transport, version, this.way);
      } catch (error) {
        if (!(error instanceof KmipError)) throw error;
        this.leftBehind.push(...created, ...system);
        return;
      }
    }
    const client = this.#client;
    const { left, lost } = await destroyAll(client, created);
    this.leftBehind.push(...left);
    if (lost) {
      this.leftBehind.push(...system);
      await this.close();
      return;
    }
    // The last one made first: a user before its credential.
    for (const identifier of system.reverse()) {
      if ((await failure(client.destroy(identifier))) === null) continue;
      const error = await failure(client.obliterate({ uniqueIdentifier: identifier }));
      if (error !== null) this.leftBehind.push(identifier);
    }
  }

  /** Runs the body once and says how it went. */
  async #attempt<T>(body: Body<T>, argument: T): Promise<Outcome> {
    this.forgive();
    let passed = false;
    try {
      passed = await body(this, argument);
    } catch (error) {
      // A check never stops the run.
      console.error(error);
      this.failWrong(`the check threw ${String(error)}`);
    }
    // Back to the options of the run, after a check that changed them.
    if (this.#reach !== null) {
      this.#reach = null;
      await this.close();
    }
    const failure = this.setAside();
    if (passed) return { kind: Kind.PASS, text: 'pass' };
    return failure ?? wrong('the check failed without saying why');
  }

  /** Runs one check and records its outcome; whatever it created is destroyed afterwards.
   *
   * It cannot be done without its `needs`, each an option of the run (`--to-host`) or an operation of the
   * server (`Re-key`): if one is not there it is not run, and the record says which.
   *
   * The check is tried the standard way. If it does not pass, it is tried again the flexible way, from the
   * start and on a new connection: passing either way is passing (the record says which), and only failing
   * both is failing. Then the record is the flexible way's, the furthest the check got (the server could
   * read what it was sent), and the standard way's failure is a note if it was another. */
  async check(
    area: Area,
    row: string,
    variant: string,
    sent: string,
    body: Body<void>,
    argument?: undefined,
    needs?: readonly string[],
  ): Promise<void>;
  async check<T>(
    area: Area,
    row: string,
    variant: string,
    sent: string,
    body: Body<T>,
    argument: T,
    needs?: readonly string[],
  ): Promise<void>;
  async check<T>(
    area: Area,
    row: string,
    variant: string,
    sent: string,
    body: Body<T>,
    argument?: T,
    needs: readonly string[] = [],
  ): Promise<void> {
    this.#ran = asks(area, row);
    if (!this.#ran) return;
    const why = await this.#lacks(needs);
    if (why !== null) {
      this.notRun(area, row, variant, sent, why);
      return;
    }
    this.#notes = [];
    const left = this.leftBehind.length;
    let result = await this.#attempt(body, argument as T);
    // What the standard does not have in this version, no option adds; nor what
    // the server lacks. Nor what was left other than it was: a second time would
    // take it for what there was.
    if (!isPass(result) && counts(result) && this.leftBehind.length === left) {
      await this.#cleanUp();
      this.#notes = [];
      this.way = Way.FLEXIBLE;
      await this.close();
      const flexible = await this.#attempt(body, argument as T);
      if (isPass(flexible)) {
        const text = `pass only the flexible way; the standard way: ${result.text}`;
        result = { kind: Kind.FLEXIBLE, text };
      } else {
        if (flexible.kind !== result.kind || flexible.text !== result.text) {
          this.note(`the standard way: ${result.text}`);
        }
        result = flexible;
      }
      await this.#cleanUp();
      this.way = Way.STANDARD;
      await this.close();
    }
    const { config } = this;
    if (option('verbose') !== null || !isPass(result)) {
      console.log(`[${configLabel(config)}] ${row} / ${variant}: ${result.text}`);
    }
    this.records.push({ area, row, variant, sent, config, outcome: result, notes: this.#notes });
    this.#notes = [];
    await this.#cleanUp();
  }

  /** Records, for another row, the outcome the last check had: one exchange can be the evidence for two
   * tables. */
  also(area: Area, row: string): void {
    const last = this.records.at(-1);
    if (this.#ran && last !== undefined && asksRow(area, row)) {
      this.records.push({ ...last, area, row });
    }
  }

  /** Records that a check was not run, and why. */
  notRun(area: Area, row: string, variant: string, sent: string, why: string): void {
    this.#ran = asks(area, row);
    if (!this.#ran) return;
    const { config } = this;
    const outcome = notRun(why);
    console.log(`[${configLabel(config)}] ${row} / ${variant}: ${outcome.text}`);
    this.records.push({ area, row, variant, sent, config, outcome, notes: [] });
  }

  /** What is not there of what a check needs, as a sentence: the options first, since whoever runs this can
   * give them. */
  async #lacks(needs: readonly string[]): Promise<string | null> {
    const isOption = (need: string) => need.startsWith('--');
    const options = needs.filter((need) => isOption(need) && option(need.slice(2)) === null);
    if (options.length > 0) return `needs ${options.join(' and ')}`;
    const operations = needs.filter((need) => !isOption(need));
    if (operations.length === 0) return null;
    this.#operations ??= await this.#listedOperations();
    const listed = this.#operations;
    // Nobody knows, and then everything is tried.
    if (listed.length === 0) return null;
    const missing = operations.filter((need) => !listed.includes(need));
    if (missing.length === 0) return null;
    return `the server has no ${missing.join(', no ')}, as Query says`;
  }

  /** The operations of Query, by their names in KMIP; empty if the server does not say. */
  async #listedOperations(): Promise<string[]> {
    try {
      await using client = await this.anotherClient(Way.FLEXIBLE);
      const { operations } = await client.query({
        queryFunctions: [QueryFunction.QUERY_OPERATIONS],
      });
      return (operations ?? []).map((one) => enumName(Tag.OPERATION, one));
    } catch (error) {
      if (error instanceof KmipError) return [];
      throw error;
    }
  }

  // ---- Names -------------------------------------------------------------------

  enumName(tag: number, value: number): string {
    return enumName(tag, value);
  }

  /** The name of a tag, or its number as 0x000000. */
  tagLabel(tag: number): string {
    return tagName(tag) ?? hexadecimal(tag, 6);
  }
}
