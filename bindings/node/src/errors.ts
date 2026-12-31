// The errors of KMIPKit.
//
// Every failure is a `KmipError`, and one of two sorts: a `KmipServerError`
// (the server answered in KMIP, and its answer is not a success) or a
// `KmipLibraryError` (there is no KMIP answer to act on: the library's own
// refusal, the settings, the network, TLS, a timeout). Under them is the
// class of its kind (`ServerError`, `TimeoutFailure`...).
//
// The library writes its messages and hints for C: the names of the C ABI in
// them (`kmip_locate`, `kmip_options.timeout_ms`) are replaced with what Node
// calls the same thing (`Client.locate`, `Options.timeoutMs`), from the table
// `cargo xtask node` generates (`names.ts`). A name with no equivalent stays,
// and what the server wrote (its *Result Message*) is never changed.
//
// A mistake of the program itself (a value of the wrong type, a client used
// after it was closed) is a `TypeError`, a `RangeError` or a `StateError`.

import { inspect } from 'node:util';

import * as constants from './constants.ts';
import { Encoding, Origin, Status } from './constants.ts';
import type { Id, Settings } from './core.ts';
import * as ffi from './ffi.ts';
import { CONSTANT_PREFIXES, NAMES } from './names.ts';
import type { Pointer, Struct } from './native.ts';
import {
  Arena,
  lib,
  readList,
  readNumbers,
  readSized,
  readText,
  readTexts,
  readValue,
} from './native.ts';
import type { Profile } from './profiles.ts';
import { camel } from './values.ts';

/** Something was asked of an object that cannot do it now. */
export class StateError extends Error {
  override readonly name = 'StateError';
  /** `ERR_KMIP_CLOSED`: it was closed. `ERR_KMIP_REENTRANT`: a function the library is running
   * for it called it again, and would wait for itself. */
  readonly code: 'ERR_KMIP_CLOSED' | 'ERR_KMIP_REENTRANT';

  constructor(message: string, code: StateError['code'] = 'ERR_KMIP_CLOSED') {
    super(message);
    this.code = code;
  }
}

/**
 * The start of an answer that arrived whole and could not be read (TTLV that
 * is not valid, JSON or XML that is not KMIP), exactly as the server sent it:
 * what `KmipError.unreadAnswer` gives when the client was told to keep it
 * (`keepUnreadAnswer`).
 *
 * It can hold secrets (keys, passwords, plaintext): for diagnosing a server,
 * never for a log others read. Nothing else shows it: not the message of the
 * error, its hint, what `console.log` writes of it, nor the trace; of this
 * object itself, `console.log` and `JSON.stringify` give only the encoding
 * and the sizes.
 */
export class UnreadAnswer {
  /** The most bytes an error keeps: 1 MiB. A larger `keepUnreadAnswer` keeps this many. */
  static readonly MAX: number = ffi.KMIP_UNREAD_ANSWER_MAX;

  /** The encoding the answer arrived in. */
  readonly encoding: Encoding;
  /** The length of the whole answer, in bytes: larger than `data` if only its start was kept. */
  readonly length: number;
  /** The start that was kept, exactly as received. */
  declare readonly data: Buffer;
  /** The answer for a person: JSON and XML as they are, TTLV in hexadecimal, and, if only its
   * start was kept, a last line that says so. */
  declare readonly text: string;

  constructor(fields: { encoding: Encoding; data: Buffer; length: number; text: string }) {
    this.encoding = fields.encoding;
    this.length = fields.length;
    Object.defineProperty(this, 'data', { value: fields.data });
    Object.defineProperty(this, 'text', { value: fields.text });
  }

  /** Whether only the start of the answer was kept. */
  get isTruncated(): boolean {
    return this.data.length < this.length;
  }

  toString(): string {
    const encoding = constantName(Encoding, this.encoding) ?? String(this.encoding);
    return (
      `UnreadAnswer { encoding: ${encoding}, length: ${this.length}, kept: ${this.data.length}, ` +
      'data: <redacted> }'
    );
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

/** The name of `value` in a table of constants (`'ACTIVE'` of `State`), or undefined. */
export function constantName(table: Readonly<Record<string, number>>, value: number) {
  return Object.keys(table).find((name) => table[name] === value);
}

/** What the message of every error of the library starts with. */
export const LIBRARY_PREFIX = 'KMIPKit: ';

/** The kinds that are a KMIP answer of the server: `kmip_status_origin`. */
const OF_THE_SERVER: ReadonlySet<number> = new Set([
  Status.SERVER,
  Status.PENDING,
  Status.NOT_PERFORMED,
]);

/** What an error knows as values, apart from its text (`KmipError.values`). What is not of the
 * failure is null, empty or 0. */
export interface ErrorValues {
  /** The answer is about another object: the identifier the request named. */
  requestedIdentifier: string | null;
  /** The identifier that answer carries. */
  answeredIdentifier: string | null;
  /** The tags of the attributes of the answer that are not as KMIP defines them. */
  unreadableAttributes: number[];
  /** No version of KMIP in common: those the server offered, as `'1.4'`. */
  serverVersions: string[];
  /** Every connection of the pool was in use: how long the call waited, in milliseconds. */
  waitedMs: number | null;
  /** The version of KMIP (`kmipVersion`), or that of the vendor's product (`productVersion`), lacks
   * something of the request: the name of the field, tag or value. */
  itemName: string | null;
  /** The version of KMIP that lacks it, or the one of a message the library does not support:
   * `'2.1'`. */
  kmipVersion: string | null;
  /** The vendor's product, or the one a profile was asked for. */
  product: string | null;
  /** Its version: `'5.30.0'`. */
  productVersion: string | null;
  /** The profile is not prepared for that version: those it knows. */
  productVersions: string[];
  /** The tag of the item that is wrong, missing or not expected in a message. Null for any other
   * failure. */
  tag: number | null;
  /** The tag of the structure that lacks it, or that it does not belong in. Null if the failure
   * does not say. */
  parentTag: number | null;
  /** The tag that was expected instead of `tag`. Null if the failure is not that. */
  expectedTag: number | null;
  /** The type KMIP gives the item, which has another (`ItemType`); null if the failure is not
   * that. */
  expectedType: number | null;
  /** The type the item has, or the number that is none; null if the failure does not say. */
  foundType: number | null;
  /** What is wrong with the TTLV (`TtlvProblem`); null for any other failure. */
  ttlvProblem: number | null;
  /** The number `ttlvProblem` is about: the length, the boolean, or the levels a message to send
   * can have. 0 for the others. `JSON.stringify` writes it as a text. */
  ttlvValue: bigint;
  /** The byte of the message where the TTLV is wrong, from 0. Null for any other failure. */
  ttlvOffset: number | null;
  /** Where the JSON or XML is wrong: `'ResponseMessage/BatchItem/Operation'`. */
  itemPath: string | null;
  /** What is wrong, alone: with a value of an item, a JSON or XML document or a profile. */
  problem: string | null;
  /** What a call of several requests was doing when it stopped, and how to go on (`interrupted`).
   * The other values are those of that failure. */
  step: string | null;
  /** A profile was refused: its file, if it was read from one. */
  profileFile: string | null;
  /** The line, from 1; 0 when it is about the whole profile. */
  profileLine: number;
  /** The column, from 1; 0 with no line. */
  profileColumn: number;
  /** The key the problem is in: `'settings[2].value'`. */
  profileKey: string | null;
  /** Whether the item `tag` is missing in the structure `parentTag`. */
  missing: boolean;
  /** Whether the item `tag` does not belong in the structure `parentTag`, or is in it more times
   * than KMIP allows. */
  unexpected: boolean;
  /** A setting of TLS cannot be used: which, by the name of its field in C (`'key_passphrase'`), the
   * same word in every language. From 1.5.0 on. */
  setting: string | null;
  /** A call of several requests stopped after one of them did something, or may have: the next four
   * say what. From 2.0.0 on. */
  interrupted: boolean;
  /** The request that did not go well (`Operation`); null for any other failure. From 2.0.0 on. */
  during: number | null;
  /** Whether making the same call again can do nothing twice. From 2.0.0 on. */
  mayRepeat: boolean;
  /** What was done to objects of the program, in order. From 2.0.0 on. */
  done: Done[];
  /** What the call made and is in the server, or may be. From 2.0.0 on. */
  left: Left[];
}

/** Something a call of several requests did to an object of the program (`ErrorValues.done`). From
 * 2.0.0 on. */
export interface Done {
  /** What was asked for (`Operation`). */
  readonly operation: number;
  /** The object; null if it is of none. */
  readonly object: string | Id | null;
  /** False if its answer did not come. */
  readonly sure: boolean;
}

/** Something a call of several requests made and could not take away (`ErrorValues.left`). From 2.0.0
 * on. */
export interface Left {
  /** Its identifier; null if it is not known: look for its name. */
  readonly object: string | Id | null;
  /** Its *Name*, or null if the call gave it none. */
  readonly name: string | null;
  /** What it is (`ObjectType`). */
  readonly objectType: number;
  /** False if it may exist, now or in a while. */
  readonly sure: boolean;
  /** Why it was not taken away. */
  readonly why: string;
}

/** One thing that is wrong in the file of a vendor or of a profile (`KmipError.problems`). From 1.6.0
 * on. */
export interface LoadProblem {
  /** The line, from 1; 0 when it is about the whole file. */
  readonly line: number;
  /** The column, from 1; 0 with no line. */
  readonly column: number;
  /** The key it is in: `'tags[0].value'`; null if none. */
  readonly key: string | null;
  /** What is wrong. */
  readonly message: string;
}

/** How a request was written that the server refused (`KmipError.sent`): what tells whether a setting
 * of the connection may be why. From 1.6.0 on. */
export interface SentRequest {
  /** The operation refused (`Operation`, or the number of a vendor's); null if it is not known. */
  readonly operation: number | null;
  /** The encoding of the connection. */
  readonly encoding: Encoding;
  /** The settings that wrote the request: the call's, then the connection's, then its profile's. What
   * none says is the standard's. */
  readonly settings: Settings;
  /** The profile of the connection, or null if it has none. */
  readonly profile: Profile | null;
}

/** What a `KmipError` has besides its message. */
export interface KmipErrorFields {
  kind?: Status;
  hint?: string | null;
  detail?: string | null;
  resultStatus?: number;
  resultReason?: number;
  resultMessage?: string | null;
  correlationValue?: Buffer;
  nothingWasSent?: boolean;
  isConnectionFailure?: boolean;
  isNotInVersion?: boolean;
  closedHere?: boolean;
  unreadAnswer?: UnreadAnswer | null;
  unreadEncoding?: Encoding | null;
  values?: ErrorValues | null;
  problems?: readonly LoadProblem[];
  sent?: SentRequest | null;
  cause?: unknown;
}

/**
 * A call of the library failed. What is thrown is a `KmipServerError` or a
 * `KmipLibraryError`:
 *
 *     try {
 *       await client.get(key);
 *     } catch (error) {
 *       if (error instanceof KmipServerError) error.resultReason; // it answered, and refused
 *       else if (error instanceof KmipLibraryError) error.code; // no KMIP answer to act on
 *       else throw error;
 *     }
 *
 * A program can make one (a test, a layer of its own): without a `kind`, it
 * is the one of the class.
 */
export class KmipError extends Error {
  /** The kind of an error a program makes without saying which. */
  protected static readonly KIND: Status = Status.INVALID_ARGUMENT;

  /** What kind of failure (`Status`), the same number in every language. */
  readonly kind: Status;
  /** The same by its name: `KMIP_TIMEOUT`. */
  readonly code: string;
  /** What may fix it, or null if the library has nothing to add. */
  readonly hint: string | null;
  /** The technical detail, apart from the message (what OpenSSL or the system said, where in the
   * server's answer the problem is), or null. Never a secret. */
  readonly detail: string | null;
  /** The server's *Result Status* (0 if the error is not the server's). */
  readonly resultStatus: number;
  /** The server's *Result Reason* (`ResultReason`), or 0. */
  readonly resultReason: number;
  /** The server's *Result Message*, or null. */
  readonly resultMessage: string | null;
  /** The *Asynchronous Correlation Value* of an operation the server left pending (`Pending`), to
   * give to Poll; empty otherwise. */
  readonly correlationValue: Buffer;
  /** Whether it is certain that the server received nothing, so that the request can be sent
   * again safely. */
  readonly nothingWasSent: boolean;
  /** Whether the connection is what failed. */
  readonly isConnectionFailure: boolean;
  /** Whether the request uses something the KMIP version of the connection does not have. */
  readonly isNotInVersion: boolean;
  /** Whether an `AcceptedConnection` ended because this program closed it (`close`), and not because
   * it was lost. From 1.5.0 on. */
  readonly closedHere: boolean;
  /** What the error knows as values, apart from its text: the identifiers of an answer about another
   * object, the versions the server offered, where a profile is wrong... Null if it has none of
   * them. */
  readonly values: ErrorValues | null;
  /** All that is wrong in the file of a vendor that was refused (`loadVendor`, `validateVendor`), in
   * the order of the file; of a profile that was, the first thing only. Empty for any other error.
   * From 1.6.0 on. */
  readonly problems: readonly LoadProblem[];
  /** How the request that the server refused was written: its operation, the encoding, the settings
   * in use and the profile. Null if the server did not refuse it, or if this library did not write
   * it. From 1.6.0 on. */
  readonly sent: SentRequest | null;
  /** The start of an answer that arrived whole and could not be read (`InvalidResponse`), if the
   * client was told to keep it (`keepUnreadAnswer`); null otherwise. It can hold secrets. */
  declare readonly unreadAnswer: UnreadAnswer | null;
  /** The encoding that answer arrived in, kept or not; null for any other error. From 1.6.0 on. */
  readonly unreadEncoding: Encoding | null;

  constructor(message: string, fields: KmipErrorFields = {}) {
    super(message, 'cause' in fields ? { cause: fields.cause } : undefined);
    const kind = fields.kind ?? new.target.KIND;
    const known = constantName(Status, kind);
    this.kind = known === undefined ? Status.INTERNAL : kind;
    this.code = `KMIP_${known ?? 'INTERNAL'}`;
    const ofTheServer = this instanceof KmipServerError;
    if (
      (ofTheServer || this instanceof KmipLibraryError) &&
      ofTheServer !== OF_THE_SERVER.has(this.kind)
    ) {
      const whose = ofTheServer ? 'library, not of the server' : 'server, not of the library';
      throw new RangeError(`${this.code} is an error of the ${whose}`);
    }
    this.hint = fields.hint ?? null;
    this.detail = fields.detail ?? null;
    this.resultStatus = fields.resultStatus ?? 0;
    this.resultReason = fields.resultReason ?? 0;
    this.resultMessage = fields.resultMessage ?? null;
    this.correlationValue = fields.correlationValue ?? Buffer.alloc(0);
    this.nothingWasSent = fields.nothingWasSent ?? false;
    this.isConnectionFailure = fields.isConnectionFailure ?? false;
    this.isNotInVersion = fields.isNotInVersion ?? false;
    this.closedHere = fields.closedHere ?? false;
    this.values = fields.values ?? null;
    this.problems = fields.problems ?? [];
    this.sent = fields.sent ?? null;
    this.unreadEncoding = fields.unreadEncoding ?? null;
    // Not among what `console.log` shows of an error.
    Object.defineProperty(this, 'unreadAnswer', { value: fields.unreadAnswer ?? null });
  }

  /** Where the error comes from: the server, whose KMIP answer is not a success, or the library,
   * with no KMIP answer to act on. */
  get origin(): Origin {
    return OF_THE_SERVER.has(this.kind) ? Origin.SERVER : Origin.LIBRARY;
  }

  /** The message, and the hint on a line of its own. */
  override toString(): string {
    const said = `${this.name}: ${this.message}`;
    return this.hint === null ? said : `${said}\nhint: ${this.hint}`;
  }
}

/**
 * An error of the library: there is no KMIP answer to act on. Its own refusal
 * of a request, a setting, the network, TLS, a timeout, an answer that is not
 * valid KMIP, the pool: `kind` and the class say which. Its message starts
 * with `KMIPKit: `.
 */
export class KmipLibraryError extends KmipError {}

/**
 * An error of the server: it answered in KMIP, and its answer is not a
 * success. It refused or failed (`ServerError`, with `resultReason` and
 * `resultMessage`), left the request pending (`Pending`), or skipped it in a
 * batch (`NotPerformed`). Its message starts with `KMIP server: ` and names
 * the operation, the reason and the server's own words.
 */
export class KmipServerError extends KmipError {
  protected static override readonly KIND: Status = Status.SERVER;
}

/** A setting cannot be used (a file that is not there, a certificate that cannot be read). Nothing
 * was sent. */
export class ConfigurationError extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.CONFIGURATION;
}

/** The server cannot be reached, or the connection broke. The server may or may not have received
 * the request. */
export class ConnectionFailure extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.CONNECTION;
}

/**
 * The server did not answer in time. It may have received the request.
 *
 * From `Listener.accept`: no server connected within
 * `ListenerOptions.acceptTimeoutMs` (5 minutes by default). Nothing is wrong,
 * and the listener can accept again.
 */
export class TimeoutFailure extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.TIMEOUT;
}

/** The TLS handshake failed. Nothing was sent. */
export class TlsError extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.TLS;
}

/** The request is not valid KMIP in the version in use, cannot be written in the connection's
 * encoding (XML cannot hold a control character), or uses what the declared product does not have.
 * Nothing was sent. */
export class InvalidRequest extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.INVALID_REQUEST;
}

/** The answer is not a valid KMIP response: not TTLV, not KMIP in the connection's JSON or XML, or
 * with attributes not as KMIP defines them (`UnreadableAttributes.KEEP` reads the rest). The
 * exchange worked, and the server may have done what was asked. */
export class InvalidResponse extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.INVALID_RESPONSE;
}

/** The server refused or failed: see `resultReason`. */
export class ServerError extends KmipServerError {}

/** The server accepted the request and is doing it asynchronously: Poll with `correlationValue`.
 * Not a failure. */
export class Pending extends KmipServerError {
  protected static override readonly KIND: Status = Status.PENDING;
}

/** In a batch: not done because an earlier operation failed. */
export class NotPerformed extends KmipServerError {
  protected static override readonly KIND: Status = Status.NOT_PERFORMED;
}

/** Every connection of the pool was in use for as long as the pool waits. */
export class PoolTimeout extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.POOL_TIMEOUT;
}

/** The server speaks none of the KMIP versions asked for. */
export class NoCommonVersion extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.NO_COMMON_VERSION;
}

/** The HTTPS server did not answer with a KMIP message. */
export class HttpError extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.HTTP;
}

/** `Listener.accept` on a listener that was closed (`Listener.close`), before or while it waited.
 * Not a failure: the end of accepting. */
export class ListenerClosed extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.LISTENER_CLOSED;
}

/** The request hook (`Options.requestHook`) refused the request, or gave back one that changes what
 * the program wrote. Nothing was sent; the message carries the hook's reason. */
export class Refused extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.REFUSED;
}

/** Sealed data of an `Envelope` does not open: it was changed, or the context or the key is not the
 * one it was sealed with, or it is not sealed data. One message for all, which does not say
 * which. */
export class Integrity extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.INTEGRITY;
}

/** What a plan says is not so any more: the object of a `PurgePlan`, the server or the connection is
 * another, and the message says how. Nothing was touched: make another plan. From 2.0.0 on. */
export class PlanChanged extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.PLAN_CHANGED;
}

/** The program cancelled the request, with the `signal` of its call: `cause` is the `reason` of the
 * signal. The server may have done it, unless `nothingWasSent`. */
export class CancelledError extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.CANCELLED;
}

/** The library was given something it cannot use. */
export class InvalidArgument extends KmipLibraryError {}

/** A defect of the library: it panicked. To report. */
export class InternalError extends KmipLibraryError {
  protected static override readonly KIND: Status = Status.INTERNAL;
}

const CLASSES: ReadonlyMap<number, new (message: string, fields?: KmipErrorFields) => KmipError> =
  new Map<number, new (message: string, fields?: KmipErrorFields) => KmipError>([
    [Status.CONFIGURATION, ConfigurationError],
    [Status.CONNECTION, ConnectionFailure],
    [Status.TIMEOUT, TimeoutFailure],
    [Status.TLS, TlsError],
    [Status.INVALID_REQUEST, InvalidRequest],
    [Status.INVALID_RESPONSE, InvalidResponse],
    [Status.SERVER, ServerError],
    [Status.PENDING, Pending],
    [Status.NOT_PERFORMED, NotPerformed],
    [Status.POOL_TIMEOUT, PoolTimeout],
    [Status.NO_COMMON_VERSION, NoCommonVersion],
    [Status.HTTP, HttpError],
    [Status.LISTENER_CLOSED, ListenerClosed],
    [Status.REFUSED, Refused],
    [Status.INTEGRITY, Integrity],
    [Status.PLAN_CHANGED, PlanChanged],
    [Status.CANCELLED, CancelledError],
    [Status.INVALID_ARGUMENT, InvalidArgument],
    [Status.INTERNAL, InternalError],
  ]);

for (const known of [KmipError, KmipLibraryError, KmipServerError, ...CLASSES.values()]) {
  Object.defineProperty(known.prototype, 'name', {
    value: known.name,
    configurable: true,
    writable: true,
  });
}

// A function, a structure or its field, a constant, or a group of constants
// as the library writes one: `KMIP_ENCODING_*`, any `KMIP_ENCODING_` one.
const C_NAME = /\bkmip_[a-z0-9_]+(?:\.[a-z0-9_]+)?|\bKMIP_[A-Z0-9_]*[A-Z0-9](?:_\*)?/g;
const PREFIXES = Object.entries(CONSTANT_PREFIXES).sort(([a], [b]) => b.length - a.length);

/** What a `kmip_error` is asked for: the field of `KmipError` of that name. */
const ERROR_FIELDS: ReadonlySet<string> = new Set([
  'kind',
  'message',
  'hint',
  'detail',
  'resultStatus',
  'resultReason',
  'resultMessage',
  'correlationValue',
  'nothingWasSent',
  'isConnectionFailure',
  'isNotInVersion',
  'closedHere',
  'values',
  'problems',
  'sent',
  'unreadAnswer',
  'unreadEncoding',
]);

function nodeName(name: string): string {
  const known = NAMES[name];
  if (known !== undefined) return known;
  if (name.startsWith('kmip_error_')) {
    const field = camel(name.slice('kmip_error_'.length));
    if (ERROR_FIELDS.has(field)) return `KmipError.${field}`;
  }
  if (name.endsWith('_*')) {
    // Any member of the table: `Encoding.*`.
    const table = CONSTANT_PREFIXES[name.slice(0, -1)];
    return table === undefined ? name : `${table}.*`;
  }
  for (const [prefix, table] of PREFIXES) {
    const member = name.slice(prefix.length);
    const members = (constants as unknown as Record<string, object>)[table];
    if (name.startsWith(prefix) && members !== undefined && member in members) {
      return `${table}.${member}`;
    }
  }
  return name;
}

// What the library says of a profile in the words of C, and in Node's: the
// two fields of `kmip_options` are `Options.profile`, and the product and the
// version a C program gives are what `Profile.find` is given.
function translate(text: string): string {
  return text
    .replaceAll('`profile_product` and `profile_version` of `kmip_options`', '`Options.profile`')
    .replace(/^profile_product: /, 'Options.profile: ')
    .replace(/`"([^"`]+)"` and `"([^"`]+)"`/g, "`Profile.find('$1', '$2')`")
    .replace(C_NAME, nodeName);
}

// No text of the library's own is as long, and a longer one quotes somebody else's.
const LONGEST = 4096;

/** A message or hint of the library with the names Node gives to what it calls by its C name. One of
 * more than 4096 characters, as it is. */
export function inNode(text: string): string {
  if (text.length > LONGEST) return text;
  if (text.startsWith(LIBRARY_PREFIX)) {
    return LIBRARY_PREFIX + translate(text.slice(LIBRARY_PREFIX.length));
  }
  return translate(text);
}

/** A hint in the names of Node: the settings and fields it writes as C does (`trace_x = X`) too. Only
 * a hint has no text of others in its code. */
export function hintInNode(text: string): string {
  if (text.length > LONGEST) return text;
  return inNode(text).replace(/`[^`]+`/g, (code) =>
    code
      .replace(/^`([a-z_0-9]+) = /, '`$1: ')
      .replace(/"[^"]*"|(?<![\w-])[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?![\w-])/g, (word) =>
        word.startsWith('"') ? word : camel(word),
      ),
  );
}

/** The error of a failed call, read from its `kmip_error` (which is not freed here, and may be
 * null). */
export function errorFrom(status: number, handle: Pointer | null, cause?: unknown): KmipError {
  // The frames of the package would leave no room for the line of the program.
  const limit = Error.stackTraceLimit;
  Error.stackTraceLimit = limit + 12;
  try {
    return readError(status, handle, cause);
  } finally {
    Error.stackTraceLimit = limit;
  }
}

/** Ends here what `signal` cancelled before any of it was sent. */
export function throwIfCancelled(signal: AbortSignal | null | undefined): void {
  if (signal?.aborted !== true) return;
  throw new CancelledError(`${LIBRARY_PREFIX}the request was cancelled before it was sent`, {
    cause: signal.reason,
    nothingWasSent: true,
  });
}

/** `values`, which `JSON.stringify` can write: it has no BigInt. */
function writable(values: ErrorValues): ErrorValues {
  return Object.defineProperty(values, 'toJSON', {
    value: () => ({ ...values, ttlvValue: String(values.ttlvValue) }),
  });
}

/** The values of a wait for a connection that the pool gave up, as the library gives them. */
export function waitedValues(waitedMs: number): ErrorValues {
  return writable({
    requestedIdentifier: null,
    answeredIdentifier: null,
    unreadableAttributes: [],
    serverVersions: [],
    waitedMs,
    itemName: null,
    kmipVersion: null,
    product: null,
    productVersion: null,
    productVersions: [],
    tag: null,
    parentTag: null,
    expectedTag: null,
    expectedType: null,
    foundType: null,
    ttlvProblem: null,
    ttlvValue: 0n,
    ttlvOffset: null,
    itemPath: null,
    problem: null,
    step: null,
    profileFile: null,
    profileLine: 0,
    profileColumn: 0,
    profileKey: null,
    missing: false,
    unexpected: false,
    setting: null,
    interrupted: false,
    during: null,
    mayRepeat: false,
    done: [],
    left: [],
  });
}

/** A copy of what the error knows as values. */
function readValues(handle: Pointer): ErrorValues | null {
  const at = lib().kmip_error_get_values(handle);
  if (at === null) return null;
  const c = readSized(ffi.kmip_error_values, at);
  const waited = Number(c.get('waited_ms'));
  const offset = Number(c.get('ttlv_offset'));
  const problem: number = c.get('ttlv_problem');
  // Zero is a value when it is what is wrong, and no value otherwise.
  const said = (value: number, wrong: number): number | null =>
    value !== 0 || problem === wrong ? value : null;
  return writable({
    requestedIdentifier: readText(c.get('requested_identifier')),
    answeredIdentifier: readText(c.get('answered_identifier')),
    unreadableAttributes: readNumbers(c.get('unreadable_attributes')),
    serverVersions: readTexts(c.get('server_versions')),
    waitedMs: waited < 0 ? null : waited,
    itemName: readText(c.get('item_name')),
    kmipVersion: readText(c.get('kmip_version')),
    product: readText(c.get('product')),
    productVersion: readText(c.get('product_version')),
    productVersions: readTexts(c.get('product_versions')),
    tag: said(c.get('tag'), constants.TtlvProblem.INVALID_TAG),
    parentTag: c.get('parent_tag') || null,
    expectedTag: c.get('expected_tag') || null,
    expectedType: c.get('expected_type') || null,
    foundType: said(c.get('found_type'), constants.TtlvProblem.UNKNOWN_ITEM_TYPE),
    ttlvProblem: problem || null,
    ttlvValue: c.get('ttlv_value'),
    ttlvOffset: offset < 0 ? null : offset,
    itemPath: readText(c.get('item_path')),
    problem: readText(c.get('problem')),
    step: readText(c.get('step')),
    profileFile: readText(c.get('profile_file')),
    profileLine: c.get('profile_line'),
    profileColumn: c.get('profile_column'),
    profileKey: readText(c.get('profile_key')),
    missing: c.get('missing'),
    unexpected: c.get('unexpected'),
    setting: readText(c.get('setting')),
    interrupted: c.get('interrupted'),
    during: c.get('during') || null,
    mayRepeat: c.get('may_repeat'),
    done: readDone(c.get('done')),
    left: readLeft(c.get('left')),
  });
}

/** A copy of a `kmip_left_list`. */
export function readLeft(list: Parameters<typeof readList<typeof ffi.kmip_left>>[1]): Left[] {
  return readList(ffi.kmip_left, list).map((each) => ({
    object: each.get('has_object') ? readId(each.get('object')) : null,
    name: readText(each.get('name')),
    objectType: each.get('object_type'),
    sure: each.get('sure'),
    why: readText(each.get('why')) ?? '',
  }));
}

/** A copy of all that was wrong in a file. */
function readProblems(handle: Pointer): LoadProblem[] {
  return Array.from({ length: lib().kmip_error_problem_count(handle) }, (_, index) => {
    const c = readSized(ffi.kmip_load_problem, lib().kmip_error_problem_at(handle, index)!);
    return {
      line: c.get('line'),
      column: c.get('column'),
      key: readText(c.get('key')),
      message: readText(c.get('message')) ?? '',
    };
  });
}

/** A copy of a `kmip_done_list`. @internal */
export function readDone(list: Struct<typeof ffi.kmip_done_list>): Done[] {
  return readList(ffi.kmip_done, list).map((each) => ({
    operation: each.get('operation'),
    object: each.get('has_object') ? readId(each.get('object')) : null,
    sure: each.get('sure'),
  }));
}

let readId: (id: Struct<typeof ffi.kmip_id>) => string | Id | null = () => null;

/** Says how an identifier is read: `convert.ts`, which cannot be imported here because it needs this
 * module. @internal */
export function setReadId(read: typeof readId): void {
  readId = read;
}

let readSent: (handle: Pointer) => SentRequest | null = () => null;

/** Says how `KmipError.sent` is read: `profiles.ts`, which cannot be imported here because it needs
 * this module. @internal */
export function setReadSent(read: typeof readSent): void {
  readSent = read;
}

function readError(status: number, handle: Pointer | null, cause: unknown): KmipError {
  const Class = CLASSES.get(status) ?? InternalError;
  const ofTheServer = OF_THE_SERVER.has(status);
  const because = cause === undefined ? {} : { cause };
  const c = lib();
  if (handle === null) {
    const said = readText(c.kmip_status_name(status)) ?? `status ${status}`;
    const prefix = ofTheServer ? 'KMIP server: ' : LIBRARY_PREFIX;
    return new Class(prefix + said, because);
  }
  const answer = readText(c.kmip_error_unread_answer_text(handle));
  // What is the server's is as it is: the names in it are its own.
  const said = readText(c.kmip_error_message(handle)) ?? '';
  const hint = readText(c.kmip_error_hint(handle));
  return new Class(ofTheServer ? said : inNode(said), {
    ...because,
    hint: hint === null ? null : hintInNode(hint),
    detail: readText(c.kmip_error_detail(handle)),
    resultStatus: c.kmip_error_result_status(handle),
    resultReason: c.kmip_error_result_reason(handle),
    resultMessage: readText(c.kmip_error_result_message(handle)),
    correlationValue: readValue(c.kmip_error_correlation_value(handle)) ?? Buffer.alloc(0),
    nothingWasSent: c.kmip_error_nothing_was_sent(handle),
    isConnectionFailure: c.kmip_error_is_connection_failure(handle),
    isNotInVersion: c.kmip_error_is_not_in_version(handle),
    closedHere: c.kmip_error_closed_here(handle),
    values: readValues(handle),
    problems: readProblems(handle),
    sent: readSent(handle),
    unreadEncoding: c.kmip_error_has_unread_answer(handle)
      ? c.kmip_error_unread_encoding(handle)
      : null,
    unreadAnswer:
      answer === null
        ? null
        : new UnreadAnswer({
            encoding: c.kmip_error_unread_answer_encoding(handle),
            data: readValue(c.kmip_error_unread_answer(handle)) ?? Buffer.alloc(0),
            length: c.kmip_error_unread_answer_length(handle),
            text: answer,
          }),
  });
}

/** Throws the error of a call that did not return OK; frees `error` in any case. */
export function check(status: number, error: Pointer | null, cause?: unknown): void {
  try {
    if (status !== Status.OK) throw errorFrom(status, error, cause);
  } finally {
    if (error !== null) lib().kmip_error_free(error);
  }
}

/** Makes a call that says how it went, on this thread. */
export function attempt(arena: Arena, call: (error: Pointer) => number): void {
  const error = arena.cell('p');
  const status = call(error.address);
  check(status, error.get('value'));
}

/** Makes a call that says how it went, on a thread of the addon. `cause` gives what a function of
 * the program threw during it, if that is why it failed. */
export async function attemptOff(
  arena: Arena,
  call: (error: Pointer) => Promise<number>,
  cause?: () => unknown,
): Promise<void> {
  const error = arena.cell('p');
  const status = await call(error.address);
  check(status, error.get('value'), cause?.());
}

/** Runs `body` with the memory of a call, erased after. */
export function withArena<T>(body: (arena: Arena) => T): T {
  const arena = new Arena();
  try {
    return body(arena);
  } finally {
    arena.wipe();
  }
}

/** The same for a body that waits. */
export async function withArenaOff<T>(body: (arena: Arena) => Promise<T>): Promise<T> {
  const arena = new Arena(true);
  try {
    return await body(arena);
  } finally {
    arena.wipe();
  }
}
