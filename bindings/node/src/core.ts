// What the generated operations are built on: identifiers, data, what a
// request is sent with, and the base classes of requests and responses.

import { inspect } from 'node:util';

import type {
  AsynchronousIndicator,
  AttestationType,
  Data,
  EnumerationNames,
  ExtensionNames,
  IdentifierCheck,
  JsonDateTimes,
  JsonNumbers,
  MaskNames,
  StructureTypes,
  TagNames,
  TextReading,
  TimeStamp,
  UnreadableAttributes,
  XmlNamespace,
} from './constants.ts';
import { DataKind, IdKind, UniqueIdentifier } from './constants.ts';
import { constantName } from './errors.ts';
import type { Item } from './item.ts';
import type { Layout } from './native.ts';
import type { MessageExtension } from './types.ts';
import { fields as only, number, present, text } from './values.ts';

/**
 * A *Unique Identifier* in one of the forms other than plain text.
 *
 * Almost every identifier is the text a server returned, and is given and
 * received as a string. The other forms the specification allows are made with
 * the static methods.
 */
export class Id {
  readonly kind: IdKind;
  readonly text: string | null;
  readonly number: number;

  /** @internal */
  constructor(kind: IdKind, text: string | null, number = 0) {
    this.kind = kind;
    this.text = text;
    this.number = number;
    Object.freeze(this);
  }

  /** A value of the *Unique Identifier* enumeration: by default the ID Placeholder, the object of
   * the previous operation of a batch. */
  static placeholder(value: UniqueIdentifier = UniqueIdentifier.ID_PLACEHOLDER): Id {
    return new Id(IdKind.PLACEHOLDER, null, number(value, 'int32_t', 'a placeholder'));
  }

  /** The `index`th identifier of the batch. */
  static index(index: number): Id {
    return new Id(IdKind.INDEX, null, number(index, 'int32_t', 'an index'));
  }

  /** A *Reference* (KMIP 3.0). */
  static reference(value: string): Id {
    return new Id(IdKind.REFERENCE, text(value, 'a reference'));
  }

  /** A *Name Reference* (KMIP 3.0): the *Name* of the object. */
  static byName(value: string): Id {
    return new Id(IdKind.NAME, text(value, 'a name'));
  }

  /** Its text; of a form without one, the form and its number. */
  toString(): string {
    return this.text ?? `${constantName(IdKind, this.kind)}:${this.number}`;
  }
}

/** A *Unique Identifier*: the text a server gave, or one of the other forms KMIP allows. */
export type Identifier = string | Id;

/** *Data* of a cryptographic operation that is not bytes given here: in a batch, data an earlier
 * operation of it produced. */
export class DataSource {
  readonly kind: DataKind;
  readonly number: number;

  /** @internal */
  constructor(kind: DataKind, number: number) {
    this.kind = kind;
    this.number = number;
    Object.freeze(this);
  }

  /** The output of an earlier operation: a value of the *Data* enumeration. */
  static outputOf(value: Data): DataSource {
    return new DataSource(DataKind.OUTPUT_OF, number(value, 'int32_t', 'a value of Data'));
  }

  /** The `index`th data of the batch. */
  static index(index: number): DataSource {
    return new DataSource(DataKind.INDEX, number(index, 'int32_t', 'an index'));
  }
}

/**
 * How a connection, a call or a profile writes and reads where servers differ.
 *
 * What is not given says nothing about it, nor does a 0 but in `keepUnreadAnswer`, and the next
 * level decides: a call, then the connection, then its profile, then the standard
 * (docs/profiles.md). No profile sets `keepUnreadAnswer` (it is for diagnosing,
 * not a property of a server) or `identifierCheck`.
 */
export interface Settings {
  /** KMIP's tags by name or in hexadecimal. */
  tagNames?: TagNames | undefined;
  /** Enumeration values by name or in hexadecimal. */
  enumerationNames?: EnumerationNames | undefined;
  /** Masks by the names of their bits or as numbers. */
  maskNames?: MaskNames | undefined;
  /** A vendor's items in hexadecimal or by the product's names. */
  extensionNames?: ExtensionNames | undefined;
  /** Numbers in JSON as JSON numbers or as hexadecimal strings. */
  jsonNumbers?: JsonNumbers | undefined;
  /** Date-Time values in JSON as text or in hexadecimal. */
  jsonDateTimes?: JsonDateTimes | undefined;
  /** Whether a structure says its type. */
  structureTypes?: StructureTypes | undefined;
  /** Whether an XML message is in KMIP's namespace. */
  xmlNamespace?: XmlNamespace | undefined;
  /** How strictly a response in JSON or XML is read. */
  textReading?: TextReading | undefined;
  /** What to do with an attribute of a response that cannot be read. */
  unreadableAttributes?: UnreadableAttributes | undefined;
  /** How many bytes of an answer that arrives whole and cannot be read to keep in the
   * `InvalidResponse`, as `KmipError.unreadAnswer`, never more than `UnreadAnswer.MAX`
   * (1 MiB). Not given says nothing, and 0 keeps nothing (turns off what the connection keeps).
   * The answer can hold secrets (keys, passwords): for diagnosing a
   * server only. */
  keepUnreadAnswer?: number | undefined;
  /** Whether a response must be about the object its request named (`MATCH`, the default) or is not
   * compared (`OFF`). */
  identifierCheck?: IdentifierCheck | undefined;
}

/** The settings: the fields of `kmip_settings`, `kmip_call` and `kmip_options` of these names. */
export const SETTINGS = [
  'tagNames',
  'enumerationNames',
  'maskNames',
  'extensionNames',
  'jsonNumbers',
  'jsonDateTimes',
  'structureTypes',
  'xmlNamespace',
  'textReading',
  'unreadableAttributes',
  'keepUnreadAnswer',
  'identifierCheck',
] as const;
const SETTING_FIELDS: ReadonlySet<string> = new Set(SETTINGS);

/**
 * Fields of the *Request Header* that only the program can say, for every request of a connection
 * (`Options.headerFields`), for a call (`Call.headerFields`) or for a batch
 * (`BatchOptions.headerFields`). The nearest that says a field is heard, field by field.
 *
 * The library writes none by itself, but the *Time Stamp* of a *Put* or a *Notify*. The rest of the
 * header is not the program's: the version, the credentials and the number of requests are the
 * library's to write.
 */
export interface HeaderFields {
  /** *Maximum Response Size*: the most bytes of TTLV the program is able to receive in the response.
   * A server that would answer with more refuses instead (`ResultReason.RESPONSE_TOO_LARGE`). It is
   * never said from `Options.maxMessageSize`, which is what the library reads and not what the
   * server writes. 0 is refused. */
  maximumResponseSize?: number | null | undefined;
  /** *Attestation Capable Indicator*: whether the client is able to produce an attestation, should
   * the server ask for one. */
  attestationCapable?: boolean | null | undefined;
  /** *Attestation Type*: the kinds of attestation the client supports. */
  attestationTypes?: readonly AttestationType[] | null | undefined;
  /** *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an
   * earlier answer of it. */
  serverCorrelationValue?: string | null | undefined;
  /** Whether the header has a *Time Stamp*. Not given: none but in a *Put* or a *Notify*, where KMIP
   * requires it. */
  timeStamp?: TimeStamp | null | undefined;
  /** The time of `TimeStamp.AT`, in seconds since 1970-01-01 UTC. */
  timeStampAt?: number | bigint | null | undefined;
}

/** What a request is sent with besides its own fields: the settings here go before what the
 * connection says. */
export interface Call extends Settings {
  /** Whether the server may perform it asynchronously: Optional lets it, Mandatory requires it,
   * Prohibited forbids it. Not given says nothing, which a server takes as Prohibited. A request
   * left pending is a `Pending` error, whose `correlationValue` is what to give to Poll or
   * Cancel. */
  asynchronous?: AsynchronousIndicator | undefined;
  /** Fields of a vendor to send after those of the request: items built from a tag of the vendor. A
   * vendor's *attribute* goes in the attributes instead. */
  extensions?: readonly Item[] | undefined;
  /** The *Message Extensions* of the request (`types.MessageExtension`): what a vendor lets a client
   * say beside the payload. A server that does not know a critical one refuses the request, and
   * ignores one that is not critical. From 1.5.0 on. */
  messageExtensions?: readonly MessageExtension[] | undefined;
  /** Send the values of enumerations as the numbers given, without checking that the KMIP version
   * in use defines them. */
  valuesAsGiven?: boolean | undefined;
  /** The longest the exchange of this call may take, in milliseconds, instead of the connection's
   * `exchangeTimeoutMs`; negative, no limit. 0 is refused. When it passes the call
   * fails with a `TimeoutFailure` and the connection is closed; the server may still do what was
   * asked. */
  exchangeTimeoutMs?: number | bigint | undefined;
  /** The *Client Correlation Value* of the request header: a text of the program's own, which a
   * server may write in its logs, to find there what this call did. Not the correlation value of an
   * asynchronous operation. */
  clientCorrelationValue?: string | null | undefined;
  /** Other fields of the request header, before those of `Options.headerFields`, field by field. */
  headerFields?: HeaderFields | null | undefined;
  /** Cancels a request of an `AsyncPool` when it is aborted, which fails with a `CancelledError`. One that
   * waits for a connection is not sent; one already sent is abandoned: its connection is closed, and
   * the server may have done it. An error in the request of a `Client`, which nothing can interrupt.
   * */
  signal?: AbortSignal | null | undefined;
}

/** How to wait for the answer of a request that the server performs asynchronously
 * (`Client.waitFor`). From 2.0.0 on. */
export interface WaitOptions {
  /** How long all of it may take, in milliseconds: opening a connection, each *Poll* and the pauses.
   * 0 is one *Poll*; null, no limit. A negative is a time that has ended: a `Pending`, and nothing is
   * sent. It has to be said. */
  upToMs: number | null;
  /** The pause between two *Poll*s, in milliseconds. Not given: 200, doubling up to 5,000. */
  everyMs?: number | undefined;
  /** How long without any answer of the server before it gives up, in milliseconds, counted from the
   * last one: 60,000 if it is not given; null, never. */
  silenceMs?: number | null | undefined;
  /** What each *Poll* is sent with: settings, a time limit and fields of the header. */
  call?: Omit<Call, 'signal'> | null | undefined;
  /** Stops the wait when it is aborted. */
  signal?: AbortSignal | null | undefined;
}

/** The fields of `WaitOptions`. @internal */
export const WAIT_FIELDS: ReadonlySet<string> = new Set([
  'upToMs',
  'everyMs',
  'silenceMs',
  'call',
  'signal',
]);

/** Whether the request, or the batch, is not sent again once it may have reached the server, whatever
 * `Options.retryAlso` says. @internal */
const SEND_ONCE = Symbol('sendOnce');

/** `options` of a call or a batch (or what `batch.options` has) that is sent once. For
 * `kmipkit-agility`: not an API for programs. */
export function sendOnce<T extends object>(options: T): T {
  return { ...options, [SEND_ONCE]: true };
}

/** Whether `sendOnce` made them. @internal */
export const isSentOnce = (options: object): boolean => SEND_ONCE in options;

/** The fields of `Call`. */
export const CALL_FIELDS: ReadonlySet<string> = new Set([
  ...SETTINGS,
  'asynchronous',
  'extensions',
  'messageExtensions',
  'valuesAsGiven',
  'exchangeTimeoutMs',
  'clientCorrelationValue',
  'headerFields',
  'signal',
]);

/** A copy of `given` (`Options`, a `Call`, other `Settings`) with what `settings` says over its own
 * settings; what `settings` does not say stays as it was. */
export function withSettings<T extends Settings>(given: T, settings: Settings): T {
  const of = only(settings, SETTING_FIELDS, 'the settings');
  const said = Object.entries(of).filter(
    ([name, value]) => present(value) && (value !== 0 || name === 'keepUnreadAnswer'),
  );
  return { ...given, ...(Object.fromEntries(said) as Settings) };
}

/** How a payload crosses: its structure of C, and each field, by its name here and there, with the
 * kind the ABI gives it (a function of `crates/kmipkit-ffi/src/convert.rs`). */
export interface Specification {
  readonly struct: Layout;
  readonly fields: readonly (readonly [string, string, string])[];
}

/** The same for a request: its operation and its response. */
export interface RequestSpecification extends Specification {
  readonly operation: number;
  readonly response: () => new (values: ResponseValues) => Response;
}

/** The kinds of the fields that may hold a secret. */
const SECRET: ReadonlySet<string> = new Set([
  'secret',
  'optional_secret',
  'secrets',
  // The *Data* of a cryptographic operation, in both directions (docs/secrets.md).
  'optional_data',
]);

/** The fields of a payload as they are shown: without the secrets. */
function shownFields(payload: object, specification: Specification): Record<string, unknown> {
  const shown: Record<string, unknown> = {};
  for (const [name, , kind] of specification.fields) {
    const value = (payload as Record<string, unknown>)[name];
    if (value === null || value === undefined) continue;
    shown[name] = SECRET.has(kind) ? '<redacted>' : value;
  }
  return shown;
}

function toJson(shown: Record<string, unknown>): Record<string, unknown> {
  for (const [name, value] of Object.entries(shown)) {
    if (typeof value === 'bigint') shown[name] = value.toString();
  }
  return shown;
}

declare const RESPONSE: unique symbol;

/** A request of an operation: the generated `CreateRequest`, `GetRequest`... Its fields can be
 * changed until it is sent; `console.log` and `JSON.stringify` do not show those that may hold a
 * secret. */
export abstract class Request<R extends Response | Item> {
  /** @internal */
  static readonly SPECIFICATION: RequestSpecification;
  /** Which response it has: only a type. */
  declare readonly [RESPONSE]: R;

  protected constructor(fields: object) {
    const { fields: known } = this.#specification();
    const names = new Set(known.map(([name]) => name));
    const given = only(fields, names, new.target.name) as Record<string, unknown>;
    for (const name of names) (this as Record<string, unknown>)[name] = given[name] ?? null;
  }

  #specification(): RequestSpecification {
    return (this.constructor as typeof Request).SPECIFICATION;
  }

  toJSON(): Record<string, unknown> {
    return toJson(shownFields(this, this.#specification()));
  }

  [inspect.custom](_depth: number, options: object): string {
    return `${this.constructor.name} ${inspect(shownFields(this, this.#specification()), options)}`;
  }
}

/** What `Batch.addOperation` adds: a request of an operation of a vendor, which has no structure in
 * C. @internal */
export class VendorRequest extends Request<Item> {
  static override readonly SPECIFICATION = {
    fields: [['operation', 'operation', 'value:uint32_t']],
  } as unknown as RequestSpecification;
  declare readonly operation: number;
  readonly #payload: readonly Item[];

  constructor(operation: number, payload: readonly Item[]) {
    super({ operation });
    this.#payload = payload;
  }

  get payload(): readonly Item[] {
    return this.#payload;
  }
}

/** What a response is made with. */
export interface ResponseValues {
  readonly [name: string]: unknown;
}

/** What a server answered: the generated `CreateResponse`, `GetResponse`... `console.log` and
 * `JSON.stringify` do not show the fields that may hold a secret, nor the message. */
export abstract class Response {
  /** @internal */
  static readonly SPECIFICATION: Specification;

  /** The whole response message as it arrived, if it was TTLV; null if not. */
  readonly rawTtlv!: Buffer | null;
  /** The same, if it was JSON. */
  readonly rawJson!: Buffer | null;
  /** The same, if it was XML. */
  readonly rawXml!: Buffer | null;
  /** The fields with a vendor's tag. */
  readonly extensions!: readonly Item[];
  /** The attributes the library could not read, kept apart when the client is told so
   * (`UnreadableAttributes.KEEP`). */
  readonly unreadAttributes!: readonly Item[];
  /** The *Message Extensions* of the answer that are not critical. An answer with a critical one is
   * an error. */
  readonly messageExtensions!: readonly MessageExtension[];

  /** Of the fields of the operation, those that are not in `values` are null, but for those a
   * response always has. */
  constructor(values: ResponseValues = {}) {
    const { fields: known } = this.#specification();
    const common = {
      rawTtlv: null,
      rawJson: null,
      rawXml: null,
      extensions: [],
      unreadAttributes: [],
      messageExtensions: [],
    };
    const names = new Set([...known.map(([name]) => name), ...Object.keys(common)]);
    const given = only(values, names, new.target.name);
    for (const [name] of known) (this as Record<string, unknown>)[name] = given[name] ?? null;
    for (const [name, none] of Object.entries(common)) {
      Object.defineProperty(this, name, { value: given[name] ?? none });
    }
  }

  #specification(): Specification {
    return (this.constructor as typeof Response).SPECIFICATION;
  }

  toJSON(): Record<string, unknown> {
    return toJson(shownFields(this, this.#specification()));
  }

  [inspect.custom](_depth: number, options: object): string {
    return `${this.constructor.name} ${inspect(shownFields(this, this.#specification()), options)}`;
  }
}

/** What adding a request to a batch gives: what its result is asked for with
 * (`BatchResults.get`). */
export class Receipt<R extends Response | Item> {
  /** Its place in the batch. */
  readonly index: number;
  /** The request it was given for. */
  readonly request: Request<R>;
  /** The batch it was added to. @internal */
  readonly batch: object;

  /** @internal */
  constructor(index: number, request: Request<R>, batch: object) {
    this.index = index;
    this.request = request;
    this.batch = batch;
  }
}

/** What a method of an operation gives: a client, a promise of the response; a batch, the receipt
 * of the request. */
export type Answer<M extends 'client' | 'batch', R extends Response> = M extends 'batch'
  ? Receipt<R>
  : Promise<R>;

/** What the options of a method have besides the fields of the request. */
export type Sent<M extends 'client' | 'batch'> = M extends 'batch'
  ? unknown
  : {
      /** What this request is sent with, before what the connection says. */
      call?: Call | null | undefined;
    };

/** The fields of a request in the options of a method, and its `call`. @internal */
export function split(options: object | null | undefined): [never, Call | null | undefined] {
  if (options === undefined || options === null) return [{} as never, undefined];
  if (typeof options !== 'object') return [options, undefined];
  const { call, ...fields } = options as { call?: Call };
  return [fields as never, call];
}
