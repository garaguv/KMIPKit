// How the fields of a request or a response cross the ABI.
//
// Each generated payload lists its fields with the kind the ABI gives each,
// which is the function of `crates/kmipkit-ffi/src/convert.rs` that reads it.
// One function per direction converts any payload from it.

import { Attributes } from './attributes.ts';
import { DataKind, IdKind, Tag } from './constants.ts';
import type { Version } from './constants.ts';
import type { Call, HeaderFields, ResponseValues, Specification, WaitOptions } from './core.ts';
import {
  isSentOnce,
  CALL_FIELDS,
  DataSource,
  Id,
  Request,
  type RequestSpecification,
  Response,
  SETTINGS,
  WAIT_FIELDS,
} from './core.ts';
import { attempt, setReadId } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import type { Layout, Pointer } from './native.ts';
import { addon, Arena, lib, readBytes, readStruct, readText, Struct } from './native.ts';
import { type MessageExtension, messageExtension } from './types.ts';
import {
  bytes,
  fields,
  flag,
  kept,
  kindOf,
  limit,
  list,
  long,
  number,
  present,
  snake,
  text,
} from './values.ts';

/** A structure whose fields are named by what is written in another place. */
interface Loose {
  readonly address: Pointer;
  get(name: string): unknown;
  set(name: string, value: number | bigint | boolean | null): Loose;
}

/** A structure as one whose fields are asked for by any name. */
export function loose(struct: Struct<Layout>): Loose {
  return struct;
}

/**
 * What the structures given to the library point to until the call ends: the
 * memory of an `Arena`, and copies of the items and of the lists of
 * attributes, which the program may change or dispose of meanwhile.
 */
export class Keep extends Arena {
  readonly #items: Pointer[] = [];
  readonly #lists: Attributes[] = [];

  /** The handle of a copy of `value`. */
  item(value: Item): Pointer {
    const copy = value.copied();
    if (copy === null) throw new Error('no memory for a copy of an item');
    this.#items.push(copy);
    return copy;
  }

  /** The handle of a copy of `value`. */
  attributes(value: Attributes): Pointer {
    const copy = value.clone();
    this.#lists.push(copy);
    return copy.handle;
  }

  /** Erases and frees all of it. */
  override wipe(): void {
    super.wipe();
    for (const item of this.#items.splice(0)) lib().kmip_item_free(item);
    for (const each of this.#lists.splice(0)) each.dispose();
  }
}

/** Runs `body` with what a call is given, erased after. */
export async function keeping<T>(body: (keep: Keep) => Promise<T>): Promise<T> {
  const keep = new Keep(true);
  try {
    return await body(keep);
  } finally {
    keep.wipe();
  }
}

/** The same for a call on this thread. */
export function keepingNow<T>(body: (keep: Keep) => T): T {
  const keep = new Keep();
  try {
    return body(keep);
  } finally {
    keep.wipe();
  }
}

// ---------------------------------------------------------------------------
// JavaScript to C
// ---------------------------------------------------------------------------

function idToC(c: Loose, value: unknown, keep: Keep, what: string): void {
  if (value === null || value === undefined) return;
  if (typeof value === 'string') {
    c.set('kind', IdKind.TEXT).set('text', keep.text(text(value, what)));
    return;
  }
  if (!(value instanceof Id))
    throw new TypeError(`${what} is a string or an Id, not ${kindOf(value)}`);
  c.set('kind', number(value.kind, 'uint32_t', what));
  c.set('number', number(value.number, 'int32_t', what));
  if (value.text !== null) c.set('text', keep.text(text(value.text, what)));
}

/** `value`, or an error if it is not an identifier: before anything waits. */
export function identifier(value: unknown, what: string): string | Id {
  if (value instanceof Id) return value;
  if (typeof value !== 'string')
    throw new TypeError(`${what} is a string or an Id, not ${kindOf(value)}`);
  return text(value, what);
}

/** The identifier of a function that is not a request. */
export function idPointer(value: string | Id, keep: Keep, what: string): Pointer {
  const c = keep.struct(ffi.kmip_id);
  idToC(loose(c), value, keep, what);
  return c.address;
}

function bytesToC(c: Loose, value: unknown, keep: Keep, what: string): void {
  const given = bytes(value, what);
  c.set('data', keep.bytes(given)).set('len', given.length);
}

function itemToC(value: unknown, keep: Keep, what: string): Pointer {
  if (!(value instanceof Item)) throw new TypeError(`${what} is an Item, not ${kindOf(value)}`);
  return keep.item(value);
}

/** The letter and the check of a number of C by its type. */
function numberToC(value: unknown, type: string, what: string): number | bigint | boolean {
  if (type === 'bool') return flag(value, what);
  if (type === 'int64_t') return long(value, 'int64_t', what);
  return number(value, type as 'int32_t', what);
}

const LETTERS: Readonly<Record<string, 'b' | 'l' | 'i' | 'u'>> = {
  bool: 'b',
  int64_t: 'l',
  int32_t: 'i',
  uint32_t: 'u',
};

/** Fills a list of structures of C (`items` and `count`) from an array. */
function listToC(
  c: Loose,
  value: unknown,
  layout: Layout,
  keep: Keep,
  what: string,
  each: (c: Loose, value: unknown) => void,
): void {
  const values = list(value, what);
  const structs = keep.structs(layout, values.length);
  for (const [index, one] of values.entries()) each(loose(structs[index]!), one);
  c.set('items', structs[0]!.address).set('count', values.length);
}

/** Sets the field `name` of a structure, of the kind `kind`, checked against what C makes of it;
 * `what` names it in an error. */
export function fieldToC(
  c: Loose,
  name: string,
  kind: string,
  value: unknown,
  keep: Keep,
  what: string,
): void {
  const inner = () => c.get(name) as Loose;
  if (value === null || value === undefined) return;
  const [form, type] = kind.split(':') as [string, string | undefined];
  switch (form) {
    case 'id':
    case 'optional_id':
      idToC(inner(), value, keep, what);
      return;
    case 'ids':
      listToC(inner(), value, ffi.kmip_id, keep, what, (each, one) => {
        idToC(each, one, keep, what);
      });
      return;
    case 'bytes':
    case 'optional_bytes':
    case 'secret':
    case 'optional_secret':
      bytesToC(inner(), value, keep, what);
      return;
    case 'bytes_list':
    case 'secrets':
      listToC(inner(), value, ffi.kmip_bytes, keep, what, (each, one) => {
        bytesToC(each, one, keep, what);
      });
      return;
    case 'text':
    case 'optional_text':
      c.set(name, keep.text(text(value, what)));
      return;
    case 'texts': {
      const texts = list(value, what).map((each) => keep.text(text(each, what)));
      inner().set('items', keep.array('p', texts)).set('count', texts.length);
      return;
    }
    case 'attributes':
    case 'optional_attributes':
      if (!(value instanceof Attributes)) {
        throw new TypeError(`${what} is Attributes, not ${kindOf(value)}`);
      }
      c.set(name, keep.attributes(value));
      return;
    case 'attribute':
    case 'optional_attribute':
    case 'object':
    case 'structure':
    case 'optional_structure':
      c.set(name, itemToC(value, keep, what));
      return;
    case 'items':
    case 'structures': {
      const items = list(value, what).map((each) => itemToC(each, keep, what));
      inner().set('items', keep.array('p', items)).set('count', items.length);
      return;
    }
    case 'optional_data': {
      const data = inner();
      if (value instanceof DataSource) {
        data.set('kind', number(value.kind, 'uint32_t', what));
        data.set('number', number(value.number, 'int32_t', what));
      } else {
        bytesToC(data, value, keep, what);
        data.set('kind', DataKind.BYTES);
      }
      return;
    }
    case 'enumeration':
    case 'optional_enumeration':
      c.set(name, number(value, 'uint32_t', what));
      return;
    case 'enumerations':
    case 'optional_masks': {
      const numbers = list(value, what).map((each) => number(each, 'uint32_t', what));
      inner().set('items', keep.array('u', numbers)).set('count', numbers.length);
      return;
    }
    case 'optional_mask':
      c.set(name, keep.cell('u').set('value', number(value, 'uint32_t', what)).address);
      return;
    case 'value':
      c.set(name, numberToC(value, type!, what));
      return;
    case 'optional': {
      const cell = loose(keep.cell(LETTERS[type!]!));
      c.set(name, cell.set('value', numberToC(value, type!, what)).address);
      return;
    }
    default:
      throw new Error(`no conversion for the kind ${kind}`);
  }
}

/** The specification of a request, or an error if it is not one. */
export function specificationOf(request: unknown): RequestSpecification {
  if (!(request instanceof Request)) {
    throw new TypeError(`expected a request of an operation, not ${kindOf(request)}`);
  }
  return (request.constructor as typeof Request).SPECIFICATION;
}

/** The structure of a request, which points into `keep`. */
export function requestToC(request: Request<Response>, keep: Keep): Struct<Layout> {
  const specification = specificationOf(request);
  const c = keep.struct(specification.struct);
  const owner = request.constructor.name;
  for (const [name, field, kind] of specification.fields) {
    const value = (request as unknown as Record<string, unknown>)[name];
    fieldToC(loose(c), field, kind, value, keep, `${owner}.${name}`);
  }
  return c;
}

/** Writes the fields of a response in its structure (the answer a handler gives to *Query*), or
 * only those of `names`. */
export function responseToC(
  response: Response,
  c: Struct<Layout>,
  keep: Keep,
  names?: ReadonlySet<string>,
): void {
  const { fields: known } = (response.constructor as typeof Response).SPECIFICATION;
  const owner = response.constructor.name;
  for (const [name, field, kind] of known) {
    if (names !== undefined && !names.has(name)) continue;
    const value = (response as unknown as Record<string, unknown>)[name];
    fieldToC(loose(c), field, kind, value, keep, `${owner}.${name}`);
  }
  if (names === undefined) extensionsToC(loose(c), response.extensions, keep, owner);
}

function extensionsToC(c: Loose, extensions: unknown, keep: Keep, owner: string): void {
  const what = `${owner}.extensions`;
  const items = list(extensions ?? [], what).map((each) => itemToC(each, keep, what));
  // None also takes away those the structure had.
  (c.get('extensions') as Loose)
    .set('items', items.length > 0 ? keep.array('p', items) : null)
    .set('count', items.length);
}

/** Writes `items` in the list `field`, if there are any. */
function itemsToC(c: Loose, field: string, items: readonly Item[], keep: Keep): void {
  if (items.length === 0) return;
  const given = items.map((each) => itemToC(each, keep, field));
  (c.get(field) as Loose).set('items', keep.array('p', given)).set('count', given.length);
}

/** The items of the *Message Extensions* a program gives. */
export function messageExtensionItems(given: unknown, what: string): Item[] {
  return list(given ?? [], what).map((each) => messageExtension.toItem(each as MessageExtension));
}

/** Writes the settings of `given` in a structure that has them, each checked. */
export function settingsToC(c: Loose, given: object, owner: string): void {
  const of = given as Record<string, unknown>;
  for (const name of SETTINGS) {
    const value = of[name];
    if (value === undefined || value === null) continue;
    const what = `${owner}.${name}`;
    if (name === 'keepUnreadAnswer') c.set(snake(name), kept(value, what));
    else c.set(snake(name), number(value, 'uint32_t', what));
  }
}

const HEADER_FIELDS: ReadonlySet<string> = new Set([
  'maximumResponseSize',
  'attestationCapable',
  'attestationTypes',
  'serverCorrelationValue',
  'timeStamp',
  'timeStampAt',
]);

/** A `kmip_header_fields`. */
export function headerFieldsToC(given: HeaderFields, keep: Arena, what: string): Pointer {
  const of = fields(given, HEADER_FIELDS, what);
  const c = loose(keep.struct(ffi.kmip_header_fields));
  if (present(of.maximumResponseSize)) {
    const size = number(of.maximumResponseSize, 'int32_t', `${what}.maximumResponseSize`);
    if (size <= 0) throw new RangeError(`${what}.maximumResponseSize must be above 0`);
    c.set('maximum_response_size', size);
  }
  if (present(of.attestationCapable)) {
    const capable = flag(of.attestationCapable, `${what}.attestationCapable`);
    c.set('attestation_capable', keep.cell('b').set('value', capable).address);
  }
  if (present(of.attestationTypes)) {
    const types = list(of.attestationTypes, `${what}.attestationTypes`).map((each) =>
      number(each, 'uint32_t', `${what}.attestationTypes`),
    );
    const items = types.length > 0 ? keep.array('u', types) : null;
    (c.get('attestation_types') as Loose).set('items', items).set('count', types.length);
  }
  if (present(of.serverCorrelationValue)) {
    const value = text(of.serverCorrelationValue, `${what}.serverCorrelationValue`);
    c.set('server_correlation_value', keep.text(value));
  }
  if (present(of.timeStamp)) {
    c.set('time_stamp', number(of.timeStamp, 'uint32_t', `${what}.timeStamp`));
  }
  if (present(of.timeStampAt)) {
    c.set('time_stamp_at', long(of.timeStampAt, 'int64_t', `${what}.timeStampAt`));
  }
  return c.address;
}

/** The fields of the payload of an operation of a vendor, checked. */
export function vendorPayload(payload: readonly Item[], what = 'payload'): readonly Item[] {
  return list(payload, what).map((each) => {
    if (!(each instanceof Item)) throw new TypeError(`${what} is of Item, not ${kindOf(each)}`);
    return each;
  });
}

/** The *Request Payload* item with them. */
export function vendorPayloadToC(payload: readonly Item[], keep: Keep): Pointer {
  const made = Item.structure(Tag.REQUEST_PAYLOAD, ...payload);
  try {
    return keep.item(made);
  } finally {
    made.dispose();
  }
}

/** The value and the `kmip_wait` of a wait, and its `kmip_call`. */
export function waitToC(
  value: Uint8Array,
  options: WaitOptions,
  keep: Keep,
): {
  data: Pointer;
  length: number;
  wait: Struct<typeof ffi.kmip_wait>;
  call: Pointer | null;
  signal: AbortSignal | null;
} {
  const given = fields(options, WAIT_FIELDS, 'the options of waitFor');
  const time = (field: 'upToMs' | 'everyMs' | 'silenceMs', zero: bigint | null) => {
    const said = given[field];
    // KMIP_NO_LIMIT
    if (said === null) return 2n ** 63n - 1n;
    // A time that has ended.
    if (typeof said === 'number' && said < 0 && zero !== null) return -1n;
    if (typeof said !== 'number' || !(said >= 0) || (said === 0 && zero === null)) {
      throw new RangeError(`${field} is a number of milliseconds above 0, not ${String(said)}`);
    }
    // At least one, for 0 is one not given; and an infinite one is the longest.
    return said === 0 ? zero! : BigInt(Math.trunc(Math.min(Math.max(said, 1), 2 ** 62)));
  };
  const wait = keep.struct(ffi.kmip_wait);
  // KMIP_NO_WAIT
  wait.set('up_to_ms', time('upToMs', -(2n ** 63n)));
  if (given.everyMs !== undefined) wait.set('every_ms', time('everyMs', null));
  if (given.silenceMs !== undefined) wait.set('silence_ms', time('silenceMs', null));
  const data = bytes(value, 'value');
  return {
    data: keep.bytes(data),
    length: data.length,
    wait,
    call: callToC(given.call, keep),
    signal: given.signal ?? null,
  };
}

/** A `kmip_call`, or null. Its signal is refused unless the caller is `cancellable` by it. */
export function callToC(
  call: Call | null | undefined,
  keep: Keep,
  cancellable = false,
): Pointer | null {
  if (call === null || call === undefined) return null;
  const given = fields(call, CALL_FIELDS, 'Call');
  const c = loose(keep.struct(ffi.kmip_call));
  settingsToC(c, given, 'Call');
  if (given.asynchronous !== undefined) {
    c.set('asynchronous', number(given.asynchronous, 'uint32_t', 'Call.asynchronous'));
  }
  if (given.valuesAsGiven !== undefined) {
    c.set('values_as_given', flag(given.valuesAsGiven, 'Call.valuesAsGiven'));
  }
  if (isSentOnce(given)) c.set('send_once', true);
  if (present(given.exchangeTimeoutMs)) {
    c.set('exchange_timeout_ms', limit(given.exchangeTimeoutMs, 'Call.exchangeTimeoutMs'));
  }
  if (given.clientCorrelationValue !== undefined && given.clientCorrelationValue !== null) {
    const value = text(given.clientCorrelationValue, 'Call.clientCorrelationValue');
    c.set('client_correlation_value', keep.text(value));
  }
  if (given.headerFields !== undefined && given.headerFields !== null) {
    c.set('header_fields', headerFieldsToC(given.headerFields, keep, 'Call.headerFields'));
  }
  if (!cancellable && given.signal !== undefined && given.signal !== null) {
    throw new TypeError(
      'Call.signal is of a request of an AsyncPool, given in its own call: nothing interrupts one of ' +
        'a Client, whose exchangeTimeoutMs bounds it',
    );
  }
  extensionsToC(c, given.extensions, keep, 'Call');
  const messages = messageExtensionItems(given.messageExtensions, 'Call.messageExtensions');
  itemsToC(c, 'message_extensions', messages, keep);
  return c.address;
}

// ---------------------------------------------------------------------------
// C to JavaScript
// ---------------------------------------------------------------------------

/** An identifier the library gave. @internal */
export function idFromC(c: Loose): string | Id | null {
  const said = readText(c.get('text') as Pointer | null);
  const kind = c.get('kind') as number;
  return kind === IdKind.TEXT ? said : new Id(kind, said, c.get('number') as number);
}

setReadId((id) => idFromC(id));

export function bytesFromC(c: Loose): Buffer | null {
  return readBytes(c.get('data') as Pointer | null, c.get('len') as number);
}

/** The elements of a list of C (`items` and `count`), each of `size` bytes, or null if absent. */
function listFromC<T>(c: Loose, layout: Layout, each: (c: Loose) => T): readonly T[] | null {
  const at = c.get('items') as Pointer | null;
  if (at === null) return null;
  const count = c.get('count') as number;
  const memory = addon().read(at, count * layout.size);
  return Array.from({ length: count }, (_, index) => {
    const offset = index * layout.size;
    return each(loose(new Struct(layout, memory, offset, at + BigInt(offset))));
  });
}

const POINTER = { size: 8, fields: { value: [0, 'p'] } } as const;
const NUMBER = { size: 4, fields: { value: [0, 'u'] } } as const;

/** Copies of a list of items. */
export function itemsFromC(c: Loose): readonly Item[] | null {
  return listFromC(c, POINTER, (each) => Item.copyOf(each.get('value') as Pointer)!);
}

/** The value of the field `name` of a structure. What it points to is copied: nothing returned
 * points into the memory of the library. */
export function fieldFromC(c: Loose, name: string, kind: string): unknown {
  const value = c.get(name);
  const inner = value as Loose;
  const pointer = value as Pointer | null;
  const [form, type] = kind.split(':') as [string, string | undefined];
  switch (form) {
    case 'id':
      return idFromC(inner) ?? '';
    case 'optional_id':
      return idFromC(inner);
    case 'ids':
      return listFromC(inner, ffi.kmip_id, idFromC);
    case 'bytes':
    case 'secret':
      return bytesFromC(inner) ?? Buffer.alloc(0);
    case 'optional_bytes':
    case 'optional_secret':
      return bytesFromC(inner);
    case 'bytes_list':
    case 'secrets':
      return listFromC(inner, ffi.kmip_bytes, (each) => bytesFromC(each) ?? Buffer.alloc(0));
    case 'text':
      return readText(pointer) ?? '';
    case 'optional_text':
      return readText(pointer);
    case 'texts':
      return listFromC(inner, POINTER, (each) => readText(each.get('value') as Pointer) ?? '');
    case 'attributes':
      return Attributes.copyOf(pointer) ?? new Attributes();
    case 'optional_attributes':
      return Attributes.copyOf(pointer);
    case 'attribute':
    case 'optional_attribute':
    case 'object':
    case 'structure':
    case 'optional_structure':
      return Item.copyOf(pointer);
    case 'items':
    case 'structures':
      return itemsFromC(inner);
    case 'optional_data': {
      const of = inner.get('kind') as number;
      if (of === DataKind.BYTES) return bytesFromC(inner);
      return new DataSource(of, inner.get('number') as number);
    }
    case 'enumeration':
    case 'optional_enumeration':
    case 'value':
      return value;
    case 'enumerations':
    case 'optional_masks':
      return listFromC(inner, NUMBER, (each) => each.get('value') as number);
    case 'optional_mask':
      return cellFromC(pointer, 'u');
    case 'optional':
      return cellFromC(pointer, LETTERS[type!]!);
    default:
      throw new Error(`no conversion for the kind ${kind}`);
  }
}

function cellFromC(at: Pointer | null, kind: 'b' | 'l' | 'i' | 'u'): unknown {
  if (at === null) return null;
  const size = { b: 1, l: 8, i: 4, u: 4 }[kind];
  return loose(readStruct({ size, fields: { value: [0, kind] } }, at)).get('value');
}

/** The fields of a payload from its structure. */
export function valuesFromC(
  specification: Specification,
  c: Struct<Layout>,
): Record<string, unknown> {
  const values: Record<string, unknown> = {};
  for (const [name, field, kind] of specification.fields) {
    values[name] = fieldFromC(loose(c), field, kind);
  }
  return values;
}

/** The message a response came in, in each encoding. */
export type Raw = readonly [Buffer | null, Buffer | null, Buffer | null];

/** A response from its structure; `raw`, the message it came in if it was copied already. */
export function responseFromC<R extends Response>(
  Class: new (values: ResponseValues) => R,
  c: Struct<Layout>,
  raw?: Raw,
): R {
  const { SPECIFICATION } = Class as unknown as { SPECIFICATION: Specification };
  const from = loose(c);
  // The encodings a response did not arrive in come as empty bytes with a
  // pointer, where the header says null: both are "not this one".
  const message = (name: string) => {
    const found = bytesFromC(from.get(name) as Loose);
    return found === null || found.length === 0 ? null : found;
  };
  const [rawTtlv, rawJson, rawXml] = raw ?? [
    message('raw_ttlv'),
    message('raw_json'),
    message('raw_xml'),
  ];
  return new Class({
    ...valuesFromC(SPECIFICATION, c),
    rawTtlv,
    rawJson,
    rawXml,
    extensions: itemsFromC(from.get('extensions') as Loose) ?? [],
    unreadAttributes: itemsFromC(from.get('unread_attributes') as Loose) ?? [],
    messageExtensions: (itemsFromC(from.get('message_extensions') as Loose) ?? []).map((each) =>
      messageExtension.fromItem(each),
    ),
  });
}

/** A response the library filled in `c`, which is freed. */
export function takeResponse<R extends Response>(
  Class: new (values: ResponseValues) => R,
  c: Struct<Layout>,
  raw?: Raw,
): R {
  try {
    return responseFromC(Class, c, raw);
  } finally {
    lib().kmip_response_free(c.address);
  }
}

/** The payload of `value`, a request or a response of `operation`, as an item of `version`. */
export function payloadToItem(
  value: Request<Response> | Response,
  operation: number,
  version: Version,
): Item {
  const of = number(version, 'uint32_t', 'version');
  return keepingNow((keep) => {
    const out = keep.cell('p');
    if (value instanceof Response) {
      const c = keep.struct((value.constructor as typeof Response).SPECIFICATION.struct);
      responseToC(value, c, keep);
      attempt(keep, (error) =>
        lib().kmip_response_to_item(operation, c.address, of, out.address, error),
      );
    } else {
      const c = requestToC(value, keep);
      attempt(keep, (error) =>
        lib().kmip_request_to_item(operation, c.address, of, out.address, error),
      );
    }
    return Item.own(out.get('value'));
  });
}

/** The request `Class` of `operation` that `payload` says, an item of `version`. */
export function requestFromItem<R>(
  Class: (new (fields: object) => R) & { readonly SPECIFICATION: RequestSpecification },
  operation: number,
  payload: Item,
  version: Version,
): R {
  if (!(payload instanceof Item)) throw new TypeError(`${Class.name} is read from an Item`);
  const of = number(version, 'uint32_t', 'version');
  return keepingNow((keep) => {
    const c = keep.struct(Class.SPECIFICATION.struct);
    const owner = keep.cell('p');
    attempt(keep, (error) =>
      lib().kmip_request_from_item(operation, payload.handle, of, c.address, owner.address, error),
    );
    try {
      return new Class(valuesFromC(Class.SPECIFICATION, c));
    } finally {
      lib().kmip_owner_free(owner.get('value'));
    }
  });
}

/** The response `Class` of `operation` that `payload` says, an item of `version`. */
export function responseFromItem<R extends Response>(
  Class: (new (values: ResponseValues) => R) & { readonly SPECIFICATION: Specification },
  operation: number,
  payload: Item,
  version: Version,
): R {
  if (!(payload instanceof Item)) throw new TypeError(`${Class.name} is read from an Item`);
  const of = number(version, 'uint32_t', 'version');
  return keepingNow((keep) => {
    const c = keep.struct(Class.SPECIFICATION.struct);
    attempt(keep, (error) =>
      lib().kmip_response_from_item(operation, payload.handle, of, c.address, error),
    );
    return takeResponse(Class, c);
  });
}

/** The answer of a *Poll*, read as the response `Class` of `operation`, in
 * `version`. */
export function responseFromPoll<R extends Response>(
  Class: new (values: ResponseValues) => R,
  operation: number,
  polled: Response,
  version: number,
): R {
  const { SPECIFICATION } = Class as unknown as { SPECIFICATION: Specification };
  const given = (polled?.constructor as typeof Response | undefined)?.SPECIFICATION;
  if (given?.struct !== ffi.kmip_poll_response) {
    throw new TypeError(`${Class.name}.fromPoll takes a PollResponse, not ${kindOf(polled)}`);
  }
  return keepingNow((keep) => {
    const c = keep.struct(ffi.kmip_poll_response);
    responseToC(polled, c, keep);
    itemsToC(loose(c), 'unread_attributes', polled.unreadAttributes, keep);
    const messages = messageExtensionItems(polled.messageExtensions, 'messageExtensions');
    itemsToC(loose(c), 'message_extensions', messages, keep);
    const response = keep.struct(SPECIFICATION.struct);
    attempt(keep, (error) =>
      lib().kmip_from_poll(c.address, operation, version, response.address, error),
    );
    const raw: Raw = [polled.rawTtlv, polled.rawJson, polled.rawXml];
    return takeResponse(Class, response, raw);
  });
}
