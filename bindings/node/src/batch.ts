// Batches: several operations in one message.

import { inspect } from 'node:util';

import { Attributes } from './attributes.ts';
import type { AsynchronousIndicator, BatchErrorContinuationOption } from './constants.ts';
import { Encoding, Operation } from './constants.ts';
import type { Call, ResponseValues, Settings } from './core.ts';
import { Receipt, Request, Response, VendorRequest, withSettings } from './core.ts';
import type { Keep, Raw } from './convert.ts';
import {
  callToC,
  keepingNow,
  messageExtensionItems,
  needs,
  requestToC,
  specificationOf,
  takeResponse,
  vendorPayload,
  vendorPayloadToC,
} from './convert.ts';
import { attempt, errorFrom, InvalidArgument, InvalidRequest, KmipError } from './errors.ts';
import { Item } from './item.ts';
import type { Pointer } from './native.ts';
import { lib, library, readValue } from './native.ts';
import { Operations } from './operations.ts';
import type { MessageExtension } from './types.ts';
import { fields, flag, kindOf, number, present } from './values.ts';

/** What a batch is sent with: the settings and the fields of a `Call`, but for its extensions,
 * which each request has, and its signal, which `AsyncPool.sendBatch` takes; and how the server goes
 * on after a failure. */
export interface BatchOptions extends Omit<
  Call,
  'extensions' | 'messageExtensions' | 'valuesAsGiven' | 'signal'
> {
  /** What the server does with the rest when an operation fails; 0: the server's default. */
  errorContinuation?: BatchErrorContinuationOption | undefined;
  /** Whether the server may answer later; 0: nothing is said. */
  asynchronous?: AsynchronousIndicator | undefined;
  /** Lets the server perform the requests in any order, and not in the one they were added in (the
   * *Batch Order Option*, false): for requests that do not depend on one another. None of them may
   * name the object of another by `Id.placeholder()`. KMIP 2.0 and 2.1 only: in 3.0, where the field
   * does not exist, sending the batch is an `InvalidRequest` and nothing is sent. It needs kmipkit_c
   * 1.4.0. */
  anyOrder?: boolean | undefined;
  /** Whether `BatchResults.payload` gives the payload of every answer of the batch, those `get`
   * reads too. Off by default, as each is then kept twice: without it, only that of a request of
   * `addOperation` and of an answer that could not be read. From 1.5.0 on. */
  keepPayloads?: boolean | undefined;
  /** Refuses to send the batch a second time, whether the first one worked or not: `sendBatch`
   * rejects with an `InvalidArgument` and nothing is sent. One that was refused before it reached a
   * connection (a request the library cannot write) can still be sent. False if not given: sent
   * again, every request of it is performed again. From 1.5.0 on. */
  once?: boolean | undefined;
}

const OWN: ReadonlySet<string> = new Set([
  'errorContinuation',
  'asynchronous',
  'anyOrder',
  'keepPayloads',
  'once',
  'exchangeTimeoutMs',
  'clientCorrelationValue',
  'headerFields',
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
]);

const OPERATIONS: ReadonlySet<number> = new Set(Object.values(Operation));

/**
 * Requests to send in one message. Every operation is a method that adds its request
 * (`batch.create(...)`) and returns its receipt; `add` adds a request object:
 *
 *     const batch = new Batch({ once: true });
 *     batch.activate(id);
 *     // The object of the previous operation of the batch.
 *     const second = batch.getAttributes(Id.placeholder());
 *     const results = await client.sendBatch(batch);
 *     results.get(second).attributes;
 *
 * A batch is only a list of requests until it is sent, by a client or by a pool. With `once` it is
 * sent once; without it, it can be sent again, and every request of it is then performed again (a
 * second key, a second destruction). A request that the library cannot write is an error of
 * `sendBatch`, before anything is sent.
 */
export class Batch extends Operations<'batch'> {
  /** What it is sent with: can be changed until it is sent. `keepUnreadAnswer` keeps the start of an
   * answer to the batch that cannot be read in the error of `sendBatch` (`KmipError.unreadAnswer`);
   * it can hold secrets. With `identifierCheck` at `IdentifierCheck.MATCH` (the default), an answer
   * to a request by `Id.placeholder()` or `Id.index(n)` must name an object an earlier request of
   * the batch returned. */
  options: BatchOptions;
  /** Whether it was given to a connection.
   * @internal */
  sent = false;
  readonly #requests: Request<Response>[] = [];
  readonly #ephemeral = new Set<number>();
  readonly #extensions = new Map<number, readonly Item[]>();
  readonly #messageExtensions = new Map<number, readonly Item[]>();

  constructor(options: BatchOptions = {}) {
    super();
    this.options = { ...fields(options, OWN, 'the options of a batch') };
  }

  /** The requests added, in their order, which `add` alone changes. */
  get requests(): readonly Request<Response>[] {
    return [...this.#requests];
  }

  /** The indexes of those `ephemeral` marked. */
  get ephemeralRequests(): ReadonlySet<number> {
    return new Set(this.#ephemeral);
  }

  /** The fields of a vendor `extensions` gave to the request at `index`.
   * @internal */
  extensionsOf(index: number): readonly Item[] {
    return this.#extensions.get(index) ?? [];
  }

  /** The items `messageExtensions` gave to the request at `index`.
   * @internal */
  messageExtensionsOf(index: number): readonly Item[] {
    return this.#messageExtensions.get(index) ?? [];
  }

  /** How many requests it has. */
  get length(): number {
    return this.#requests.length;
  }

  /** Sets what `settings` says over the batch's own settings; what it does not say stays as it
   * was. */
  setSettings(settings: Settings): void {
    this.options = withSettings(this.options, settings);
  }

  /** Adds a request; returns what its result is asked for with. The batch has a copy,
   * `Receipt.request`: what is changed in the request afterwards (a field, its attributes, an item, a
   * list) is not sent. Only a `Buffer` is not copied, for the program to erase it once the batch has
   * been sent. */
  add<R extends Response>(request: Request<R>): Receipt<R> {
    const now = request as unknown as Record<string, unknown>;
    const own = new (request.constructor as new (fields: object) => Request<R>)(
      Object.fromEntries(specificationOf(request).fields.map(([name]) => [name, taken(now[name])])),
    );
    this.#requests.push(own);
    return new Receipt(this.#requests.length - 1, own, this);
  }

  /** Adds a request of an operation by its number, of a vendor or of KMIP, with the fields of its
   * payload, as `Client.sendOperation` takes them. Its result is the payload of the response, an
   * `Item`. A number of neither is an `InvalidRequest`; an operation the version of the connection
   * does not have is one when the batch is sent, before anything is. It needs kmipkit_c 1.4.0, and
   * for an operation of KMIP 1.5.0. */
  addOperation(operation: number, payload: readonly Item[] = []): Receipt<Item> {
    const code = number(operation, 'uint32_t', 'operation');
    if (code >>> 28 !== 0x8 && !OPERATIONS.has(code)) {
      const shown = `0x${code.toString(16).toUpperCase().padStart(8, '0')}`;
      throw new InvalidRequest(
        `KMIPKit: ${shown} is not an operation of KMIP, nor of a vendor, which are 0x80000000 to ` +
          '0x8FFFFFFF',
        { nothingWasSent: true },
      );
    }
    const request = new VendorRequest(code, vendorPayload(payload).map(taken));
    // Among the others, which `fillBatch` tells it from.
    this.#requests.push(request as unknown as Request<Response>);
    return new Receipt<Item>(this.#requests.length - 1, request, this);
  }

  /** Adds the request of a method. */
  protected override perform<R extends Response>(request: Request<R>): Receipt<R> {
    return this.add(request);
  }

  /** Asks the server not to return the *Data* output of the request `receipt` was given for
   * (*Ephemeral*): what it makes stays on the server, for a later request of the batch to name
   * (`DataSource.outputOf(Data.DECRYPT)`). So a key can be changed under encrypted data without the
   * plaintext reaching the program: *Decrypt* with the old key, ephemeral, then *Encrypt* with the
   * new one of the output of that *Decrypt*. Its response then has `data` null.
   *
   * KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0 as the *Ephemeral* enumeration *Data*. A
   * `RangeError` if `receipt` is not of a request of this batch. */
  ephemeral(receipt: Receipt<Response | Item>): void {
    ofThisBatch(receipt, this);
    this.#ephemeral.add(receipt.index);
  }

  /** Adds fields of a vendor to the request `receipt` was given for, after the fields it has: what
   * `Call.extensions` is for a request sent alone. No other request of the batch has them. Called
   * again for the same request, it adds after those of before. A `RangeError` if `receipt` is not of
   * a request of this batch. It needs kmipkit_c 1.4.0. */
  extensions(receipt: Receipt<Response | Item>, fields: readonly Item[]): void {
    ofThisBatch(receipt, this);
    const { index } = receipt;
    this.#extensions.set(index, [
      ...this.extensionsOf(index),
      ...vendorPayload(fields, 'extensions').map(taken),
    ]);
  }

  /** Adds *Message Extensions* to the request `receipt` was given for: what `Call.messageExtensions`
   * is for a request sent alone, with the rules of `extensions`. It needs kmipkit_c 1.5.0. */
  messageExtensions(
    receipt: Receipt<Response | Item>,
    extensions: readonly MessageExtension[],
  ): void {
    ofThisBatch(receipt, this);
    const { index } = receipt;
    this.#messageExtensions.set(index, [
      ...this.messageExtensionsOf(index),
      ...messageExtensionItems(extensions, 'messageExtensions'),
    ]);
  }
}

/** A field of a request as it is now: a copy of what can change, but for the buffers, which are the
 * program's to erase. */
function taken<T>(value: T): T {
  if (value instanceof Item || value instanceof Attributes) return value.clone() as T;
  if (Array.isArray(value)) return value.map(taken) as T;
  return value;
}

function ofThisBatch(receipt: unknown, batch: object): asserts receipt is Receipt<Response | Item> {
  if (!(receipt instanceof Receipt))
    throw new TypeError(`expected a receipt, not ${kindOf(receipt)}`);
  if (receipt.batch !== batch) {
    throw new RangeError('the receipt is not of a request of this batch');
  }
}

/** The results of a batch that was sent: one per request, in order. */
export class BatchResults {
  readonly #results: readonly (Response | Item | KmipError)[];
  readonly #batch: object;
  /** Of the responses that could not be read, or of all, by index. */
  readonly #payloads: ReadonlyMap<number, Item | KmipError>;
  /** The whole response message as it arrived, if it was TTLV; null if not. */
  declare readonly rawTtlv: Buffer | null;
  /** The same, if it was JSON. */
  declare readonly rawJson: Buffer | null;
  /** The same, if it was XML. */
  declare readonly rawXml: Buffer | null;

  /** @internal */
  constructor(
    results: readonly (Response | Item | KmipError)[],
    raw: Raw,
    batch: object,
    payloads: ReadonlyMap<number, Item | KmipError>,
  ) {
    this.#results = results;
    this.#batch = batch;
    this.#payloads = payloads;
    Object.defineProperties(this, {
      rawTtlv: { value: raw[0] },
      rawJson: { value: raw[1] },
      rawXml: { value: raw[2] },
    });
  }

  #of(receipt: Receipt<Response | Item>): Response | Item | KmipError {
    ofThisBatch(receipt, this.#batch);
    const result = this.#results[receipt.index];
    if (result === undefined) {
      throw new RangeError('the request was added to the batch after it was sent');
    }
    return result;
  }

  /** The response of the request with this receipt, or the `KmipError` it failed with, thrown: as it
   * would have failed alone, or `NotPerformed` if the server did not do it because an earlier one
   * failed. A receipt of another batch, or of a request added after this was sent, is a
   * `RangeError`, also for `error` and `payload`. */
  get<R extends Response | Item>(receipt: Receipt<R>): R {
    const result = this.#of(receipt);
    if (result instanceof KmipError) throw result;
    return result as R;
  }

  /** The payload of a response that `get` cannot read, as the server sent it: a *Response Payload*
   * item with every field it has. Also what `get` gives of a request of `addOperation`. The
   * `KmipError` of a request the server refused is thrown, as `get` does. A response that was read is
   * a `RangeError`, unless the batch was told to keep the payloads (`BatchOptions.keepPayloads`). It
   * needs kmipkit_c 1.4.0. */
  payload(receipt: Receipt<Response | Item>): Item {
    const read = this.#of(receipt);
    needs('1.4.0', 'BatchResults.payload');
    const result = this.#payloads.get(receipt.index) ?? read;
    if (result instanceof KmipError) throw result;
    if (!(result instanceof Item)) {
      throw new RangeError(
        'the response of the request was read: get gives it; to have its payload too, ' +
          'keepPayloads in the options of the batch',
      );
    }
    return result;
  }

  /** The error of the request with this receipt, or null if it worked. */
  error(receipt: Receipt<Response | Item>): KmipError | null {
    const result = this.#of(receipt);
    return result instanceof KmipError ? result : null;
  }

  /** How many there are. */
  get length(): number {
    return this.#results.length;
  }

  [inspect.custom](_depth: number, options: object): string {
    return `BatchResults ${inspect(this.#results, options)}`;
  }
}

/** A request that was given to C: its number there, and how its response is read. */
export interface Given {
  readonly batch: Batch;
  readonly keepPayloads: boolean;
  readonly sent: readonly {
    receipt: number;
    operation: number;
    /** Null for an operation of a vendor, whose payload is given as it is. */
    response: (new (values: ResponseValues) => Response) | null;
  }[];
}

/** Adds the requests of `batch` to the C batch `handle`. */
export function fillBatch(batch: Batch, handle: Pointer): Given {
  const { errorContinuation, asynchronous, anyOrder, keepPayloads, once, ...call } = fields(
    batch.options,
    OWN,
    'the options of a batch',
  );
  const keepsPayloads = present(keepPayloads) && flag(keepPayloads, 'BatchOptions.keepPayloads');
  if (present(once) && flag(once, 'BatchOptions.once') && batch.sent) {
    throw new InvalidArgument(
      'KMIPKit: the batch was sent already, and is sent once: make another',
      { nothingWasSent: true },
    );
  }
  const ephemeral = batch.ephemeralRequests;
  return keepingNow((keep) => {
    // 0 is what is not said, as in the settings.
    if (present(errorContinuation) && errorContinuation !== 0) {
      const option = number(errorContinuation, 'uint32_t', 'BatchOptions.errorContinuation');
      attempt(keep, (error) => lib().kmip_batch_set_error_continuation(handle, option, error));
    }
    if (present(asynchronous) && asynchronous !== 0) {
      const indicator = number(asynchronous, 'uint32_t', 'BatchOptions.asynchronous');
      attempt(keep, (error) => lib().kmip_batch_set_asynchronous(handle, indicator, error));
    }
    if (present(anyOrder) && flag(anyOrder, 'BatchOptions.anyOrder')) {
      needs('1.4.0', 'BatchOptions.anyOrder');
      attempt(keep, (error) => lib().kmip_batch_set_any_order(handle, true, error));
    }
    if (Object.values(call).some(present)) {
      const given = callToC(call, keep);
      attempt(keep, (error) => lib().kmip_batch_set_call(handle, given, error));
    }
    const mark = (index: number, receipt: number) => {
      if (ephemeral.has(index)) {
        attempt(keep, (error) => lib().kmip_batch_set_ephemeral(handle, receipt, error));
      }
      const extensions = batch.extensionsOf(index);
      if (extensions.length > 0) {
        needs('1.4.0', 'Batch.extensions');
        const items = keep.array(
          'p',
          extensions.map((each) => keep.item(each)),
        );
        attempt(keep, (error) =>
          lib().kmip_batch_set_extensions(handle, receipt, items, extensions.length, error),
        );
      }
      const messages = batch.messageExtensionsOf(index);
      if (messages.length > 0) {
        needs('1.5.0', 'Batch.messageExtensions');
        const items = keep.array(
          'p',
          messages.map((each) => keep.item(each)),
        );
        attempt(keep, (error) =>
          lib().kmip_batch_set_message_extensions(handle, receipt, items, messages.length, error),
        );
      }
    };
    const sent = batch.requests.map((request, index) => {
      const receipt = keep.cell('z');
      if (request instanceof VendorRequest) {
        needs('1.4.0', 'Batch.addOperation');
        const { operation } = request;
        const payload = vendorPayloadToC(request.payload, keep);
        attempt(keep, (error) =>
          lib().kmip_batch_add_operation(handle, operation, payload, receipt.address, error),
        );
        mark(index, receipt.get('value'));
        return { receipt: receipt.get('value'), operation, response: null };
      }
      const { operation, response } = specificationOf(request);
      const c = requestToC(request, keep);
      attempt(keep, (error) =>
        lib().kmip_batch_add(handle, operation, c.address, receipt.address, error),
      );
      mark(index, receipt.get('value'));
      return { receipt: receipt.get('value'), operation, response: response() };
    });
    batch.sent = true;
    return { batch, keepPayloads: keepsPayloads, sent };
  });
}

/** The payload of an answer, as an item. */
function readPayload(results: Pointer, receipt: number, keep: Keep): Item | KmipError {
  const payload = keep.cell('p');
  try {
    attempt(keep, (error) =>
      lib().kmip_batch_get_payload(results, receipt, payload.address, error),
    );
    return Item.own(payload.get('value'));
  } catch (error) {
    if (error instanceof KmipError) return error;
    throw error;
  }
}

/** Everything a C `kmip_batch_results` holds, copied. */
export function readBatch(results: Pointer, { batch, keepPayloads, sent }: Given): BatchResults {
  const message = (encoding: Encoding) => {
    const found = readValue(lib().kmip_batch_results_raw(results, encoding));
    return found === null || found.length === 0 ? null : found;
  };
  // One copy of the message, which every response of it shares.
  const raw: Raw = [message(Encoding.TTLV), message(Encoding.JSON), message(Encoding.XML)];
  const count = lib().kmip_batch_results_count(results);
  if (count !== sent.length) throw new Error(`${count} results of ${sent.length} requests`);
  const payloads = new Map<number, Item | KmipError>();
  const found = sent.map(({ receipt, operation, response }, index) =>
    keepingNow((keep) => {
      if (response === null) return readPayload(results, receipt, keep);
      const { SPECIFICATION } = response as unknown as typeof Response;
      const c = keep.struct(SPECIFICATION.struct);
      const error = keep.cell('p');
      const status = lib().kmip_batch_get(results, receipt, operation, c.address, error.address);
      const failed = error.get('value');
      try {
        if ((status !== 0 || keepPayloads) && library().has('1.4.0')) {
          payloads.set(index, readPayload(results, receipt, keep));
        }
        if (status === 0) return takeResponse(response, c, raw);
        return errorFrom(status, failed);
      } finally {
        if (failed !== null) lib().kmip_error_free(failed);
      }
    }),
  );
  return new BatchResults(found, raw, batch, payloads);
}

/** `given` if it is a batch, or an error. */
export function batchOf(given: unknown): Batch {
  if (!(given instanceof Batch)) throw new TypeError(`expected a Batch, not ${kindOf(given)}`);
  return given;
}
