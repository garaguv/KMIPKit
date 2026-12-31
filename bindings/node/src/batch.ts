// Batches: several operations in one message.

import { inspect } from 'node:util';

import type { AsynchronousIndicator, BatchErrorContinuationOption } from './constants.ts';
import { Encoding } from './constants.ts';
import type { Call, ResponseValues, Settings } from './core.ts';
import { isSentOnce, Receipt, Request, Response, VendorRequest, withSettings } from './core.ts';
import type { Keep, Raw } from './convert.ts';
import {
  callToC,
  keepingNow,
  messageExtensionItems,
  requestToC,
  specificationOf,
  takeResponse,
  vendorPayload,
  vendorPayloadToC,
} from './convert.ts';
import { attempt, errorFrom, InvalidArgument, KmipError } from './errors.ts';
import { Item } from './item.ts';
import { Owned } from './life.ts';
import type { Pointer } from './native.ts';
import { lib, readValue } from './native.ts';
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
   * does not exist, sending the batch is an `InvalidRequest` and nothing is sent. */
  anyOrder?: boolean | undefined;
  /** Whether `BatchResults.payload` gives the payload of every answer of the batch, those `get`
   * reads too. Off by default, as each is then kept twice: without it, only that of a request of
   * `addOperation` and of an answer that could not be read. From 1.5.0 on. */
  keepPayloads?: boolean | undefined;
  /** Sends the values of enumerations as the numbers given, in the requests added after it is set,
   * without checking that the KMIP version in use defines them, as `Call.valuesAsGiven` does. Once
   * one was added with it, it is so for the rest of the batch. From 1.5.0 on. */
  valuesAsGiven?: boolean | undefined;
}

const OWN: ReadonlySet<string> = new Set([
  'errorContinuation',
  'asynchronous',
  'anyOrder',
  'keepPayloads',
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
  'valuesAsGiven',
]);

/**
 * Requests to send in one message. Every operation is a method that adds its request
 * (`batch.create(...)`) and returns its receipt; `add` adds a request object:
 *
 *     const batch = client.batch();
 *     batch.activate(id);
 *     // The object of the previous operation of the batch.
 *     const second = batch.getAttributes(Id.placeholder());
 *     const results = await client.sendBatch(batch);
 *     results.get(second).attributes;
 *
 * `Client.batch` and `AsyncPool.batch` make one. A request is read when it is added: one that the
 * KMIP version of the connection does not have, or that cannot be written, is an error there, and the
 * batch keeps the others.
 *
 * It is sent once: after that, adding to it and sending it again are an `InvalidRequest`, and another
 * has to be made. If the error of `sendBatch` says that nothing was sent (`KmipError.nothingWasSent`:
 * a batch with no request, a request hook that refused, a server that cannot be reached), it stays as
 * it was, and can be sent again.
 */
export class Batch extends Operations<'batch'> {
  /** What it is sent with: can be changed until it is sent. `keepUnreadAnswer` keeps the start of an
   * answer to the batch that cannot be read in the error of `sendBatch` (`KmipError.unreadAnswer`);
   * it can hold secrets. With `identifierCheck` at `IdentifierCheck.MATCH` (the default), an answer
   * to a request by `Id.placeholder()` or `Id.index(n)` must name an object an earlier request of
   * the batch returned. */
  options: BatchOptions;
  readonly #c: Owned;
  /** The client it is of; null if it is of an asynchronous pool. */
  readonly #client: object | null;
  readonly #requests: Request<Response>[] = [];
  readonly #sent: Added[] = [];
  readonly #ephemeral = new Set<number>();

  /** Not for a program: `Client.batch` and `AsyncPool.batch` make one. It is declared so that
   * TypeScript refuses the `new Batch()` of 1.4.0. */
  constructor(handle: Pointer, client: object | null, options: BatchOptions = {}) {
    super();
    if (typeof handle !== 'bigint') {
      throw new TypeError(
        'a batch is not made with new: client.batch(options) or asyncPool.batch(options) makes one',
      );
    }
    this.#c = new Owned(this, handle, (freed) => lib().kmip_batch_free(freed), 'batch');
    this.#client = client;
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

  /** How many requests it has. */
  get length(): number {
    return this.#requests.length;
  }

  /** Sets what `settings` says over the batch's own settings; what it does not say stays as it
   * was. */
  setSettings(settings: Settings): void {
    this.options = withSettings(this.options, settings);
  }

  /** Adds a request, as it is now; returns what its result is asked for with. One that the KMIP
   * version of the connection does not have, or that cannot be written, is an error here, and the
   * batch keeps the others. What is changed in the request afterwards is not sent, and a `Buffer` of
   * it can be erased at once. */
  add<R extends Response>(request: Request<R>): Receipt<R> {
    const { operation, response } = specificationOf(request);
    return this.#add(request, operation, response(), (keep, receipt, error) =>
      lib().kmip_batch_add(
        this.#c.handle,
        operation,
        requestToC(request, keep).address,
        receipt,
        error,
      ),
    );
  }

  /** Adds a request of an operation by its number, of a vendor or of KMIP, with the fields of its
   * payload, as `Client.sendOperation` takes them. Its result is the payload of the response, an
   * `Item`. A number of neither, or an operation the version of the connection does not have, is an
   * `InvalidRequest`, and nothing is added. From 1.4.0 on; an operation of KMIP, from 1.5.0 on. */
  addOperation(operation: number, payload: readonly Item[] = []): Receipt<Item> {
    const code = number(operation, 'uint32_t', 'operation');
    const request = new VendorRequest(code, vendorPayload(payload));
    return this.#add(request, code, null, (keep, receipt, error) =>
      lib().kmip_batch_add_operation(
        this.#c.handle,
        code,
        vendorPayloadToC(request.payload, keep),
        receipt,
        error,
      ),
    );
  }

  #add<R extends Response | Item>(
    request: Request<R>,
    operation: number,
    response: Added['response'],
    add: (keep: Keep, receipt: Pointer, error: Pointer) => number,
  ): Receipt<R> {
    keepingNow((keep) => {
      const { valuesAsGiven } = this.options;
      if (present(valuesAsGiven) && flag(valuesAsGiven, 'BatchOptions.valuesAsGiven')) {
        const call = callToC({ valuesAsGiven }, keep);
        attempt(keep, (error) => lib().kmip_batch_set_call(this.#c.handle, call, error));
      }
      const receipt = keep.cell('U');
      attempt(keep, (error) => add(keep, receipt.address, error));
      this.#sent.push({ receipt: receipt.get('value'), operation, response });
    });
    this.#requests.push(request as unknown as Request<Response>);
    return new Receipt(this.#requests.length - 1, request, this);
  }

  /** Adds the request of a method. */
  protected override perform<R extends Response>(
    request: Request<R> | (() => Request<R>),
  ): Receipt<R> {
    return this.add(typeof request === 'function' ? request() : request);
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
    keepingNow((keep) => {
      attempt(keep, (error) =>
        lib().kmip_batch_set_ephemeral(this.#c.handle, this.#sent[receipt.index]!.receipt, error),
      );
    });
    this.#ephemeral.add(receipt.index);
  }

  /** Adds fields of a vendor to the request `receipt` was given for, after the fields it has: what
   * `Call.extensions` is for a request sent alone. No other request of the batch has them. Called
   * again for the same request, it adds after those of before. A `RangeError` if `receipt` is not of
   * a request of this batch. */
  extensions(receipt: Receipt<Response | Item>, fields: readonly Item[]): void {
    ofThisBatch(receipt, this);
    const given = vendorPayload(fields, 'extensions');
    keepingNow((keep) => {
      const items = keep.array(
        'p',
        given.map((each) => keep.item(each)),
      );
      attempt(keep, (error) =>
        lib().kmip_batch_set_extensions(
          this.#c.handle,
          this.#sent[receipt.index]!.receipt,
          items,
          given.length,
          error,
        ),
      );
    });
  }

  /** Adds *Message Extensions* to the request `receipt` was given for: what `Call.messageExtensions`
   * is for a request sent alone, with the rules of `extensions`. From 1.5.0 on. */
  messageExtensions(
    receipt: Receipt<Response | Item>,
    extensions: readonly MessageExtension[],
  ): void {
    ofThisBatch(receipt, this);
    const given = messageExtensionItems(extensions, 'messageExtensions');
    keepingNow((keep) => {
      const items = keep.array(
        'p',
        given.map((each) => keep.item(each)),
      );
      attempt(keep, (error) =>
        lib().kmip_batch_set_message_extensions(
          this.#c.handle,
          this.#sent[receipt.index]!.receipt,
          items,
          given.length,
          error,
        ),
      );
    });
  }

  /** Writes its options, about to be sent by `client`, or by a pool if it is null, with `send`, which
   * is given the C batch.
   * @internal */
  static async send<T>(
    batch: Batch,
    client: object | null,
    send: (handle: Pointer, given: Given) => Promise<T>,
  ): Promise<T> {
    if (client !== null && batch.#client !== client) {
      throw new InvalidArgument(
        'KMIPKit: the batch was made for another client: send it with that one',
        { nothingWasSent: true },
      );
    }
    const handle = batch.#c.handle;
    const keepPayloads = writeOptions(batch.options, handle);
    // Until it ends, `batch` is not collected: it is what `Given` has.
    return await send(handle, { batch, keepPayloads, sent: [...batch.#sent] });
  }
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
      throw new RangeError('the request is not of what was sent');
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
   * a `RangeError`, unless the batch was told to keep the payloads (`BatchOptions.keepPayloads`).
   * */
  payload(receipt: Receipt<Response | Item>): Item {
    const read = this.#of(receipt);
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
interface Added {
  readonly receipt: bigint;
  readonly operation: number;
  /** Null for an operation of a vendor, whose payload is given as it is. */
  readonly response: (new (values: ResponseValues) => Response) | null;
}

/** A batch that is sent. */
export interface Given {
  readonly batch: Batch;
  readonly keepPayloads: boolean;
  readonly sent: readonly Added[];
}

/** Writes what a batch is sent with in the C batch `handle`; returns whether it keeps the payloads. */
function writeOptions(options: BatchOptions, handle: Pointer): boolean {
  const { errorContinuation, asynchronous, anyOrder, keepPayloads, ...call } = fields(
    options,
    OWN,
    'the options of a batch',
  );
  keepingNow((keep) => {
    // What an attempt that sent nothing said, and the options no longer do.
    attempt(keep, (error) => lib().kmip_batch_clear_settings(handle, error));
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
      attempt(keep, (error) => lib().kmip_batch_set_any_order(handle, true, error));
    }
    if (isSentOnce(call) || Object.values(call).some(present)) {
      const given = callToC(call, keep);
      attempt(keep, (error) => lib().kmip_batch_set_call(handle, given, error));
    }
  });
  return present(keepPayloads) && flag(keepPayloads, 'BatchOptions.keepPayloads');
}

/** The payload of an answer, as an item. */
function readPayload(results: Pointer, receipt: bigint, keep: Keep): Item | KmipError {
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
        if (status !== 0 || keepPayloads) {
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
