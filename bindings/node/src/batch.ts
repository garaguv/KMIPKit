// Batches: several operations in one message.

import { inspect } from 'node:util';

import type { AsynchronousIndicator, BatchErrorContinuationOption } from './constants.ts';
import { Encoding } from './constants.ts';
import type { Call, ResponseValues, Settings } from './core.ts';
import { Receipt, Request, Response, VendorRequest, withSettings } from './core.ts';
import type { Keep, Raw } from './convert.ts';
import {
  callToC,
  keepingNow,
  needs,
  requestToC,
  specificationOf,
  takeResponse,
  vendorPayload,
  vendorPayloadToC,
} from './convert.ts';
import { attempt, errorFrom, KmipError } from './errors.ts';
import { Item } from './item.ts';
import type { Pointer } from './native.ts';
import { lib, readValue } from './native.ts';
import { Operations } from './operations.ts';
import { fields, flag, kindOf, number, present } from './values.ts';

/** What a batch is sent with: the settings and the fields of a `Call`, but for its extensions,
 * which each request has, and how the server goes on after a failure. */
export interface BatchOptions extends Omit<Call, 'extensions' | 'valuesAsGiven'> {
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
}

const OWN: ReadonlySet<string> = new Set([
  'errorContinuation',
  'asynchronous',
  'anyOrder',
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

/**
 * Requests to send in one message. Every operation is a method that adds its request
 * (`batch.create(...)`) and returns its receipt; `add` adds a request object:
 *
 *     const batch = new Batch();
 *     batch.activate(id);
 *     // The object of the previous operation of the batch.
 *     const second = batch.getAttributes(Id.placeholder());
 *     const results = await client.sendBatch(batch);
 *     results.get(second).attributes;
 *
 * A batch is only a list of requests until it is sent, by a client or by a pool, so it can be sent
 * again. A request that the library cannot write is an error of `sendBatch`, before anything is
 * sent.
 */
export class Batch extends Operations<'batch'> {
  /** What it is sent with: can be changed until it is sent. `keepUnreadAnswer` keeps the start of an
   * answer to the batch that cannot be read in the error of `sendBatch` (`KmipError.unreadAnswer`);
   * it can hold secrets. With `identifierCheck` at `IdentifierCheck.MATCH` (the default), an answer
   * to a request by `Id.placeholder()` or `Id.index(n)` must name an object an earlier request of
   * the batch returned. */
  options: BatchOptions;
  readonly #requests: Request<Response>[] = [];
  readonly #ephemeral = new Set<number>();
  readonly #extensions = new Map<number, readonly Item[]>();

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

  /** How many requests it has. */
  get length(): number {
    return this.#requests.length;
  }

  /** Sets what `settings` says over the batch's own settings; what it does not say stays as it
   * was. */
  setSettings(settings: Settings): void {
    this.options = withSettings(this.options, settings);
  }

  /** Adds a request; returns what its result is asked for with. */
  add<R extends Response>(request: Request<R>): Receipt<R> {
    specificationOf(request);
    this.#requests.push(request);
    return new Receipt(this.#requests.length - 1, request, this);
  }

  /** Adds a request of an operation of a vendor, 0x80000000 to 0x8FFFFFFF, with the fields of its
   * payload, as `Client.sendOperation` takes them. Its result is the payload of the response, an
   * `Item`. It needs kmipkit_c 1.4.0. */
  addOperation(operation: number, payload: readonly Item[] = []): Receipt<Item> {
    const code = number(operation, 'uint32_t', 'operation');
    const request = new VendorRequest(code, vendorPayload(payload));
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
      ...vendorPayload(fields, 'extensions'),
    ]);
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
  /** The whole response message as it arrived, if it was TTLV; null if not. */
  declare readonly rawTtlv: Buffer | null;
  /** The same, if it was JSON. */
  declare readonly rawJson: Buffer | null;
  /** The same, if it was XML. */
  declare readonly rawXml: Buffer | null;

  /** @internal */
  constructor(results: readonly (Response | Item | KmipError)[], raw: Raw, batch: object) {
    this.#results = results;
    this.#batch = batch;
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
   * `RangeError`, also for `error`. */
  get<R extends Response | Item>(receipt: Receipt<R>): R {
    const result = this.#of(receipt);
    if (result instanceof KmipError) throw result;
    return result as R;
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
  readonly sent: readonly {
    receipt: number;
    operation: number;
    /** Null for an operation of a vendor, whose payload is given as it is. */
    response: (new (values: ResponseValues) => Response) | null;
  }[];
}

/** Adds the requests of `batch` to the C batch `handle`. */
export function fillBatch(batch: Batch, handle: Pointer): Given {
  const { errorContinuation, asynchronous, anyOrder, ...call } = fields(
    batch.options,
    OWN,
    'the options of a batch',
  );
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
    return { batch, sent };
  });
}

/** The answer to an operation of a vendor. */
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
export function readBatch(results: Pointer, { batch, sent }: Given): BatchResults {
  const message = (encoding: Encoding) => {
    const found = readValue(lib().kmip_batch_results_raw(results, encoding));
    return found === null || found.length === 0 ? null : found;
  };
  // One copy of the message, which every response of it shares.
  const raw: Raw = [message(Encoding.TTLV), message(Encoding.JSON), message(Encoding.XML)];
  const count = lib().kmip_batch_results_count(results);
  if (count !== sent.length) throw new Error(`${count} results of ${sent.length} requests`);
  const found = sent.map(({ receipt, operation, response }) =>
    keepingNow((keep) => {
      if (response === null) return readPayload(results, receipt, keep);
      const { SPECIFICATION } = response as unknown as typeof Response;
      const c = keep.struct(SPECIFICATION.struct);
      const error = keep.cell('p');
      const status = lib().kmip_batch_get(results, receipt, operation, c.address, error.address);
      const failed = error.get('value');
      try {
        return status === 0 ? takeResponse(response, c, raw) : errorFrom(status, failed);
      } finally {
        if (failed !== null) lib().kmip_error_free(failed);
      }
    }),
  );
  return new BatchResults(found, raw, batch);
}

/** `given` if it is a batch, or an error. */
export function batchOf(given: unknown): Batch {
  if (!(given instanceof Batch)) throw new TypeError(`expected a Batch, not ${kindOf(given)}`);
  return given;
}
