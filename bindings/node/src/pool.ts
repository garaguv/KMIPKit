// Connections to one server for several requests at once: `Pool`, which lends
// them one by one, and `AsyncPool`, which sends through any that is free.

import { AsyncLocalStorage } from 'node:async_hooks';

import type { State } from './constants.ts';
import { Status, Version } from './constants.ts';
import type { BatchOptions, BatchResults } from './batch.ts';
import { Batch, readBatch } from './batch.ts';
import type { TlsDetails, Transport } from './client.ts';
import {
  Client,
  closeTransport,
  exchangeWith,
  retireToC,
  sayCarried,
  settingsStruct,
  tlsDetailsOf,
  tlsOf,
  transportOf,
  waitOff,
} from './client.ts';
import type { Call, Id, Request, Response, Settings, WaitOptions } from './core.ts';
import type { Keep } from './convert.ts';
import {
  callToC,
  identifier,
  idPointer,
  keeping,
  keepingNow,
  loose,
  requestToC,
  responseFromC,
  specificationOf,
  vendorPayload,
  vendorPayloadToC,
  waitToC,
} from './convert.ts';
import { attempt, attemptOff, errorFrom, StateError, throwIfCancelled } from './errors.ts';
import * as ffi from './ffi.ts';
import { BEGIN, inParts } from './in_parts.ts';
import { type SharedKey, type SharedKeyOptions, sharedFromC, sharedToC } from './kem.ts';
import { Item, takeText } from './item.ts';
import { keptBy, Life, tell } from './life.ts';
import type { CredentialSource } from './named.ts';
import type { Callback, Pointer } from './native.ts';
import {
  callback,
  callbacks as callbacksOf,
  hold,
  lib,
  library,
  LibraryError,
  madeIn,
  off,
  readBytes,
  readStruct,
} from './native.ts';
import { DestroyResponse, PollResponse } from './operations.ts';
import type { Line, Made } from './parts.ts';
import type { Options, RequestHook, Trace, Vendor } from './options.ts';
import { credentialOf, hookCallback, optionsToC, traceCallback, vendorToC } from './options.ts';
import { DetectedProfile, settingsFromC } from './profiles.ts';
import type { Purged } from './purge.ts';
import { askedToC, planOf, purgedFromC, PurgePlan } from './purge.ts';
import type { RotatedKey } from './rotate.ts';
import { rotatedFromC } from './rotate.ts';
import { Daily, PostQuantumReadiness } from './daily.ts';
import type { Given } from './structure.ts';
import type { RevocationReason } from './types.ts';
import {
  bytes,
  callable,
  checkSignal,
  milliseconds,
  number,
  poolWait,
  present,
  spoken,
  whenAborted,
} from './values.ts';

/** Gives a request to the library, which says whether it took it. */
type Give = (pool: Pointer, completion: Pointer, user: Pointer, error: Pointer) => number;

/** The longest a call that waits for a connection goes without looking whether it has one. */
const LOOK_AGAIN_MS = 30_000;

/**
 * Connections to one server, at most `size`, opened as they are needed, which are lent one by one:
 * for what needs a connection for itself during several requests. For everything else, an
 * `AsyncPool`.
 *
 *     const pool = await Pool.connect(options, 4);
 *     await pool.use(async (client) => {
 *       const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT);
 *       await client.activate(uniqueIdentifier);
 *     });
 *     await pool.close();
 */
export class Pool {
  readonly #life: Life;
  readonly #lent = new Set<WeakRef<Client>>();
  // The calls that wait for a connection are in the queue of the library, with every other, and not in
  // a thread each: it tells each when its turn comes. Here, for when the pool is closed.
  readonly #waiting = new Set<PromiseWithResolvers<void>>();
  readonly #size: number;

  /** @internal */
  constructor(handle: Pointer, callbacks: readonly Callback[]) {
    keptBy.set(this, callbacks);
    const releases = callbacks.map((each) => each.release);
    this.#life = new Life(
      this,
      handle,
      async (freed) => {
        await off().kmip_pool_free(freed);
        for (const release of releases) release();
      },
      'pool',
    );
    this.#size = lib().kmip_pool_size(handle);
  }

  /** A pool of at most `size` connections. None is opened now: each is when a call first needs it. */
  static async connect(options: Options, size: number): Promise<Pool> {
    const count = number(size, 'size_t', 'size');
    return await keeping(async (keep) => {
      const { address, callbacks } = optionsToC(options, keep);
      const out = keep.cell('p');
      try {
        await attemptOff(keep, (error) => off().kmip_pool_new(address, count, out.address, error));
      } catch (error) {
        for (const each of callbacks) each.release();
        throw error;
      }
      return new Pool(out.get('value')!, callbacks);
    });
  }

  #lend(handle: Pointer): Client {
    // The pool is not freed while a client it lent is not back.
    const release = this.#life.hold();
    const lent: { client?: WeakRef<Client> } = {};
    const client = new Client(handle, {
      free: async (freed) => {
        try {
          await this.#giveBack(freed);
        } finally {
          this.#lent.delete(lent.client!);
          release();
        }
      },
    });
    lent.client = new WeakRef(client);
    this.#lent.add(lent.client);
    return client;
  }

  async #giveBack(client: Pointer): Promise<void> {
    try {
      await off().kmip_client_free(client);
    } catch {
      // The system gives no thread for it: on this one, since a client not freed is a connection
      // the pool never has again.
      lib().kmip_client_free(client);
    }
  }

  /** A connection, once it is the turn of this call; past its time, the `PoolTimeout` of the library. */
  async #turn(pool: Pointer, keep: Keep): Promise<Pointer> {
    const waiter = Promise.withResolvers<void>();
    const told = callback('kmip_turn_told', () => {
      waiter.resolve();
    });
    const drop = hold();
    let clock: NodeJS.Timeout | undefined;
    let turn: Pointer | null = null;
    this.#waiting.add(waiter);
    try {
      const cell = keep.cell('p');
      // On this thread: it does not wait.
      attempt(keep, (error) =>
        lib().kmip_pool_turn_new(pool, told.function, told.user, cell.address, error),
      );
      turn = cell.get('value')!;
      const wait = (left: number) => {
        // It looks again even if it was not told: a notice needs memory, and may not come.
        clock = setTimeout(look, left < 0 ? LOOK_AGAIN_MS : Math.min(left, LOOK_AGAIN_MS));
      };
      const look = () => {
        const left = Number(lib().kmip_pool_turn_left_ms(turn));
        if (left === 0) waiter.resolve();
        else wait(left);
      };
      look();
      await waiter.promise;
      const out = keep.cell('p');
      await attemptOff(keep, async (error) => {
        // It rejects only if the call did not start, and then the turn is still of this one.
        const status = await off().kmip_pool_turn_take(turn, out.address, error);
        turn = null;
        return status;
      });
      return out.get('value')!;
    } finally {
      clearTimeout(clock);
      this.#waiting.delete(waiter);
      if (turn !== null) lib().kmip_pool_turn_free(turn);
      told.release();
      drop();
    }
  }

  #clients(): Client[] {
    return [...this.#lent].flatMap((lent) => lent.deref() ?? []);
  }

  /** Fails in a function that a call of one of its clients waits for. */
  #outside(): void {
    this.#life.outside();
    for (const client of this.#clients()) client.life.outside();
  }

  /** A connection of the pool, waiting for one if all are in use (as long as `Options.poolWaitMs`
   * says; past it, a `PoolTimeout`). Closing it gives it back. Not from a function that a call of one
   * of its clients waits for, whose connection could be the one it waits for. */
  async acquire(): Promise<Client> {
    this.#outside();
    return await this.#life.use(async (pool) =>
      this.#lendOpen(await keeping((keep) => this.#turn(pool, keep))),
    );
  }

  /** `Client.waitFor` with the connections of the pool: each *Poll* takes one, and gives it back
   * before the pause. To close the pool stops it. From 2.0.0 on. */
  async waitFor(value: Uint8Array, options: WaitOptions): Promise<PollResponse> {
    this.#outside();
    return await this.#life.use((pool) =>
      keeping((keep) =>
        waitOff(
          value,
          options,
          keep,
          () => this.#life.closed,
          (...given) => off().kmip_pool_wait_for(pool, ...given),
        ),
      ),
    );
  }

  /** The same without waiting for one: null if every connection is in use. */
  tryAcquire(): Promise<Client | null> {
    return this.#life.use(async (pool) => {
      const handle = await keeping(async (keep) => {
        const out = keep.cell('p');
        await attemptOff(keep, (error) => off().kmip_pool_try_acquire(pool, out.address, error));
        return out.get('value');
      });
      return handle === null ? null : this.#lendOpen(handle);
    });
  }

  async #lendOpen(handle: Pointer): Promise<Client> {
    if (this.#life.closed) {
      // Closed while this call opened it.
      await this.#giveBack(handle);
      throw closedPool();
    }
    return this.#lend(handle);
  }

  /** Runs `body` with a connection of the pool, and gives it back when it ends. */
  async use<T>(body: (client: Client) => T | Promise<T>): Promise<T> {
    const client = await this.acquire();
    try {
      return await body(client);
    } finally {
      await client.close();
    }
  }

  /** Sends a request with a connection of the pool, taken for it as `acquire` does and given back at the
   * end: `Client.send`. For several requests one after another, `use`. From 1.5.0 on. */
  async send<R extends Response>(request: Request<R>, call?: Call | null): Promise<R> {
    return await Client.sending(request, call, (body) =>
      this.use((client) => Client.within(client, body)),
    );
  }

  /** How many connections the pool may have, also once it is closed. */
  get size(): number {
    return this.#size;
  }

  /** How many connections nobody is using. One that was closed, after a failure, a cancelled
   * request or each request, counts too: its next request opens it again. 0 once it is closed. */
  get idle(): number {
    return this.#life.count((pool) => lib().kmip_pool_idle(pool));
  }

  /** How many connections the pool has lent and not had back: 0 once the pool is closed. */
  get inUse(): number {
    return this.#life.count((pool) => lib().kmip_pool_in_use(pool));
  }

  /** `Client.validateRequest` for a request that would go through a client of the pool. It needs no
   * connection: it neither opens one nor waits for one, and sends nothing. The request is checked for
   * the version of KMIP the first connection agreed on; before the pool has opened one, for the
   * newest of `Options.versions`. */
  async validateRequest(request: Request<Response>, call?: Call | null): Promise<void> {
    const { operation } = specificationOf(request);
    // Off this thread: it asks the request hook.
    await keeping(async (keep) => {
      const c = requestToC(request, keep).address;
      const given = callToC(call, keep);
      await this.#life.use((pool) =>
        attemptOff(keep, (error) =>
          off().kmip_pool_request_validate(pool, operation, c, given, error),
        ),
      );
    });
  }

  /** `Client.previewRequest` for a request that would go through a client of the pool. Like
   * `validateRequest`, it needs no connection. */
  async previewRequest(request: Request<Response>, call?: Call | null): Promise<string> {
    const { operation } = specificationOf(request);
    return await keeping(async (keep) => {
      const c = requestToC(request, keep).address;
      const given = callToC(call, keep);
      const said = keep.cell('p');
      await this.#life.use((pool) =>
        attemptOff(keep, (error) =>
          off().kmip_pool_request_preview(pool, operation, c, given, said.address, error),
        ),
      );
      return takeText(said.get('value')) ?? '';
    });
  }

  /** Whether `close` was called, or `closeNow`. */
  get closed(): boolean {
    return this.#life.closed;
  }

  /** `close` for who does not wait for the calls under way: they end as they would, and what the pool
   * has is freed then. From now on every other fails with a `StateError`, those of the clients it lent
   * too. `close` after it waits. From 1.6.0 on. */
  closeNow(): void {
    this.#outside();
    this.#life.whileOpen((pool) => lib().kmip_pool_close_now(pool));
    this.close().catch(() => undefined);
  }

  /** Closes the pool: the clients it lent are given back, each after the calls it is in, and an `acquire`
   * that waits fails with a `StateError`. Closing again does nothing more. `closeNow` does not wait. */
  async close(): Promise<void> {
    this.#outside();
    const closed = this.#life.close();
    for (const waiter of this.#waiting) waiter.reject(closedPool());
    await Promise.all(this.#clients().map((client) => client.close()));
    await closed;
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }
}

const closedPool = () => new StateError('the pool is closed');

/** What an `AsyncClient` is made with besides what a pool is. */
/** How many things of the program have a connection. */
interface Kept {
  by: number;
}

interface Taken {
  readonly keeps: Kept;
  readonly kept: Set<Kept>;
  /** What C calls the pool it was taken from, and what holds it. */
  readonly requests: Pointer;
  readonly of: Life;
  readonly giveBack: () => void;
  readonly tls: (() => TlsDetails | null) | undefined;
  /** The client itself. */
  readonly client: Pointer;
}

function letGo(kept: Set<Kept>, keeps: Kept): void {
  keeps.by -= 1;
  if (keeps.by === 0) kept.delete(keeps);
}

/** Checks the signal of a call before anything is made for it: one already aborted ends it here. */
function heed(signal: AbortSignal | null | undefined): void {
  checkSignal(signal);
  throwIfCancelled(signal);
}

/**
 * Connections to one server, at most `size`, for any number of requests at once: each goes through a
 * connection that is free, and all of them advance on one thread of the library (a hundred requests
 * are one thread, not a hundred). It has the methods of `Client`:
 *
 *     const pool = await AsyncPool.connect(options, 4);
 *     const keys = await Promise.all(ids.map((id) => pool.get(id)));
 *     await pool.close();
 *
 * What the options said can be changed while it is used (`addCredential`, `setSettings`, `setTrace`,
 * `setRequestHook`...): a change neither sends anything nor waits, and holds for the requests that
 * take a connection after it.
 *
 * `await pool.acquire()` takes one of its connections, for several requests that go over the same
 * one (`AsyncClient`).
 */
export class AsyncPool extends Daily {
  readonly #life: Life;
  readonly #version: Version;
  readonly #size: number;
  readonly #inFlight = new Set<Promise<unknown>>();
  // As in `Client`.
  readonly #callbacks = new Map<'trace' | 'hook', Callback>();
  readonly #releases: Map<'trace' | 'hook', () => void>;
  /** Whether it has a trace: without one, no request keeps the context it was made in. */
  #traced: boolean;
  /** Until each client taken is back, the trace and the hook of the pool that it has. */
  readonly #has = new Map<Promise<unknown>, readonly Callback[]>();
  /** The pool C cancels the requests of this one in: itself, or the one a client was taken from. */
  readonly #requests: Pointer;
  /** What C calls the client, if it is one that was taken from a pool. */
  readonly #client: Pointer | undefined;
  readonly #lent = new Set<WeakRef<AsyncClient>>();
  /** The connections that the program has, by a client or by data in parts of it. */
  readonly #kept: Set<Kept>;
  readonly #keeps: Kept | undefined;
  /** What the transport of the program says, if it has one. */
  readonly #tls: (() => TlsDetails | null) | undefined;

  /** @internal */
  constructor(
    handle: Pointer,
    given: readonly { readonly release: () => void }[],
    life: { current?: Life | undefined },
    traced = false,
    taken?: Taken,
    tls = taken?.tls,
  ) {
    super();
    this.#tls = tls;
    this.#traced = traced;
    this.#requests = taken?.requests ?? handle;
    this.#client = taken?.client;
    this.#kept = taken?.kept ?? new Set();
    this.#keeps = taken?.keeps;
    const releases = new Map<'trace' | 'hook', () => void>();
    const first = given?.map((each) => each.release);
    keptBy.set(this, given);
    this.#releases = releases;
    this.#life = new Life(
      this,
      handle,
      async (freed) => {
        if (taken === undefined) await off().kmip_async_pool_free(freed);
        else taken.giveBack();
        for (const release of [...first, ...releases.values()]) release();
      },
      taken === undefined ? 'pool' : 'client',
      taken?.of,
    );
    life.current = this.#life;
    this.#version = lib().kmip_async_pool_version(handle);
    this.#size = lib().kmip_async_pool_size(handle);
  }

  static #needed(): void {
    if (!library().has('async')) {
      throw new LibraryError(
        'the KMIPKit library was built without its asynchronous pool',
        'ERR_KMIP_LIBRARY_FEATURE',
      );
    }
  }

  /** A pool of at most `size` connections, the first of which is opened now, to agree with the server
   * on the KMIP version. When `signal` is aborted the opening ends with a `CancelledError`: from
   * 1.6.0 on. */
  static async connect(
    options: Options,
    size: number,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<AsyncPool> {
    AsyncPool.#needed();
    heed(signal);
    const count = number(size, 'size_t', 'size');
    const life = {};
    return await keeping(async (keep) => {
      const { address, callbacks } = optionsToC(options, keep, life);
      const out = keep.cell('p');
      const opening = lib().kmip_async_opening_new();
      const ignoreSignal = whenAborted(signal, () => {
        lib().kmip_async_opening_cancel(opening);
      });
      try {
        await attemptOff(
          keep,
          (error) => off().kmip_async_pool_new(address, count, opening, out.address, error),
          () => signal?.reason as unknown,
        );
      } catch (error) {
        for (const each of callbacks) each.release();
        throw error;
      } finally {
        ignoreSignal();
        lib().kmip_async_opening_free(opening);
      }
      return new AsyncPool(out.get('value')!, callbacks, life, Boolean(options.trace));
    });
  }

  /** A pool that carries its messages through `transport` instead of TLS. `version` is the KMIP
   * version to speak; not given, the server is asked which.
   *
   * It has one connection: its requests go one after the other. The pool cannot open the transport
   * again and sends nothing twice: once an exchange has failed, the transport is closed (its `close`,
   * if it has one) and every later request fails with `ConnectionFailure` without sending anything.
   * Make a new pool over a new transport then. */
  static async over(transport: Transport, version?: Version | null): Promise<AsyncPool> {
    AsyncPool.#needed();
    transportOf(transport);
    const of = spoken(version, 'version');
    const life: { current?: Life } = {};
    const closed = new AbortController();
    const called = callbacksOf({
      // Told, not asked: the thread of the pool goes on, and the answer is
      // given when there is one.
      'kmip_async_transport.exchange': (data: Pointer, length: number, reply: Pointer) => {
        const request = readBytes(data, length) ?? Buffer.alloc(0);
        const exchange = () =>
          keeping((answer) =>
            exchangeWith(transport, request, closed.signal, answer, {
              set: (at, size) => lib().kmip_async_reply_set(reply, at, size),
              fail: (reason) => lib().kmip_async_reply_fail(reply, reason),
              failWith: (status, reason) => lib().kmip_async_reply_fail_with(reply, status, reason),
              failUnsent: (reason) => lib().kmip_async_reply_fail_unsent(reply, reason),
            }),
          );
        void (life.current === undefined ? exchange() : life.current.during(exchange));
      },
      'kmip_async_transport.limit_next_exchange': (timeoutMs: bigint) => {
        tell('Transport.limitNextExchange', () => transport.limitNextExchange?.(Number(timeoutMs)));
      },
      'kmip_async_transport.close': () => {
        closed.abort();
        closeTransport(transport);
      },
    });
    return await keeping(async (keep) => {
      const c = keep
        .struct(ffi.kmip_async_transport)
        .set('user', called.user)
        .set('exchange', called.function('kmip_async_transport.exchange'))
        .set('close', called.function('kmip_async_transport.close'));
      if (transport.limitNextExchange !== undefined) {
        c.set('limit_next_exchange', called.function('kmip_async_transport.limit_next_exchange'));
      }
      const out = keep.cell('p');
      try {
        sayCarried(transport, loose(c));
        const { exchangeTimeoutMs = 0 } = transport;
        const limit = milliseconds(exchangeTimeoutMs, 'int64_t', 'Transport.exchangeTimeoutMs');
        c.set('exchange_timeout_ms', limit);
        const { poolWaitMs } = transport;
        if (present(poolWaitMs))
          c.set('pool_wait_ms', poolWait(poolWaitMs, 'Transport.poolWaitMs'));
        await attemptOff(keep, (error) =>
          off().kmip_async_pool_over(c.address, of, out.address, error),
        );
      } catch (error) {
        called.release();
        throw error;
      }
      const tls = tlsOf(transport, closed.signal);
      return new AsyncPool(out.get('value')!, [called], life, false, undefined, tls);
    });
  }

  // ---- Life --------------------------------------------------------------

  /** `close` for who does not wait: the requests under way end as they would, and what the pool has
   * is freed then; those that wait for a connection fail with a `ConfigurationError`, and are not
   * sent; those made from now on, with a `StateError`. `close` after it waits. From anywhere, a
   * function the pool calls too. From 1.6.0 on. */
  closeNow(): void {
    this.#life.whileOpen((pool) => lib().kmip_async_pool_close_now(pool));
    this.#life.closeInside();
    for (const lent of this.#lent) {
      const client = lent.deref();
      if (client !== undefined) client.#life.closeInside();
    }
  }

  /** Closes the clients taken from it (`acquire`), waits until every request has been answered, and
   * closes the connections. Calls that start meanwhile fail with a `StateError`. Closing again does
   * nothing more. `closeNow` does not wait. */
  async close(): Promise<void> {
    this.#life.outside();
    const closed = this.#life.close();
    await Promise.all([...this.#lent].map(async (lent) => lent.deref()?.close()));
    // Data in parts has every connection: what waits for one would wait for whoever closes this.
    if (this.#kept.size >= this.#size) {
      this.#life.whileOpen((pool) => lib().kmip_async_pool_close_now(pool));
    }
    await closed;
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  /** Whether `close` was called, or `closeNow`. */
  get closed(): boolean {
    return this.#life.closed;
  }

  /** The KMIP version the pool speaks: `versionName` writes it as people do (`'2.1'`).
   * Also after the pool is closed. */
  get version(): Version {
    return this.#version;
  }

  /** What TLS agreed on for the pool's connections: that of the one used last, known from the moment
   * the pool is made. Null when the transport is not TLS. */
  tlsDetails(): TlsDetails | null {
    const { handle } = this.#life;
    if (this.#tls !== undefined) return this.#tls();
    return tlsDetailsOf((...places) => lib().kmip_async_pool_copy_tls_details(handle, ...places));
  }

  /** How many requests the pool has taken and not yet finished with: one may still count for a moment
   * after its promise was settled. For a gauge of the load, not for synchronising: `close` is what
   * waits for every request. 0 once the pool is closed. */
  get inFlight(): number {
    return this.#life.count((pool) => lib().kmip_async_pool_in_flight(pool));
  }

  /** How many connections the pool may have open at once, also once it is closed. */
  get size(): number {
    return this.#size;
  }

  /** How many connections nobody is using. One that was closed, after a failure, a cancelled
   * request or each request, counts too: its next request opens it again. 0 once it is closed. */
  get idle(): number {
    return this.#life.count((pool) => lib().kmip_async_pool_idle(pool));
  }

  /** How many connections are lent to requests running now: 0 once the pool is closed. */
  get inUse(): number {
    return this.#life.count((pool) => lib().kmip_async_pool_in_use(pool));
  }

  // ---- Changing it -------------------------------------------------------

  #change<T>(body: (handle: Pointer, keep: Keep) => T): T {
    const { handle } = this.#life;
    // The getters of what is given may close the pool.
    const release = this.#life.hold();
    try {
      return keepingNow((keep) => body(handle, keep));
    } finally {
      release();
    }
  }

  /** Adds a credential sent with every request from now on: a *Credential* structure, as an item or
   * by its name in `types` (`{ credentialUsernameAndPassword: {...} }`). For one the
   * program gets later, such as a ticket that is renewed; one it has from the start goes in
   * `Options.credentials`. */
  addCredential(credential: Item | CredentialSource): void {
    const given = credentialOf(credential);
    this.#change((handle, keep) => {
      attempt(keep, (error) => lib().kmip_async_pool_add_credential(handle, given.handle, error));
    });
  }

  /** Stops sending a credential added with `addCredential` or given in the options: every one equal
   * to `credential` is removed. Gives whether there was one. */
  removeCredential(credential: Item | CredentialSource): boolean {
    const given = credentialOf(credential);
    return this.#change((handle, keep) => {
      const removed = keep.cell('b');
      attempt(keep, (error) =>
        lib().kmip_async_pool_remove_credential(handle, given.handle, removed.address, error),
      );
      return removed.get('value');
    });
  }

  /** Tells the library one more product the server is, as `Client.addVendor`. */
  addVendor(vendor: Vendor | string): void {
    this.#change((handle, keep) => {
      const c = keep.struct(ffi.kmip_vendor);
      vendorToC(vendor, c, keep);
      attempt(keep, (error) => lib().kmip_async_pool_add_vendor(handle, c.address, error));
    });
  }

  /** Changes the settings from now on, as `Client.setSettings`. */
  setSettings(settings: Settings): void {
    this.#change((handle, keep) => {
      const c = settingsStruct(settings, keep);
      attempt(keep, (error) => lib().kmip_async_pool_set_settings(handle, c, error));
    });
  }

  /** The settings as they are now, as `Client.settings`. */
  settings(): Settings {
    return this.#change((handle, keep) => {
      const c = keep.struct(ffi.kmip_settings);
      attempt(keep, (error) => lib().kmip_async_pool_settings(handle, c.address, error));
      return settingsFromC(c);
    });
  }

  /** Sets the function told what the requests that take a connection from now on do (null: none).
   * Requests sent before may still call the old one until they are answered. From 1.4.0 on it runs in
   * the context (`AsyncLocalStorage`) the request was made in. */
  setTrace(trace: Trace | null): void {
    if (trace !== null) callable(trace, 'the trace');
    this.#replace('trace', trace === null ? null : () => traceCallback(trace));
    this.#traced = trace !== null;
  }

  /** Sets the function asked about the request messages that take a connection from now on
   * (`Options.requestHook`), by `validateRequest` and `previewRequest` too; null stops asking, and
   * every request is sent as the program wrote it. No request is sent unjudged because of the change:
   * one already on a connection is judged by the old one. */
  setRequestHook(hook: RequestHook | null): void {
    if (hook !== null) callable(hook, 'the request hook');
    this.#replace('hook', hook === null ? null : () => hookCallback(hook, () => this.#life));
  }

  #replace(which: 'trace' | 'hook', make: (() => Callback) | null): void {
    this.#change((handle, keep) => {
      const made = make?.() ?? null;
      const set =
        which === 'trace'
          ? lib().kmip_async_pool_set_trace
          : lib().kmip_async_pool_set_request_hook;
      try {
        attempt(keep, (error) => set(handle, made?.function ?? null, made?.user ?? null, error));
      } catch (error) {
        made?.release();
        throw error;
      }
      const before = this.#callbacks.get(which);
      if (made === null) {
        this.#callbacks.delete(which);
        this.#releases.delete(which);
      } else {
        this.#callbacks.set(which, made);
        this.#releases.set(which, made.release);
      }
      if (before !== undefined) this.#letGo(before);
    });
  }

  /** Releases `before`, which was replaced, once nothing can call it: the requests and the checks in
   * progress may, and the clients taken that have it. (Those the pool was made with are let go when
   * it is freed.) Apart, so that what waits does not keep the one that replaced it. */
  #letGo(before: Callback): void {
    const clients = [...this.#has].flatMap(([back, has]) => (has.includes(before) ? back : []));
    void Promise.allSettled([...this.#inFlight, ...clients]).then(() => {
      before.release();
    });
  }

  /** Runs `body`, a call that may use the trace and the hook there are now: `#replace` keeps them
   * until it ends. */
  #use<T>(body: (pool: Pointer) => Promise<T>): Promise<T> {
    const running = this.#life.use(body);
    this.#inFlight.add(running);
    const done = () => this.#inFlight.delete(running);
    running.then(done, done);
    return running;
  }

  // ---- Sending -----------------------------------------------------------

  /** Gives a request to the pool: `prepare` writes it for C and gives what sends it; `read` reads the
   * answer while it is lent. */
  #submit<T>(
    kind: 'kmip_completion' | 'kmip_batch_completion' | 'kmip_async_client_completion',
    prepare: (keep: Keep) => Give,
    read: (answer: Pointer) => T,
    signal: AbortSignal | null | undefined,
  ): Promise<T> {
    heed(signal);
    // That of the program: inside `#use` it would be the pool's.
    const context = this.#traced ? AsyncLocalStorage.snapshot() : undefined;
    // Until the first `await`, this runs before `#submit` returns.
    return this.#use(async (pool) => {
      const { promise, resolve, reject } = Promise.withResolvers<T>();
      const completion = callback(
        kind,
        (status: number, answer: Pointer | null, error: Pointer | null) => {
          // The thread of the pool waits: what is lent is copied.
          try {
            if (status === 0) resolve(read(answer!));
            // One that failed before it was cancelled says why it failed.
            else if (status !== Status.CANCELLED) reject(errorFrom(status, error));
            else reject(errorFrom(status, error, signal?.reason));
          } catch (failed) {
            reject(failed);
          }
        },
      );
      const drop = hold();
      const forget = context === undefined ? undefined : madeIn(completion.user, context);
      let ignoreSignal = () => {};
      try {
        // The library copies what it is given before this returns, and never
        // calls the completion of a request it did not take.
        keepingNow((keep) => {
          const give = prepare(keep);
          // Before the library has the request: after, only its completion frees what it calls. That
          // comes all the same when it is cancelled, soon after, and says so.
          ignoreSignal = whenAborted(signal, () => {
            lib().kmip_async_pool_cancel(this.#requests, completion.user);
          });
          // Again: `prepare` read what is the program's, which may have aborted it.
          throwIfCancelled(signal);
          attempt(keep, (error) => give(pool, completion.function, completion.user, error));
        });
        return await promise;
      } finally {
        drop();
        // The library told every event of the request before its completion.
        forget?.();
        completion.release();
        ignoreSignal();
      }
    });
  }

  protected override async perform<R extends Response>(
    request: Request<R> | (() => Request<R>),
    call: Call | null | undefined,
  ): Promise<R> {
    return await this.send(typeof request === 'function' ? request() : request, call);
  }

  /** Sends a request and gives its response, or a `KmipError`. `call` says what it is sent with
   * besides its fields. */
  async send<R extends Response>(request: Request<R>, call?: Call | null): Promise<R> {
    const { operation, response } = specificationOf(request);
    const Class = response() as unknown as new (values: object) => R;
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const c = requestToC(request, keep).address;
        const given = callToC(call, keep, true);
        return (pool, completion, user, error) =>
          lib().kmip_async_send_with(pool, operation, c, given, completion, user, error);
      },
      (answer) =>
        responseFromC(
          Class,
          readStruct((Class as unknown as typeof Response).SPECIFICATION.struct, answer),
        ),
      call?.signal,
    );
  }

  /** Sends a request and gives the payload of the response as the server wrote it, as
   * `Client.sendRaw`. */
  async sendRaw(request: Request<Response>, call?: Call | null): Promise<Item> {
    const { operation } = specificationOf(request);
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const c = requestToC(request, keep).address;
        const given = callToC(call, keep, true);
        return (pool, completion, user, error) =>
          lib().kmip_async_send_raw(pool, operation, c, given, completion, user, error);
      },
      // The payload is lent for this call: copied.
      (payload) => Item.copyOf(payload)!,
      call?.signal,
    );
  }

  /** `Client.sendOperation` through a connection of the pool: asks for an operation by its number,
   * with a payload the program writes, and gives the payload of the response as the server wrote it.
   * From 1.4.0 on; an operation of KMIP, from 1.5.0 on. */
  async sendOperation(
    operation: number,
    payload: readonly Item[] = [],
    call?: Call | null,
  ): Promise<Item> {
    const code = number(operation, 'uint32_t', 'operation');
    const fields = vendorPayload(payload);
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const c = vendorPayloadToC(fields, keep);
        const given = callToC(call, keep, true);
        return (pool, completion, user, error) =>
          lib().kmip_async_send_operation(pool, code, c, given, completion, user, error);
      },
      // The payload is lent for this call: copied.
      (answer) => Item.copyOf(answer)!,
      call?.signal,
    );
  }

  /** `Client.exchange` through a connection of the pool: sends a message the program encoded itself,
   * in TTLV, as it is, and gives the answer as it is. **The credentials of the pool are not added.**
   * From 1.5.0 on. */
  async exchange(message: Uint8Array, call?: Call | null): Promise<Buffer> {
    const given = bytes(message, 'message');
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        // As in `Client.exchange`.
        const [c, size] = [keep.bytes(given), given.length];
        const of = callToC(call, keep, true);
        return (pool, completion, user, error) =>
          lib().kmip_async_exchange(pool, c, size, of, completion, user, error);
      },
      (lent) => {
        const answer = readStruct(ffi.kmip_bytes, lent);
        return readBytes(answer.get('data'), answer.get('len')) ?? Buffer.alloc(0);
      },
      call?.signal,
    );
  }

  /** Takes a connection of the pool, for several requests that go over the same one, such as those
   * of a session the server ties to its connection:
   *
   *     const client = await pool.acquire();
   *     try {
   *       await client.query({ queryFunctions: [QueryFunction.QUERY_OPERATIONS] });
   *     } finally {
   *       await client.close();
   *     }
   *
   * If all are in use it waits for one, as long as `Options.poolWaitMs` says. `signal` ends the
   * waiting, and loses no connection: a client that was on its way goes back. `get` is the operation
   * *Get* of KMIP. From an `AsyncClient` itself it is an `InvalidArgument`. From 1.5.0 on. */
  async acquire({ signal }: Pick<Call, 'signal'> = {}): Promise<AsyncClient> {
    // Until the client is back the pool is not freed, nor are its trace and its hook let go: the
    // client starts with them.
    const back = Promise.withResolvers<void>();
    const release = this.#life.hold();
    this.#inFlight.add(back.promise);
    const lent: { client?: WeakRef<AsyncClient> } = {};
    const returned = () => {
      this.#inFlight.delete(back.promise);
      this.#has.delete(back.promise);
      this.#lent.delete(lent.client!);
      back.resolve();
      release();
    };
    let client: AsyncClient;
    try {
      client = await this.#submit(
        'kmip_async_client_completion',
        () => (pool, completion, user, error) =>
          lib().kmip_async_pool_acquire(pool, completion, user, error),
        (taken) => {
          const keeps = { by: 1 };
          this.#kept.add(keeps);
          const giveBack = () => {
            lib().kmip_async_client_free(taken);
            letGo(this.#kept, keeps);
            returned();
          };
          const handle = lib().kmip_async_client_pool(taken)!;
          const of = {
            requests: this.#requests,
            of: this.#life,
            giveBack,
            tls: this.#tls,
            client: taken,
            keeps,
            kept: this.#kept,
          };
          // It has one of those of when it was asked for, which wait for it, or these; not later ones.
          this.#has.set(back.promise, [...this.#callbacks.values()]);
          this.#inFlight.delete(back.promise);
          return new AsyncClient(handle, [], {}, this.#traced, of);
        },
        signal,
      );
    } catch (error) {
      returned();
      throw error;
    }
    lent.client = new WeakRef(client);
    this.#lent.add(lent.client);
    if (signal?.aborted === true || this.#life.closed) {
      // It came as the program stopped waiting, or closed the pool.
      await client.close();
      throwIfCancelled(signal);
      throw closedPool();
    }
    return client;
  }

  /** `Client.retire` through a connection of the pool: revokes the object if it is Active, then
   * destroys it. The requests go one after the other on one connection, each in a message of its own.
   * The first that fails is the error, and what was done stays done. `signal` cancels it, as that of
   * a `Call`: the requests it had not sent yet are not sent. */
  async retire(
    uniqueIdentifier: string | Id,
    reason: Item | Given<RevocationReason>,
    state?: State | null,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<DestroyResponse> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const [identifier, given, known] = retireToC(uniqueIdentifier, reason, state, keep);
        return (pool, completion, user, error) =>
          lib().kmip_async_retire(pool, identifier, given, known, completion, user, error);
      },
      (answer) => responseFromC(DestroyResponse, readStruct(ffi.kmip_destroy_response, answer)),
      signal,
    );
  }

  /** `Client.planPurge` through a connection of the pool: it changes nothing. `call.signal` cancels it.
   * From 2.0.0 on. */
  async planPurge(
    uniqueIdentifier: string | Id,
    reason?: Item | Given<RevocationReason> | null,
    call?: Call | null,
  ): Promise<PurgePlan> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const asked = askedToC(uniqueIdentifier, reason, call, keep, true);
        return (pool, completion, user, error) =>
          lib().kmip_async_plan_purge(pool, ...asked, completion, user, error);
      },
      (answer) => new PurgePlan(readStruct(ffi.kmip_purge_plan, answer)),
      call?.signal,
    );
  }

  /** `Client.purge` through a connection of the pool: destroys the object of `plan` and has the server
   * erase all trace of it, **for ever**. Read there what it cannot guarantee. `call.signal` cancels it:
   * no other step is sent, and the `CancelledError` has what was done in `values.done`. From 2.0.0 on. */
  async purge(plan: PurgePlan, call?: Call | null): Promise<Purged> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const [told, sent] = [planOf(plan).toC(keep), callToC(call, keep, true)];
        return (pool, completion, user, error) =>
          lib().kmip_async_purge(pool, told, sent, completion, user, error);
      },
      (answer) => purgedFromC(readStruct(ffi.kmip_purged, answer)),
      call?.signal,
    );
  }

  /** `Client.rotateKey` over one connection of the pool: replaces a key, or a pair by its private key, with
   * a new one that takes its name. `call.signal` cancels it: no other request is sent, and if the *Re-key*
   * had been sent the `CancelledError` has `values.interrupted`, and its text says how to know whether
   * there is a new key. From 2.0.0 on. */
  async rotateKey(key: string | Id, call?: Call | null): Promise<RotatedKey> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const old = idPointer(identifier(key, 'key'), keep, 'key');
        const sent = callToC(call, keep, true);
        return (pool, completion, user, error) =>
          lib().kmip_async_rotate_key(pool, old, sent, completion, user, error);
      },
      (answer) => rotatedFromC(readStruct(ffi.kmip_rotated_key, answer)),
      call?.signal,
    );
  }

  /** `Client.encapsulateAesKey` over one connection of the pool. The `signal` of the call cancels it; what it had
   * made then stays in the server, and its names begin with `kmipkit-kem-`. From 2.0.0 on. */
  async encapsulateAesKey(
    publicKey: string | Id,
    bits: number,
    information: Uint8Array,
    options: SharedKeyOptions = {},
  ): Promise<SharedKey> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const { key, rest } = sharedToC(
          publicKey,
          'publicKey',
          undefined,
          bits,
          information,
          options,
          keep,
          true,
        );
        return (pool, completion, user, error) =>
          lib().kmip_async_encapsulate_aes_key(pool, key, ...rest, completion, user, error);
      },
      (answer) => sharedFromC(readStruct(ffi.kmip_shared_key, answer)),
      options.call?.signal,
    );
  }

  /** `Client.decapsulateAesKey` over one connection of the pool. The `signal` of the call cancels it; what it had
   * made then stays in the server, and its names begin with `kmipkit-kem-`. From 2.0.0 on. */
  async decapsulateAesKey(
    privateKey: string | Id,
    encapsulated: Uint8Array,
    bits: number,
    information: Uint8Array,
    options: SharedKeyOptions = {},
  ): Promise<SharedKey> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const { key, sent, rest } = sharedToC(
          privateKey,
          'privateKey',
          bytes(encapsulated, 'encapsulated'),
          bits,
          information,
          options,
          keep,
          true,
        );
        return (pool, completion, user, error) =>
          lib().kmip_async_decapsulate_aes_key(
            pool,
            key,
            ...sent,
            ...rest,
            completion,
            user,
            error,
          );
      },
      (answer) => sharedFromC(readStruct(ffi.kmip_shared_key, answer)),
      options.call?.signal,
    );
  }

  /** `Client.waitFor` through the pool: each *Poll* takes a connection, and gives it back before the
   * pause. `signal` cancels a *Poll* under way too. From 2.0.0 on. */
  async waitFor(value: Uint8Array, options: WaitOptions): Promise<PollResponse> {
    return await this.#submit(
      'kmip_completion',
      (keep) => {
        const { data, length, wait, call } = waitToC(value, options, keep);
        return (pool, completion, user, error) =>
          lib().kmip_async_wait_for(
            pool,
            data,
            length,
            wait.address,
            call,
            completion,
            user,
            error,
          );
      },
      (answer) => responseFromC(PollResponse, readStruct(ffi.kmip_poll_response, answer)),
      options?.signal,
    );
  }

  /** The parts of a client taken from a pool. @internal */
  protected async parting(
    request: Request<Response>,
    call: Call | null | undefined,
  ): Promise<Line> {
    const parts = await this.#use(() =>
      keeping(async (keep) => {
        const c = requestToC(request, keep).address;
        const given = callToC(call, keep, true);
        const made = keep.cell('p');
        attempt(keep, (error) =>
          lib().kmip_async_parts_new(
            this.#client!,
            specificationOf(request).operation,
            c,
            given,
            made.address,
            error,
          ),
        );
        return await Promise.resolve(made.get('value')!);
      }),
    );
    const [kept, keeps] = [this.#kept, this.#keeps!];
    keeps.by += 1;
    return new AsyncLine(
      parts,
      () => {
        letGo(kept, keeps);
      },
      (prepare, read) => this.#submit('kmip_completion', prepare, read, call?.signal),
      () => {
        this.#life.outside();
      },
    );
  }

  /** An empty batch, to send with its `send`: several requests in one message. */
  batch(options?: BatchOptions): Batch {
    const c = lib().kmip_async_batch_new(this.#life.handle);
    if (c === null) throw new Error('no batch could be made for the pool');
    return new Batch(c, (batch, signal) => this.#sendBatch(batch, signal), options);
  }

  async #sendBatch(batch: Batch, signal: Call['signal']): Promise<BatchResults> {
    heed(signal);
    return await Batch.sending(batch, (c, given) =>
      this.#submit(
        'kmip_batch_completion',
        () => (pool, completion, user, error) =>
          lib().kmip_async_batch_send(pool, c, completion, user, error),
        (results) => readBatch(results, given),
        signal,
      ),
    );
  }

  /** Asks the server what it is and which profile there is for it, as `Client.detectProfile`.
   * `signal` cancels it, as that of a `Call`. */
  async detectProfile({ signal }: Pick<Call, 'signal'> = {}): Promise<DetectedProfile> {
    return await this.#submit(
      'kmip_completion',
      () => (pool, completion, user, error) =>
        lib().kmip_async_detect_profile(pool, completion, user, error),
      (detected) => new DetectedProfile(detected),
      signal,
    );
  }

  /** Whether the server is ready for post-quantum cryptography, as `Client.postQuantumReadiness`, for
   * the connection of the pool that is used. `signal` cancels it, as that of a `Call`. */
  async postQuantumReadiness({ signal }: Pick<Call, 'signal'> = {}): Promise<PostQuantumReadiness> {
    return await this.#submit(
      'kmip_completion',
      () => (pool, completion, user, error) =>
        lib().kmip_async_post_quantum_readiness(pool, completion, user, error),
      (readiness) => new PostQuantumReadiness(readiness),
      signal,
    );
  }

  /** Checks a request as the pool would send it, in the version it speaks, without sending it. It
   * needs no connection: it neither opens one nor waits for one. */
  async validateRequest(request: Request<Response>, call?: Call | null): Promise<void> {
    const { operation } = specificationOf(request);
    heed(call?.signal);
    // Off this thread: it asks the request hook.
    await keeping(async (keep) => {
      const c = requestToC(request, keep).address;
      const given = callToC(call, keep, true);
      await this.#use((pool) =>
        attemptOff(keep, (error) =>
          off().kmip_async_request_validate(pool, operation, c, given, error),
        ),
      );
    });
  }

  /** The message the pool would send for a request, as text without its secrets. Like
   * `validateRequest`, it needs no connection. */
  async previewRequest(request: Request<Response>, call?: Call | null): Promise<string> {
    const { operation } = specificationOf(request);
    heed(call?.signal);
    return await keeping(async (keep) => {
      const c = requestToC(request, keep).address;
      const given = callToC(call, keep, true);
      const said = keep.cell('p');
      await this.#use((pool) =>
        attemptOff(keep, (error) =>
          off().kmip_async_request_preview(pool, operation, c, given, said.address, error),
        ),
      );
      return takeText(said.get('value')) ?? '';
    });
  }
}

/**
 * One connection of an `AsyncPool`, kept for several requests: what `await pool.acquire()` gives. It
 * is a pool of one connection, with every method of one, until `close` gives it back; one that is
 * lost goes back when it is collected. From 1.5.0 on.
 *
 * Its requests go one after the other, however many are sent at once. What is changed on it (a
 * credential, the settings, the trace, the request hook) is its own, and ends when it goes back. If
 * its connection is lost, or a request of it is cancelled half way, the next one opens another: what
 * the server kept of the first, such as a session, is gone. `inFlight` counts the requests of the
 * whole pool. The promise of `close` is kept once its requests in flight end. Closing the pool closes
 * it.
 */
export class AsyncClient extends inParts(AsyncPool) {
  /** @internal */
  override async [BEGIN](request: Request<Response>, call: Call | null | undefined): Promise<Line> {
    return await this.parting(request, call);
  }
}

type Prepare = (keep: Keep) => Give;
type Submit = <T>(prepare: Prepare, read: (answer: Pointer) => T) => Promise<T>;

/** The parts of an `AsyncClient`. */
class AsyncLine implements Line {
  readonly #life: Life;
  readonly #submit: Submit;
  readonly #outside: () => void;

  constructor(parts: Pointer, freed: () => void, submit: Submit, outside: () => void) {
    this.#submit = submit;
    this.#outside = outside;
    const free = (handle: Pointer) => {
      lib().kmip_async_parts_free(handle);
      freed();
      return Promise.resolve();
    };
    this.#life = new Life(this, parts, free, 'data in parts');
  }

  async #send<T>(
    prepare: (parts: Pointer, keep: Keep) => ReturnType<Prepare>,
    read: (answer: Pointer) => T,
  ): Promise<T> {
    return await this.#life.use((parts) => this.#submit((keep) => prepare(parts, keep), read));
  }

  async add(data: Uint8Array, unverified: boolean): Promise<Buffer> {
    const { length } = bytes(data, 'data');
    const c = lib();
    const send = unverified ? c.kmip_async_decrypt_parts_add : c.kmip_async_parts_add;
    return await this.#send((parts, keep) => {
      const given = keep.bytes(data);
      return (_, completion, user, error) => send(parts, given, length, completion, user, error);
    }, pieceOf);
  }

  async addFile(path: string, partSize: bigint): Promise<void> {
    await this.#send((parts, keep) => {
      const given = keep.text(path);
      return (_, completion, user, error) =>
        lib().kmip_async_parts_add_file(parts, given, partSize, completion, user, error);
    }, pieceOf);
  }

  async finish<R extends Response>(response: Made<R>): Promise<R> {
    return await this.#send(
      (parts) => (_, completion, user, error) =>
        lib().kmip_async_parts_finish(parts, completion, user, error),
      (answer) =>
        responseFromC<R>(
          response as never,
          readStruct((response as unknown as typeof Response).SPECIFICATION.struct, answer),
        ),
    );
  }

  shut(): void {
    this.#life.whileOpen((parts) => {
      lib().kmip_async_parts_close(parts);
    });
  }

  async close(): Promise<void> {
    this.#outside();
    await this.#life.close();
  }

  get closed(): boolean {
    return this.#life.closed;
  }
}

/** The bytes the server gave for a part, lent to the completion. */
function pieceOf(answer: Pointer): Buffer {
  const piece = readStruct(ffi.kmip_bytes, answer);
  return readBytes(piece.get('data'), piece.get('len')) ?? Buffer.alloc(0);
}
