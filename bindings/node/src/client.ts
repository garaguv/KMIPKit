// Connections to a server: `Client`.

import type { ServeEnd, State } from './constants.ts';
import { Encoding, Status, Version } from './constants.ts';
import type { Call, Id, Request, Response, Settings, WaitOptions } from './core.ts';
import { SETTINGS } from './core.ts';
import type { BatchOptions, BatchResults } from './batch.ts';
import { Batch, readBatch } from './batch.ts';
import type { Keep } from './convert.ts';
import {
  callToC,
  identifier,
  idPointer,
  keeping,
  loose,
  requestToC,
  settingsToC,
  specificationOf,
  takeResponse,
  vendorPayload,
  vendorPayloadToC,
  waitToC,
} from './convert.ts';
import {
  attempt,
  attemptOff,
  ConfigurationError,
  KmipError,
  LIBRARY_PREFIX,
  withArena,
} from './errors.ts';
import * as ffi from './ffi.ts';
import { BEGIN, inParts } from './in_parts.ts';
import { type SharedKey, type SharedKeyOptions, sharedFromC, sharedToC } from './kem.ts';
import { Item, takeBuffer, takeText } from './item.ts';
import { keptBy, Life, reasonOf, tell, Turns } from './life.ts';
import type { CredentialSource } from './named.ts';
import type { Arena, Callback, Layout, Pointer, Struct } from './native.ts';
import { callback, callbacks as callbacksOf, lib, off, readBytes } from './native.ts';
import { DestroyResponse, PollResponse } from './operations.ts';
import type { Line, Made } from './parts.ts';
import type { Options, RequestHook, Trace, Vendor } from './options.ts';
import { credentialOf, hookCallback, optionsToC, traceCallback, vendorToC } from './options.ts';
import type { DetectedProfile } from './profiles.ts';
import { Daily, takeReadiness } from './daily.ts';
import type { PostQuantumReadiness } from './daily.ts';
import { settingsFromC, takeDetected } from './profiles.ts';
import type { Purged } from './purge.ts';
import { askedToC, planOf, purgedFromC, PurgePlan } from './purge.ts';
import type { RotatedKey } from './rotate.ts';
import { rotatedFromC } from './rotate.ts';
import type { Handler } from './serve.ts';
import { serveWith } from './serve.ts';
import type { Given } from './structure.ts';
import { structured } from './structure.ts';
import type { RevocationReason } from './types.ts';
import { revocationReason } from './types.ts';
import { bytes, callable, fields, kindOf, number, spoken } from './values.ts';

/** What TLS agreed on for a connection (`Client.tlsDetails`, `AsyncPool.tlsDetails`): a program checks with it that a server
 * accepted what was asked of it, such as a post-quantum group (`Options.groups`). */
export interface TlsDetails {
  /** The version, as OpenSSL names it: `'TLSv1.3'`, `'TLSv1.2'`. */
  readonly version: string;
  /** The cipher suite, by its OpenSSL name (`'TLS_AES_256_GCM_SHA384'`). */
  readonly cipherSuite: string | null;
  /** The key exchange group, by its name in the IANA registry of TLS Supported Groups
   * (`'X25519MLKEM768'`, `'x25519'`, `'secp256r1'`), the name `Options.groups` takes; a group without
   * a name there is its number (`'0x11ee'`). Null when the key exchange used no group (TLS 1.2 with
   * RSA key transport or finite-field Diffie-Hellman). */
  readonly group: string | null;
}

/** What `copy`, of the library, writes of one connection: the version, the cipher suite and the group,
 * as texts, which are freed; null without a version. */
export function tlsDetailsOf(
  copy: (version: Pointer, cipherSuite: Pointer, group: Pointer) => boolean,
): TlsDetails | null {
  return withArena((arena) => {
    const [version, suite, group] = [arena.cell('p'), arena.cell('p'), arena.cell('p')];
    copy(version.address, suite.address, group.address);
    const [agreed, cipherSuite, of] = [version, suite, group].map((text) =>
      takeText(text.get('value')),
    );
    return agreed == null
      ? null
      : { version: agreed, cipherSuite: cipherSuite ?? null, group: of ?? null };
  });
}

/**
 * A way of carrying messages of the caller's own (a tunnel, a test double), for `Client.over` and
 * `AsyncPool.over`.
 */
export interface Transport {
  /** Sends one request message (TTLV, or `encoding`) and returns the response message, in the same,
   * or a promise of it. What it throws says there is none; its text is the reason. One runs at a
   * time. A `ConfigurationError` says that nothing was sent, for what the transport finds before it
   * writes anything: the call fails with one whose `nothingWasSent` is true, and the next one uses the
   * transport. From 1.5.0 on.
   *
   * What else it throws is a `ConnectionFailure` of the call, but for the errors of this library that
   * say what else a connection fails of: a `TimeoutFailure`, a `TlsError` (the handshake failed, so
   * that nothing was sent), an `HttpError` and an `InvalidResponse` are those of the call too:
   * `throw new TimeoutFailure(why)`. An error with the code `ETIMEDOUT`, and that of
   * `AbortSignal.timeout`, is a `TimeoutFailure` too. From 1.6.0 on.
   *
   * If its connection is lost it fails, and does not open another by itself: the library cannot see
   * that, and `Client.purge` would destroy an object through a connection on which nobody looked at it.
   *
   * `request` is the whole message, key material included: the package erases its own copies of it,
   * and this one is the transport's, which can erase it (`request.fill(0)`) when it is done. The
   * same holds of what this returns. `signal` is aborted when nobody waits for the answer any more:
   * the exchange of an `AsyncPool` ran out of time or was cancelled, or the pool was closed. */
  exchange(request: Buffer, signal: AbortSignal): Uint8Array | Promise<Uint8Array>;
  /** Called once: when the client is closed, or as soon as an exchange fails (`exchange` threw, or
   * what it returned is not bytes), since a late answer must not be read as the answer to the next
   * request. Bytes that come back keep the transport, even bytes that cannot be read as a
   * response. */
  close?(): unknown;
  /** What the messages are written in: `Encoding.TTLV` if it is not said. With JSON or XML, `exchange`
   * is given that text, and what it returns is read as it: the library translates. Read once, by
   * `over`. From 1.4.0 on. */
  readonly encoding?: Encoding;
  /** What TLS agreed on for the connection the messages travel on, for the `tlsDetails` of the client
   * or the pool. Read each time that is. */
  readonly tlsDetails?: TlsDetails | null;
  /** Called before `exchange` for a call of a `Client` with an `exchangeTimeoutMs` of its own, with
   * what the next exchange, and only that one, may take, in milliseconds; negative is no limit. The
   * transport keeps it: the library cannot interrupt `exchange`. False, or no such method: the call
   * is a `ConfigurationError` and nothing is sent. An `AsyncPool` keeps the time itself (`exchangeTimeoutMs`,
   * without a limit of the call): there it is only told, whatever it returns. From 1.4.0 on; an
   * `AsyncPool`, from 1.5.0. */
  limitNextExchange?(timeoutMs: number): boolean | Promise<boolean>;
  /** How long an exchange of an `AsyncPool` may take if its call does not say
   * (`Call.exchangeTimeoutMs`), in milliseconds: past it the call is a `TimeoutFailure` and the
   * transport is closed. Not given, or 0: 120 seconds; negative: no limit. Read once, by
   * `AsyncPool.over`; a `Client` does not look at it. From 1.6.0 on. */
  readonly exchangeTimeoutMs?: number;
  /** How long a request of an `AsyncPool` waits for the transport while another has it, in
   * milliseconds, as `Options.poolWaitMs`. Not given: until 30 seconds pass without the end of any;
   * negative: no limit; 0: it does not wait. Read once, by `AsyncPool.over`; a `Client` does not look
   * at it. From 2.0.0 on. */
  readonly poolWaitMs?: number;
  /** The largest message `receive` may give, in bytes: a larger one ends `serve`. Read once, by
   * `over`. Not given, or 0: 16 MiB. From 1.5.0 on. */
  readonly maxMessageSize?: number;
  /** The deepest nesting of what `receive` gives. Not given, or 0: 64 levels. As
   * `maxMessageSize`. */
  readonly maxDepth?: number;
  /** The most items of what `receive` gives, counting each structure and each field. Not given, or
   * 0: 262,144, or one for each 64 bytes of `maxMessageSize` if that is more. As `maxMessageSize`.
   * From 1.6.0 on. */
  readonly maxMessageItems?: number;
  /** Waits for the next request message of the server, for `Client.serve`; null if it closed the
   * connection. `serve` needs this and `reply`, and is a `ConfigurationError` without them; what
   * either throws ends it with a `ConnectionFailure` that says its text. From 1.4.0 on. */
  receive?(): Uint8Array | null | Promise<Uint8Array | null>;
  /** Sends the response to the request just received. `response` is the transport's, as the `request`
   * of `exchange`. From 1.4.0 on. */
  reply?(response: Buffer): void | Promise<void>;
}

const SETTING_FIELDS: ReadonlySet<string> = new Set(SETTINGS);

/** A `kmip_settings`, each value checked. */
export function settingsStruct(settings: Settings, keep: Keep): Pointer {
  const c = keep.struct(ffi.kmip_settings);
  settingsToC(loose(c), fields(settings, SETTING_FIELDS, 'the settings'), 'Settings');
  return c.address;
}

/** The arguments of `retire` as C takes them. */
export function retireToC(
  uniqueIdentifier: string | Id,
  why: Item | Given<RevocationReason>,
  state: State | null | undefined,
  keep: Keep,
): [Pointer, Pointer, number] {
  const named = identifier(uniqueIdentifier, 'uniqueIdentifier');
  const { reason } = structured({ reason: why }, { reason: revocationReason }) as {
    reason: unknown;
  };
  if (!(reason instanceof Item)) {
    throw new TypeError(`reason is an Item (a Revocation Reason), not ${kindOf(reason)}`);
  }
  const known = state === undefined || state === null ? 0 : number(state, 'uint32_t', 'state');
  if (known === 0 && typeof state === 'number') {
    throw new RangeError('state is a State, not 0: leave it out to read it from the server');
  }
  return [idPointer(named, keep, 'uniqueIdentifier'), keep.item(reason), known];
}

/** Waits with `send`, a function of C, on another thread, until `stop` says so. */
export async function waitOff(
  value: Uint8Array,
  options: WaitOptions,
  keep: Keep,
  stop: () => boolean,
  send: (...given: [Pointer, number, Pointer, Pointer | null, Pointer, Pointer]) => Promise<number>,
): Promise<PollResponse> {
  const { data, length, wait, call, signal } = waitToC(value, options, keep);
  const asked = callback('kmip_wait.stop', () => (signal?.aborted === true || stop() ? 1 : 0));
  wait.set('stop', asked.function).set('stop_user', asked.user);
  const answer = keep.struct(ffi.kmip_poll_response);
  try {
    await attemptOff(keep, (error) =>
      send(data, length, wait.address, call, answer.address, error),
    );
    return takeResponse(PollResponse, answer);
  } finally {
    asked.release();
  }
}

/** `transport`, or an error if it cannot be one. */
export function transportOf(transport: Transport): Transport {
  if (typeof transport !== 'object' || transport === null) {
    throw new TypeError(`a transport is an object, not ${kindOf(transport)}`);
  }
  callable(transport.exchange, 'Transport.exchange');
  return transport;
}

/** Runs one exchange of a transport, and gives C a copy of the answer, erased after, or why there is
 * none. */
export async function exchangeWith(
  transport: Transport,
  request: Buffer,
  signal: AbortSignal,
  keep: Keep,
  give: {
    set(at: Pointer, length: number): void;
    fail(reason: Pointer): void;
    failWith(status: number, reason: Pointer): void;
    failUnsent(reason: Pointer): void;
  },
): Promise<void> {
  try {
    const answer = bytes(
      await transport.exchange(request, signal),
      'what Transport.exchange returns',
    );
    give.set(keep.bytes(answer), answer.length);
  } catch (error) {
    const said = reasonOf(error);
    if (error instanceof KmipError) {
      const reason = keep.text(
        said.startsWith(LIBRARY_PREFIX) ? said.slice(LIBRARY_PREFIX.length) : said,
      );
      if (error instanceof ConfigurationError) give.failUnsent(reason);
      else give.failWith(error.kind, reason);
    } else if (isTimeout(error)) {
      give.failWith(Status.TIMEOUT, keep.text(said));
    } else {
      give.fail(keep.text(said));
    }
  }
}

/** Whether it is a time-out of the platform: of a socket, or of `AbortSignal.timeout`. */
function isTimeout(error: unknown): boolean {
  const { code, name } = (error ?? {}) as { code?: unknown; name?: unknown };
  return code === 'ETIMEDOUT' || name === 'TimeoutError';
}

/** What a transport says of itself, in its C structure. */
export function sayCarried(transport: Transport, c: ReturnType<typeof loose>): void {
  const { encoding = Encoding.TTLV } = transport;
  if (encoding !== Encoding.TTLV) {
    c.set('encoding', number(encoding, 'uint32_t', 'Transport.encoding'));
  }
}

/** What a transport says of its TLS, until it is closed. Asked here: C would ask on the thread that
 * waits for it. */
export function tlsOf(transport: Transport, closed: AbortSignal): () => TlsDetails | null {
  return () => (closed.aborted ? null : (transport.tlsDetails ?? null));
}

/** Closes a transport: nothing waits for it. */
export function closeTransport(transport: Transport): void {
  if (typeof transport.close === 'function') {
    tell('Transport.close', () => transport.close?.());
  }
}

/**
 * A connection to a KMIP server.
 *
 * Made with `Client.connect(options)`, lent by a `Pool` (`pool.acquire()`), or over a transport of the
 * caller's (`Client.over(transport)`). Closed with `close()`, or at the end of the block of an `await
 * using`:
 *
 *     const client = await Client.connect({ host: 'kms.example.com', caFile: 'ca.pem' });
 *     try {
 *       const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT);
 *     } finally {
 *       await client.close();
 *     }
 *
 * Every operation is a method that takes the arguments of the Rust client's call first, for those it
 * has a shortcut for (`client.get(id)`, `client.createAesKey(256, KeyPurpose.ENCRYPT)`), and the other fields of its
 * request in an object (`client.get(id, { keyFormatType })`); `send` sends any request object. Each
 * gives a promise of the response, or of a `KmipError`.
 *
 * It sends one request at a time: calls made while one is in progress wait for their turn. For
 * several at once, an `AsyncPool` or a `Pool`. Nothing waits on the thread of JavaScript.
 */
export class Client extends inParts(Daily) {
  readonly #life: Life;
  readonly #turns = new Turns();
  readonly #version: Version;
  /** What the transport of the program says, if it has one. */
  readonly #tls: (() => TlsDetails | null) | undefined;
  // The trace and the hook set since it was made.
  readonly #callbacks = new Map<'trace' | 'hook', Callback>();
  readonly #releases: Map<'trace' | 'hook', () => void>;

  /** @internal */
  constructor(
    handle: Pointer,
    given: {
      callbacks?: readonly { readonly release: () => void }[];
      free?: (handle: Pointer) => Promise<unknown>;
      tls?: () => TlsDetails | null;
    } = {},
  ) {
    super();
    this.#tls = given.tls;
    const made = given.callbacks ?? [];
    const releases = new Map<'trace' | 'hook', () => void>();
    const first = made.map((each) => each.release);
    const free = given.free ?? ((freed: Pointer) => off().kmip_client_free(freed));
    keptBy.set(this, made);
    this.#releases = releases;
    this.#life = new Life(
      this,
      handle,
      async (freed) => {
        try {
          await free(freed);
        } finally {
          for (const release of [...first, ...releases.values()]) release();
        }
      },
      'client',
    );
    this.#version = lib().kmip_client_version(handle);
  }

  /** Connects to a server and agrees with it on the KMIP version. */
  static async connect(options: Options): Promise<Client> {
    return await keeping(async (keep) => {
      const { address, callbacks } = optionsToC(options, keep);
      const out = keep.cell('p');
      try {
        await attemptOff(keep, (error) => off().kmip_connect(address, out.address, error));
      } catch (error) {
        for (const each of callbacks) each.release();
        throw error;
      }
      return new Client(out.get('value')!, { callbacks });
    });
  }

  /** A client that carries its messages through `transport` instead of TLS. `version` is the KMIP
   * version to speak; not given, the server is asked which.
   *
   * The client cannot open the transport again and sends nothing twice: once an exchange has failed,
   * the transport is closed (its `close`, if it has one) and every later call fails with
   * `ConnectionFailure` without sending anything. Make a new client over a new transport then. */
  static async over(transport: Transport, version?: Version | null): Promise<Client> {
    transportOf(transport);
    const of = spoken(version, 'version');
    return await keeping(async (keep) => {
      const c = keep.struct(ffi.kmip_transport);
      const closed = new AbortController();
      const called = callbacksOf({
        'kmip_transport.exchange': (data: Pointer, length: number, reply: Pointer) =>
          keeping(async (answer) => {
            const request = readBytes(data, length) ?? Buffer.alloc(0);
            await exchangeWith(transport, request, closed.signal, answer, {
              set: (at, size) => lib().kmip_reply_set(reply, at, size),
              fail: (reason) => lib().kmip_reply_fail(reply, reason),
              failWith: (status, reason) => lib().kmip_reply_fail_with(reply, status, reason),
              failUnsent: (reason) => lib().kmip_reply_fail_unsent(reply, reason),
            });
          }),
        'kmip_transport.close': () => {
          // What listens to the signal, which nobody waits for.
          tell('Transport.close', () => {
            closed.abort();
          });
          closeTransport(transport);
        },
        'kmip_transport.limit_next_exchange': async (timeoutMs: bigint) => {
          try {
            return (await transport.limitNextExchange?.(Number(timeoutMs))) === true ? 1 : 0;
          } catch {
            return 0;
          }
        },
        'kmip_transport.receive': (reply: Pointer) =>
          keeping(async (asked) => {
            try {
              const request = await transport.receive?.();
              if (request === null || request === undefined) return;
              const message = bytes(request, 'what Transport.receive returns');
              lib().kmip_reply_set(reply, asked.bytes(message), message.length);
            } catch (error) {
              lib().kmip_reply_fail(reply, asked.text(reasonOf(error)));
            }
          }),
        'kmip_transport.reply': (data: Pointer, length: number, failure: Pointer) =>
          keeping(async (answered) => {
            try {
              await transport.reply?.(readBytes(data, length) ?? Buffer.alloc(0));
            } catch (error) {
              lib().kmip_reply_fail(failure, answered.text(reasonOf(error)));
            }
          }),
      });
      c.set('user', called.user)
        .set('exchange', called.function('kmip_transport.exchange'))
        .set('close', called.function('kmip_transport.close'));
      if (transport.limitNextExchange !== undefined) {
        c.set('limit_next_exchange', called.function('kmip_transport.limit_next_exchange'));
      }
      if (transport.receive !== undefined && transport.reply !== undefined) {
        c.set('receive', called.function('kmip_transport.receive')).set(
          'reply',
          called.function('kmip_transport.reply'),
        );
      }
      const out = keep.cell('p');
      try {
        sayCarried(transport, loose(c));
        for (const [name, field] of [
          ['maxMessageSize', 'max_message_size'],
          ['maxDepth', 'max_depth'],
          ['maxMessageItems', 'max_message_items'],
        ] as const) {
          c.set(field, number(transport[name] ?? 0, 'size_t', `Transport.${name}`));
        }
        await attemptOff(keep, (error) =>
          off().kmip_client_over(c.address, of, out.address, error),
        );
      } catch (error) {
        called.release();
        throw error;
      }
      return new Client(out.get('value')!, {
        callbacks: [called],
        tls: tlsOf(transport, closed.signal),
      });
    });
  }

  // ---- Life --------------------------------------------------------------

  /** Closes the connection, or gives it back to its pool, after the calls in progress. Closing again
   * does nothing more: every `close` ends when it is closed. */
  close(): Promise<void> {
    return this.#life.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  /** Whether `close` was called. */
  get closed(): boolean {
    return this.#life.closed;
  }

  /** The KMIP version the client speaks: `versionName` writes it as people do (`'2.1'`).
   * Also after the client is closed. */
  get version(): Version {
    return this.#version;
  }

  /** @internal */
  get life(): Life {
    return this.#life;
  }

  /** `client.#call`, for the rest of the package and `kmipkit-agility`. @internal */
  static within<T>(
    client: Client,
    body: (handle: Pointer, keep: Keep) => T | Promise<T>,
  ): Promise<T> {
    return client.#call(body);
  }

  /** Gives `client` to another library of KMIPKit, which closes it: `take` is given its `kmip_relay`,
   * for as long as it runs. To the program it is closed from here on. @internal */
  static relay(client: Client, arena: Arena, take: (relay: Pointer) => void): void {
    const { handle, free } = client.#life.take();
    const relay = arena.struct(ffi.kmip_relay);
    const closed = (): void => {
      // It keeps the client, and so what C calls for it, until here.
      keptBy.delete(client);
      free().catch(() => undefined);
    };
    try {
      attempt(arena, (error) => lib().kmip_client_relay(handle, relay.address, error));
    } catch (error) {
      closed();
      throw error;
    }
    const made = callback('kmip_relay.close', () => {
      made.release();
      closed();
    });
    relay.set('close', made.function).set('close_user', made.user);
    take(relay.address);
  }

  /** Makes a call, once those before it have ended. */
  async #call<T>(body: (handle: Pointer, keep: Keep) => T | Promise<T>): Promise<T> {
    return await this.#life.use(
      async (handle) =>
        await this.#turns.take(async () => await keeping(async (keep) => await body(handle, keep))),
    );
  }

  /** What TLS agreed on for the connection this client has open: the version, the cipher suite and
   * the key exchange group. Over HTTPS, those of the last connection opened; with a connection for
   * each request, those of the last one closed after its request. Null when no connection is open
   * (after a failure, until the next request opens another). */
  tlsDetails(): Promise<TlsDetails | null> {
    const tls = this.#tls;
    if (tls !== undefined) return this.#call(tls);
    return this.#call((handle) =>
      tlsDetailsOf((...places) => lib().kmip_client_copy_tls_details(handle, ...places)),
    );
  }

  // ---- Changing it -------------------------------------------------------

  /** Adds a credential sent with every request from now on: a *Credential* structure, as an item or
   * by its name in `types` (`{ credentialUsernameAndPassword: {...} }`). For one the
   * program gets once connected, such as the ticket of a *Login*; one it has from the start goes in
   * `Options.credentials`. */
  async addCredential(credential: Item | CredentialSource): Promise<void> {
    const given = credentialOf(credential).clone();
    try {
      await this.#call((handle, keep) => {
        attempt(keep, (error) => lib().kmip_client_add_credential(handle, given.handle, error));
      });
    } finally {
      given.dispose();
    }
  }

  /** Stops sending a credential added with `addCredential` or given in the options: every one equal
   * to `credential` is removed. Gives whether there was one. For the ticket of a *Login* after
   * *Logout*, or a credential that changed. */
  async removeCredential(credential: Item | CredentialSource): Promise<boolean> {
    const given = credentialOf(credential).clone();
    try {
      return await this.#call((handle, keep) => {
        const removed = keep.cell('b');
        attempt(keep, (error) =>
          lib().kmip_client_remove_credential(handle, given.handle, removed.address, error),
        );
        return removed.get('value');
      });
    } finally {
      given.dispose();
    }
  }

  /** Tells the library one more product the server is, so that a request using something its version
   * does not have fails without being sent. From now on every exchange also writes and reads the
   * product's names in JSON and XML, as a vendor of `Options.vendors` does from the start. */
  addVendor(vendor: Vendor | string): Promise<void> {
    return this.#call((handle, keep) => {
      const c = keep.struct(ffi.kmip_vendor);
      vendorToC(vendor, c, keep);
      attempt(keep, (error) => lib().kmip_client_add_vendor(handle, c.address, error));
    });
  }

  /** Changes the settings from now on: what `settings` says over what there was (the `Options`, their
   * profile, and what was told since); what it does not say stays as it was, and a `Call` still comes
   * first. They hold for the connections opened later too. On a client lent by a `Pool` they last
   * until it is given back. */
  setSettings(settings: Settings): Promise<void> {
    return this.#call((handle, keep) => {
      const c = settingsStruct(settings, keep);
      attempt(keep, (error) => lib().kmip_client_set_settings(handle, c, error));
    });
  }

  /** The settings as they are now: what was told and, where nothing was, what the profile says. What
   * neither says is left out: it is the standard. */
  settings(): Promise<Settings> {
    return this.#call((handle, keep) => {
      const c = keep.struct(ffi.kmip_settings);
      attempt(keep, (error) => lib().kmip_client_settings(handle, c.address, error));
      return settingsFromC(c);
    });
  }

  /** Sets the function told what the client does from now on (null: none). A client lent by a pool
   * gets the pool's back when it is given back. */
  async setTrace(trace: Trace | null): Promise<void> {
    if (trace !== null) callable(trace, 'the trace');
    await this.#replace('trace', () => (trace === null ? null : traceCallback(trace)));
  }

  /** Sets the function asked about every request message from now on (`Options.requestHook`); null
   * stops asking, and every request is sent as the program wrote it. A client lent by a pool gets the
   * pool's back when it is given back. */
  async setRequestHook(hook: RequestHook | null): Promise<void> {
    if (hook !== null) callable(hook, 'the request hook');
    await this.#replace('hook', () => (hook === null ? null : hookCallback(hook)));
  }

  #replace(which: 'trace' | 'hook', make: () => Callback | null): Promise<void> {
    return this.#call((handle, keep) => {
      const made = make();
      const set =
        which === 'trace' ? lib().kmip_client_set_trace : lib().kmip_client_set_request_hook;
      try {
        attempt(keep, (error) => set(handle, made?.function ?? null, made?.user ?? null, error));
      } catch (error) {
        made?.release();
        throw error;
      }
      // The one before may go: this is the client's turn, so the library is
      // not in it, and no longer has it.
      this.#releases.get(which)?.();
      if (made === null) {
        this.#callbacks.delete(which);
        this.#releases.delete(which);
      } else {
        this.#callbacks.set(which, made);
        this.#releases.set(which, made.release);
      }
    });
  }

  // ---- Sending -----------------------------------------------------------

  protected override async perform<R extends Response>(
    request: Request<R> | (() => Request<R>),
    call: Call | null | undefined,
  ): Promise<R> {
    return await this.send(typeof request === 'function' ? request() : request, call);
  }

  /** Sends a request and gives its response, or a `KmipError`. `call` says what it is sent with
   * besides its fields. */
  override send<R extends Response>(request: Request<R>, call?: Call | null): Promise<R> {
    return Client.sending(request, call, (body) => this.#call(body));
  }

  /** Sends a request with the client that `run` gives, the one of a pool when there is one.
   * @internal */
  static async sending<R extends Response>(
    request: Request<R>,
    call: Call | null | undefined,
    run: (body: (handle: Pointer) => Promise<R>) => Promise<R>,
  ): Promise<R> {
    const { operation, response } = specificationOf(request);
    return await keeping(async (keep) => {
      // Read now, not when its turn comes: the program may change it after.
      const c = requestToC(request, keep).address;
      const given = callToC(call, keep);
      return await run(async (handle) => {
        const Class = response() as unknown as new (values: object) => R;
        const answer = keep.struct((Class as unknown as typeof Response).SPECIFICATION.struct);
        await attemptOff(keep, (error) =>
          off().kmip_send_with(handle, operation, c, given, answer.address, error),
        );
        return takeResponse(Class, answer);
      });
    });
  }

  async #given<T>(
    request: Request<Response>,
    call: Call | null | undefined,
    body: (handle: Pointer, request: Pointer, call: Pointer | null, keep: Keep) => Promise<T>,
  ): Promise<T> {
    return await keeping(async (keep) => {
      const c = requestToC(request, keep).address;
      const given = callToC(call, keep);
      return await this.#call((handle) => body(handle, c, given, keep));
    });
  }

  /** Sends a request and gives the payload of the response as the server wrote it, as an item, without
   * reading it: to see what a server that does not follow KMIP answered.
   *
   * Nothing is taken out of the payload or rewritten: `UnreadableAttributes.KEEP` does not set
   * attributes apart here, whether the call, the connection or its profile says it; the settings of
   * JSON and XML still say how the message is written and read. An answer that is not a message it can
   * read is an `InvalidResponse`, as for `send`, which keeps its start in `KmipError.unreadAnswer` if
   * `keepUnreadAnswer` says so. */
  async sendRaw(request: Request<Response>, call?: Call | null): Promise<Item> {
    const { operation } = specificationOf(request);
    return await this.#given(request, call, async (handle, c, given, keep) => {
      const payload = keep.cell('p');
      await attemptOff(keep, (error) =>
        off().kmip_send_raw(handle, operation, c, given, payload.address, error),
      );
      return Item.own(payload.get('value'));
    });
  }

  /** Asks for an operation by its number, with a payload the program writes itself: `operation` is
   * one of a vendor, 0x80000000 to 0x8FFFFFFF, which KMIP does not define, or, from 1.5.0 on,
   * one of KMIP (`Operation.GET`), for a field that its own method does not have; `payload` has the
   * fields of its *Request Payload*, in order. Gives the payload of the response as the server wrote
   * it, a *Response Payload* item.
   *
   * It is a call as any other: the version, the credentials and the header of the connection, with
   * what `call` says, its errors, its trace. The fields are sent as given: the library checks none of
   * them. An operation of KMIP is sent again (`Options.retry`), and its answer compared with the
   * object it named (`identifierCheck`), as its own method does. The library cannot know what one of
   * a vendor does, so that is only sent again if nothing of it had been sent. A number of neither, or
   * an operation the version of the connection does not have, is an `InvalidRequest`, and nothing is
   * sent. */
  async sendOperation(
    operation: number,
    payload: readonly Item[] = [],
    call?: Call | null,
  ): Promise<Item> {
    const code = number(operation, 'uint32_t', 'operation');
    const given = vendorPayload(payload);
    return await keeping(async (keep) => {
      const c = vendorPayloadToC(given, keep);
      const of = callToC(call, keep);
      return await this.#call(async (handle) => {
        const answer = keep.cell('p');
        await attemptOff(keep, (error) =>
          off().kmip_send_operation(handle, code, c, of, answer.address, error),
        );
        return Item.own(answer.get('value'));
      });
    });
  }

  /** Sends a whole request message that the program encoded itself, in TTLV, through the connection
   * of the client, and gives the answer in TTLV, whatever it says: to send again a message that was
   * kept, or to see what a server does with one that is not valid.
   *
   * **The credentials of the client are not added**, nor anything of its header: the message is sent
   * as it is, and the library does not check it. A refusal of the server is an answer as any other. A
   * connection in JSON or XML translates both. The limits of time and size of the connection hold, a
   * lost one is opened again, and the trace is told. The message is never sent again once it may have
   * reached the server. The request hook is shown it, and lets it go or refuses it: with one that
   * would add fields it is not sent (`Refused`). Of `call`, only the time limit and the settings of
   * JSON and XML are for it: anything else is an `InvalidRequest`, and nothing is sent. From 1.5.0
   * on. */
  async exchange(message: Uint8Array, call?: Call | null): Promise<Buffer> {
    const given = bytes(message, 'message');
    return await keeping(async (keep) => {
      // The length of the copy: the view may be of a buffer that changes its size.
      const [c, size] = [keep.bytes(given), given.length];
      const of = callToC(call, keep);
      return await this.#call(async (handle) => {
        const answer = keep.struct(ffi.kmip_buffer);
        await attemptOff(keep, (error) =>
          off().kmip_client_exchange(handle, c, size, of, answer.address, error),
        );
        return takeBuffer(answer);
      });
    });
  }

  /** Checks, without sending anything, everything about a request that needs no server: the same
   * checks `send` makes first. Fails with the `KmipError` sending would. */
  async validateRequest(request: Request<Response>, call?: Call | null): Promise<void> {
    const { operation } = specificationOf(request);
    await this.#given(request, call, (handle, c, given, keep) =>
      attemptOff(keep, (error) => off().kmip_request_validate(handle, operation, c, given, error)),
    );
  }

  /** The whole message `send` would send, as text without the values that may be secret. Nothing is
   * sent. */
  async previewRequest(request: Request<Response>, call?: Call | null): Promise<string> {
    const { operation } = specificationOf(request);
    return await this.#given(request, call, async (handle, c, given, keep) => {
      const said = keep.cell('p');
      await attemptOff(keep, (error) =>
        off().kmip_request_preview(handle, operation, c, given, said.address, error),
      );
      return takeText(said.get('value')) ?? '';
    });
  }

  /** An empty batch, to send with its `send`: several requests in one message. */
  batch(options?: BatchOptions): Batch {
    const c = lib().kmip_batch_new(this.#life.handle);
    if (c === null) throw new Error('no batch could be made for the client');
    return new Batch(c, (batch, signal) => this.#sendBatch(batch, signal), options);
  }

  async #sendBatch(batch: Batch, signal: Call['signal']): Promise<BatchResults> {
    return this.#call((_, keep) => {
      callToC({ signal }, keep); // Refuses it: nothing interrupts a request of a client.
      return Batch.sending(batch, async (c, given) => {
        const results = keep.cell('p');
        await attemptOff(keep, (error) => off().kmip_batch_send(c, results.address, error));
        const answered = results.get('value')!;
        try {
          return readBatch(answered, given);
        } finally {
          lib().kmip_batch_results_free(answered);
        }
      });
    });
  }

  /**
   * Revokes the object if it is Active, then destroys it: what a program does to take an object out of
   * use whatever state it is in. A convenience of this library over standard operations, not an
   * operation of KMIP (Rust: `client.retire(id, reason)`).
   *
   * KMIP destroys an object only in the Pre-Active or Deactivated state (KMIP 2.1 6.1.15), and a
   * Compromised one becomes Destroyed Compromised (the state model, 4.57), so an Active object must be
   * revoked first; and a server may refuse to revoke an object that is not Active (Cosmian KMS 5.30.0
   * refuses it for a Pre-Active one, unless the reason is a compromise). So it sends, in this order,
   * each in a message of its own:
   *
   * 1. *Get Attributes* of the object's *State*, unless `state` gives it. Only the state is read: an
   *    attribute of the answer that cannot be read is set aside (`UnreadableAttributes.KEEP`) whatever
   *    the options say;
   * 2. only if the state is *Active*, *Revoke* with `reason` (`revocationReason(code)`); in KMIP 3.0,
   *    where *Revoke* always makes the object Compromised (6.1.51), *Deactivate* unless `reason` is a
   *    compromise, with the message of `reason` or the name of its code;
   * 3. *Destroy*, whose response it gives.
   *
   * The object is any string or, in KMIP 3.0, an `Id` that is a *Reference* or a *Name*. A place in a
   * batch (`Id.placeholder()`, `Id.index(n)`) names nothing here, and is an `InvalidRequest`.
   *
   * An object whose state the server does not give is destroyed without revoking it. The first request
   * that fails is the error, and what was done stays done: an object revoked and not destroyed is
   * Deactivated (or Compromised, as `reason` says).
   */
  async retire(
    uniqueIdentifier: string | Id,
    reason: Item | Given<RevocationReason>,
    state?: State | null,
  ): Promise<DestroyResponse> {
    return await keeping(async (keep) => {
      const [identifier, given, known] = retireToC(uniqueIdentifier, reason, state, keep);
      return this.#call(async (handle) => {
        const answer = keep.struct(ffi.kmip_destroy_response);
        await attemptOff(keep, (error) =>
          off().kmip_retire(handle, identifier, given, known, answer.address, error),
        );
        return takeResponse(DestroyResponse, answer);
      });
    });
  }

  /** Says what `purge` would do to the object, and changes nothing: it reads who the server is, what it
   * does and what the object is (Rust: `client.plan_purge(id, reason)`).
   *
   *     const plan = await client.planPurge(key);
   *     console.log(String(plan));
   *     if (yes) console.log((await client.purge(plan)).confirmed);
   *
   * The steps depend on the *State*: *Deactivate* if it is *Active*, or *Revoke* if `reason`
   * (`revocationReason(code)`) is a compromise; *Destroy*, unless it is destroyed already; and
   * *Obliterate*. The reason is sent only with the first. `call` says what each request is sent with:
   * settings, a time limit and fields of the header.
   *
   * KMIP 3.0 only: before it there is no *Obliterate*, and it is an `InvalidRequest` with nothing sent;
   * so is a server that does not list one of the steps in its *Query*. A type, a state, a date or a name
   * that the server does not say, or that cannot be read, is an `InvalidResponse`. From 2.0.0 on. */
  async planPurge(
    uniqueIdentifier: string | Id,
    reason?: Item | Given<RevocationReason> | null,
    call?: Call | null,
  ): Promise<PurgePlan> {
    return await this.#filled(
      ffi.kmip_purge_plan,
      (keep) => {
        const asked = askedToC(uniqueIdentifier, reason, call, keep, false);
        return (handle, answer, error) => off().kmip_plan_purge(handle, ...asked, answer, error);
      },
      (answer) => new PurgePlan(answer),
    );
  }

  /** Destroys the object of `plan` and has the server erase all trace of it, **for ever**: the steps of
   * the plan, all of them and no other (Rust: `client.purge(&plan)`).
   *
   * Before the first it reads again who the server is and what the object is. If anything is not as in
   * the plan (another server or version, another state, a name that it did not have, no such object), it
   * is a `PlanChanged`, and nothing was touched. Every step is sent once. If one is refused or has no
   * answer no other is sent, and the error has `values.interrupted`, with what was done and whether it is
   * sure in `values.done`. After either, make another plan.
   *
   * **KMIP has no request that compares and destroys.** Between the last reading and *Destroy* there is
   * a moment in which another program can begin to use the object, or give it a name, and it is destroyed
   * all the same; or put another in its place with the same identifier, and then that one is. While a
   * purge runs, nobody else should change the object.
   *
   * **What only the object opens is lost**: data, and every key that was wrapped with it, which KMIP
   * does not list. The audit log and the backups of the server stay, and so do the links of other objects to it, the
   * keys derived from it and the copies given out or wrapped. From 2.0.0 on. */
  async purge(plan: PurgePlan, call?: Call | null): Promise<Purged> {
    return await this.#filled(
      ffi.kmip_purged,
      (keep) => {
        const [told, sent] = [planOf(plan).toC(keep), callToC(call, keep)];
        return (handle, answer, error) => off().kmip_purge(handle, told, sent, answer, error);
      },
      purgedFromC,
    );
  }

  /** Replaces a key with a new one of the same kind, which takes its name: a symmetric key with
   * *Re-key*, and a pair, by its private key, with *Re-key Key Pair* (Rust: `client.rotate_key(key)`).
   *
   *     const rotated = await client.rotateKey(Id.byName('payments'));
   *     for (const problem of rotated.problems) console.warn(problem.message);
   *
   * `key` is an identifier, or an `Id.byName`: then the library looks for the one *Active* key with that
   * name, in every version of KMIP, and it is an error if there is none or more than one. `call` says what
   * each request is sent with: settings, a time limit and fields of the header.
   *
   * Before anything changes it reads the key. It is a `Refused`, and nothing was done, if it is not
   * *Active*; if it was replaced already, and then the error says by which key; if it is neither a
   * symmetric key nor the private key of a pair; or if the new key could not protect data, since *Re-key*
   * gives it the *Protect Stop Date* and the *Deactivation Date* of the old one. What the server does not
   * say and has to be known is an `InvalidResponse`.
   *
   * **Once the new key is made it does not fail**: what goes wrong then is in `problems`. Look at them:
   * with `KeyProblemKind.NAME_NOT_MOVED`, say, the new key is not the one that the name leads to. The new
   * key is activated if the server did not, but not if its algorithm, its length or its usage are others.
   *
   * **The old key stays** as the server leaves it, neither revoked nor destroyed: what was encrypted with
   * it needs it. Keep with the data the identifier of the key that encrypted it, which *Encrypt* answers
   * with: the name leads to another key now.
   *
   * The *Re-key* is sent once, on the connection on which the key was read. If it has no clear answer, the
   * error has `values.interrupted`, and its text says how to know whether there is a new key. Rotate a key
   * from one place: two programs that do it at once may replace it twice. This looks at no policy. From
   * 2.0.0 on. */
  async rotateKey(key: string | Id, call?: Call | null): Promise<RotatedKey> {
    return await this.#filled(
      ffi.kmip_rotated_key,
      (keep) => {
        const old = idPointer(identifier(key, 'key'), keep, 'key');
        const sent = callToC(call, keep);
        return (handle, answer, error) => off().kmip_rotate_key(handle, old, sent, answer, error);
      },
      rotatedFromC,
    );
  }

  /** What the function that `write` gives fills, read. */
  async #filled<L extends Layout, T>(
    layout: L,
    write: (keep: Keep) => (handle: Pointer, answer: Pointer, error: Pointer) => Promise<number>,
    read: (answer: Struct<L>) => T,
  ): Promise<T> {
    return await keeping(async (keep) => {
      const send = write(keep);
      return this.#call(async (handle) => {
        const answer = keep.struct(layout);
        await attemptOff(keep, (error) => send(handle, answer.address, error));
        try {
          return read(answer);
        } finally {
          lib().kmip_response_free(answer.address);
        }
      });
    });
  }

  /** Makes a secret for the holder of the private key of `publicKey`, an ML-KEM key of the server, and
   * derives from it an AES key of `bits` (128, 192 or 256) that stays in the server. The other side
   * makes the same key from `encapsulated` with `decapsulateAesKey` and the same `information`: bytes
   * that say what the key is for, not empty, and no secret. KMIP 3.0. A convenience of this library
   * over *Encapsulate* and *Derive Key* with HKDF, not an operation of KMIP.
   *
   * **Nothing says who the other side is.** Anyone with the public key can do this, and bytes that were
   * changed on the way give another key and no error (FIPS 203): it is seen when the first message does
   * not open. The pair needs the usage *Key Agreement*. **It was only tried on test servers.**
   *
   *     const sent = await client.encapsulateAesKey(theirPublicKey, 256, Buffer.from('orders, 2027'));
   *     // Send them sent.encapsulated, and what sent.key encrypts.
   *
   * The secret and the key are made *Sensitive* and not *Extractable*, and if the server does not say so
   * of either it is an error, and both are destroyed. The secret is destroyed at the end. A failure
   * after the first request has `values.interrupted`, and in `values.left` what could not be destroyed.
   * If the key is good and the secret could not be destroyed, it is no error: it is in the `left` of the
   * `SharedKey`. From 2.0.0 on.
   *
   * Rust: `client.encapsulate_aes_key(id, bits, information)`. */
  async encapsulateAesKey(
    publicKey: string | Id,
    bits: number,
    information: Uint8Array,
    options: SharedKeyOptions = {},
  ): Promise<SharedKey> {
    return await this.#filled(
      ffi.kmip_shared_key,
      (keep) => {
        const { key, rest } = sharedToC(
          publicKey,
          'publicKey',
          undefined,
          bits,
          information,
          options,
          keep,
          false,
        );
        return (handle, answer, error) =>
          off().kmip_encapsulate_aes_key(handle, key, ...rest, answer, error);
      },
      sharedFromC,
    );
  }

  /** Makes, with an ML-KEM private key of the server, the AES key of who sent `encapsulated`:
   * `encapsulateAesKey` says how, with *Decapsulate*. `bits` and `information` have to be the same.
   * KMIP 3.0. From 2.0.0 on.
   *
   * Rust: `client.decapsulate_aes_key(id, encapsulated, bits, information)`. */
  async decapsulateAesKey(
    privateKey: string | Id,
    encapsulated: Uint8Array,
    bits: number,
    information: Uint8Array,
    options: SharedKeyOptions = {},
  ): Promise<SharedKey> {
    return await this.#filled(
      ffi.kmip_shared_key,
      (keep) => {
        const { key, sent, rest } = sharedToC(
          privateKey,
          'privateKey',
          bytes(encapsulated, 'encapsulated'),
          bits,
          information,
          options,
          keep,
          false,
        );
        return (handle, answer, error) =>
          off().kmip_decapsulate_aes_key(handle, key, ...sent, ...rest, answer, error);
      },
      sharedFromC,
    );
  }

  /** Waits for the answer of a request that the server performs asynchronously, and gives it as *Poll*
   * does: `value` is the `correlationValue` of its `Pending`. It sends *Poll* until the server has the
   * answer: a convenience of this library, not an operation of KMIP (Rust:
   * `client.wait_for(value, up_to)`).
   *
   *     const polled = await client.waitFor(pending.correlationValue, { upToMs: 60_000 });
   *
   * Every error has the value, to wait again with. `Pending`: the time ended, and the server had not
   * done it. `CancelledError`: `signal` was aborted; a *Poll* under way ends by its own limit. Any other has `values.interrupted`: if
   * `values.done` has a *Poll*, the answer may have been lost with it. A *Poll* is never sent again by
   * `Retry`. From 2.0.0 on. */
  async waitFor(value: Uint8Array, options: WaitOptions): Promise<PollResponse> {
    return await this.#call((handle, keep) =>
      waitOff(
        value,
        options,
        keep,
        () => false,
        (...given) => off().kmip_wait_for(handle, ...given),
      ),
    );
  }

  /** @internal */
  override async [BEGIN](request: Request<Response>, call: Call | null | undefined): Promise<Line> {
    const parts = await this.#given(request, call, async (handle, c, given, keep) => {
      const made = keep.cell('p');
      await attemptOff(keep, (error) =>
        off().kmip_parts_new(
          handle,
          specificationOf(request).operation,
          c,
          given,
          made.address,
          error,
        ),
      );
      return made.get('value')!;
    });
    return new ClientLine(this, parts);
  }

  /** Asks the server what it is (*Query* with *Query Server Information*) and which profile there is
   * for it, built in or loaded (`Profile.identify` of the answer). Only a suggestion: the connection
   * goes on exactly as it was, and the program decides whether to make another with the profile
   * (`Options.profile`). A refusal of *Query*, or an answer that cannot be read, is the error. */
  detectProfile(): Promise<DetectedProfile> {
    return this.#call(async (handle, keep) => {
      const detected = keep.cell('p');
      await attemptOff(keep, (error) => off().kmip_profile_detect(handle, detected.address, error));
      return takeDetected(detected.get('value')!);
    });
  }

  /** Whether the server is ready for post-quantum cryptography: what it says in *Query*, and what TLS
   * agreed on for this connection. What the server does not say is not known, and the answer says
   * so. A refusal of *Query* is an error.
   *
   * Rust: `client.post_quantum_readiness()`. From 2.0.0 on. */
  postQuantumReadiness(): Promise<PostQuantumReadiness> {
    return this.#call(async (handle, keep) => {
      const out = keep.cell('p');
      await attemptOff(keep, (error) =>
        off().kmip_post_quantum_readiness(handle, out.address, error),
      );
      return takeReadiness(out.get('value')!);
    });
  }

  /** Exchanges roles with the server (*Set Endpoint Role*) and answers what it sends with `handler`,
   * over this same connection, until it closes it or gives the roles back: which, is what this
   * gives. */
  serve(handler: Handler): Promise<ServeEnd> {
    return this.#call((handle) =>
      serveWith(handler, (c, how, error) => off().kmip_client_serve(handle, c, how, error)),
    );
  }
}

/** The parts of a client, one call at a time with the rest of what it does. */
class ClientLine implements Line {
  readonly #client: Client;
  readonly #life: Life;

  constructor(client: Client, parts: Pointer) {
    this.#client = client;
    this.#life = new Life(this, parts, (handle) => off().kmip_parts_free(handle), 'data in parts');
  }

  async #with<T>(body: (parts: Pointer, keep: Keep) => Promise<T>): Promise<T> {
    return await Client.within(this.#client, (_, keep) =>
      this.#life.use((parts) => body(parts, keep)),
    );
  }

  async add(data: Uint8Array, unverified: boolean): Promise<Buffer> {
    return await keeping(async (keep) => {
      // Read now: the program may change it after.
      const given = keep.bytes(bytes(data, 'data'));
      const out = keep.struct(ffi.kmip_buffer);
      const c = off();
      const send = unverified ? c.kmip_decrypt_parts_add : c.kmip_parts_add;
      await this.#with((parts) =>
        attemptOff(keep, (error) => send(parts, given, data.length, out.address, error)),
      );
      return takeBuffer(out);
    });
  }

  async addFile(path: string, partSize: bigint): Promise<void> {
    await this.#with((parts, keep) =>
      attemptOff(keep, (error) =>
        off().kmip_parts_add_file(parts, keep.text(path), partSize, error),
      ),
    );
  }

  async finish<R extends Response>(response: Made<R>): Promise<R> {
    return await this.#with(async (parts, keep) => {
      const answer = keep.struct((response as unknown as typeof Response).SPECIFICATION.struct);
      await attemptOff(keep, (error) => off().kmip_parts_finish(parts, answer.address, error));
      return takeResponse<R>(response as never, answer);
    });
  }

  shut(): void {
    this.#life.whileOpen((parts) => {
      lib().kmip_parts_close(parts);
    });
  }

  async close(): Promise<void> {
    this.#client.life.outside();
    await this.#life.close();
  }

  get closed(): boolean {
    return this.#life.closed;
  }
}

/** `Client.relay`, for `kmipkit-agility`. */
export function relay(client: Client, arena: Arena, take: (relay: Pointer) => void): void {
  Client.relay(client, arena, take);
}
