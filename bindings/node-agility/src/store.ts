// The store: policies kept outside the program, read again while it runs.

import type { Options, Version } from 'kmipkit';
import { Client, Item, Tag } from 'kmipkit';
import type { Arena, Callback, Pointer } from 'kmipkit/internal';
import {
  callback,
  fields,
  Life,
  list,
  milliseconds,
  number,
  optionsToC,
  Owned,
  present,
  readSized,
  readText,
  reasonOf,
  relay,
  StateError,
  text,
  Turns,
  withArena,
  withArenaOff,
} from 'kmipkit/internal';

import { attempt, attemptOff } from './errors.ts';
import * as ffi from './ffi.ts';
import { Guard, Listening, Mode, OfStore, storedPolicies } from './guard.ts';
import { expect, made, madeOff, optional, several } from './held.ts';
import { lib, off } from './library.ts';
import { lendItem } from './migration.ts';
import type { TrustedKey } from './policy.ts';
import { lendSigners, Policy } from './policy.ts';

/** `value`, in milliseconds, for the library; none is 0, its default. */
export function duration(value: number | null | undefined, what: string): bigint {
  return value === undefined || value === null ? 0n : milliseconds(value, 'uint64_t', what);
}

/** The same of one that may have no limit, which is any negative number. */
export function limit(value: number | null | undefined, what: string): bigint {
  const given = milliseconds(value ?? 0, 'int64_t', what);
  return given < 0n ? -1n : given;
}

/** Any other connection than a `Connection`: the whole options of a client of the core, with HTTPS,
 * JSON, XML, a certificate from memory or in PKCS #12, a user name and a password, and the rest. They
 * may have a trace and a request hook, from 1.6.0 on: a client is made of them for each connection.
 * Their profile and their vendors are those built in, or loaded with `loadProfile` and `loadVendor`. */
export interface OptionsConnection {
  readonly options: Options;
}

/** A client of the core, connected already, for a `ConnectionFunction`: any, also one over a transport
 * of the program (`Client.over`), with its trace, its request hook and its credentials. The client is
 * the store's, which closes it: it has to be a new one each time, and to the program it is closed from
 * then on. For a central server it is one that `Client.serve` would take: not over HTTPS, nor with a
 * connection for each request. From 1.6.0 on. */
export interface ClientConnection {
  readonly client: Client;
}

/** How a store reaches a KMS or a central server: mutual TLS, in TTLV. See `OptionsConnection` for any
 * other. */
export interface Connection {
  readonly host: string;
  /** 5696 if it is not given. */
  readonly port?: number | undefined;
  /** The program's certificate and its key, both required. */
  readonly certificateFile: string;
  readonly keyFile: string;
  /** The authority that signed the server's certificate; the system's if it is not given. */
  readonly caFile?: string | null | undefined;
  /** The version of KMIP; the library's default if it is not given. */
  readonly version?: Version | null | undefined;
  /** The server profile's product and, if it has one, version (docs/profiles.md). */
  readonly profile?: readonly [product: string, version?: string | null] | null | undefined;
  /** How long a request may take, in milliseconds; 30 seconds if it is not given. */
  readonly timeoutMs?: number | null | undefined;
}

/** Gives a connection when one is opened: the store calls it for each, so a password, a certificate
 * in memory or a host may be others than the last time. It may return a promise. If it throws or
 * rejects, the store does not connect, and says why with the text of the error, also in its logs: it
 * must have no password. The store waits for it, and so do `refresh` and `close`: give a limit to
 * what it waits for. Inside it, every call of its store fails (`ERR_KMIP_REENTRANT`). From 1.5.0 on. */
export type ConnectionFunction = () => Given | Promise<Given>;

type Given = Connection | OptionsConnection | ClientConnection;

/** What `Source.kmip`, `Source.central` and `Store.checkWith` connect with. */
export type AnyConnection = Connection | OptionsConnection | ConnectionFunction;

/** A `ConnectionFunction` as the library calls it. */
interface Asked {
  /** Kept by its source or its store, and by nothing else: the function may refer to the store. */
  readonly callback: Callback;
  /** The store, once it has one. */
  readonly of: { life?: Life };
}

function asked(give: ConnectionFunction, of: Asked['of']): Asked {
  const answer = async (connecting: Pointer) => {
    try {
      // It has not started: whoever closes the store does not wait for it.
      if (of.life?.closed === true) throw new StateError('the store is closed');
      const connection = await (of.life === undefined ? give() : of.life.during(give));
      const client = await clientOf(connection);
      withArena((arena) => {
        if (client !== undefined) {
          relay(client, arena, (given) => {
            attempt(arena, (error) =>
              lib().kmip_agility_connecting_relay(connecting, given, error),
            );
          });
          return;
        }
        attempt(arena, (error) =>
          lib().kmip_agility_connecting_use(connecting, connectionToC(connection, arena), error),
        );
      });
    } catch (error) {
      const why = `the function that gives the connection failed: ${reasonOf(error)}`;
      withArena((arena) => {
        lib().kmip_agility_connecting_fail(connecting, arena.text(why), null);
      });
    }
  };
  return { callback: callback('kmip_agility_connect_function', answer, true), of };
}

/** Whether only a client of the core can do what its options say: it calls a trace or a request hook. */
function needsAClient(connection: Given): connection is OptionsConnection {
  if (typeof connection !== 'object' || connection === null || !('options' in connection)) {
    return false;
  }
  const { options } = connection;
  return present(options?.trace) || present(options?.requestHook);
}

/** The client a store uses, a new one if it is made of the options; none if the library opens the
 * connection itself. */
async function clientOf(connection: Given): Promise<Client | undefined> {
  if (typeof connection === 'object' && connection !== null && 'client' in connection) {
    const { client } = fields(connection, new Set(['client']), 'a Connection with a client');
    return expect(Client, client, 'client');
  }
  if (!needsAClient(connection)) return undefined;
  const { options } = fields(connection, new Set(['options']), 'a Connection with options');
  return await Client.connect(options);
}

/** Calls `call` with `connection` for the library; and, if it is a function, how it is asked, which
 * is whoever made this call's to release, unless it fails. */
function reach(
  connection: AnyConnection,
  arena: Arena,
  of: Asked['of'],
): { c: Pointer; asked?: Asked } {
  if (typeof connection !== 'function' && !needsAClient(connection)) {
    return { c: connectionToC(connection, arena) };
  }
  const made = asked(typeof connection === 'function' ? connection : () => connection, of);
  const c = arena
    .struct(ffi.kmip_agility_connection)
    .set('connect', made.callback.function)
    .set('connect_user', made.callback.user).address;
  return { c, asked: made };
}

const CONNECTION: ReadonlySet<string> = new Set([
  'host',
  'port',
  'certificateFile',
  'keyFile',
  'caFile',
  'version',
  'profile',
  'timeoutMs',
]);

function connectionToC(connection: Given, arena: Arena): Pointer {
  if (typeof connection === 'object' && connection !== null && 'client' in connection) {
    throw new TypeError(
      'a client is for one connection, and a store opens several: give a function that makes one each time',
    );
  }
  if (typeof connection === 'object' && connection !== null && 'options' in connection) {
    const { options } = connection;
    fields(connection, new Set(['options']), 'a Connection with options');
    const struct = arena.struct(ffi.kmip_agility_connection);
    // The credentials are items of the other library: this one takes them in TTLV.
    const { credentials, ...rest } = options ?? {};
    if (present(credentials) && credentials.length > 0) {
      const all = Item.structure(Tag.AUTHENTICATION, ...credentials);
      try {
        lendItem(all, struct.get('credentials'), arena, 'credentials');
      } finally {
        all.dispose();
      }
    }
    return struct.set('options', optionsToC(rest, arena).address).address;
  }
  const given = fields(connection, CONNECTION, 'a Connection');
  for (const name of ['certificateFile', 'keyFile'] as const) {
    if (given[name] === undefined || given[name] === null) {
      throw new TypeError(`a Connection needs ${name}: every connection is mutual TLS`);
    }
  }
  const [product, version] = several(given.profile, 1, 2, 'profile');
  return arena
    .struct(ffi.kmip_agility_connection)
    .set('host', arena.text(text(given.host, 'host')))
    .set('port', number(given.port ?? 5696, 'uint16_t', 'port'))
    .set('ca_file', optional(given.caFile, arena, 'caFile'))
    .set('certificate_file', arena.text(text(given.certificateFile, 'certificateFile')))
    .set('key_file', arena.text(text(given.keyFile, 'keyFile')))
    .set('version', number(given.version ?? 0, 'uint32_t', 'version'))
    .set('profile_product', optional(product as string, arena, 'the product of the profile'))
    .set('profile_version', optional(version as string, arena, 'the version of the profile'))
    .set('timeout_ms', duration(given.timeoutMs, 'timeoutMs')).address;
}

/** Loads the server profile in the file at `path` (docs/profiles/format.md) into the agility library,
 * on this thread, so that a `Connection` may name it, as the core's `Profile.load` loads it into the
 * core's: each library has its own profiles, and a program that needs one in both loads it in both.
 * `AgilityError` with `INVALID_ARGUMENT` says why it is refused. */
export function loadProfile(path: string): void {
  const given = text(path, 'the path of a profile');
  withArena((arena) => {
    attempt(arena, (error) => lib().kmip_agility_profile_load_file(arena.text(given), error));
  });
}

/** Loads a server profile from its text, as `loadProfile` does from a file. */
export function loadProfileText(profile: string): void {
  const given = text(profile, 'a profile');
  withArena((arena) => {
    attempt(arena, (error) => lib().kmip_agility_profile_load_text(arena.text(given), error));
  });
}

/** Loads what a vendor's product adds to KMIP from the file at `path`, a `vendor.yaml`
 * (vendors/README.md), into the agility library, on this thread, so that the `vendors` of the options
 * of a store may name it, as the core's `loadVendor` loads it into the core's: each library has its
 * own, and a program that needs one in both loads it in both. `AgilityError` with `INVALID_ARGUMENT`
 * says all that is wrong with it. From 1.6.0 on. */
export function loadVendor(path: string): void {
  const given = text(path, 'the path of a vendor');
  withArena((arena) => {
    attempt(arena, (error) => lib().kmip_agility_vendor_load_file(arena.text(given), error));
  });
}

/** Loads it from the text of a `vendor.yaml`, as `loadVendor` does from a file. From 1.6.0 on. */
export function loadVendorText(vendor: string): void {
  const given = text(vendor, 'a vendor');
  withArena((arena) => {
    attempt(arena, (error) => lib().kmip_agility_vendor_load_text(arena.text(given), error));
  });
}

/** Where a store reads its policies. A store takes it: it is used once. */
export class Source {
  readonly #owned: Owned;
  /** The function that gives its connections. @internal */
  readonly asked: Asked | undefined;

  /** @internal */
  constructor(handle: Pointer, given?: Asked) {
    const release = given?.callback.release;
    const free = (source: Pointer) => {
      lib().kmip_agility_source_free(source);
      release?.();
    };
    this.asked = given;
    this.#owned = new Owned(this, handle, free, 'source');
  }

  static #reaching(
    connection: AnyConnection,
    make: (arena: Arena, connection: Pointer, out: Pointer, error: Pointer) => number,
  ): Source {
    let given: Asked | undefined;
    try {
      const handle = made((arena, out, error) => {
        const reached = reach(connection, arena, {});
        given = reached.asked;
        return make(arena, reached.c, out, error);
      });
      return new Source(handle, given);
    } catch (error) {
      given?.callback.release();
      throw error;
    }
  }

  /** Every `*.yaml` / `*.yml` file of the folder `path`, one policy each. */
  static folder(path: string): Source {
    const given = text(path, 'the path of the folder');
    return new Source(
      made((arena, out, error) => lib().kmip_agility_source_folder(arena.text(given), out, error)),
    );
  }

  /** The policies `names`, kept as Opaque Objects of that name in a KMS. */
  static kmip(connection: AnyConnection, names: readonly string[]): Source {
    const given = list(names, 'the names of the policies');
    return Source.#reaching(connection, (arena, c, out, error) => {
      const texts = given.map((name) => arena.text(text(name, 'the name of a policy')));
      const array = arena.array('p', texts);
      return lib().kmip_agility_source_kmip(c, array, texts.length, out, error);
    });
  }

  /** The policies a central server gives this program's certificate, pushed to it as they change
   * (docs/agility/central-server.md). */
  static central(connection: AnyConnection): Source {
    return Source.#reaching(connection, (_, c, out, error) =>
      lib().kmip_agility_source_central(c, out, error),
    );
  }

  /** The handle, which is the caller's from now on. @internal */
  take(): Pointer {
    return this.#owned.take();
  }

  /** Frees it, if no store took it. */
  dispose(): void {
    this.#owned.dispose();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }
}

/** What a store does while a policy cannot be had. */
export const Unavailable = {
  /** Keep the last valid one in force (the default). */
  KEEP_LAST: 0,
  /** Refuse every request of its guards until it can be had. */
  REFUSE: 1,
} as const;
export type Unavailable = (typeof Unavailable)[keyof typeof Unavailable] | (number & {});

/** What happened to a policy of a store. */
export const ChangeKind = {
  /** A new version was read, checked whole and put in force. */
  APPLIED: 1,
  /** A new version is invalid, or below the floor: the previous one stays. */
  INVALID: 2,
  /** The policy cannot be had, or the serial of its new version cannot be written. */
  UNAVAILABLE: 3,
  /** It can be had again, unchanged. */
  AVAILABLE: 4,
  /** A new version says `deprecated: true`: it is no longer applied. */
  DEPRECATED: 5,
  /** The source no longer gives it, and it is no longer applied. */
  WITHDRAWN: 6,
  /** The source no longer gives it, and it stays in force: with signatures, or because another needs
   * it. */
  KEPT: 7,
} as const;
export type ChangeKind = (typeof ChangeKind)[keyof typeof ChangeKind] | (number & {});

/** What happened to a policy of a store, and why. */
export interface Change {
  /** Its name; empty for a file of the folder that does not say it. */
  readonly policy: string;
  readonly kind: ChangeKind;
  readonly message: string;
}

/** A policy of a store, and the fingerprint of the text it was read from. */
export interface Stored {
  readonly policy: Policy;
  readonly fingerprint: string;
}

/** The shortest interval of a store or a central server, in milliseconds: one above zero and under it
 * is it. */
export const SHORTEST_INTERVAL_MS: number = ffi.KMIP_AGILITY_SHORTEST_INTERVAL_MS;
/** `StoreOptions.reconnectMs`, unless told otherwise. */
export const DEFAULT_RECONNECT_MS: readonly [shortest: number, longest: number] = [
  ffi.KMIP_AGILITY_DEFAULT_RECONNECT_SHORTEST_MS,
  ffi.KMIP_AGILITY_DEFAULT_RECONNECT_LONGEST_MS,
];

/** What a store does besides reading its source. */
export interface StoreOptions {
  /** How often it reads, in milliseconds, on a thread of its own (at least 10). None or 0: never, the
   * program calls `refresh`; a central source is pushed to. */
  everyMs?: number | null | undefined;
  /** What no version may be weaker than. */
  floor?: Policy | null | undefined;
  /** The keys every policy must be signed by; no signature is asked for if it is not given. An empty
   * array is a `RangeError`. */
  signedBy?: readonly TrustedKey[] | null | undefined;
  /** The shortest and longest wait before connecting again to a central server, in milliseconds (1
   * second and 5 minutes). */
  reconnectMs?: readonly [shortest: number, longest: number] | null | undefined;
  /** With `signedBy`, a file (JSON) where the highest serial of each policy is kept, so that none
   * goes down across restarts. From 1.6.0 on the processes of one program may give the same file; two
   * programs, two files. */
  rememberSerials?: string | null | undefined;
  /** What it does while a policy cannot be had. */
  whenUnavailable?: Unavailable | undefined;
}

const OPTIONS: ReadonlySet<string> = new Set([
  'everyMs',
  'floor',
  'signedBy',
  'reconnectMs',
  'rememberSerials',
  'whenUnavailable',
]);

function changeOf(at: Pointer): Change {
  const c = readSized(ffi.kmip_agility_change, at);
  return {
    policy: readText(c.get('policy')) ?? '',
    kind: c.get('kind'),
    message: readText(c.get('message')) ?? '',
  };
}

/**
 * The policies of a source, read by the first `guard()` and again on `refresh()`, every `everyMs`, or
 * as a central server pushes them, each checked whole before it is put in force; its guards follow
 * it, and keep it alive. Close it when done.
 *
 *     const store = new Store(Source.folder('policies'), { everyMs: 60_000 });
 *     const guard = await store.guard(Mode.ENFORCE);
 */
export class Store {
  readonly #life: Life;
  readonly #listening: Listening<Change>;
  // The functions that give its connections, kept here and released once the library calls them no
  // more.
  readonly #asked: Asked | undefined;
  readonly #checks = new Map<string, Asked>();
  readonly #release = new Map<string, () => void>();
  readonly #registering = new Turns();

  /** A store of `source`, which it takes, even if this fails. Nothing is read yet. */
  constructor(source: Source, options: StoreOptions = {}) {
    expect(Source, source, 'source');
    const last: { release?: () => void } = {};
    const { asked } = source;
    const release = asked?.callback.release;
    const releases = this.#release;
    const handle = withArena((arena) => {
      try {
        const c = arena.struct(ffi.kmip_agility_store_options);
        const given = fields(options, OPTIONS, 'the options of a store');
        const [shortest, longest] = several(given.reconnectMs, 2, 2, 'reconnectMs');
        c.set('every_ms', duration(given.everyMs, 'everyMs'))
          .set('reconnect_shortest_ms', duration(shortest as number, 'reconnectMs'))
          .set('reconnect_longest_ms', duration(longest as number, 'reconnectMs'))
          .set('remember_serials', optional(given.rememberSerials, arena, 'rememberSerials'))
          .set(
            'when_unavailable',
            number(given.whenUnavailable ?? 0, 'uint32_t', 'whenUnavailable'),
          );
        const keys = lendSigners(given.signedBy, 'signedBy', arena);
        try {
          c.set('signed_by', keys.array).set('signed_by_count', keys.count);
          // The last one read: the getters of the options may dispose of it.
          const { floor } = given;
          if (present(floor)) c.set('floor', expect(Policy, floor, 'floor').life.handle);
          const from = source.take();
          try {
            return made((_, out, error) =>
              lib().kmip_agility_store_new(from, c.address, out, error),
            );
          } catch (error) {
            release?.(); // The library took the source, and has freed it.
            throw error;
          }
        } finally {
          keys.release();
        }
      } finally {
        source.dispose();
      }
    });
    this.#life = new Life(
      this,
      handle,
      async (store) => {
        await off().kmip_agility_store_free(store);
        last.release?.();
        release?.();
        for (const each of releases.values()) each();
      },
      'store',
    );
    this.#asked = asked;
    if (this.#asked !== undefined) this.#asked.of.life = this.#life;
    this.#listening = new Listening(
      'kmip_agility_change_listener',
      'the listener of a store',
      'a listener of changes failed; the store goes on',
      changeOf,
      last,
    );
  }

  /** A guard of every policy of the store, in `mode`, which follows it. The first one reads them:
   * `AgilityError` with `UNAVAILABLE` if the source cannot give them. */
  async guard(mode: Mode): Promise<Guard> {
    const as = number(mode, 'uint32_t', 'mode');
    return await this.#life.use(async (store) => {
      const handle = await madeOff((_, out, error) =>
        off().kmip_agility_store_guard(store, as, out, error),
      );
      return new Guard(new OfStore(handle, this) as unknown as Policy, mode);
    });
  }

  /** Every policy it holds, with its fingerprint: copies. */
  async policies(): Promise<Stored[]> {
    const stored = await this.#life.use((store) =>
      madeOff((_, out, error) => off().kmip_agility_store_policies(store, out, error)),
    );
    return storedPolicies(stored, (policy, fingerprint) => ({
      policy,
      fingerprint: fingerprint ?? '',
    }));
  }

  /** Reads the source now, as it does every `everyMs`: what changed. */
  async refresh(): Promise<Change[]> {
    const changes = await this.#life.use((store) =>
      madeOff((_, out, error) => off().kmip_agility_store_refresh(store, out, error)),
    );
    const c = lib();
    try {
      return Array.from({ length: c.kmip_agility_changes_count(changes) }, (_, index) =>
        changeOf(c.kmip_agility_changes_at(changes, index)!),
      );
    } finally {
      c.kmip_agility_changes_free(changes);
    }
  }

  /** Lets a central server ask whether the KMS of `connection` can make the keys of a policy
   * (`CentralServer.check`). The store opens the connection for each check; the server is told
   * `name`, what the KMS says it is and what it can do. The same name again replaces it, once a call
   * of the function it replaces has ended. Only a store of `Source.central` is ever asked. */
  async checkWith(name: string, connection: AnyConnection): Promise<void> {
    // The turn may be of one that waits for the function that calls this.
    this.#life.outside();
    await this.#registering.take(() =>
      withArenaOff(async (arena) => {
        const given = arena.text(text(name, 'the name of a connection'));
        const { c, asked: now } = reach(connection, arena, { life: this.#life });
        try {
          await this.#life.use((store) =>
            attemptOff(arena, (error) =>
              off().kmip_agility_store_check_with(store, given, c, error),
            ),
          );
        } catch (error) {
          now?.callback.release();
          throw error;
        }
        this.#release.get(name)?.();
        this.#release.delete(name);
        this.#checks.delete(name);
        if (now !== undefined) {
          this.#checks.set(name, now);
          this.#release.set(name, now.callback.release);
        }
      }),
    );
  }

  /** Calls `listener` with every change from now on; null stops it. Nothing waits for it: it is told a
   * moment after, and may use its store. What it throws is a warning of the process. */
  onChange(listener: ((change: Change) => unknown) | null): void {
    const store = this.#life.handle;
    this.#listening.set(listener, (given, user, error) =>
      lib().kmip_agility_store_on_change(store, given, user, error),
    );
  }

  /** Stops it and frees it, once the calls in progress on it end; its listener is called no more. Its
   * guards keep the policies they had. */
  close(): Promise<void> {
    return this.#life.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }
}
