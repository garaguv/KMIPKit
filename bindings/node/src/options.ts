// What is said of a connection: `Options`, and the functions of the program
// they carry.

import type {
  Connection as ConnectionMode,
  EventKind,
  Operation,
  TlsVersion,
  Version,
} from './constants.ts';
import { Encoding, Status } from './constants.ts';
import type { HeaderFields, Settings } from './core.ts';
import { SETTINGS } from './core.ts';
import { headerFieldsToC, Keep, loose, needs, settingsToC } from './convert.ts';
import { attempt, hintInNode, withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import type { Life } from './life.ts';
import { reasonOf, tell, TRACE } from './life.ts';
import type { Arena, Callback, Pointer } from './native.ts';
import { asWhereMade, callback, lib, readStruct, readText, Struct } from './native.ts';
import type { Negotiation } from './constants.ts';
import { Profile } from './profiles.ts';
import {
  bytes,
  callable,
  fields,
  flag,
  kindOf,
  list,
  milliseconds,
  number,
  present,
  snake,
  text,
} from './values.ts';

/** When to send a request again after the connection failed. */
export interface Retry {
  /** How many times more, at most. 0: never, whatever the other fields say: if one is given, the
   * logs warn of it. */
  attempts?: number | undefined;
  /** How long to wait before the first, in milliseconds. */
  delayMs?: number | bigint | undefined;
  /** By how much the wait is multiplied each time. 0: the default, 2. */
  backoff?: number | undefined;
  /** The longest wait, in milliseconds. 0: the default, 30 s. */
  maxDelayMs?: number | bigint | undefined;
  /** Operations to repeat besides the ones that only read. */
  also?: readonly Operation[] | undefined;
}

/** A product the server is, so that its extensions have names. */
export interface Vendor {
  /** The product: `'Cosmian KMS'`, or its first word. */
  product: string;
  /** Its version, `[major, minor, patch]`, if known. */
  version?: readonly [number, number, number] | null | undefined;
}

/** What a client does, told to the trace function. */
export interface Event {
  /** What happened. */
  readonly kind: EventKind;
  /** The event in one line, for a log. */
  readonly text: string;
  /** The message sent or received, as text for a person, without its secrets (`REQUEST`,
   * `RESPONSE`). */
  readonly message: string | null;
  /** How long the server took, in microseconds (`RESPONSE`). */
  readonly elapsedUs: number;
  /** Where it connects again (`RECONNECTING`). */
  readonly host: string | null;
  /** The same. */
  readonly port: number;
  /** Which attempt this is (`RETRYING`). */
  readonly attempt: number;
  /** How many attempts there may be. */
  readonly attempts: number;
  /** The error (`RETRYING`, `FAILED`). */
  readonly error: string | null;
  /** What may fix it (`FAILED`), or null. */
  readonly hint: string | null;
  /** The operation of the call as KMIP names it, `Batch` for a batch, `Message` for one already
   * encoded (`CALL`), or null. */
  readonly operation: string | null;
  /** How long the whole call took (`CALL`), or how long it waited for a connection
   * (`POOL_WAITED`), in microseconds. */
  readonly durationUs: number;
  /** The kind of error the call failed with, or null if it succeeded (`CALL`). */
  readonly errorKind: Status | null;
  /** The server's Result Reason as KMIP names it (`Item Not Found`), or null (`CALL`). */
  readonly resultReason: string | null;
}

/** A function told what a client does. Nothing waits for it, so it may use the client; what it
 * throws is a warning of the process. */
export type Trace = (event: Event) => void;

/**
 * What a request hook says of a request: `'send'` sends it as it is, `{ refuse: reason }` refuses
 * it (the call fails with `Refused`, whose message carries the reason, and nothing is sent), and
 * `{ fill: message }` sends that message instead: the same one with fields added. Only its batch
 * items are taken, and they may only add to what the program wrote; anything else is `Refused` too.
 *
 * Any other value, `undefined` included (a hook that returns nothing), refuses the request, and so
 * does a hook that throws: a request the rule could not judge is not sent.
 */
export type Verdict = 'send' | { readonly refuse: string } | { readonly fill: Item };

/** A function asked about every request message before it leaves: given the message (without the
 * credentials of its header), it returns a `Verdict`, or a promise of one. The call waits for it. */
// TypeScript infers `Promise<string>`, not `Promise<'send'>`, for an async function that returns
// 'send'; any other string refuses, as said above.
export type RequestHook = (message: Item) => Verdict | Promise<string | Exclude<Verdict, string>>;

/** Everything that can be said of a connection. Only `host` is required: what is 0, empty or not
 * given is the default of the library (docs/configuration.md and docs/node/settings.md in the
 * repository). */
export interface Options extends Settings {
  /** The server: a name, an IPv4 address or an IPv6 address without brackets, never with a port
   * (`port`). */
  host: string;
  /** Its port. 0: 5696. */
  port?: number | undefined;
  /** A file with the CA certificates to trust, in PEM. Neither this nor `caPem`: the authorities of
   * the system. */
  caFile?: string | null | undefined;
  /** The same, in memory. */
  caPem?: Uint8Array | null | undefined;
  /** The client's certificate (and its chain), a PEM file. */
  certificateFile?: string | null | undefined;
  /** The client's private key, a PEM file. */
  keyFile?: string | null | undefined;
  /** The client's certificate, in memory. */
  certificatePem?: Uint8Array | null | undefined;
  /** The client's private key, in memory. */
  keyPem?: Uint8Array | null | undefined;
  /** The client's certificate and key as a PKCS #12 archive. */
  pkcs12?: Uint8Array | null | undefined;
  /** The password of the archive. */
  pkcs12Password?: string | null | undefined;
  /** The passphrase of the private key of `keyFile` or `keyPem`, if it is encrypted. Without it, an
   * encrypted key is a `ConfigurationError` when connecting; nothing asks for it on the terminal. */
  keyPassphrase?: string | null | undefined;
  /** The name the server's certificate must have, if not `host` (an IPv6 host without its zone). */
  serverName?: string | null | undefined;
  /** Do not verify the server's certificate. For tests only. */
  insecureSkipVerification?: boolean | undefined;
  /** The TLS 1.2 ciphers, in OpenSSL's syntax. */
  cipherList?: string | null | undefined;
  /** The TLS 1.3 cipher suites, in OpenSSL's syntax. */
  cipherSuites?: string | null | undefined;
  /** The key exchange groups to offer, in order of preference, in OpenSSL's syntax:
   * `'X25519MLKEM768:x25519'`. Not given: OpenSSL's list. A hybrid post-quantum group needs OpenSSL
   * 3.5 or later; one this OpenSSL does not have is a `ConfigurationError` when connecting.
   * `Client.tlsDetails` says which one TLS agreed on. */
  groups?: string | null | undefined;
  /** The signature algorithms of the TLS handshake, in order of preference, by the names OpenSSL gives
   * them: `'ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256'`. They are those the server may sign with, and
   * those this client signs with if it has a certificate; TLS announces them for the signatures of the
   * certificates too. Not given: OpenSSL's list. `mldsa87` and its like need OpenSSL 3.5 or later; a
   * name this OpenSSL does not have is a `ConfigurationError` when connecting, which says which. They
   * need kmipkit_c 1.5.0. */
  signatureAlgorithms?: string | null | undefined;
  /** A PEM file with the certificate revocation lists (CRL) that say whether the server's certificate,
   * or one of its chain, was revoked: one of each authority of the chain, the root's included, one
   * after another. Not given: nothing is checked. With a file, a certificate that was revoked does not
   * connect, and neither does one whose authority has no list in it, or one out of date or signed by
   * somebody else. The file is read again for each connection that is opened; the library never
   * downloads a list. With `insecureSkipVerification` nothing is checked. It needs kmipkit_c 1.5.0. */
  crlFile?: string | null | undefined;
  /** `TlsVersion.TLS_1_2` or `TLS_1_3`. 0: TLS 1.2. */
  minimumTlsVersion?: TlsVersion | undefined;
  /** The newest TLS offered, to see whether a server accepts an older one. 0: the newest OpenSSL
   * has. Older than `minimumTlsVersion` is a `ConfigurationError`. */
  maximumTlsVersion?: TlsVersion | undefined;
  /** Send the messages in HTTPS POST requests instead of over TLS. */
  https?: boolean | undefined;
  /** The path of those requests. Not given: `/kmip`. Only used when `https` is true. */
  httpsPath?: string | null | undefined;
  /** `Encoding.TTLV`, `JSON` or `XML`. 0: TTLV. */
  encoding?: Encoding | undefined;
  /** The KMIP versions to accept. One: that one, without asking the server. None: the first of the
   * server's list that this client has. */
  versions?: readonly Version[] | undefined;
  /** How long to wait for an answer, in milliseconds. 0: the default (30 s); negative: for ever. */
  timeoutMs?: number | bigint | undefined;
  /** How long to wait for the connection. 0: the default; negative: for ever. */
  connectTimeoutMs?: number | bigint | undefined;
  /** The longest a whole exchange may take, in milliseconds: writing a request and reading its whole
   * response. 0: the default, 120 s, so that a server that answers a few bytes at a time, each
   * within `timeoutMs`, cannot hold a call for ever. Negative: no bound beyond `timeoutMs` for each
   * read and write. When it passes, the call fails with a `TimeoutFailure`, and is sent again as
   * `retry` says. */
  exchangeTimeoutMs?: number | bigint | undefined;
  /** The largest message accepted, in bytes. 0: the default. */
  maxMessageSize?: number | undefined;
  /** The deepest nesting accepted. 0: the default (64). At most 128: more is taken as 128. */
  maxDepth?: number | undefined;
  /** How long a pool makes a caller wait for a connection, in milliseconds. 0: the default (for
   * ever); negative: for ever. */
  poolWaitMs?: number | bigint | undefined;
  /** *Username* of a credential sent with every request. */
  username?: string | null | undefined;
  /** Its *Password*. */
  password?: string | null | undefined;
  /** More credentials sent with every request, of any type (device, attestation, one-time password,
   * ticket...): *Credential* structures, sent after that of `username`. Every connection made with
   * these options sends them: those of a pool, synchronous or asynchronous, and those opened again. */
  credentials?: readonly Item[] | undefined;
  /** The products the server is (a `Vendor`, or the name). */
  vendors?: readonly (Vendor | string)[] | undefined;
  /** What the agreement on the version makes of an answer to *Discover Versions* it cannot read. */
  negotiation?: Negotiation | undefined;
  /** The server's profile: its settings apply where these options say nothing. Not given: the
   * standard. */
  profile?: Profile | null | undefined;
  /** When to send a request again when the connection fails. Not given: once, the operations that
   * only read. It covers the requests of a client that is connected, not connecting. */
  retry?: Retry | null | undefined;
  /** How `Client.connect` (and a pool opening a connection) tries again when it cannot open the first
   * connection: nothing listens yet, the TLS handshake fails, or the connection is lost while the
   * version is agreed. `also` means nothing here. Not given: one attempt, and its failure is the
   * error. */
  connectRetry?: Retry | null | undefined;
  /** Fields of the header of every request, such as the *Maximum Response Size*, but of those that
   * agree on the version. A call or a batch may say others. They need kmipkit_c 1.4.0. */
  headerFields?: HeaderFields | null | undefined;
  /** One connection kept open, or one per request. */
  connection?: ConnectionMode | undefined;
  /** A function told what the client does. */
  trace?: Trace | null | undefined;
  /** A function asked about every request message before it leaves: to send it, refuse it or send it
   * with fields added. Not given: nothing is asked. */
  requestHook?: RequestHook | null | undefined;
}

const TEXTS = [
  'host',
  'caFile',
  'certificateFile',
  'keyFile',
  'pkcs12Password',
  'keyPassphrase',
  'serverName',
  'cipherList',
  'cipherSuites',
  'groups',
  'signatureAlgorithms',
  'crlFile',
  'httpsPath',
  'username',
  'password',
] as const;
const BYTES = ['caPem', 'certificatePem', 'keyPem', 'pkcs12'] as const;
const FLAGS = ['insecureSkipVerification', 'https'] as const;
const NUMBERS = {
  port: 'uint16_t',
  minimumTlsVersion: 'uint32_t',
  maximumTlsVersion: 'uint32_t',
  encoding: 'uint32_t',
  timeoutMs: 'int64_t',
  connectTimeoutMs: 'int64_t',
  exchangeTimeoutMs: 'int64_t',
  maxMessageSize: 'size_t',
  maxDepth: 'size_t',
  poolWaitMs: 'int64_t',
  negotiation: 'uint32_t',
  connection: 'uint32_t',
} as const;
const OPTIONS: ReadonlySet<string> = new Set([
  ...TEXTS,
  ...BYTES,
  ...FLAGS,
  ...Object.keys(NUMBERS),
  ...SETTINGS,
  'versions',
  'credentials',
  'vendors',
  'profile',
  'retry',
  'connectRetry',
  'headerFields',
  'trace',
  'requestHook',
]);

/** What `scalarsToC` sets, and as what. */
interface Scalars {
  readonly texts: readonly string[];
  readonly bytes: readonly string[];
  readonly flags: readonly string[];
  readonly numbers: Readonly<Record<string, string>>;
}

/** Sets the fields of a structure of options that are texts, bytes, Booleans and numbers. */
export function scalarsToC(
  c: ReturnType<typeof loose>,
  given: object,
  known: Scalars,
  keep: Arena,
  owner: string,
): void {
  const of = given as Record<string, unknown>;
  const each = (
    names: readonly string[],
    set: (field: string, value: unknown, what: string) => void,
  ) => {
    for (const name of names) {
      const value = of[name];
      if (value !== undefined && value !== null) set(snake(name), value, `${owner}.${name}`);
    }
  };
  each(known.texts, (field, value, what) => c.set(field, keep.text(text(value, what))));
  each(known.bytes, (field, value, what) => {
    const data = bytes(value, what);
    (c.get(field) as ReturnType<typeof loose>)
      .set('data', keep.bytes(data))
      .set('len', data.length);
  });
  each(known.flags, (field, value, what) => c.set(field, flag(value, what)));
  for (const [name, type] of Object.entries(known.numbers)) {
    each([name], (field, value, what) => {
      c.set(
        field,
        // Those of 64 bits are times.
        type === 'int64_t' || type === 'uint64_t'
          ? milliseconds(value, type, what)
          : number(value, type as 'uint32_t', what),
      );
    });
  }
}

const VENDOR: ReadonlySet<string> = new Set(['product', 'version']);

/** Fills a `kmip_vendor`. */
export function vendorToC(vendor: Vendor | string, c: Struct<typeof ffi.kmip_vendor>, keep: Arena) {
  const given = fields(
    typeof vendor === 'string' ? { product: vendor } : vendor,
    VENDOR,
    'a vendor',
  );
  c.set('product', keep.text(text(given.product, 'Vendor.product')));
  if (given.version === undefined || given.version === null) return;
  const version = list(given.version, 'Vendor.version');
  if (version.length !== 3) throw new RangeError('Vendor.version is [major, minor, patch]');
  c.set('versioned', true);
  for (const [index, name] of (['major', 'minor', 'patch'] as const).entries()) {
    c.set(name, number(version[index], 'uint16_t', 'Vendor.version'));
  }
}

const RETRY: ReadonlySet<string> = new Set([
  'attempts',
  'delayMs',
  'backoff',
  'maxDelayMs',
  'also',
]);

function retryToC(given: Retry, keep: Arena, what: string): Pointer {
  const of = fields(given, RETRY, what);
  const c = keep.struct(ffi.kmip_retry);
  scalarsToC(
    loose(c),
    of,
    {
      texts: [],
      bytes: [],
      flags: [],
      numbers: {
        attempts: 'uint32_t',
        delayMs: 'uint64_t',
        backoff: 'uint32_t',
        maxDelayMs: 'uint64_t',
      },
    },
    keep,
    'Retry',
  );
  numbersToC(loose(c.get('also')), of.also, keep, 'Retry.also');
  return c.address;
}

/** Fills a list of numbers, if there are any. */
export function numbersToC(
  c: ReturnType<typeof loose>,
  given: readonly number[] | null | undefined,
  keep: Arena,
  what: string,
): void {
  if (given === undefined || given === null) return;
  const numbers = list(given, what).map((each) => number(each, 'uint32_t', what));
  if (numbers.length > 0) c.set('items', keep.array('u', numbers)).set('count', numbers.length);
}

/** `credential`, or an error if it is not an item. */
export function credentialOf(credential: unknown): Item {
  if (!(credential instanceof Item)) {
    throw new TypeError(`a credential is an Item, not ${kindOf(credential)}`);
  }
  return credential;
}

/** A `kmip_options`, which points into `keep`, and the functions the library calls for it: they
 * are released when what is made with them is freed. `life` is for `hookCallback`. */
export function optionsToC(
  options: Options,
  keep: Arena,
  life?: { current?: Life },
): { address: Pointer; callbacks: Callback[] } {
  const given = fields(options, OPTIONS, 'Options');
  if (typeof options !== 'object' || options === null) {
    throw new TypeError(`the options are an object with a host, not ${kindOf(options)}`);
  }
  const struct = keep.struct(ffi.kmip_options);
  const c = loose(struct);
  scalarsToC(
    c,
    given,
    { texts: TEXTS, bytes: BYTES, flags: FLAGS, numbers: NUMBERS },
    keep,
    'Options',
  );
  settingsToC(c, given, 'Options');
  numbersToC(loose(struct.get('versions')), given.versions, keep, 'Options.versions');
  const { profile } = given;
  if (profile !== undefined && profile !== null) {
    if (!(profile instanceof Profile)) {
      throw new TypeError(`Options.profile is a Profile, not ${kindOf(profile)}`);
    }
    c.set('profile_product', keep.text(text(profile.product, 'Profile.product')));
    c.set('profile_version', keep.text(text(profile.version, 'Profile.version')));
  }
  if (given.credentials !== undefined) {
    if (!(keep instanceof Keep)) throw new TypeError('Options.credentials need a Keep');
    const credentials = list(given.credentials, 'Options.credentials').map((each) =>
      keep.item(credentialOf(each)),
    );
    if (credentials.length > 0) {
      // Every request would leave without them: 1.2.0 and 1.3.0 refuse them themselves.
      needs('1.2.0', 'Options.credentials', '1.4.0');
      const items = keep.array('p', credentials);
      struct.get('credentials').set('items', items).set('count', credentials.length);
    }
  }
  for (const name of ['signatureAlgorithms', 'crlFile'] as const) {
    // It would accept what they forbid: from 1.2.0 on it refuses what it does not know.
    if (present(given[name])) needs('1.2.0', `Options.${name}`, '1.5.0');
  }
  if (given.vendors !== undefined) {
    const vendors = list(given.vendors, 'Options.vendors') as (Vendor | string)[];
    const structs = keep.structs(ffi.kmip_vendor, vendors.length);
    for (const [index, vendor] of vendors.entries()) vendorToC(vendor, structs[index]!, keep);
    if (vendors.length > 0) {
      struct.get('vendors').set('items', structs[0]!.address).set('count', vendors.length);
    }
  }
  if (present(given.retry)) c.set('retry', retryToC(given.retry, keep, 'Options.retry'));
  if (present(given.connectRetry)) {
    c.set('connect_retry', retryToC(given.connectRetry, keep, 'Options.connectRetry'));
  }
  if (present(given.headerFields)) {
    c.set('header_fields', headerFieldsToC(given.headerFields, keep, 'Options.headerFields'));
  }
  const trace = present(given.trace) ? callable(given.trace, 'Options.trace') : null;
  const hook = present(given.requestHook)
    ? callable(given.requestHook, 'Options.requestHook')
    : null;
  // Last: nothing above, which may fail, has to release them.
  const callbacks: Callback[] = [];
  if (trace !== null) {
    const made = traceCallback(trace);
    callbacks.push(made);
    c.set('trace', made.function).set('trace_user', made.user);
  }
  if (hook !== null) {
    const made = hookCallback(hook, () => life?.current);
    callbacks.push(made);
    c.set('request_hook', made.function).set('request_hook_user', made.user);
  }
  return { address: struct.address, callbacks };
}

/** The text of an event with the names of Node in the library's hint, and nothing else changed: the
 * rest is the message exchanged, or an error that may quote the server. */
function eventText(said: string): string {
  return said
    .split('\n')
    .map((line) => (line.startsWith('kmip: hint:') ? hintInNode(line) : line))
    .join('\n');
}

/** The function of C of a trace. */
export function traceCallback(trace: Trace): Callback {
  return callback(
    'kmip_trace_function',
    (at: Pointer) => {
      // A library older than 1.2.0 makes a smaller event: what it lacks is zero.
      const c = readStruct(ffi.kmip_event, at);
      const hint = readText(c.get('hint'));
      const errorKind = c.get('error_kind');
      const known = Object.values(Status).some((each) => each === errorKind);
      const event: Event = {
        kind: c.get('kind'),
        text: eventText(readText(c.get('text')) ?? ''),
        message: readText(c.get('message')),
        elapsedUs: Number(c.get('elapsed_us')),
        host: readText(c.get('host')),
        port: c.get('port'),
        attempt: c.get('attempt'),
        attempts: c.get('attempts'),
        error: readText(c.get('error')),
        // The hint is the library's own words, written for C.
        hint: hint === null ? null : hintInNode(hint),
        operation: readText(c.get('operation')),
        durationUs: Number(c.get('duration_us')),
        errorKind: errorKind === 0 ? null : known ? errorKind : Status.INTERNAL,
        resultReason: readText(c.get('result_reason')),
      };
      asWhereMade(c.get('call_user'), () => tell(TRACE, trace, event));
    },
    true,
  );
}

/** The function of C of a request hook. `life`, if its thread is one of the library's own: what
 * waits for the hook there. */
export function hookCallback(hook: RequestHook, life?: () => Life | undefined): Callback {
  return callback(
    'kmip_request_hook',
    async (data: Pointer, length: number, verdict: Pointer) => {
      const refuse = (reason: string) => {
        withArena((arena) => {
          lib().kmip_verdict_refuse(verdict, arena.text(reason.replaceAll('\0', ' ')), null);
        });
      };
      try {
        const message = decodeAt(data, length);
        const waiting = life?.();
        const said: unknown = await (waiting === undefined
          ? hook(message)
          : waiting.during(() => hook(message)));
        if (said === 'send') return;
        const { refuse: reason, fill } = (said ?? {}) as {
          refuse?: unknown;
          fill?: unknown;
        };
        if (reason !== undefined) {
          refuse(
            typeof reason === 'string' ? reason.toWellFormed() : 'refused by the request hook',
          );
        } else if (fill instanceof Item) {
          const written = fill.encode();
          try {
            withArena((arena) => {
              attempt(arena, (error) =>
                lib().kmip_verdict_fill(verdict, arena.bytes(written), written.length, error),
              );
            });
          } finally {
            written.fill(0);
          }
        } else {
          refuse(`the request hook returned ${kindOf(said)}, not a Verdict`);
        }
      } catch (error) {
        refuse(`the request hook failed: ${reasonOf(error)}`);
      }
    },
    true,
  );
}

/** The item of a TTLV message that is in memory of the library. */
function decodeAt(data: Pointer, length: number): Item {
  return withArena((arena) => {
    const out = arena.cell('p');
    attempt(arena, (error) =>
      lib().kmip_item_decode(Encoding.TTLV, data, length, out.address, error),
    );
    return Item.own(out.get('value'));
  });
}
