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
import { headerFieldsToC, Keep, keeping, loose, settingsToC } from './convert.ts';
import { attempt, attemptOff, hintInNode, withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import type { Life } from './life.ts';
import { reasonOf, tell, TRACE } from './life.ts';
import type { CredentialSource } from './named.ts';
import { credentialSource } from './named.ts';
import type { Arena, Callback, Pointer } from './native.ts';
import { asWhereMade, callback, lib, off, readStruct, readText, Struct } from './native.ts';
import type { Negotiation } from './constants.ts';
import { Profile } from './profiles.ts';
import {
  bytes,
  callable,
  fields,
  flag,
  kindOf,
  limit,
  list,
  milliseconds,
  number,
  poolWait,
  present,
  snake,
  spoken,
  text,
} from './values.ts';

/** When to send a request again after the connection failed. */
export interface Retry {
  /** How many times more, at most. 0, or not given: never, and then another field is refused. */
  attempts?: number | undefined;
  /** How long to wait before the first, in milliseconds. */
  delayMs?: number | bigint | undefined;
  /** By how much the wait is multiplied each time; 1 waits the same every time. Not given: 2. 0 is
   * refused. */
  backoff?: number | undefined;
  /** The longest wait, in milliseconds. Not given: 30 s. 0: no wait. */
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
  /** Of a call that was cancelled (`CALL`, with an `errorKind` of `CANCELLED`), whether it is certain
   * that nothing of it was sent: false if the server may have done it. In every other event it is
   * false, and says nothing. From 1.6.0 on. */
  readonly nothingWasSent?: boolean;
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

/** Everything that can be said of a connection. Only `host` is required: what is not given is
 * the default of the library (docs/configuration.md and docs/node/settings.md in the
 * repository). */
export interface Options extends Settings {
  /** The server: a name, an IPv4 address or an IPv6 address without brackets, never with a port
   * (`port`). */
  host: string;
  /** Its port. Not given: 5696. 0 is refused. */
  port?: number | undefined;
  /** A file with the CA certificates to trust, in PEM. Neither this nor `caPem`: the authorities of
   * the system. */
  caFile?: string | null | undefined;
  /** More files like it: those of all of them are trusted. From 1.5.0 on. */
  caFiles?: readonly string[] | null | undefined;
  /** The same as `caFile`, in memory. */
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
  /** Take by its *Common Name* a certificate that has no host name in its *Subject Alternative Name*,
   * for a server with an old one. Not given: the name of the server is looked for only in the second,
   * as RFC 9525 says, and such a certificate is a `TlsError` that says so. From 2.0.0 on. */
  allowCommonName?: boolean | undefined;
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
   * name this OpenSSL does not have is a `ConfigurationError` when connecting, which says which.
   * From 1.5.0 on. */
  signatureAlgorithms?: string | null | undefined;
  /** A PEM file with the certificate revocation lists (CRL) that say whether the server's certificate,
   * or one of its chain, was revoked: one of each authority of the chain, the root's included, one
   * after another. Not given: nothing is checked. With a file, a certificate that was revoked does not
   * connect, and neither does one whose authority has no list in it, or one out of date or signed by
   * somebody else. The file is read again for each connection that is opened; the library never
   * downloads a list. With `insecureSkipVerification` nothing is checked. From 1.5.0 on. */
  crlFile?: string | null | undefined;
  /** More files like it, each read again as it is: the lists of all of them count. From 1.6.0 on. */
  crlFiles?: readonly string[] | null | undefined;
  /** The same as `crlFile`, in memory: one list or several, one after another. With both, the lists of
   * both count. They are those of the client, or of the pool, for as long as it lives: with new ones the
   * program makes another. From 1.5.0 on. */
  crlPem?: Uint8Array | null | undefined;
  /** Make a whole TLS handshake for every connection. Not given: the connections of a client, or of a
   * pool, after the first offer the server a TLS session of the ones before, for five minutes at most,
   * and the handshake is shorter. A session is only for the same server and these same options, and with
   * a revocation list none is offered. From 1.6.0 on. */
  disableTlsSessionReuse?: boolean | undefined;
  /** `TlsVersion.TLS_1_2` or `TLS_1_3`. 0: TLS 1.2. */
  minimumTlsVersion?: TlsVersion | undefined;
  /** The newest TLS offered, to see whether a server accepts an older one. 0: the newest OpenSSL
   * has. Older than `minimumTlsVersion` is a `ConfigurationError`. */
  maximumTlsVersion?: TlsVersion | undefined;
  /** Send the messages in HTTPS POST requests instead of over TLS. */
  https?: boolean | undefined;
  /** The path of those requests. Not given: `/kmip`. It turns `https` on by itself. */
  httpsPath?: string | null | undefined;
  /** `Encoding.TTLV`, `JSON` or `XML`. 0: TTLV. */
  encoding?: Encoding | undefined;
  /** The KMIP versions to agree on with the server, which is asked which of them it has, also if
   * there is one: the first of its list that is here. None: every one of the library. */
  versions?: readonly Version[] | undefined;
  /** The KMIP version to speak, without asking the server whether it has it: one that does not
   * refuses the first request. `versions` does nothing then. Not given: one is agreed on. From 1.5.0
   * on. */
  version?: Version | undefined;
  /** How long to wait for an answer, in milliseconds. Not given: 30 s; negative: for ever. 0 is
   * refused, as in the two below. */
  timeoutMs?: number | bigint | undefined;
  /** How long to wait for the connection. Not given: `timeoutMs`; negative: for ever. */
  connectTimeoutMs?: number | bigint | undefined;
  /** The longest a whole exchange may take, in milliseconds: writing a request and reading its whole
   * response. Not given: 120 s, so that a server that answers a few bytes at a time, each
   * within `timeoutMs`, cannot hold a call for ever. Negative: no bound beyond `timeoutMs` for each
   * read and write. When it passes, the call fails with a `TimeoutFailure`, and is sent again as
   * `retry` says. */
  exchangeTimeoutMs?: number | bigint | undefined;
  /** The largest message accepted, in bytes. 0: the default. */
  maxMessageSize?: number | undefined;
  /** The deepest nesting accepted. 0: the default (64). At most 128: more is taken as 128. */
  maxDepth?: number | undefined;
  /** The most items a message may have, counting each structure and each field. 0: the default,
   * 262,144, or one for each 64 bytes of `maxMessageSize` if that is more. From 1.6.0 on. */
  maxMessageItems?: number | undefined;
  /** How long a pool makes a caller wait for a connection, in milliseconds. Not given: until 30
   * seconds pass without any coming back. Negative: for ever. 0: it does not wait. */
  poolWaitMs?: number | bigint | undefined;
  /** *Username* of a credential sent with every request. */
  username?: string | null | undefined;
  /** Its *Password*. */
  password?: string | null | undefined;
  /** More credentials sent with every request, of any type (device, attestation, one-time password,
   * ticket...): *Credential* structures, sent after that of `username`. Every connection made with
   * these options sends them: those of a pool, synchronous or asynchronous, and those opened again. */
  credentials?: readonly (Item | CredentialSource)[] | undefined;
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
   * agree on the version. A call or a batch may say others. */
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
const BYTES = ['caPem', 'certificatePem', 'keyPem', 'pkcs12', 'crlPem'] as const;
const FLAGS = [
  'insecureSkipVerification',
  'allowCommonName',
  'disableTlsSessionReuse',
  'https',
] as const;
const NUMBERS = {
  port: 'port',
  minimumTlsVersion: 'uint32_t',
  maximumTlsVersion: 'uint32_t',
  encoding: 'uint32_t',
  timeoutMs: 'limit',
  connectTimeoutMs: 'limit',
  exchangeTimeoutMs: 'limit',
  maxMessageSize: 'size_t',
  maxDepth: 'size_t',
  maxMessageItems: 'size_t',
  negotiation: 'uint32_t',
  connection: 'uint32_t',
} as const;
const GONE = {
  requireSubjectAltName:
    'it is what is always done, so take it out; for a certificate with only a Common Name, ' +
    'write allowCommonName: true',
};
const OPTIONS: ReadonlySet<string> = new Set([
  ...TEXTS,
  ...BYTES,
  ...FLAGS,
  ...Object.keys(NUMBERS),
  ...SETTINGS,
  'caFiles',
  'crlFiles',
  'versions',
  'version',
  'poolWaitMs',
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

/** Sets a `kmip_text_list`. */
export function textsToC(
  c: { set(field: 'items', value: Pointer): unknown; set(field: 'count', value: number): unknown },
  given: unknown,
  what: string,
  keep: Arena,
): void {
  const texts = list(given, what).map((each) => keep.text(text(each, `one of ${what}`)));
  if (texts.length === 0) return;
  c.set('items', keep.array('p', texts));
  c.set('count', texts.length);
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
      if (type === 'limit') {
        c.set(field, limit(value, what));
      } else if (type === 'port') {
        const port = number(value, 'uint16_t', what);
        if (port === 0) throw new RangeError(`${what} cannot be 0: not given is 5696`);
        c.set(field, port);
      } else if (type === 'int64_t' || type === 'uint64_t') {
        c.set(field, milliseconds(value, type, what)); // Those of 64 bits are times.
      } else {
        c.set(field, number(value, type as 'uint32_t', what));
      }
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
  if (c.get('attempts') === 0) {
    const unused: Record<string, unknown> = { delayMs: 0, backoff: 2, maxDelayMs: 30_000 };
    const says = Object.entries(of).some(
      ([name, value]) =>
        name !== 'attempts' &&
        present(value) &&
        (name === 'also' ? of.also!.length > 0 : value !== unused[name]),
    );
    if (says) {
      throw new RangeError(
        `${what} without attempts never retries: what else it says means nothing`,
      );
    }
  }
  if (present(of.backoff) && c.get('backoff') === 0) {
    throw new RangeError('Retry.backoff cannot be 0: 1 waits the same every time');
  }
  // 0 is the default there: with a zero, no first wait, and so none.
  if (present(of.maxDelayMs) && c.get('max_delay_ms') === 0n) c.set('delay_ms', 0n);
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

/** The item of a credential given as one, or by its name in `types`. */
export function credentialOf(credential: Item | CredentialSource): Item {
  return credentialSource.item(credential);
}

/** Checks the settings of TLS without connecting: it reads the files and gives everything to OpenSSL, as
 * `Client.connect` would, and keeps nothing. Nothing is sent and no name is looked up. A
 * `ConfigurationError` if one cannot be used, whose `values.setting` says which. Whether the server accepts
 * them only connecting says. A private key that OpenSSL reads from a device, with a provider of its own, is
 * asked for: its module is loaded, and may log in. The host may be left out from 1.6.0 on. From
 * 1.5.0 on. */
export async function checkTls(options: Partial<Options>): Promise<void> {
  await keeping(async (keep) => {
    const { address, callbacks } = optionsToC(options, keep);
    try {
      await attemptOff(keep, (error) => off().kmip_options_check_tls(address, error));
    } finally {
      for (const each of callbacks) each.release();
    }
  });
}

/** A `kmip_options`, which points into `keep`, and the functions the library calls for it: they
 * are released when what is made with them is freed. `life` is for `hookCallback`. */
export function optionsToC(
  options: Partial<Options>,
  keep: Arena,
  life?: { current?: Life },
): { address: Pointer; callbacks: Callback[] } {
  const given = fields(options, OPTIONS, 'Options', GONE);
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
  c.set('version', spoken(given.version, 'Options.version'));
  numbersToC(loose(struct.get('versions')), given.versions, keep, 'Options.versions');
  if (present(given.poolWaitMs)) {
    c.set('pool_wait_ms', poolWait(given.poolWaitMs, 'Options.poolWaitMs'));
  }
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
      keep.item(credentialOf(each as Item | CredentialSource)),
    );
    if (credentials.length > 0) {
      const items = keep.array('p', credentials);
      struct.get('credentials').set('items', items).set('count', credentials.length);
    }
  }
  if (present(given.caFiles))
    textsToC(struct.get('ca_files'), given.caFiles, 'Options.caFiles', keep);
  if (present(given.crlFiles)) {
    textsToC(struct.get('crl_files'), given.crlFiles, 'Options.crlFiles', keep);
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
        nothingWasSent: c.get('nothing_was_sent'),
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
      lib().kmip_item_decode(Encoding.TTLV, data, length, null, out.address, error),
    );
    return Item.own(out.get('value'));
  });
}
