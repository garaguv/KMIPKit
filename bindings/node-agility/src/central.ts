// The central server of policies, and the commands of whoever runs it.

import type { TlsVersion } from 'kmipkit';
import type { Arena, Pointer } from 'kmipkit/internal';
import {
  addon,
  fields,
  flag,
  hold,
  Life,
  list,
  number,
  readText,
  text,
  withArena,
  withArenaOff,
} from 'kmipkit/internal';

import type { AnswerJson, CheckAnswer } from './checks.ts';
import { answersOf, ownedJson, serials, wait, withJson, word } from './checks.ts';
import { attempt, attemptOff } from './errors.ts';
import * as ffi from './ffi.ts';
import { expect, madeOff, optional, ownedText, ownedTexts, several } from './held.ts';
import { lib, library, off } from './library.ts';
import { lendBytes } from './migration.ts';
import type { TrustedKey } from './policy.ts';
import { lendSigners, SigningKey } from './policy.ts';
import { duration, limit } from './store.ts';

/** `CentralOptions.everyMs`, unless told otherwise. */
export const DEFAULT_EVERY_MS: number = ffi.KMIP_AGILITY_DEFAULT_EVERY_MS;
/** `CentralOptions.pingEveryMs`, unless told otherwise. */
export const DEFAULT_PING_MS: number = ffi.KMIP_AGILITY_DEFAULT_PING_MS;
/** The TLS handshakes at once of a central server, unless told otherwise. */
export const DEFAULT_HANDSHAKES: number = ffi.KMIP_AGILITY_DEFAULT_HANDSHAKES;
/** Those from one address. */
export const DEFAULT_HANDSHAKES_PER_ADDRESS: number =
  ffi.KMIP_AGILITY_DEFAULT_HANDSHAKES_PER_ADDRESS;
/** How long a handshake may take. */
export const DEFAULT_HANDSHAKE_TIMEOUT_MS: number = ffi.KMIP_AGILITY_DEFAULT_HANDSHAKE_TIMEOUT_MS;
/** Its connections open at once. */
export const DEFAULT_MAX_CONNECTIONS: number = ffi.KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS;
/** Those with one Common Name. */
export const DEFAULT_MAX_CONNECTIONS_PER_CLIENT: number =
  ffi.KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS_PER_CLIENT;
/** The largest answer to a check it reads, in bytes. */
export const DEFAULT_MAX_MESSAGE_SIZE: number = ffi.KMIP_AGILITY_DEFAULT_MAX_MESSAGE_SIZE;
/** The file of the assignments, in the folder of the policies. */
export const CLIENTS_FILE = 'clients.yaml';
/** The state folder, in the folder of the policies. */
export const STATE_FOLDER = '.state';
/** The file of the status, in the state folder. */
export const STATUS_FILE = 'status.json';

/** What a central server is started with. Required: `folder`; a certificate, in one of three ways
 * (`certificateFile` and `keyFile`, `certificatePem` and `keyPem`, or `pkcs12`); and the authorities
 * of the clients (`caFile`, `caFiles`, `caPem` or several). */
export interface CentralOptions {
  /** The folder of the policies. */
  folder: string;
  /** Its certificate and its key, PEM files. */
  certificateFile?: string | null | undefined;
  keyFile?: string | null | undefined;
  /** The authority that signs the certificates of the clients it accepts, a PEM file. */
  caFile?: string | null | undefined;
  /** More files like it: the authorities of all of them count. From 1.6.0 on. */
  caFiles?: readonly string[] | null | undefined;
  /** The certificate and the key, in memory (PEM). From 1.4.0 on, as the five after them. */
  certificatePem?: Uint8Array | null | undefined;
  keyPem?: Uint8Array | null | undefined;
  /** The certificate, its chain and its key as a PKCS#12 archive, and its password. */
  pkcs12?: Uint8Array | null | undefined;
  pkcs12Password?: string | null | undefined;
  /** The passphrase of the key, if it is encrypted. An encrypted key without it is an error of
   * `start`: nothing asks for it on the terminal. */
  keyPassphrase?: string | null | undefined;
  /** The authorities of `caFile`, in memory (PEM). */
  caPem?: Uint8Array | null | undefined;
  /** Where it listens: `0.0.0.0:5696` if it is not given; port 0 is any free port. */
  address?: string | null | undefined;
  /** How often it reads the folder, in milliseconds (every second). */
  everyMs?: number | null | undefined;
  /** How often it asks each client something, in milliseconds (every 10 seconds). */
  pingEveryMs?: number | null | undefined;
  /** The keys every policy must be signed by; no signature is asked for if it is not given. An empty
   * array is a `RangeError`. */
  signedBy?: readonly TrustedKey[] | null | undefined;
  /** The assignments: `clients.yaml` in the folder if it is not given. */
  clients?: string | null | undefined;
  /** The folder where it keeps the serials it published: `.state` in the folder if it is not
   * given. */
  state?: string | null | undefined;
  /** TLS handshakes at once, in all and from one address (64 and 8). */
  handshakes?: readonly [total: number, perAddress: number] | null | undefined;
  /** In milliseconds (5 seconds). */
  handshakeTimeoutMs?: number | null | undefined;
  /** Connections open at once (2048). */
  maxConnections?: number | null | undefined;
  /** The oldest TLS accepted from whoever connects: one that offers only older versions fails the
   * handshake (TLS 1.2). */
  minimumTlsVersion?: TlsVersion | null | undefined;
  /** The TLS 1.2 ciphers accepted, in OpenSSL's syntax: whoever connects and shares none fails the
   * handshake, and a list OpenSSL does not accept is an `AgilityError` with `CONFIGURATION`. If it is
   * not given, those of Mozilla's "intermediate" configuration for servers: ECDHE and DHE with
   * AES-GCM or ChaCha20-Poly1305. */
  cipherList?: string | null | undefined;
  /** The TLS 1.3 ones, another setting. If it is not given,
   * `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`. */
  cipherSuites?: string | null | undefined;
  /** How long a whole message may take on a connection, from its first byte to its last, in
   * milliseconds (120 seconds, or `timeoutMs` if that is longer): past it the connection is closed,
   * so that whoever sends a byte now and then cannot hold it. Negative, no limit but `timeoutMs`
   * (from 1.4.0 on). */
  messageTimeoutMs?: number | null | undefined;
  /** How long to wait for each read and write, and so for the next request of a program, in
   * milliseconds (30 seconds); negative, for ever. From 1.4.0 on, as the three after it. */
  timeoutMs?: number | null | undefined;
  /** How long each wait for a connection lasts before the server waits again, in milliseconds (5
   * minutes); negative, for as long as it takes. */
  acceptTimeoutMs?: number | null | undefined;
  /** The largest answer of a program to a check that it reads, in bytes (2 MiB). Anything else that a
   * program sends has 64 KiB at most (from 1.6.0 on). */
  maxMessageSize?: number | null | undefined;
  /** The deepest nesting it accepts (64), at most 128. */
  maxDepth?: number | null | undefined;
  /** Connections open at once with one Common Name (256): past it, a new one is closed. The copies of a
   * program that share a certificate are one client. From 1.6.0 on. */
  maxConnectionsPerClient?: number | null | undefined;
  /** The certificate revocation lists (CRL), a PEM file, in which the certificate of each client, and
   * those of its chain, are looked for: a revoked one is not let in. The file is read again for each
   * connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in. Not
   * given, nothing is looked for. From 1.6.0 on, as the four after it. */
  crlFile?: string | null | undefined;
  /** More files like it, each read again as it is: the lists of all of them count. */
  crlFiles?: readonly string[] | null | undefined;
  /** The lists in memory (PEM), those of the server while it runs; with `crlFile`, all count. */
  crlPem?: Uint8Array | null | undefined;
  /** Lets in only the clients whose certificate is for one of these names, a host name or an IP
   * address; none: any that the authorities signed. */
  serverNames?: readonly string[] | null | undefined;
  /** Looks for the `serverNames` in the *Common Name* too, of a certificate that has no host name in its
   * *Subject Alternative Name*. Not given, it does not count. From 2.0.0 on. */
  allowCommonName?: boolean | null | undefined;
  /** The most items of a message of a client, counting each structure and each field; 0: 16,384. */
  maxMessageItems?: number | null | undefined;
}

const OPTIONS: ReadonlySet<string> = new Set([
  'folder',
  'certificateFile',
  'keyFile',
  'caFile',
  'caFiles',
  'certificatePem',
  'keyPem',
  'pkcs12',
  'pkcs12Password',
  'keyPassphrase',
  'caPem',
  'address',
  'everyMs',
  'pingEveryMs',
  'signedBy',
  'clients',
  'state',
  'handshakes',
  'handshakeTimeoutMs',
  'maxConnections',
  'minimumTlsVersion',
  'cipherList',
  'cipherSuites',
  'messageTimeoutMs',
  'timeoutMs',
  'acceptTimeoutMs',
  'maxMessageSize',
  'maxDepth',
  'maxConnectionsPerClient',
  'crlFile',
  'crlFiles',
  'crlPem',
  'serverNames',
  'allowCommonName',
  'maxMessageItems',
]);

function optionsToC(options: CentralOptions, arena: Arena) {
  const given = fields(options, OPTIONS, 'the options of a central server');
  const [total, perAddress] = several(given.handshakes, 2, 2, 'handshakes');
  const message = limit(given.messageTimeoutMs, 'messageTimeoutMs');
  const size = (value: unknown, what: string) => number(value ?? 0, 'size_t', what);
  const c = arena.struct(ffi.kmip_agility_central_options);
  lendBytes(given.certificatePem, c.get('certificate_pem'), arena, 'certificatePem');
  lendBytes(given.keyPem, c.get('key_pem'), arena, 'keyPem');
  lendBytes(given.pkcs12, c.get('pkcs12'), arena, 'pkcs12');
  lendBytes(given.caPem, c.get('ca_pem'), arena, 'caPem');
  lendBytes(given.crlPem, c.get('crl_pem'), arena, 'crlPem');
  const texts = (each: unknown, what: string) =>
    list(each ?? [], what).map((one) => arena.text(text(one, `one of ${what}`)));
  const names = texts(given.serverNames, 'serverNames');
  const caFiles = texts(given.caFiles, 'caFiles');
  const crlFiles = texts(given.crlFiles, 'crlFiles');
  c.set('crl_file', optional(given.crlFile, arena, 'crlFile'))
    .set('server_names', arena.array('p', names))
    .set('server_names_count', names.length)
    .set('allow_common_name', flag(given.allowCommonName ?? false, 'allowCommonName'))
    .set('ca_files', arena.array('p', caFiles))
    .set('ca_files_count', caFiles.length)
    .set('crl_files', arena.array('p', crlFiles))
    .set('crl_files_count', crlFiles.length)
    .set('max_message_items', size(given.maxMessageItems, 'maxMessageItems'));
  return c
    .set('folder', arena.text(text(given.folder, 'folder')))
    .set('certificate_file', optional(given.certificateFile, arena, 'certificateFile'))
    .set('key_file', optional(given.keyFile, arena, 'keyFile'))
    .set('ca_file', optional(given.caFile, arena, 'caFile'))
    .set('pkcs12_password', optional(given.pkcs12Password, arena, 'pkcs12Password'))
    .set('key_passphrase', optional(given.keyPassphrase, arena, 'keyPassphrase'))
    .set('address', optional(given.address, arena, 'address'))
    .set('every_ms', duration(given.everyMs, 'everyMs'))
    .set('ping_ms', duration(given.pingEveryMs, 'pingEveryMs'))
    .set('clients_file', optional(given.clients, arena, 'clients'))
    .set('state_folder', optional(given.state, arena, 'state'))
    .set('handshakes', size(total, 'handshakes'))
    .set('handshakes_per_address', size(perAddress, 'handshakes'))
    .set('handshake_timeout_ms', duration(given.handshakeTimeoutMs, 'handshakeTimeoutMs'))
    .set('max_connections', size(given.maxConnections, 'maxConnections'))
    .set('cipher_list', optional(given.cipherList, arena, 'cipherList'))
    .set('cipher_suites', optional(given.cipherSuites, arena, 'cipherSuites'))
    .set(
      'minimum_tls_version',
      number(given.minimumTlsVersion ?? 0, 'uint32_t', 'minimumTlsVersion'),
    )
    .set('message_timeout_ms', BigInt.asUintN(64, message))
    .set('timeout_ms', limit(given.timeoutMs, 'timeoutMs'))
    .set('accept_timeout_ms', limit(given.acceptTimeoutMs, 'acceptTimeoutMs'))
    .set('max_message_size', size(given.maxMessageSize, 'maxMessageSize'))
    .set('max_depth', size(given.maxDepth, 'maxDepth'))
    .set(
      'max_connections_per_client',
      size(given.maxConnectionsPerClient, 'maxConnectionsPerClient'),
    );
}

/**
 * What a program answered when it was sent a version of a policy:
 *
 * - `applied`: it is in force there.
 * - `refused`: it refused it: invalid, not signed, older than the version in force, or below its
 *   floor.
 * - `failed`: it could not be sent, or the answer read: the connection ended.
 * - `kept`: the policy is no longer given to it, and it keeps it: signatures, or another policy needs
 *   it.
 * - `other`: an answer of a newer library that this package does not know.
 */
export type DeliveryAnswer = 'applied' | 'refused' | 'failed' | 'kept' | 'other';

/**
 * Where a program stands with a policy:
 *
 * - `applied`: the version published is in force there.
 * - `deprecated`: the version published says `deprecated: true`, and the policy is no longer applied
 *   there.
 * - `refused`: it refused the version published.
 * - `kept`: it is no longer given it, and keeps it: signatures, or another policy needs it.
 * - `pending`: it has not answered for the version published yet.
 * - `other`: a state of a newer library that this package does not know.
 */
export type StandingState = 'applied' | 'deprecated' | 'refused' | 'kept' | 'pending' | 'other';

/** Where a program stands with a policy. */
export interface PolicyStanding {
  /** The name of the policy. */
  readonly policy: string;
  readonly state: StandingState;
  /** Why; null unless it is `refused` or `kept`. The program may have written it: escape it before a
   * terminal or a log sees it. */
  readonly why: string | null;
}

/** A policy that a central server publishes. */
export interface PolicyStatus {
  readonly name: string;
  /** The *Unique Identifier* of the version published. */
  readonly version: string;
  readonly serial: bigint;
  /** Whether that version says `deprecated: true`. */
  readonly deprecated: boolean;
  /** When it was published. */
  readonly since: Date;
}

/** A program, as one of its connections to a central server shows it. */
export interface ClientStatus {
  /** The number of the connection. */
  readonly number: number;
  /** The subject of its certificate. */
  readonly identity: string;
  /** The Common Name of its certificate, or null. */
  readonly cn: string | null;
  /** The line of `clients.yaml` that decides for it, from 1; null if none matches: it is refused. */
  readonly line: number | null;
  /** Whether the connection is open. */
  readonly connected: boolean;
  /** Since when it is connected or, once it ended, since when it is gone. */
  readonly since: Date;
  /** Each policy it is given, or keeps, and where it stands. */
  readonly policies: readonly PolicyStanding[];
}

/** What a central server knows (`CentralStatus.of`). From 1.5.0 on. */
export interface CentralStatus {
  /** Each policy published, by name. */
  readonly policies: readonly PolicyStatus[];
  /** Each program that listens or listened, and each refused. */
  readonly clients: readonly ClientStatus[];
  /** What is wrong now: files left out, assignments not put in force. */
  readonly problems: readonly string[];
  /** Whether something needs a person: a problem, a program that no line of `clients.yaml` names, a
   * policy that a program refused, or a status written over 60 seconds ago (from 1.6.0 on). */
  readonly hasTrouble: boolean;
  /** When it was written: the server writes its file every 10 seconds. Null in the file of a server
   * older than 1.6.0. */
  readonly written?: Date | null;
}

export const CentralStatus = {
  /** The status that `json` says: what `CentralServer.status` gave, or the text of a `status.json`. An
   * `AgilityError` if it is not a status. */
  of(json: string): CentralStatus {
    const given = text(json, 'the status');
    const hasTrouble = withArena((arena) => {
      const trouble = arena.cell('b');
      attempt(arena, (error) =>
        lib().kmip_agility_status_has_trouble(arena.text(given), trouble.address, error),
      );
      return trouble.get('value');
    });
    type Since<T> = Omit<T, 'since'> & { since: number };
    const { policies, clients, problems, written } = JSON.parse(given, serials) as {
      policies: (Since<PolicyStatus> & { state: string })[];
      clients: (Since<ClientStatus> & {
        policies: { policy: string; state: string; why?: string }[];
      })[];
      problems: string[];
      written?: number | null;
    };
    const date = (seconds: number) => new Date(seconds * 1000);
    return {
      policies: policies.map(({ name, version, serial, state, since }) => ({
        name,
        version,
        serial,
        deprecated: state === 'deprecated',
        since: date(since),
      })),
      clients: clients.map(({ number, identity, cn, line, connected, since, policies: its }) => ({
        number,
        identity,
        cn,
        line,
        connected,
        since: date(since),
        policies: its.map(({ policy, state, why }) => ({
          policy,
          state: word(state, ['applied', 'deprecated', 'refused', 'kept', 'pending'], 'other'),
          why: why ?? null,
        })),
      })),
      problems,
      hasTrouble,
      written: written == null ? null : date(written),
    };
  },
};

/** The last version of a policy that a central server sent to a program, and its answer. */
export interface Delivery {
  /** The name of the policy. */
  readonly policy: string;
  /** The *Unique Identifier* of the version sent, the `version` of that policy in
   * `CentralStatus`. */
  readonly object: string;
  readonly answer: DeliveryAnswer;
  /** Why; null if it is `applied`. The program may have written it: escape it before a terminal or a
   * log sees it. */
  readonly why: string | null;
}

/** A policy that a central server gives (`CentralServer.policies`). From 1.4.0 on. */
export interface PublishedPolicy {
  readonly name: string;
  /** Of the version it gives: the `object` of a `Delivery`. */
  readonly uniqueIdentifier: string;
}

/** What a central server knows of a connection (`CentralServer.clients`). */
export interface ClientReport {
  /** Its number, from 1, in the order they were accepted. */
  readonly number: number;
  /** The subject of the client's certificate (`CN=payments, O=Example`). */
  readonly identity: string;
  /** From where it connected, `host:port`; null if it is not known. */
  readonly address: string | null;
  /** Whether the connection is open. */
  readonly connected: boolean;
  /** Whether new versions are pushed on it. */
  readonly listening: boolean;
  /** The policies `clients.yaml` gives it; null if no line matches it: it is refused. */
  readonly policies: readonly string[] | null;
  /** The last version of each policy sent, and the answer. */
  readonly deliveries: readonly Delivery[];
  /** The library's JSON of it, as it was read: the document that every language gives. It is not
   * enumerated: the rest says the same. From 1.6.0 on. */
  readonly json: string;
}

/** The servers that run: nothing else refers to one that the program does not keep, and collecting
 * it would stop it. */
const running = new Set<object>();

/**
 * A central server of policies (docs/agility/central-server.md): it reads a folder, and gives each
 * client, known by the CN of its certificate, the policies `clients.yaml` assigns it, over KMIP with
 * mutual TLS, pushing each new version. It runs, and keeps the process running, until `close()`, or
 * until the end of the worker that started it.
 *
 *     const central = await CentralServer.start({
 *       folder: 'policies',
 *       certificateFile: 'server.pem',
 *       keyFile: 'server.key',
 *       caFile: 'ca.pem',
 *     });
 */
export class CentralServer {
  readonly #life: Life;
  /** The address it listens on, as `host:port`. */
  readonly address: string;
  /** The port it listens on. */
  readonly port: number;

  /** @internal */
  constructor(handle: Pointer, slot: Pointer) {
    this.#life = new Life(
      this,
      handle,
      async (central) => {
        addon().unslot(slot);
        try {
          await off().kmip_agility_central_free(central);
        } finally {
          running.delete(this);
          drop();
        }
      },
      'central server',
    );
    // While it serves, the process goes on, and it is not collected (so what frees it may refer to it).
    const drop = hold();
    running.add(this);
    this.address = readText(lib().kmip_agility_central_address(handle))!;
    this.port = lib().kmip_agility_central_port(handle);
  }

  /** Starts a server of the policies of `options.folder`. */
  static async start(options: CentralOptions): Promise<CentralServer> {
    // A worker that ends without closing it, even while it starts, ends it too.
    const slot = addon().slot(library().address('kmip_agility_central_free')!);
    try {
      await withArenaOff(async (arena) => {
        const c = optionsToC(options, arena);
        const keys = lendSigners(options.signedBy, 'signedBy', arena);
        try {
          c.set('signed_by', keys.array).set('signed_by_count', keys.count);
          await attemptOff(arena, (error) =>
            off().kmip_agility_central_start(c.address, slot, error),
          );
        } finally {
          keys.release();
        }
      });
    } catch (error) {
      addon().unslot(slot);
      throw error;
    }
    return new CentralServer(addon().read(slot, 8).readBigUInt64LE(), slot);
  }

  /** Reads the folder now, as it does every `everyMs`, and pushes what changed: the names of the
   * policies it pushed. */
  async refresh(): Promise<string[]> {
    return ownedTexts(
      await this.#life.use((central) =>
        madeOff((_, out, error) => off().kmip_agility_central_refresh(central, out, error)),
      ),
    );
  }

  /** The policies it gives, by name, the deprecated ones too. From 1.4.0 on. */
  async policies(): Promise<PublishedPolicy[]> {
    const [names, versions] = await this.#life.use((central) =>
      withArenaOff(async (arena) => {
        const [named, identifiers] = [arena.cell('p'), arena.cell('p')];
        await attemptOff(arena, (error) =>
          off().kmip_agility_central_policies(central, named.address, identifiers.address, error),
        );
        return [ownedTexts(named.get('value')!), ownedTexts(identifiers.get('value')!)];
      }),
    );
    return names.map((name, index) => ({ name, uniqueIdentifier: versions[index]! }));
  }

  /** What it publishes and who is connected: the JSON of its `status.json`, which `CentralStatus.of`
   * reads. `JSON.parse` would round a large `serial`. */
  async status(): Promise<string> {
    return ownedText(
      await this.#life.use((central) =>
        madeOff((_, out, error) => off().kmip_agility_central_status(central, out, error)),
      ),
    );
  }

  /** What it knows of each connection, those open and the last 256 that ended, in the order they were
   * accepted: from where each program connects, whether it listens, and the version of each policy it
   * was sent. From 1.4.0 on. */
  async clients(): Promise<ClientReport[]> {
    const clients = ownedJson<(ClientReport & { deliveries: (Delivery & { answer: string })[] })[]>(
      await this.#life.use((central) =>
        madeOff((_, out, error) => off().kmip_agility_central_clients(central, out, error)),
      ),
    );
    return clients.map((client) => {
      const deliveries = client.deliveries.map((sent) => ({
        ...sent,
        answer: word<DeliveryAnswer>(
          sent.answer,
          ['applied', 'refused', 'failed', 'kept'],
          'other',
        ),
      }));
      return withJson({ ...client, deliveries }, client);
    });
  }

  /** Asks the programs that listen, and whose Common Name matches `cn` (where `*` stands for any
   * text), whether the KMSs they registered with `Store.checkWith` can make the keys of `policy`: the
   * text of a policy, which need not be published nor signed, and which no program applies. It waits
   * for the answers at most `waitMs`, an hour at most; 0 does not wait. One answer for each program, in
   * the order of the names. `AgilityError` with `INVALID_POLICY` if the policy is not valid. */
  async check(policy: string, cn: string, waitMs: number): Promise<CheckAnswer[]> {
    const [asked, of, waits] = [text(policy, 'the policy'), text(cn, 'cn'), wait(waitMs)];
    return answersOf(
      ownedJson<AnswerJson[]>(
        await this.#life.use((central) =>
          madeOff((arena, out, error) =>
            off().kmip_agility_central_check(
              central,
              arena.text(asked),
              arena.text(of),
              waits,
              out,
              error,
            ),
          ),
        ),
      ),
    );
  }

  /** Stops it: it closes its connections and stops reading. */
  close(): Promise<void> {
    return this.#life.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }
}

/** What `validate` checks besides the policies of the folder. */
export interface ValidateOptions {
  /** The assignments: `clients.yaml` in the folder if it is not given. */
  clients?: string | null | undefined;
  /** The keys each policy must be signed by; no signature is asked for if it is not given. An empty
   * array is a `RangeError`. */
  keys?: readonly TrustedKey[] | null | undefined;
  /** The server's state folder: no serial may go down. */
  state?: string | null | undefined;
}

const VALIDATE: ReadonlySet<string> = new Set(['clients', 'keys', 'state']);

/** Checks a folder as a central server would publish it, without starting anything: each file, that
 * no two say the same name, and the assignments. One line per mistake, as a compiler writes them;
 * none if it can be published. */
export async function validate(folder: string, options: ValidateOptions = {}): Promise<string[]> {
  const where = text(folder, 'the folder');
  const { clients, keys, state } = fields(options, VALIDATE, 'the options of validate');
  return ownedTexts(
    await madeOff(async (arena, out, error) => {
      const lent = lendSigners(keys, 'keys', arena);
      try {
        return await off().kmip_agility_validate(
          arena.text(where),
          optional(clients, arena, 'clients'),
          lent.array,
          lent.count,
          optional(state, arena, 'state'),
          out,
          error,
        );
      } finally {
        lent.release();
      }
    }),
  );
}

async function mark(
  which: 'kmip_agility_deprecate' | 'kmip_agility_restore',
  folder: string,
  name: string,
  signing: SigningKey | null | undefined,
): Promise<string> {
  const [where, of] = [text(folder, 'the folder'), text(name, 'the name of the policy')];
  const key =
    signing === undefined || signing === null
      ? null
      : expect(SigningKey, signing, 'the key that signs').life;
  const handle = key?.handle ?? null;
  const release = key?.hold();
  try {
    return ownedText(
      await madeOff((arena, out, error) =>
        off()[which](arena.text(where), arena.text(of), handle, out, error),
      ),
    );
  } finally {
    release?.();
  }
}

/** Deprecates the policy `name` of `folder`: a new version of its file, with `deprecated: true` and
 * its serial raised by one; a signed one is signed again with `signing`. Gives the file written. A
 * policy is never deleted: deprecated, it is no longer applied. */
export async function deprecate(
  folder: string,
  name: string,
  signing?: SigningKey | null,
): Promise<string> {
  return await mark('kmip_agility_deprecate', folder, name, signing);
}

/** Restores the deprecated policy `name` of `folder`. Gives the file written. */
export async function restore(
  folder: string,
  name: string,
  signing?: SigningKey | null,
): Promise<string> {
  return await mark('kmip_agility_restore', folder, name, signing);
}

/** Has the central server that runs with the state folder `state`, in this process or another, do
 * what `CentralServer.check` does, as the command `kmipkit-agility-server check`: the question is
 * left in that folder, where the caller must be able to write. `AgilityError` with `FAILED` if the
 * policy is not valid or no server answers. */
export async function checkWithServer(
  state: string,
  policy: string,
  cn: string,
  waitMs: number,
): Promise<CheckAnswer[]> {
  const [where, asked, of] = [text(state, 'state'), text(policy, 'the policy'), text(cn, 'cn')];
  const waits = wait(waitMs);
  return answersOf(
    ownedJson<AnswerJson[]>(
      await madeOff((arena, out, error) =>
        off().kmip_agility_check_with_server(
          arena.text(where),
          arena.text(asked),
          arena.text(of),
          waits,
          out,
          error,
        ),
      ),
    ),
  );
}
