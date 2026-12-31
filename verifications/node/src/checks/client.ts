// What the library does between the program and the server, against a real one:
// pools, cancelling, batches, what is sent again, hooks, the log and the errors
// (docs/decisions/0082, suite `client`). Nothing here is of KMIP: a failure is of
// the library, or says what a program meets with this server.
//
// The counterpart of verifications/rust/src/checks/client.rs: the same checks, in
// the same order, with the same rows, variants and texts.

import type { AddressInfo, Server, Socket } from 'node:net';
import { connect, createServer } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';

import type { Event, Handler, Identifier, LogLine, Options, Profile } from 'kmipkit';
import {
  AsyncPool,
  Attributes,
  BatchErrorContinuationOption,
  CancelledError,
  Client,
  createAesKeyRequest,
  CryptographicUsageMask,
  DestroyRequest,
  disableLogging,
  enableLogging,
  Envelope,
  EventKind,
  GetAttributesRequest,
  GetRequest,
  Item,
  KeyFormatType,
  KmipError,
  Listener,
  loggingLevel,
  ObjectType,
  Operation,
  Pool,
  ResultStatus,
  revocationReason,
  RevocationReasonCode,
  State,
  StateError,
  Status,
  Tag,
  tagInVersion,
  TimeoutFailure,
} from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { portOf, versionLabel } from '../harness.ts';
import * as kit from '../kit.ts';
import { listenAddress, numberOf, option } from '../options.ts';
import { checked, ensure, need, step, Stop } from './envelope.ts';
import { passwordObject } from './objects.ts';

// What making a key, reading it and destroying it needs.
const KEYS = ['Create', 'Get', 'Destroy'] as const;

// An object no server has.
const NO_SUCH = 'kmipkit-no-such-object';

/** How many tasks, or calls at once. */
const concurrency = () => numberOf('concurrency', 8);

/** Ends the check: everything was exchanged, and this is wrong. */
function fail(s: Session, what: string): never {
  s.failWrong(what);
  throw new Stop();
}

/** A step that does not go through the session, called so if it fails. */
async function named<T>(s: Session, name: string, call: T | Promise<T>): Promise<T> {
  try {
    return await call;
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    s.failStep(name, error);
    throw new Stop();
  }
}

/** What a call that has to fail fails with; `works` is said if it does not. */
async function errorOf(s: Session, call: Promise<unknown>, works: string): Promise<KmipError> {
  try {
    await call;
  } catch (error) {
    if (error instanceof KmipError) return error;
    throw error;
  }
  return fail(s, works);
}

/** Runs `body` with `opened`, which is closed at the end. */
async function using_<T extends { close(): Promise<void> }>(
  opened: T,
  body: (opened: T) => Promise<void>,
): Promise<void> {
  try {
    await body(opened);
  } finally {
    await opened.close();
  }
}

/** Starts every call at once, and waits for all. */
async function all<T>(s: Session, name: string, calls: readonly Promise<T>[]): Promise<T[]> {
  // Before the failure of one ends the check, the others end.
  await Promise.allSettled(calls);
  return named(s, name, Promise.all(calls));
}

const times = <T>(count: number, make: () => T): T[] => Array.from({ length: count }, make);

// ---- Pools -----------------------------------------------------------------------

// Node.js has one thread for the program: the tasks at once of a pool for threads
// are what `Pool` is given there.
const sharedByThreads = checked(async (s) => {
  const threads = concurrency();
  const made: Identifier[] = [];
  await using_(await named(s, 'connect', Pool.connect(s.options(), 2)), async (pool) => {
    const work = async (): Promise<void> => {
      for (let i = 0; i < 3; i += 1) {
        await pool.use(async (client) => {
          const { uniqueIdentifier } = await client.createAesKey(256, { usage: kit.CIPHER_USAGE });
          // Destroyed by its task, and by the check if that failed.
          s.track(uniqueIdentifier);
          made.push(uniqueIdentifier);
          // The client compares: an answer of another task is an error.
          await client.get(uniqueIdentifier);
          await client.destroy(uniqueIdentifier);
        });
      }
    };
    await all(s, 'a thread of the pool', times(threads, work));
    allOther(s, made, threads * 3);
    ensure(
      s,
      pool.inUse === 0 && pool.idle <= 2,
      `${pool.inUse} connections in use and ${pool.idle} idle`,
    );
  });
});

const closedWithOneLent = checked(async (s) => {
  const pool = await named(s, 'connect', Pool.connect(s.options(), 2));
  await using_(pool, async () => {
    const client = await named(s, 'connect', pool.acquire());
    try {
      // It ends when the client is back.
      const closing = pool.close();
      await closed(s, 'a request of the client that was lent', () => client.discoverVersions());
      await closed(s, 'asking the pool for another', () => pool.acquire());
      await client.close();
      await closing;
    } finally {
      await client.close();
    }
  });
});

async function closed(
  s: Session,
  what: string,
  use: () => Promise<unknown>,
  of = 'the pool',
): Promise<void> {
  try {
    await use();
  } catch (error) {
    if (error instanceof StateError && error.code === 'ERR_KMIP_CLOSED') return;
    if (!(error instanceof KmipError)) throw error;
    fail(s, `${what} says "${error.message}", and not that ${of} is closed`);
  }
  fail(s, `${what} works with ${of} closed`);
}

function allOther(s: Session, identifiers: readonly Identifier[], expected: number): void {
  const other = new Set(identifiers.map(String)).size;
  ensure(s, other === expected, `${other} other keys, not ${expected}`);
}

// ---- The asynchronous pool ---------------------------------------------------------

/** Waits for the pool to have nothing in use: a connection that was abandoned is closed by a thread of its
 * own. */
async function atRest(s: Session, pool: AsyncPool): Promise<void> {
  for (let i = 0; i < 3000; i += 1) {
    if (pool.inUse === 0) return;
    await sleep(10);
  }
  fail(s, `${pool.inUse} connections in use, 30 seconds later`);
}

function withAPool(size: number, work: (s: Session, pool: AsyncPool) => Promise<void>) {
  return checked(async (s) => {
    const pool = await named(s, 'connect', AsyncPool.connect(s.options(), size));
    await using_(pool, () => work(s, pool));
  });
}

async function manyAtOnce(s: Session, pool: AsyncPool): Promise<void> {
  const create = async (): Promise<Identifier> => {
    const { uniqueIdentifier } = await pool.createAesKey(256, { usage: kit.CIPHER_USAGE });
    // Before the failure of another ends the check.
    s.track(uniqueIdentifier);
    return uniqueIdentifier;
  };
  const made = await all(s, 'Create', times(concurrency(), create));
  const found = await all(
    s,
    'Get',
    made.map((one) => pool.get(one)),
  );
  ensure(
    s,
    found.every((got, index) => String(got.uniqueIdentifier) === String(made[index])),
    'a Get has the key that another asked for',
  );
  await all(
    s,
    'Destroy',
    made.map((one) => pool.destroy(one)),
  );
  await atRest(s, pool);
  ensure(s, pool.idle <= 2, `${pool.idle} idle connections`);
  allOther(s, made, concurrency());
}

async function oneClientKept(s: Session, pool: AsyncPool): Promise<void> {
  await using_(await named(s, 'connect', pool.acquire()), async (client) => {
    const { uniqueIdentifier } = await named(
      s,
      'Create',
      client.createAesKey(256, { usage: kit.CIPHER_USAGE }),
    );
    s.track(uniqueIdentifier);
    await named(s, 'Get', client.get(uniqueIdentifier));
    ensure(
      s,
      pool.inUse === 1 && pool.idle === 0,
      `${pool.inUse} connections in use and ${pool.idle} idle`,
    );
    await named(s, 'Destroy', client.destroy(uniqueIdentifier));
  });
  await atRest(s, pool);
}

async function cancelled(s: Session, pool: AsyncPool): Promise<void> {
  // It only reads: what is cancelled may have been done.
  const controllers = times(6, () => new AbortController());
  const asked = controllers.map(({ signal }) => pool.discoverVersions({ call: { signal } }));
  const ended = Promise.allSettled(asked);
  // Each is on its way when it is cancelled.
  await sleep(0);
  controllers.forEach((controller, index) => {
    if (index % 2 === 0) controller.abort();
  });
  for (const [index, one] of (await ended).entries()) {
    if (one.status === 'fulfilled') continue;
    if (one.reason instanceof CancelledError) {
      // One that was cancelled may have ended before.
      ensure(s, index % 2 === 0, 'a request that nobody cancelled ended so: cancelled');
      continue;
    }
    await named(s, 'Discover Versions', asked[index]!);
  }
  await named(s, 'Discover Versions after the cancelled ones', pool.discoverVersions());
  await atRest(s, pool);
}

// ---- Batches -------------------------------------------------------------------------

const eachItsAnswer = checked(async (s) => {
  const client = await s.client();
  if (client === null) return;
  const batch = client.batch({ errorContinuation: BatchErrorContinuationOption.CONTINUE });
  const first = batch.add(createAesKeyRequest(256, { usage: kit.CIPHER_USAGE }));
  const none = batch.add(new GetRequest({ uniqueIdentifier: NO_SUCH }));
  const last = batch.add(createAesKeyRequest(128, { usage: kit.CIPHER_USAGE }));
  const results = await step(s, 'send the batch', (c) => c.sendBatch(batch));
  for (const receipt of [first, last]) {
    if (results.error(receipt) === null) s.track(results.get(receipt).uniqueIdentifier);
  }
  const missing = results.error(none);
  if (missing === null) fail(s, 'a Get of what is not there has an object');
  if (missing.kind !== Status.SERVER) {
    s.failStep('the Get between them', missing);
    throw new Stop();
  }
  for (const [receipt, bits] of [
    [first, 256],
    [last, 128],
  ] as const) {
    const error = results.error(receipt);
    if (error !== null) {
      s.failStep('Create in the batch', error);
      throw new Stop();
    }
    const { uniqueIdentifier } = results.get(receipt);
    const size = 8 * need(await kit.getBytes(s, String(uniqueIdentifier))).length;
    ensure(s, size === bits, `the key of ${bits} bits has ${size}`);
  }
});

// ---- Connections that are lost ----------------------------------------------------------

/** A relay of this program, on its own machine, between the client and the server: it passes the bytes as
 * they are, and closes the connection when a check says. No server is asked to misbehave, and a Create is
 * cut before the server has it, so that no key is left that nobody knows of. */
class Relay {
  /** How many connections it has had. */
  connections = 0;
  /** Set, the next bytes of the client, or of the server, are not passed and the connection is closed: the
   * other end gets nothing. */
  cutRequest = false;
  cutAnswer = false;
  readonly #listener: Server;
  readonly #open = new Set<Socket>();

  private constructor(host: string, port: number) {
    this.#listener = createServer((client) => {
      const server = connect({ host, port });
      server.on('connect', () => (this.connections += 1));
      this.#pass(client, server, () => {
        const cut = this.cutRequest;
        this.cutRequest = false;
        return cut;
      });
      this.#pass(server, client, () => {
        const cut = this.cutAnswer;
        this.cutAnswer = false;
        return cut;
      });
    });
  }

  static async start(host: string, port: number): Promise<Relay> {
    const relay = new Relay(host, port);
    await new Promise<void>((resolve, reject) => {
      relay.#listener.once('error', reject).listen(0, '127.0.0.1', resolve);
    });
    return relay;
  }

  get port(): number {
    return (this.#listener.address() as AddressInfo).port;
  }

  #pass(from: Socket, to: Socket, cut: () => boolean): void {
    this.#open.add(from);
    from.on('data', (data: Buffer) => {
      if (!cut()) to.write(data);
      else {
        from.destroy();
        to.destroy();
      }
    });
    // An end that breaks closes, and then so does the other.
    from.on('error', () => undefined);
    from.on('close', () => {
      this.#open.delete(from);
      to.destroy();
    });
  }

  /** Closes every connection it has now. */
  closeAll(): void {
    for (const end of this.#open) end.destroy();
  }

  async close(): Promise<void> {
    const ended = new Promise((resolve) => this.#listener.close(resolve));
    this.closeAll();
    await ended;
  }
}

/** Runs `body` with a client through a relay, and a key made with it. */
function through(body: (s: Session, relay: Relay, identifier: string) => Promise<void>) {
  return checked(async (s) => {
    // A connection for each request has none to lose between two.
    if (option('connection') === 'per-request') {
      s.failNotRun('needs --connection persistent');
      throw new Stop();
    }
    const port = portOf(s.config.transport);
    await using_(await Relay.start(option('host') ?? '', port), async (relay) => {
      await s.reach({ address: '127.0.0.1', port: relay.port });
      const identifier = need(await kit.createAes(s, 256, kit.CIPHER_USAGE));
      need(await kit.get(s, identifier));
      if (relay.connections !== 1) {
        s.failNotRun('the server closes the connection after each answer');
        throw new Stop();
      }
      await body(s, relay, identifier);
    });
  });
}

function connections(s: Session, relay: Relay, expected: number): void {
  const had = relay.connections;
  ensure(s, had === expected, `the client opened ${had} connections, not ${expected}`);
}

const openedAgain = through(async (s, relay, identifier) => {
  relay.closeAll();
  need(await kit.get(s, identifier));
  connections(s, relay, 2);
});

const getAgain = through(async (s, relay, identifier) => {
  relay.cutAnswer = true;
  need(await kit.get(s, identifier));
  connections(s, relay, 2);
});

const createOnce = through(async (s, relay, identifier) => {
  relay.cutRequest = true;
  // Not through the session, which would open another connection.
  const client = need(await s.client());
  const create = client
    .createAesKey(256, { usage: kit.CIPHER_USAGE })
    .then(({ uniqueIdentifier }) => {
      s.track(uniqueIdentifier);
    });
  const error = await errorOf(s, create, 'the Create was sent again');
  ensure(
    s,
    error.isConnectionFailure,
    `it is not told as a connection that was lost: ${error.message}`,
  );
  ensure(s, !error.nothingWasSent, 'the error says that nothing was sent');
  connections(s, relay, 1);
  // The client is as good as before.
  need(await kit.get(s, identifier));
  connections(s, relay, 2);
});

// ---- Hooks, events and the log ---------------------------------------------------------------

function operations(message: Item): (number | null | undefined)[] {
  return message
    .children(Tag.BATCH_ITEM)
    .map((item) => item.child(Tag.OPERATION)?.getEnumeration());
}

const hookRefuses = checked(async (s) => {
  const identifier = need(await kit.createAes(s, 256, kit.CIPHER_USAGE));
  const client = need(await s.client());
  await client.setRequestHook((message) =>
    operations(message).includes(Operation.DESTROY) ? { refuse: 'not on a friday' } : 'send',
  );
  try {
    const error = await errorOf(s, client.destroy(identifier), 'the Destroy was sent');
    ensure(
      s,
      error.kind === Status.REFUSED && error.message.includes('not on a friday'),
      `the error is not of the hook: ${error.message}`,
    );
    ensure(s, error.nothingWasSent, 'the error does not say that nothing was sent');
  } finally {
    await client.setRequestHook(null);
  }
  need(await s.go('Destroy', new DestroyRequest({ uniqueIdentifier: identifier })));
});

const INSIDE: readonly number[] = [Tag.REQUEST_MESSAGE, Tag.BATCH_ITEM, Tag.REQUEST_PAYLOAD];

/** A copy of a Create with an attribute more. */
function withOne(item: Item, given: Item): Item {
  if (item.tag === Tag.ATTRIBUTES) return Item.structure(item.tag, ...item, given);
  if (!INSIDE.includes(item.tag)) return item;
  return Item.structure(item.tag, ...[...item].map((child) => withOne(child, given)));
}

const hookFills = checked(async (s) => {
  const name = s.newName();
  // What a hook gives goes as it is: here nobody writes it as the version has it.
  const structured = tagInVersion(Tag.NAME_VALUE, s.version);
  const given = structured ? kit.makeName(name) : Item.text(Tag.NAME, name);
  const client = need(await s.client());
  await client.setRequestHook((message) =>
    operations(message).join() === String(Operation.CREATE)
      ? { fill: withOne(message, given) }
      : 'send',
  );
  let identifier: Identifier;
  try {
    const created = await named(s, 'Create', client.createAesKey(256, { usage: kit.CIPHER_USAGE }));
    identifier = created.uniqueIdentifier;
  } finally {
    await client.setRequestHook(null);
  }
  s.track(identifier);
  const has = await kit.attribute(s, String(identifier), Tag.NAME);
  if (has instanceof kit.Failed) throw new Stop();
  ensure(
    s,
    has !== null && kit.nameText(has) === name,
    `the key has the name ${kit.itemLine(has)}, and not the one of the hook`,
  );
});

/** Runs `body` with a client and its events of a kind, but those of the connection itself, which are not of
 * the program. */
async function traced(
  s: Session,
  kind: EventKind,
  body: (client: Client, events: Event[]) => Promise<void>,
): Promise<void> {
  const events: Event[] = [];
  const trace = (event: Event): void => {
    if (event.kind === kind) events.push(event);
  };
  const options: Options = { ...s.options(), trace };
  await using_(await named(s, 'connect', Client.connect(options)), async (client) => {
    events.length = 0;
    await body(client, events);
  });
}

const anEventEach = checked(async (s) => {
  await traced(s, EventKind.CALL, async (client, seen) => {
    const { uniqueIdentifier } = await named(
      s,
      'Create',
      client.createAesKey(256, { usage: kit.CIPHER_USAGE }),
    );
    s.track(uniqueIdentifier);
    await named(s, 'Get', client.get(uniqueIdentifier));
    await named(s, 'Destroy', client.destroy(uniqueIdentifier));
    await errorOf(s, client.get(NO_SUCH), 'a Get of what is not there works');
    const events = seen.map(
      ({ operation, errorKind }) => `${operation} ${errorKind === null ? 'works' : 'fails'}`,
    );
    ensure(
      s,
      events.join() === 'Create works,Get works,Destroy works,Get fails',
      `the events are ${events.join(', ')}`,
    );
  });
});

// A made-up password: the check looks for it in what is logged. SonarCloud S2068.
const PASSWORD = 'kmipkit-hunter2-hunter2'; // NOSONAR

const noSecretLogged = checked(async (s) => {
  if (loggingLevel() !== null) {
    s.failNotRun('the log of this run goes where KMIPKIT_LOG says');
    throw new Stop();
  }
  const lines: string[] = [];
  enableLogging('trace', ({ text }: LogLine) => lines.push(text));
  try {
    await password(s);
  } finally {
    disableLogging();
  }
  ensure(s, lines.length > 0, 'the library logged nothing');
  const bytes = Buffer.from(PASSWORD);
  const secrets = [PASSWORD, bytes.toString('hex'), bytes.toString('base64').replaceAll('=', '')];
  const shown = lines.some((line) =>
    secrets.some((secret) => line.toLowerCase().includes(secret.toLowerCase())),
  );
  // Not which: the report must not show it either.
  ensure(s, !shown, 'a line of the log has the password');
});

/** Registers a password, reads it and destroys it. */
async function password(s: Session): Promise<void> {
  const bytes = Buffer.from(PASSWORD);
  const usage = new Attributes().addMask(
    Tag.CRYPTOGRAPHIC_USAGE_MASK,
    CryptographicUsageMask.DERIVE_KEY,
  );
  const object = passwordObject(KeyFormatType.RAW, bytes);
  const identifier = need(await kit.register(s, object, usage));
  const read = need(await kit.bytesOf(s, identifier, ObjectType.SECRET_DATA));
  ensure(s, read.equals(bytes), 'the password read is not the one registered');
  need(await s.go('Destroy', new DestroyRequest({ uniqueIdentifier: identifier })));
}

// ---- Errors ------------------------------------------------------------------------------------

const errorOfTheServer = checked(async (s) => {
  const client = need(await s.client());
  const error = await errorOf(s, client.get(NO_SUCH), 'a Get of what is not there works');
  ensure(s, !error.nothingWasSent, 'the error says that nothing was sent');
  if (error.kind !== Status.SERVER) {
    s.failStep('Get', error);
    throw new Stop();
  }
  ensure(
    s,
    error.resultStatus === ResultStatus.OPERATION_FAILED,
    `the Result Status is ${s.enumName(Tag.RESULT_STATUS, error.resultStatus)}`,
  );
  ensure(s, error.resultReason !== 0, 'the error has no Result Reason');
  // KMIP lets a server leave it out.
  if (!error.resultMessage) s.note('the server gives no Result Message');
});

const whatWasClosed = checked(async (s) => {
  const other = need(await s.client());
  const client = await named(s, 'connect', Client.connect(s.options()));
  const pool = await named(s, 'connect', Pool.connect(s.options(), 1));
  const asynchronous = await named(s, 'connect', AsyncPool.connect(s.options(), 1));
  const envelope = new Envelope('a-key');
  for (const one of [client, pool, asynchronous, envelope]) {
    await one.close();
    await one.close();
  }
  const none = Buffer.alloc(0);
  await closed(s, 'a request of the client', () => client.discoverVersions(), 'it');
  await closed(s, 'asking the pool for a client', () => pool.acquire(), 'it');
  await closed(
    s,
    'a request of the asynchronous pool',
    () => asynchronous.discoverVersions(),
    'it',
  );
  await closed(s, 'sealing with the envelope', () => envelope.seal(other, none, none), 'it');
});

// ---- Calls written by the program ----------------------------------------------------------------

const shownIsSent = checked(async (s) => {
  await traced(s, EventKind.REQUEST, async (client, seen) => {
    const request = createAesKeyRequest(256, { usage: kit.CIPHER_USAGE });
    await named(s, 'validate the request', client.validateRequest(request));
    const shown = await named(s, 'show the request', client.previewRequest(request));
    ensure(s, seen.length === 0, 'showing it sent it');
    const { uniqueIdentifier } = await named(s, 'Create', client.send(request));
    s.track(uniqueIdentifier);
    const sent = seen.map(({ message }) => message);
    ensure(
      s,
      sent.length === 1 && sent[0] === shown,
      `what was shown is not what was sent: ${shown} / ${sent.join(' / ')}`,
    );
  });
});

const alreadyEncoded = checked(async (s) => {
  const [major, minor] = versionLabel(s.version).split('.').map(Number) as [number, number];
  const header = Item.structure(
    Tag.REQUEST_HEADER,
    Item.structure(
      Tag.PROTOCOL_VERSION,
      Item.integer(Tag.PROTOCOL_VERSION_MAJOR, major),
      Item.integer(Tag.PROTOCOL_VERSION_MINOR, minor),
    ),
  );
  if (tagInVersion(Tag.BATCH_COUNT, s.version)) header.add(Item.integer(Tag.BATCH_COUNT, 1));
  const message = Item.structure(
    Tag.REQUEST_MESSAGE,
    header,
    Item.structure(
      Tag.BATCH_ITEM,
      Item.enumeration(Tag.OPERATION, Operation.DISCOVER_VERSIONS),
      Item.structure(Tag.REQUEST_PAYLOAD),
    ),
  );
  const answer = await step(s, 'send the message', (c) => c.exchange(message.encode()));
  const items = Item.decode(answer).children(Tag.BATCH_ITEM);
  ensure(
    s,
    items.length === 1 &&
      kit.childEnumeration(items[0]!, Tag.RESULT_STATUS) === ResultStatus.SUCCESS &&
      items[0]!.child(Tag.RESULT_STATUS) !== null,
    `the answer is not one Success: ${kit.itemsLine(items)}`,
  );
});

const asTheServerWroteIt = checked(async (s) => {
  const identifier = need(await kit.createAes(s, 256, kit.CIPHER_USAGE));
  const request = new GetAttributesRequest({
    uniqueIdentifier: identifier,
    attributeReferences: [kit.makeReference(Tag.STATE)],
  });
  const payload = await step(s, 'Get Attributes', (c) => c.sendRaw(request));
  ensure(s, payload.child(Tag.UNIQUE_IDENTIFIER) !== null, 'the payload has no Unique Identifier');
  const state = payload.child(Tag.ATTRIBUTES)?.child(Tag.STATE) ?? null;
  ensure(s, state !== null, 'the payload has no State');
});

const retired = checked(async (s) => {
  const identifier = need(await kit.activeAes(s, 256, kit.CIPHER_USAGE));
  const reason = revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
  await step(s, 'retire the key', (c) => c.retire(identifier, reason));
  // Gone, or known only as destroyed.
  const state = await kit.state(s, identifier);
  if (state === null) {
    if (!kit.wasGone(s)) throw new Stop();
    s.forgive();
    return;
  }
  ensure(
    s,
    state === State.DESTROYED || state === State.DESTROYED_COMPROMISED,
    `the key that was retired is ${s.enumName(Tag.STATE, state)}`,
  );
});

// ---- What the server sends ------------------------------------------------------------------------

// How long the server has to send something, in seconds.
const WAIT = 30;

const notified = checked(async (s) => {
  const { host, port } = need(listenAddress());
  const told: string[] = [];
  const some = (one: Identifier | null | undefined) =>
    one == null ? 'None' : `Some(Id("${String(one)}"))`;
  const handler: Handler = {
    onPut: ({ uniqueIdentifier }) => {
      told.push(`Put of ${String(uniqueIdentifier)}`);
    },
    onNotify: ({ uniqueIdentifier }) => {
      told.push(`Notify of ${some(uniqueIdentifier)}`);
    },
  };
  let listener: Listener;
  try {
    listener = await Listener.bind({
      address: host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`,
      certificateFile: option('cert'),
      keyFile: option('key'),
      caFile: option('ca'),
      acceptTimeoutMs: 1000,
      // A server may keep its connection open after what it said.
      timeoutMs: 5000,
    });
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    fail(s, `the listener of this program: ${error.message}`);
  }
  // Why a connection of the server came to nothing.
  const lost: string[] = [];
  await using_(listener, async () => {
    const identifier = need(await kit.activeAes(s, 256, kit.CIPHER_USAGE));
    await kit.revoke(s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION);
    s.forgive();
    need(await s.go('Destroy', new DestroyRequest({ uniqueIdentifier: identifier })));
    const until = performance.now() + 1000 * WAIT;
    while (told.length === 0 && performance.now() < until) {
      let accepted = false;
      try {
        const connection = await listener.accept();
        accepted = true;
        await using_(connection, async () => {
          await connection.serve(handler);
        });
      } catch (error) {
        if (!(error instanceof KmipError)) throw error;
        if (accepted) lost.push(`the last connection ended so: ${error.message}`);
        else if (!(error instanceof TimeoutFailure)) {
          lost.push(`the last connection failed: ${error.message}`);
        }
      }
    }
  });
  for (const one of told) s.note(one);
  if (told.length > 0) return;
  const nothing = `the server sent nothing in ${WAIT} seconds`;
  // KMIP does not say when a server tells: one that was silent did nothing
  // wrong. One that came and could not be served did.
  const last = lost.at(-1);
  if (last === undefined) s.failNotRun(nothing);
  else s.failWrong(`${nothing}; ${last}`);
  throw new Stop();
});

// ---- The profile of the server ------------------------------------------------------------------------

/** The profile there is for this server, or why the check is not run. */
async function profileOf(s: Session): Promise<Profile> {
  const detected = await step(s, 'Query', (c) => c.detectProfile());
  s.note(String(detected));
  if (detected.profile !== null) return detected.profile;
  s.failNotRun(
    detected.product === null
      ? 'KMIPKit has no profile of its own for this server'
      : 'KMIPKit has no profile for that version of this server',
  );
  throw new Stop();
}

const theOneThatFits = checked(async (s) => {
  await profileOf(s);
});

const keyWithTheProfile = checked(async (s) => {
  const options: Options = { ...s.options(), profile: await profileOf(s) };
  const connected = await named(s, 'connect with the profile', Client.connect(options));
  await using_(connected, async (client) => {
    const { uniqueIdentifier } = await named(
      s,
      'Create',
      client.createAesKey(256, { usage: kit.CIPHER_USAGE }),
    );
    s.track(uniqueIdentifier);
    await named(s, 'Get', client.get(uniqueIdentifier));
    await named(s, 'Destroy', client.destroy(uniqueIdentifier));
  });
});

export async function run(s: Session): Promise<void> {
  // [client-pool/shared-by-threads]
  // More threads than connections take turns: each makes, reads and destroys its keys, and at the
  // end no connection is in use.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.POOL,
    'Pool: shared by threads',
    '--concurrency threads over 2 connections, 3 keys each',
    'Create; Get; Destroy (each thread, 3 times)',
    sharedByThreads,
    undefined,
    KEYS,
  );
  // [client-pool/closed-with-a-client-lent]
  // A pool that is closed while a client of it is lent refuses to lend another, and that client
  // cannot send either.
  // No message here: nothing may be sent.
  await s.check(
    Area.POOL,
    'Pool: closed with a client lent',
    'a pool of 2 connections',
    'Discover Versions, which must not be sent',
    closedWithOneLent,
    undefined,
    [],
  );
  // [client-async/many-calls-at-once]
  // Many calls at once over two connections: each has the answer to its own request.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.ASYNC,
    'Asynchronous pool: many calls at once',
    '--concurrency calls over 2 connections',
    'Create (all at once); Get (all at once); Destroy (all at once)',
    withAPool(2, manyAtOnce),
    undefined,
    KEYS,
  );
  // [client-async/one-client-kept-for-several-calls]
  // A client that is kept makes several calls in order, and its connection goes back to the pool.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.ASYNC,
    'Asynchronous pool: one client kept for several calls',
    'a key made, read and destroyed',
    'Create; Get; Destroy',
    withAPool(2, oneClientKept),
    undefined,
    KEYS,
  );
  // [client-cancel/the-pool-goes-on-after-it]
  // Of six requests at once, three are cancelled: the others have their answers, and the pool still
  // works.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="DiscoverVersions"/>
  //   <RequestPayload/>
  await s.check(
    Area.CANCEL,
    'Cancel: the pool goes on after it',
    '3 of 6 requests over 1 connection',
    'Discover Versions (6 at once, 3 of them cancelled); Discover Versions',
    withAPool(1, cancelled),
    undefined,
    [],
  );
  // [client-batches/each-request-has-its-answer]
  // Three requests in one message: the second one fails, and its error is that of the server, while
  // the first and the third have their keys.
  // KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation Option
  // (9.6 in 2.0 and 2.1, 9.5 in 3.0).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
  //       <BatchCount type="Integer" value="3"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Create"/>
  //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
  //       <RequestPayload>
  //         <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         <Attributes>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <CryptographicLength type="Integer" value="256"/>
  //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //         </Attributes>
  //       </RequestPayload>
  //     </BatchItem>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Get"/>
  //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
  //       <RequestPayload>
  //         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
  //       </RequestPayload>
  //     </BatchItem>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Create"/>
  //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
  //       <RequestPayload>
  //         <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         <Attributes>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <CryptographicLength type="Integer" value="128"/>
  //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //         </Attributes>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    Area.BATCHES,
    'Batch: each request has its answer',
    'two keys of other lengths and, between them, an object that is not there',
    'Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation ' +
      'Option: Continue); Get (each key)',
    eachItsAnswer,
    undefined,
    KEYS,
  );
  // [client-retry/a-connection-that-was-closed-is-opened]
  // The other end closes the connection between two requests. The library opens another by itself,
  // and the second is answered.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.RETRY,
    'Retry: a connection that was closed is opened again',
    'closed by the other end between two requests',
    'Create; Get, over a new connection',
    openedAgain,
    undefined,
    KEYS,
  );
  // [client-retry/a-get-whose-answer-was-lost-is-sent]
  // The answer to a Get is lost. The library sends it again, because reading twice changes nothing.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.RETRY,
    'Retry: a Get whose answer was lost is sent again',
    'closed once the server has answered',
    'Create; Get (twice: the first answer is lost)',
    getAgain,
    undefined,
    KEYS,
  );
  // [client-retry/a-create-that-may-have-arrived-is-not]
  // The connection is lost when a Create is sent. The library does not send it again, because there
  // could be two keys: the error says that it may have arrived.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.RETRY,
    'Retry: a Create that may have arrived is not sent again',
    'closed when it is sent, before the server has it',
    'Create; Create, which is lost; Get (the first key)',
    createOnce,
    undefined,
    KEYS,
  );
  // [client-hooks/refuses-a-request]
  // A function of the program refuses a Destroy: it is never sent, and the error has the reason
  // that the program gave.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.HOOKS,
    'Hook: refuses a request',
    'every Destroy',
    'Create; Destroy, which is refused here; Destroy',
    hookRefuses,
    undefined,
    KEYS,
  );
  // [client-hooks/fills-a-field]
  // A function of the program writes a Name in every Create that has none, and the key has it.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    Area.HOOKS,
    'Hook: fills a field',
    'a Name in every Create',
    'Create, without a Name; Get Attributes (Name)',
    hookFills,
    undefined,
    ['Create', 'Get Attributes', 'Destroy'],
  );
  // [client-hooks/an-event-for-each-call]
  // The program is told of each of four calls, with its operation, and which one failed.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.HOOKS,
    'Telemetry: an event for each call',
    '4 calls, one of them refused',
    'Create; Get; Destroy; Get, which fails',
    anEventEach,
    undefined,
    KEYS,
  );
  // [client-hooks/no-secret-in-it]
  // With everything logged, a password that is registered and read is in no line.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Register"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SecretData"/>
  //     <Attributes>
  //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
  //       <Name>
  //         <NameValue type="TextString" value="$NAME_0"/>
  //         <NameType type="Enumeration" value="UninterpretedTextString"/>
  //       </Name>
  //     </Attributes>
  //     <SecretData>
  //       <SecretDataType type="Enumeration" value="Password"/>
  //       <KeyBlock>
  //         <KeyFormatType type="Enumeration" value="Raw"/>
  //         <KeyValue>
  //           <KeyMaterial type="ByteString" value="(23 bytes)"/>
  //         </KeyValue>
  //       </KeyBlock>
  //     </SecretData>
  //   </RequestPayload>
  await s.check(
    Area.HOOKS,
    'Log: no secret in it',
    'a password registered and read, with everything logged',
    'Register (Secret Data); Get; Destroy',
    noSecretLogged,
    undefined,
    ['Register', 'Get', 'Destroy'],
  );
  // [client-errors/what-the-server-refuses]
  // The error of a Get of an object that is not there says that the server refused it, with its
  // status and its reason.
  // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1, 9.16 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Get"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
  //   </RequestPayload>
  await s.check(
    Area.ERRORS,
    'Error: what the server refuses',
    'an object that is not there',
    'Get',
    errorOfTheServer,
    undefined,
    ['Get'],
  );
  // [client-errors/what-was-closed]
  // A client, a pool or an envelope that the program closed refuses to do more, with an error that
  // says so, and closing it again is no error. Rust has none of this: what is closed there cannot
  // be named.
  // No message here: nothing may be sent.
  await s.check(
    Area.ERRORS,
    'Error: what was closed',
    'a client, a pool, an asynchronous pool and an envelope, closed twice',
    'nothing',
    whatWasClosed,
    undefined,
    [],
  );
  // [client-calls/what-is-shown-is-what-is-sent]
  // The library shows a Create as text without sending it, and the message that is sent then is
  // that one.
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="Create"/>
  //       <RequestPayload>
  //         <ObjectType type="Enumeration" value="SymmetricKey"/>
  //         <Attributes>
  //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //           <CryptographicLength type="Integer" value="256"/>
  //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //         </Attributes>
  //       </RequestPayload>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    Area.CALLS,
    'Call: what is shown is what is sent',
    'a Create',
    'Create; Destroy',
    shownIsSent,
    undefined,
    KEYS,
  );
  // [client-calls/a-message-already-encoded]
  // The library sends the bytes of a message that the program wrote, and reads the answer.
  // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
  // It sends, in KMIP 2.1:
  //   <RequestMessage>
  //     <RequestHeader>
  //       <ProtocolVersion>
  //         <ProtocolVersionMajor type="Integer" value="2"/>
  //         <ProtocolVersionMinor type="Integer" value="1"/>
  //       </ProtocolVersion>
  //       <BatchCount type="Integer" value="1"/>
  //     </RequestHeader>
  //     <BatchItem>
  //       <Operation type="Enumeration" value="DiscoverVersions"/>
  //       <RequestPayload/>
  //     </BatchItem>
  //   </RequestMessage>
  await s.check(
    Area.CALLS,
    'Call: a message already encoded',
    'written by the program in TTLV',
    'Discover Versions',
    alreadyEncoded,
    undefined,
    [],
  );
  // [client-calls/the-answer-as-the-server-wrote-it]
  // The library gives the payload of an answer as the items that the server wrote, without reading
  // them.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="State"/>
  //   </RequestPayload>
  await s.check(
    Area.CALLS,
    'Call: the answer as the server wrote it',
    'the payload of a Get Attributes',
    'Create; Get Attributes (State), which the answer has to have',
    asTheServerWroteIt,
    undefined,
    ['Create', 'Get Attributes', 'Destroy'],
  );
  // [client-calls/an-object-retired]
  // One call takes an Active key out of use and destroys it, with the operations that the version
  // of KMIP has for it.
  // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0); Destroy
  // (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Destroy"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    Area.CALLS,
    'Call: an object retired',
    'an Active key',
    'Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; Destroy',
    retired,
    undefined,
    ['Create', 'Activate', 'Get Attributes', 'Destroy'],
  );
  // [client-listener/a-notify-or-a-put-of-the-server]
  // A server that is set to do it tells the program, at --listen, that a key changed. Without that
  // option the check is not run.
  // KMIP: Notify (6.2.2); Put (6.2.3).
  // No message here: the message of this check is the one of the server.
  await s.check(
    Area.LISTENER,
    'Listener: a Notify or a Put of the server',
    'at --listen, 30 seconds after a key changes',
    'Create; Activate; Revoke; Destroy, and the server sends Notify or Put',
    notified,
    undefined,
    ['--listen', '--cert', '--key', '--ca'],
  );
  // [client-profile/the-one-that-fits]
  // The library says which of its profiles is of this server, by the name and the version that the
  // server gives. One it has no profile for is not run.
  // No message here: the message is a Query of the Server Information.
  await s.check(
    Area.PROFILE,
    'Profile: the one that fits',
    'by what the server says it is',
    'Query (Query Server Information)',
    theOneThatFits,
    undefined,
    [],
  );
  // [client-profile/a-key-with-it]
  // With that profile, a key is made, read and destroyed.
  // No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a Create,
  // a Get and a Destroy.
  await s.check(
    Area.PROFILE,
    'Profile: a key with it',
    'a key made, read and destroyed',
    'Query (Query Server Information); Create; Get; Destroy',
    keyWithTheProfile,
    undefined,
    KEYS,
  );
}
