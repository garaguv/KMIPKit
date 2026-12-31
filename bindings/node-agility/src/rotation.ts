// Keys by name, their rotation, the inventory and the migration, and what
// runs the steps of those and of the certificates (`certificates.ts`)
// (docs/agility.md): the library says each request and what the answers mean,
// and the program's client, or its pool, sends it (decisions 0039 and 0040).

import type {
  Client,
  CryptographicAlgorithm,
  Identifier,
  ObjectType,
  Response,
  State,
  Version,
} from 'kmipkit';
import {
  ActivateRequest,
  AddAttributeRequest,
  AsyncPool,
  Attributes,
  CertifyRequest,
  CreateKeyPairRequest,
  CreateRequest,
  DataSource,
  DecryptRequest,
  DeleteAttributeRequest,
  EncryptRequest,
  GetAttributesRequest,
  GetRequest,
  Item,
  ItemType,
  KmipError,
  LocateRequest,
  ModifyAttributeRequest,
  Operation,
  QueryRequest,
  ReCertifyRequest,
  ReKeyKeyPairRequest,
  ReKeyRequest,
  Request,
  SignatureVerifyRequest,
  SignRequest,
  Tag,
} from 'kmipkit';
import type { Arena, ByValue, Life, Pointer, Struct } from 'kmipkit/internal';
import {
  CancelledError,
  checkSignal,
  ffi as core,
  milliseconds,
  number,
  readSized,
  readText,
  reasonOf,
  sendOnce,
  withArena,
  withArenaOff,
} from 'kmipkit/internal';

import type { CertificateInventory } from './certificates.ts';
import { certificatesJson } from './certificates.ts';
import { serials, word, written } from './checks.ts';
import type { Left, SignatureCheck } from './errors.ts';
import { AgilityError, attempt, causeOf, checksOf, leftAt, unknown } from './errors.ts';
import * as ffi from './ffi.ts';
import { made, ownedText, readItem } from './held.ts';
import { lib } from './library.ts';
import type { Encrypted, KeySignature } from './migration.ts';
import {
  bare,
  encryptedFromC,
  identifierFromC,
  identifierIn,
  lendBytes,
  namedFromC,
  signatureFromC,
} from './migration.ts';
import type { Answer, Secret } from './steps.ts';
import { ByHand, payloadOf, Steps } from './steps.ts';

/** A key that was made, or replaced. */
export interface Created {
  /** Its *Unique Identifier*, as the server wrote it (an `Id.reference` if as a *Reference* of KMIP 3.0);
   * of a pair, the private key's. */
  readonly uniqueIdentifier: Identifier;
  /** Of a pair, the public key's; null otherwise. */
  readonly publicKey: Identifier | null;
}

/** What `Guard.keyOrCreate` gives. From 2.0.0 on. */
export interface KeyInUse {
  /** The *Unique Identifier* of the key, *Active* and compared with the recipe; as the server wrote it:
   * an `Id.reference` if as a *Reference* of KMIP 3.0. */
  readonly key: Identifier;
  /** Whether this call made it. */
  readonly created: boolean;
  /** What this call may have made besides, when its *Create* had no answer and the key of another was
   * found; empty if nothing. */
  readonly left: readonly Left[];
}

/**
 * What a `RotationProblem` is, and so what the program does (docs/agility.md, "Rotating a key"):
 *
 * - `name not moved`: a new key does not have the name: another program rotated the key first, or
 *   the server does not move names. A migration that stopped before its end always has it: call it
 *   again.
 * - `not active`: a new key is not *Active*, and does not wait for an *Offset*.
 * - `dates`: a date of a new key ends its use, or will before its next rotation.
 * - `replaced not active`: with an *Offset*, a replaced key was not left *Active*: no key protects
 *   data until it passes.
 * - `not marked`: a new key does not have the mark of the policies in force.
 * - `unread`: something could not be read, so it is not known to be right.
 * - `not as recipe`: the server made a key that is not what the recipe says, or answered with the one
 *   to replace. A rotation neither activates nor marks it; a migration does not move the name to it.
 * - `not linked`: of a migration: the links between the two keys could not be written, or one has
 *   another: another program replaces the key too. The name was not moved.
 * - `other names`: of a migration: the replaced key has other names, which lead to it.
 * - `not as replaced`: of a renewal: the new certificate is not for the subject, the names or the key it
 *   had to be, or the server answered with the one to replace. Do not install it.
 * - `not tried`: of a migration (from 2.0.0 on): the trial of the new pair could not be made, as when
 *   the program may not sign (`MigrateOptions.trial`). The name was not moved.
 * - `wrong answer`: of a migration (from 2.0.0 on): in the trial, the server did not say *Valid* of what
 *   the new pair signed, or said it of another text. The name was not moved.
 * - `other`: a kind of a newer library that this package does not know.
 */
export type RotationProblemKind = (typeof PROBLEMS)[number] | 'other';

const PROBLEMS = [
  'name not moved',
  'not active',
  'dates',
  'replaced not active',
  'not marked',
  'unread',
  'not as recipe',
  'not linked',
  'other names',
  'not as replaced',
  'not tried',
  'wrong answer',
] as const;

/** Something that is not as it should be although the new key, or the new certificate, was made. */
export interface RotationProblem {
  readonly kind: RotationProblemKind;
  /** What it is, with its identifier. */
  readonly message: string;
}

/** What `Guard.rotate` or `Guard.migrate` did. The states are read afterwards, and null if they
 * could not be read. */
export interface Rotated {
  readonly created: Created;
  readonly state: State | null;
  /** Of the public key, in a pair. */
  readonly publicState: State | null;
  readonly replaced: Created;
  readonly replacedState: State | null;
  readonly replacedPublicState: State | null;
  /** Empty if all is as it should be. */
  readonly problems: readonly RotationProblem[];
}

/** A key of a `MigrationPlan`. What is null, the server or the recipe did not say. From 2.0.0 on. */
export interface PlannedKey {
  /** The key; null if it is still to be made. */
  readonly uniqueIdentifier: Identifier | null;
  readonly algorithm: CryptographicAlgorithm | null;
  /** In bits. */
  readonly length: number | null;
  /** The bits of `CryptographicUsageMask`. */
  readonly usage: number | null;
  /** Null too if it is still to be made. */
  readonly state: State | null;
}

/** What `Guard.migrate` would do, as the server was when it was asked. It is advice: `migrate` looks at
 * everything again. From 2.0.0 on. */
export interface MigrationPlan {
  /** The recipe of the new key. */
  readonly recipe: string;
  /** The name that moves. */
  readonly name: string;
  /** The key that loses the name, which stays in the server (of a pair, the private one). */
  readonly replaced: PlannedKey;
  /** Of a pair, its public key. */
  readonly replacedPublic: PlannedKey | null;
  /** The key that gets the name. */
  readonly replacement: PlannedKey;
  /** Of a pair, its public key. */
  readonly replacementPublic: PlannedKey | null;
  /** Whether an earlier migration made the new key and did not end: `migrate` goes on with it, and
   * makes no other. */
  readonly goesOn: boolean;
  /** The certificates of the replaced public key, as its *Certificate Link* says: they are not of the
   * new one, which needs its own. Null if the server did not let it be read. */
  readonly certificates: readonly Identifier[] | null;
  /** The usages of the replaced key, or of its public key, that neither new one has: the bits of
   * `CryptographicUsageMask`, 0 if none, null if a usage is not known. */
  readonly otherOperation: number | null;
  /** Whether the new pair is tried before it gets the name, unless `MigrateOptions.trial` turns it
   * off; null if the server did not say whether its uses are counted. */
  readonly trial: boolean | null;
  /** All of it in words, a line for each thing. */
  readonly text: string;
}

/** Which policies a key was made under, as its mark says: those in force; another version, or
 * another set of policies; it has no mark; its mark cannot be read (or an answer of a newer library
 * that this package does not know); not looked at, in an `inventory` without policies (from 1.4.0 on). */
export type MadeUnder = 'in force' | 'other' | 'unmarked' | 'unknown' | 'not asked';

/** Whether the rules in force would allow a key to be made today. */
export interface RulesToday {
  /** `'not asked'`: in an `inventory` without policies (from 1.4.0 on). */
  readonly rules: 'allowed' | 'refused' | 'unknown' | 'not asked';
  /** Refused: which `rule` of which `policy`. */
  readonly policy: string | null;
  readonly rule: string | null;
  /** Why it is refused or not known. */
  readonly why: string | null;
}

/** A policy that the mark of a key names. */
export interface MarkedPolicy {
  readonly name: string;
  readonly version: string;
  readonly serial: bigint;
}

/** A key of the inventory. What the server does not say is null. The texts come from the server:
 * escape them before a terminal sees them. In an `inventory` without policies nothing is said of them:
 * `madeUnder` and `today` are `'not asked'`, `policies` is empty, `recipe` and `due` are null. */
export interface InventoryKey {
  /** As the server wrote it: an `Id.reference` if as a *Reference* of KMIP 3.0. */
  readonly uniqueIdentifier: Identifier;
  readonly objectType: ObjectType;
  readonly names: readonly string[];
  readonly state: State | null;
  readonly algorithm: CryptographicAlgorithm | null;
  readonly length: number | null;
  readonly madeUnder: MadeUnder;
  /** Those of its mark. */
  readonly policies: readonly MarkedPolicy[];
  readonly recipe: string | null;
  readonly today: RulesToday;
  /** Whether its recipe's `rotate_every` has passed; null: not known. */
  readonly due: boolean | null;
  /** Why the key could not be read; in an `inventory` without policies, also which attribute the
   * server gave and cannot be read. */
  readonly error: string | null;
  /** Whether it resists a quantum computer, from its algorithm and length; null: not known. */
  readonly quantumSafe: boolean | null;
}

/** The keys a client sees. */
export class Inventory {
  readonly keys: readonly InventoryKey[];
  /** False if the server did not give every key it says it has. */
  readonly complete: boolean;
  /** The library's JSON of it, as it was read; null in one a program made. */
  declare readonly json: string | null;

  constructor(keys: readonly InventoryKey[], complete: boolean, json: string | null = null) {
    this.keys = keys;
    this.complete = complete;
    // It says the same as the other two again.
    Object.defineProperty(this, 'json', { value: json });
  }

  /** The `keys` there are now as CSV: a header, then a row for each. No request is sent. */
  csv(): string {
    return this.#export(ffi.KMIP_AGILITY_EXPORT_CSV);
  }

  /** The `keys` there are now as a CycloneDX 1.6 CBOM in JSON, with the `certificates` of the same
   * server if they are given (from 1.4.0 on). No request is sent. */
  cbom(certificates?: CertificateInventory | null): string {
    if (certificates === undefined || certificates === null) {
      return this.#export(ffi.KMIP_AGILITY_EXPORT_CBOM);
    }
    const [keys, others] = [this.#now(), certificatesJson(certificates)];
    return ownedText(
      made((arena, out, error) =>
        lib().kmip_agility_inventory_cbom(arena.text(keys), arena.text(others), out, error),
      ),
    );
  }

  #export(format: number): string {
    const json = this.#now();
    return ownedText(
      made((arena, out, error) =>
        lib().kmip_agility_inventory_export(arena.text(json), format, out, error),
      ),
    );
  }

  #now(): string {
    return written({ complete: this.complete, keys: this.keys.map(keyJson) });
  }
}

function keyJson(key: InventoryKey): KeyJson {
  const its: KeyJson = {
    unique_identifier: bare(key.uniqueIdentifier),
    object_type: key.objectType,
    names: [...key.names],
    state: key.state,
    algorithm: key.algorithm,
    length: key.length,
    quantum_safe: key.quantumSafe,
    error: key.error,
  };
  if (key.madeUnder === 'not asked') return its;
  return {
    ...its,
    made_under: key.madeUnder,
    policies: key.policies.map(({ name, version, serial }) => ({ name, version, serial })),
    recipe: key.recipe,
    today: { ...key.today },
    due: key.due,
  };
}

/** What a task gave: each field, of the tasks that have it. */
export interface Done {
  readonly key: Identifier | null;
  readonly json: string | null;
  readonly encrypted: Encrypted | null;
  readonly signatures: readonly [KeySignature, KeySignature] | null;
  readonly checks: readonly [SignatureCheck, SignatureCheck];
  readonly created: boolean;
  readonly left: readonly Left[];
}

type Task = Struct<typeof ffi.kmip_agility_task>;
type Step = Struct<typeof ffi.kmip_agility_step>;

/** The tasks that make a key. */
const MAKE: readonly number[] = [
  ffi.KMIP_AGILITY_TASK_ROTATE,
  ffi.KMIP_AGILITY_TASK_ROTATE_IF_DUE,
  ffi.KMIP_AGILITY_TASK_MIGRATE,
  ffi.KMIP_AGILITY_TASK_KEY_OR_CREATE,
];

/** Does a task of a guard with `client`; `fill` sets the fields of the task. */
export async function run(
  guard: Life,
  client: Client | AsyncPool,
  kind: number,
  signal: AbortSignal | null | undefined,
  fill: (task: Task, arena: Arena) => void,
): Promise<Done> {
  // The guard is not needed once it is begun: a function of the client may dispose of it.
  const start = (arena: Arena, out: Pointer, error: Pointer) => {
    const task = arena.struct(ffi.kmip_agility_task).set('kind', kind);
    fill(task, arena);
    const { version } = client;
    return lib().kmip_agility_guard_start(guard.handle, task.address, version, out, error);
  };
  return await runSteps(client, start, signal, MAKE.includes(kind));
}

/**
 * Does with `client` the task that `start` begins, a request at a time. Every failure of a request is told to the library, which knows whether a new key was made:
 * only then does it not end the task. `signal` is looked at before each request. The one under way is
 * cancelled too, if it is of a pool, but not in a task that `makes` an object: its answer may be the
 * identifier of the new one.
 */
export async function runSteps(
  client: Client | AsyncPool,
  start: (arena: Arena, out: Pointer, error: Pointer) => number,
  signal: AbortSignal | null | undefined,
  makes = false,
): Promise<Done> {
  checkSignal(signal);
  const steps = made(start);
  let sent = false;
  /** What the task fails with once `signal` stopped it. */
  const stopped = () => {
    const what = sent ? ': the server may have done part of it' : ' before anything was sent';
    return new CancelledError(`KMIPKit: the task was cancelled${what}`, {
      cause: signal?.reason,
      nothingWasSent: !sent,
    });
  };
  try {
    const failures: unknown[] = [];
    let done: Done | undefined;
    while (done === undefined) {
      if (!makes && signal?.aborted) throw stopped();
      // The memory of one step: an inventory has one for each key.
      await withArenaOff(async (arena) => {
        const step = arena.struct(ffi.kmip_agility_step);
        try {
          attempt(arena, (error) => lib().kmip_agility_steps_next(steps, step.address, error));
        } catch (error) {
          const sending = ffi.KMIP_AGILITY_STATUS_SENDING;
          const cause = error instanceof AgilityError ? causeOf(error) : 0;
          const failure = cause > 0 ? failures.at(-cause) : undefined;
          if (error instanceof AgilityError && error.status === sending) {
            throw failure instanceof CancelledError ? stopped() : failure;
          }
          if (error instanceof AgilityError && failure !== undefined) error.cause = failure;
          // The library may take a task that was stopped for a key it could not read; but what is
          // left in the server is told.
          const isLeft = error instanceof AgilityError && error.left.length > 0;
          if (signal?.aborted && failures.length > 0 && !isLeft) throw stopped();
          throw error;
        }
        try {
          if (step.get('operation') === 0) done = doneOf(step);
          else if (signal?.aborted) {
            failures.push(stopped());
            tellSteps(steps, null, signal.reason, true);
          } else {
            const failure = await exchange(client, steps, step, makes ? null : signal);
            if (failure !== undefined) failures.push(failure);
            if (!(failure instanceof KmipError && failure.nothingWasSent)) sent = true;
            else if (sent) Object.assign(failure, { nothingWasSent: false });
          }
        } finally {
          lib().kmip_agility_step_free(step.address);
        }
      });
    }
    return done;
  } finally {
    lib().kmip_agility_steps_free(steps);
  }
}

/** What a task gave, copied: the step is freed. */
function doneOf(step: Step): Done {
  const signatures = [
    signatureFromC(step.get('signatures_0')),
    signatureFromC(step.get('signatures_1')),
  ] as const;
  return {
    key: namedFromC(step.get('unique_identifier')),
    json: readText(step.get('json')),
    encrypted: encryptedFromC(step.get('encrypted')),
    signatures: signatures.includes(null)
      ? null
      : (signatures as readonly [KeySignature, KeySignature]),
    checks: checksOf(
      [step.get('checks_0'), step.get('checks_1')],
      [readText(step.get('check_whys_0')), readText(step.get('check_whys_1'))],
    ),
    created: step.get('created'),
    left: leftOf(step),
  };
}

function leftOf(step: Step): Left[] {
  const at: Pointer | null = step.get('left');
  if (at === null) return [];
  const { size } = core.kmip_left;
  return Array.from({ length: step.get('left_count') }, (_, index) =>
    leftAt(at + BigInt(index * size)),
  );
}

/** Sends the request of `step`, or all in one message if there are several, and tells the library
 * their answers, or what was thrown instead: that of the first that failed is returned. `signal`
 * cancels them in a pool; nothing interrupts a request of a client. */
export async function exchange(
  client: Client | AsyncPool,
  steps: Pointer,
  step: Step,
  signal?: AbortSignal | null,
): Promise<unknown> {
  const during = client instanceof AsyncPool ? { signal } : {};
  const once = <T extends object>(options: T, part: Step): T =>
    part.get('send_once') ? sendOnce(options) : options;
  const secrets: Secret[] = [];
  let answers: Answer[];
  const byHand: unknown = client;
  try {
    if (byHand instanceof ByHand) {
      const asked = [];
      for (let part: Step | null = step; part !== null;) {
        asked.push({
          request: requestOf(part, secrets),
          ephemeral: part.get('ephemeral'),
          sendOnce: part.get('send_once'),
        });
        const next: Pointer | null = part.get('next');
        part = next === null ? null : readSized(ffi.kmip_agility_step, next);
      }
      answers = await byHand.ask(asked);
    } else if (step.get('next') === null && !step.get('ephemeral')) {
      const answer = await client.sendRaw(requestOf(step, secrets), once(during, step));
      secrets.push(answer);
      answers = [{ payload: answer.encode(), failure: undefined }];
    } else {
      const batch = client.batch(once({}, step));
      const receipts = [];
      for (let part: Step | null = step; part !== null;) {
        const operation = part.get('operation');
        // `payloadOf` would lose the answer of any other.
        if (operation !== Operation.DECRYPT && operation !== Operation.ENCRYPT) {
          throw notKnown(operation);
        }
        const receipt = batch.add(requestOf(part, secrets));
        if (part.get('ephemeral')) batch.ephemeral(receipt);
        receipts.push(receipt);
        const next: Pointer | null = part.get('next');
        part = next === null ? null : readSized(ffi.kmip_agility_step, next);
      }
      const results = await client.sendBatch(batch, during);
      for (const raw of [results.rawTtlv, results.rawJson, results.rawXml]) {
        if (raw !== null) secrets.push(raw);
      }
      answers = receipts.map((receipt) => {
        const failure = results.error(receipt);
        return failure === null
          ? { payload: payloadOf(results.get(receipt), secrets), failure: undefined }
          : { payload: null, failure };
      });
    }
  } catch (error) {
    tellSteps(steps, null, error);
    return error;
  } finally {
    for (const secret of secrets) {
      if (secret instanceof Item) secret.dispose();
      else secret.fill(0);
    }
  }
  for (const { payload, failure } of answers) tellSteps(steps, payload, failure);
  return answers.find(({ payload }) => payload === null)?.failure;
}

/** Gives the library an answer, which is erased, or why there is none: after the failure of a
 * connection, or if it was `stopped` before it was sent, it asks for nothing more than it has to. */
function tellSteps(
  steps: Pointer,
  payload: Buffer | null,
  failure: unknown,
  stopped = false,
): void {
  withArena((arena) => {
    lib().kmip_agility_steps_answer(
      steps,
      payload === null ? null : arena.bytes(payload),
      payload?.length ?? 0,
      payload === null ? failureOf(arena, failure, stopped) : null,
    );
  });
  payload?.fill(0);
}

function failureOf(arena: Arena, failure: unknown, stopped: boolean): Pointer {
  const told = arena.struct(ffi.kmip_agility_failure).set('message', arena.text(reasonOf(failure)));
  if (failure instanceof KmipError && !stopped) {
    told
      .set('status', failure.kind)
      .set('result_status', failure.resultStatus)
      .set('result_reason', failure.resultReason)
      .set('connection_lost', failure.isConnectionFailure)
      .set('nothing_was_sent', failure.nothingWasSent);
    const value = failure.correlationValue;
    if (value.length > 0) {
      lendBytes(value, told.get('correlation_value'), arena, 'correlationValue');
    }
  } else {
    told.set('connection_lost', stopped).set('nothing_was_sent', stopped);
  }
  return told.address;
}

function notKnown(operation: number): AgilityError {
  return unknown(`a request this package does not know (${operation})`);
}

/** The request of a step, as the client sends it. What it may have of a plaintext goes to
 * `secrets`. A field this package does not know is an error, and not lost. */
export function requestOf(step: Step, secrets: Secret[]): Request<Response> {
  const operation = step.get('operation');
  const key = namedFromC(step.get('unique_identifier'));
  const childrenOf = (value: ByValue): Item[] => {
    const whole = readItem(value);
    if (whole === null) return [];
    const children = [...whole];
    secrets.push(whole, ...children);
    return children;
  };
  const items = childrenOf([step.get('items'), step.get('items_len')]);
  const fields = new Map<number, Item>();
  for (const field of childrenOf([step.get('fields'), step.get('fields_len')])) {
    if (fields.has(field.tag)) throw notKnown(operation);
    fields.set(field.tag, field);
  }
  const taken = (tag: number): Item | null => {
    const found = fields.get(tag) ?? null;
    fields.delete(tag);
    return found;
  };
  const bytesOf = (tag: number): Buffer | null => {
    const found = taken(tag);
    if (found === null) return null;
    const value = found.getBytes();
    if (value === null) throw notKnown(operation);
    secrets.push(value);
    return value;
  };
  const listed = (tag: number): Attributes | null => {
    const found = taken(tag);
    if (found === null) return null;
    if (found.type !== ItemType.STRUCTURE) throw notKnown(operation);
    return new Attributes(...found);
  };
  const withData = () => {
    const of = fields.get(Tag.DATA)?.getEnumeration() ?? null;
    if (of !== null) fields.delete(Tag.DATA);
    const data = of === null ? bytesOf(Tag.DATA) : DataSource.outputOf(of);
    if (data === null) throw notKnown(operation);
    return {
      uniqueIdentifier: key,
      cryptographicParameters: taken(Tag.CRYPTOGRAPHIC_PARAMETERS),
      data,
    };
  };
  const authenticated = () => ({
    ivCounterNonce: bytesOf(Tag.IV_COUNTER_NONCE),
    authenticatedEncryptionAdditionalData: bytesOf(Tag.AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA),
  });
  const certificateRequest = () => {
    const type = taken(Tag.CERTIFICATE_REQUEST_TYPE);
    const of = type?.getEnumeration() ?? null;
    if (type !== null && of === null) throw notKnown(operation);
    return {
      uniqueIdentifier: key,
      certificateRequestType: of,
      certificateRequestValue: bytesOf(Tag.CERTIFICATE_REQUEST_VALUE),
      attributes: listed(Tag.ATTRIBUTES),
    };
  };
  const maskOf = () => {
    const mask = taken(Tag.STORAGE_STATUS_MASK);
    const value = mask?.getInteger() ?? null;
    if (mask !== null && value === null) throw notKnown(operation);
    return value;
  };
  const offset = step.get('has_offset') ? step.get('offset') : null;

  const build = (): Request<Response> => {
    switch (operation) {
      case Operation.LOCATE:
        return new LocateRequest({
          storageStatusMask: maskOf(),
          maximumItems: step.get('maximum_items') || null,
          offsetItems: step.get('offset_items') || null,
          attributes: new Attributes(...items),
        });
      case Operation.GET_ATTRIBUTES:
        return new GetAttributesRequest({ uniqueIdentifier: key, attributeReferences: items });
      case Operation.GET:
        return new GetRequest({ uniqueIdentifier: key });
      case Operation.CERTIFY:
        return new CertifyRequest(certificateRequest());
      case Operation.RE_CERTIFY:
        return new ReCertifyRequest({ ...certificateRequest(), offset });
      case Operation.QUERY: {
        const queried = taken(Tag.QUERY_FUNCTION)?.getEnumeration() ?? null;
        if (queried === null) throw notKnown(operation);
        return new QueryRequest({ queryFunctions: [queried] });
      }
      case Operation.ACTIVATE:
        return new ActivateRequest({ uniqueIdentifier: key });
      case Operation.RE_KEY:
        return new ReKeyRequest({ uniqueIdentifier: key, offset });
      case Operation.RE_KEY_KEY_PAIR:
        return new ReKeyKeyPairRequest({ privateKeyUniqueIdentifier: key, offset });
      case Operation.ADD_ATTRIBUTE:
        return new AddAttributeRequest({ uniqueIdentifier: key, newAttribute: items[0]! });
      case Operation.MODIFY_ATTRIBUTE:
        return new ModifyAttributeRequest({
          uniqueIdentifier: key,
          newAttribute: items[0]!,
          currentAttribute: items[1] ?? null,
        });
      case Operation.DELETE_ATTRIBUTE:
        return new DeleteAttributeRequest({
          uniqueIdentifier: key,
          currentAttribute: items[0] ?? null,
        });
      case Operation.CREATE: {
        const objectType = taken(Tag.OBJECT_TYPE)?.getEnumeration() ?? null;
        if (objectType === null) throw notKnown(operation);
        return new CreateRequest({ objectType, attributes: new Attributes(...items) });
      }
      case Operation.CREATE_KEY_PAIR:
        return new CreateKeyPairRequest({
          commonAttributes: listed(Tag.COMMON_ATTRIBUTES),
          privateKeyAttributes: listed(Tag.PRIVATE_KEY_ATTRIBUTES),
          publicKeyAttributes: listed(Tag.PUBLIC_KEY_ATTRIBUTES),
        });
      case Operation.ENCRYPT:
        return new EncryptRequest({ ...withData(), ...authenticated() });
      case Operation.DECRYPT:
        return new DecryptRequest({
          ...withData(),
          ...authenticated(),
          authenticatedEncryptionTag: bytesOf(Tag.AUTHENTICATED_ENCRYPTION_TAG),
        });
      case Operation.SIGN:
        return new SignRequest(withData());
      case Operation.SIGNATURE_VERIFY:
        return new SignatureVerifyRequest({
          ...withData(),
          signatureData: bytesOf(Tag.SIGNATURE_DATA),
        });
      default:
        throw notKnown(operation);
    }
  };
  const request = build();
  if (fields.size > 0) throw notKnown(operation);
  return request;
}

/** The problems the library's JSON says. */
export function problemsOf(problems: { kind: string; message: string }[]): RotationProblem[] {
  return problems.map(({ kind, message }) => ({
    kind: word<RotationProblemKind>(kind, PROBLEMS, 'other'),
    message,
  }));
}

interface HalfJson {
  unique_identifier: string;
  unique_identifier_kind?: number;
  public_key: string | null;
  public_key_kind?: number | null;
  state: number | null;
  public_state: number | null;
}

/** The rotation the library's JSON says. */
export function rotatedOf(json: string): Rotated {
  const { created, replaced, problems } = JSON.parse(json) as {
    created: HalfJson;
    replaced: HalfJson;
    problems: { kind: string; message: string }[];
  };
  const key = (half: HalfJson): Created => ({
    uniqueIdentifier: identifierFromC(half.unique_identifier, half.unique_identifier_kind),
    publicKey: identifierIn(half.public_key, half.public_key_kind),
  });
  return {
    created: key(created),
    state: created.state,
    publicState: created.public_state,
    replaced: key(replaced),
    replacedState: replaced.state,
    replacedPublicState: replaced.public_state,
    problems: problemsOf(problems),
  };
}

interface PlannedJson {
  unique_identifier: string | null;
  unique_identifier_kind: number | null;
  algorithm: number | null;
  length: number | null;
  usage: number | null;
  state: number | null;
}

/** The plan the library's JSON says. */
export function planOf(json: string): MigrationPlan {
  const said = JSON.parse(json) as {
    recipe: string;
    name: string;
    replaced: PlannedJson;
    replaced_public: PlannedJson | null;
    replacement: PlannedJson;
    replacement_public: PlannedJson | null;
    goes_on: boolean;
    certificates: { unique_identifier: string; unique_identifier_kind: number }[] | null;
    other_operation: number | null;
    trial: boolean | null;
    text: string;
  };
  const key = (its: PlannedJson): PlannedKey => ({
    uniqueIdentifier: identifierIn(its.unique_identifier, its.unique_identifier_kind),
    algorithm: its.algorithm,
    length: its.length,
    usage: its.usage,
    state: its.state,
  });
  return {
    recipe: said.recipe,
    name: said.name,
    replaced: key(said.replaced),
    replacedPublic: said.replaced_public && key(said.replaced_public),
    replacement: key(said.replacement),
    replacementPublic: said.replacement_public && key(said.replacement_public),
    goesOn: said.goes_on,
    certificates:
      said.certificates?.map((one) =>
        identifierFromC(one.unique_identifier, one.unique_identifier_kind),
      ) ?? null,
    otherOperation: said.other_operation,
    trial: said.trial,
    text: said.text,
  };
}

interface KeyJson {
  unique_identifier: string;
  unique_identifier_kind?: number;
  object_type: number;
  names: string[];
  state: number | null;
  algorithm: number | null;
  length: number | null;
  quantum_safe?: boolean | null;
  made_under?: string;
  policies?: { name: string; version: string; serial: bigint }[];
  recipe?: string | null;
  today?: { rules: string; policy?: string | null; rule?: string | null; why?: string | null };
  due?: boolean | null;
  error: string | null;
}

/** What an inventory takes besides the size of its pages. */
export interface InventoryOptions {
  /** How long it may take in all, in milliseconds: an hour by default, and with 0; negative, for as long
   * as it takes. If the server has not ended its list by then, it fails; if it has, the objects that
   * were not read yet have their `error`. From 1.6.0 on. */
  timeLimitMs?: number | null | undefined;
  /** Stops the task when it is aborted (docs/node/agility.md, "With an AsyncPool, and stopping a
   * task"). */
  signal?: AbortSignal | null | undefined;
}

/** The inventory of `guard`, or one without policies. */
export async function readInventory(
  guard: Life | null,
  client: Client | AsyncPool,
  pageSize: number,
  options: InventoryOptions,
): Promise<Inventory> {
  // Another field is let be, as before 1.6.0: a program may give the options of its other calls.
  const { timeLimitMs, signal } = options;
  const how = listing(pageSize, timeLimitMs);
  const { json } = await runSteps(
    client,
    (arena, out, error) => {
      const { version } = client;
      const given = how(arena);
      const handle = guard === null ? null : guard.handle;
      return lib().kmip_agility_inventory_start_with(handle, given, version, out, error);
    },
    signal,
  );
  return inventoryOf(json!);
}

/** How the keys, or the certificates, of a server are read, for the library. */
export function listing(
  pageSize: number,
  timeLimitMs: number | null | undefined,
): (arena: Arena) => Pointer {
  const size = number(pageSize, 'uint32_t', 'pageSize');
  const most = milliseconds(timeLimitMs ?? 0, 'int64_t', 'timeLimitMs');
  return (arena) =>
    arena
      .struct(ffi.kmip_agility_inventory_options)
      .set('page_size', size)
      .set('time_limit_ms', most).address;
}

/**
 * The keys `client` sees, compared with nothing: for a program without policies that wants to know what
 * is in the server. It needs no `Guard`. It only reads: `pageSize` keys in each *Locate*, then a request
 * for each key. It fails only if the keys cannot be listed: one that cannot be read has its `error`.
 * From 1.4.0 on.
 */
export async function inventory(
  client: Client | AsyncPool,
  pageSize = 500,
  options: InventoryOptions = {},
): Promise<Inventory> {
  return await readInventory(null, client, pageSize, options);
}

/** `inventory` a request at a time, which the program sends with a client of KMIP `version`. From
 * 1.6.0 on. */
export function inventorySteps(
  version: Version,
  pageSize = 500,
  options: Omit<InventoryOptions, 'signal'> = {},
): Steps<Inventory> {
  return new Steps(version, (by, signal) => inventory(by, pageSize, { ...options, signal }));
}

/** The inventory the library's JSON says. Without policies, what is said of them is not there. */
export function inventoryOf(json: string): Inventory {
  const { keys, complete } = JSON.parse(json, serials) as { keys: KeyJson[]; complete: boolean };
  return new Inventory(
    keys.map((key) => ({
      uniqueIdentifier: identifierFromC(key.unique_identifier, key.unique_identifier_kind),
      objectType: key.object_type,
      names: key.names,
      state: key.state,
      algorithm: key.algorithm,
      length: key.length,
      madeUnder: word<MadeUnder>(
        key.made_under ?? 'not asked',
        ['in force', 'other', 'unmarked', 'not asked'],
        'unknown',
      ),
      policies: (key.policies ?? []).map(({ name, version, serial }) => ({
        name,
        version,
        serial,
      })),
      recipe: key.recipe ?? null,
      today: {
        rules: word<RulesToday['rules']>(
          key.today?.rules ?? 'not asked',
          ['allowed', 'refused', 'not asked'],
          'unknown',
        ),
        policy: key.today?.policy ?? null,
        rule: key.today?.rule ?? null,
        why: key.today?.why ?? null,
      },
      due: key.due ?? null,
      error: key.error,
      quantumSafe: key.quantum_safe ?? null,
    })),
    complete,
    json,
  );
}
