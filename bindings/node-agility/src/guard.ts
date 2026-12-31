// The guard: policies applied to every request of a client.

import type {
  AsyncPool,
  Call,
  Client,
  Identifier,
  Item,
  Operation,
  RequestHook,
  Verdict,
  Version,
} from 'kmipkit';
import { CreateKeyPairRequest, CreateRequest } from 'kmipkit';
import type { Callback, Pointer, Struct } from 'kmipkit/internal';
import {
  bytes,
  callable,
  callback,
  checkSignal,
  fields,
  flag,
  kindOf,
  list,
  number,
  readSized,
  readText,
  tell,
  text,
  throwIfCancelled,
  withArena,
} from 'kmipkit/internal';

import type { SignatureCheck } from './errors.ts';
import { attempt, unknown } from './errors.ts';
import * as ffi from './ffi.ts';
import { expect, Held, made, readItem } from './held.ts';
import { lib } from './library.ts';
import type { Encrypted, EncryptedFields, KeySignature, OldKey, SignWith } from './migration.ts';
import {
  bare,
  encryptedToC,
  lendBytes,
  lendParameters,
  oldKeysToC,
  signatureToC,
  signWithToC,
} from './migration.ts';
import { keyRequestOf, Policy } from './policy.ts';
import type {
  Created,
  Inventory,
  InventoryOptions,
  KeyInUse,
  MigrationPlan,
  Rotated,
} from './rotation.ts';
import { planOf, readInventory, rotatedOf, run } from './rotation.ts';
import { Steps } from './steps.ts';

/** The namespace of the mark in an *Application Specific Information*. */
export const TAG_NAMESPACE = 'kmipkit-agility';
/** The vendor of the mark as a vendor attribute. */
export const TAG_VENDOR = 'kmipkit';
/** The name of the mark as a vendor attribute. */
export const TAG_ATTRIBUTE = 'agility-policy';
/** What the name of the public key of a pair ends with. */
export const PUBLIC_SUFFIX = '-public';
/** What is added to a name while `Guard.migrate` makes the new key. */
export const MIGRATING_SUFFIX = '-migrating';

type Open<T> = T[keyof T] | (number & {});

/** What a guard does with what its policies find. */
export const Mode = {
  /** Nothing: every request is sent as it is. */
  OFF: 0,
  /** Only report: what would be refused or filled in is sent as it is. */
  WARN: 1,
  /** Refuse what the policies do not allow, and fill in what they say. */
  ENFORCE: 2,
} as const;
export type Mode = Open<typeof Mode>;

/** Where a guard writes, in each object it makes, which policies it was made under
 * (docs/agility.md). */
export const PolicyTag = {
  /** An *Application Specific Information* of namespace `kmipkit-agility` (the default). */
  APPLICATION_SPECIFIC_INFORMATION: 0,
  /** A vendor attribute `kmipkit` / `agility-policy`. */
  VENDOR_ATTRIBUTE: 1,
  /** The *Description*. */
  DESCRIPTION: 2,
  /** Nowhere. */
  OFF: 3,
} as const;
export type PolicyTag = Open<typeof PolicyTag>;

/** What a finding is. */
export const FindingKind = {
  /** The request was refused, or would have been. */
  REFUSED: 1,
  /** A rule of `effect: warn` matched. */
  WARNED: 2,
  /** A field was filled in, or would have been. */
  FILLED: 3,
  /** The policy could not be had, and the store refuses. */
  UNAVAILABLE: 4,
  /** The object was sent unmarked: the program wrote the attribute the mark goes in (`Guard.tag`)
   * itself. The rule is `''`. */
  NOT_MARKED: 5,
} as const;
export type FindingKind = Open<typeof FindingKind>;

/** What a rule of a policy did or found in a request. */
export interface Finding {
  /** The name of the policy. */
  readonly policy: string;
  /** The rule's `rule`; `''` for `UNAVAILABLE` and `NOT_MARKED`. */
  readonly rule: string;
  readonly kind: FindingKind;
  /** The operation, or 0. */
  readonly operation: Operation;
  readonly message: string;
  /** Whether it was applied: false in `Mode.WARN` for a refusal or a field filled in. */
  readonly enforced: boolean;
}

/** What `Guard.migrate` does besides. From 2.0.0 on. */
export interface MigrateOptions extends Pick<Call, 'signal'> {
  /** Whether the new pair signs something of the library's own, and has it verified, before the name
   * moves to it; true by default. Turn it off if this program may not sign. Only pairs of Ed25519,
   * Ed448, ML-DSA and SLH-DSA are tried. */
  trial?: boolean | undefined;
}

/** What `Guard.reencrypt` does besides. */
export interface ReencryptOptions {
  /** Those of the new data; null for the key's own. For a mode with an IV, with *Random IV*. */
  cryptographicParameters?: Item | null | undefined;
  /** Whether the plaintext may come to this program and go back. It is never given nor logged, and
   * is erased in the memory of the library and of this package. */
  throughTheClient?: boolean | undefined;
  /** The old keys whose data is encrypted again, each with the parameters of its data: the key and the
   * parameters that `data` says have to be those of one of them. Without any, the key has to be the one
   * in use, or one it replaced, as the server's links say, and the data has to have a tag that the
   * server checks. From 1.6.0 on. */
  oldKeys?: readonly OldKey[] | undefined;
  /** Stops the task when it is aborted (docs/node/agility.md, "With an AsyncPool, and stopping a
   * task"). */
  signal?: AbortSignal | null | undefined;
}

/** What `Guard.verifyDual` accepts besides two valid signatures. */
export interface VerifyDualOptions {
  /** One valid signature is enough, for a verifier that does not know one of the algorithms. Who can
   * forge either can forge the whole. */
  oneIsEnough?: boolean | undefined;
  /** A signature counts although the policies refuse its key or its parameters today, or none is in
   * force. */
  acceptDenied?: boolean | undefined;
  /** A signature counts also if the server does not say the private key, as of a public key imported
   * alone. Then nobody says that it is *Compromised*. */
  withoutPrivateKey?: boolean | undefined;
  /** Stops the task when it is aborted (docs/node/agility.md, "With an AsyncPool, and stopping a
   * task"). */
  signal?: AbortSignal | null | undefined;
}

const REENCRYPT: ReadonlySet<string> = new Set([
  'cryptographicParameters',
  'throughTheClient',
  'oldKeys',
  'signal',
]);
const VERIFY: ReadonlySet<string> = new Set([
  'oneIsEnough',
  'acceptDenied',
  'withoutPrivateKey',
  'signal',
]);

function findingOf(at: Pointer): Finding {
  const c = readSized(ffi.kmip_agility_finding, at);
  return {
    policy: readText(c.get('policy')) ?? '',
    rule: readText(c.get('rule')) ?? '',
    kind: c.get('kind'),
    operation: c.get('operation'),
    message: readText(c.get('message')) ?? '',
    enforced: c.get('enforced'),
  };
}

/** The listener of a guard or of a store. */
export class Listening<T> {
  readonly #kind: string;
  readonly #what: string;
  readonly #failed: string;
  readonly #read: (at: Pointer) => T;
  readonly #last: { release?: () => void };
  // Kept by what is listened to, and by nothing else: a listener may refer to it, which must still
  // be collected.
  #now: Callback | null = null;

  /** `failed` is what the warning says if the listener throws; `last` is what frees the handle has of it: how to release the listener there is then. */
  constructor(
    kind: string,
    what: string,
    failed: string,
    read: (at: Pointer) => T,
    last: { release?: () => void },
  ) {
    this.#kind = kind;
    this.#what = what;
    this.#failed = failed;
    this.#read = read;
    this.#last = last;
  }

  /** Puts `listener` in place of the one there is: `give` gives it to the library, which calls the
   * old one no more when it returns. */
  set(
    listener: ((told: T) => unknown) | null,
    give: (listener: Pointer | null, user: Pointer | null, error: Pointer) => number,
  ): void {
    if (listener !== null) callable(listener, this.#what);
    const failed = this.#failed;
    const read = this.#read;
    const now =
      listener === null
        ? null
        : callback(
            this.#kind,
            (at: Pointer) => {
              tell(failed, listener, read(at));
            },
            true,
          );
    try {
      withArena((arena) => {
        attempt(arena, (error) => give(now?.function ?? null, now?.user ?? null, error));
      });
    } catch (error) {
      now?.release();
      throw error;
    }
    this.#last.release?.();
    if (now === null) delete this.#last.release;
    else this.#last.release = now.release;
    this.#now = now;
  }

  /** Whether there is one. */
  get listens(): boolean {
    return this.#now !== null;
  }
}

/** A guard a store made. */
export class OfStore {
  readonly handle: Pointer;
  readonly store: object;

  constructor(handle: Pointer, store: object) {
    this.handle = handle;
    this.store = store;
  }
}

/** The guards of a store keep it: they follow it only while it lives. */
const stores = new WeakMap<Guard, object>();

/**
 * Policies applied to every request of the clients it is the request hook of (`hook`), and keys made
 * by recipe (`createKey`). Disposed of, it refuses every request.
 *
 *     const guard = new Guard(Policy.fromFile('payments.yaml'), Mode.ENFORCE);
 *     const client = await Client.connect({ ...options, requestHook: guard.hook });
 *     const key = await guard.createKey(client, 'payments-dek', 'orders-2026');
 */
export class Guard extends Held {
  readonly #listening: Listening<Finding>;
  /** The request hook of this guard, for `Options.requestHook` or `Client.setRequestHook`. A message
   * the guard cannot read is refused, not sent: the policies are always followed. */
  readonly hook: RequestHook;

  /** A guard with `policy` (copied: dispose of yours when you like) in `mode`. */
  constructor(policy: Policy, mode: Mode) {
    const given: unknown = policy;
    const last: { release?: () => void } = {};
    super(
      given instanceof OfStore
        ? given.handle
        : made((_, out, error) =>
            lib().kmip_agility_guard_new(
              expect(Policy, given, 'policy').life.handle,
              number(mode, 'uint32_t', 'mode'),
              out,
              error,
            ),
          ),
      (guard) => {
        lib().kmip_agility_guard_free(guard);
        last.release?.();
      },
      'guard',
    );
    if (given instanceof OfStore) stores.set(this, given.store);
    this.#listening = new Listening(
      'kmip_agility_finding_listener',
      'the listener of a guard',
      'a listener of findings failed; the request goes on',
      findingOf,
      last,
    );
    this.hook = (message) => this.decide(message);
  }

  /** Puts `policy` (copied) in force, alone, for the requests from now on. */
  setPolicy(policy: Policy): void {
    const given = expect(Policy, policy, 'policy').life.handle;
    withArena((arena) => {
      attempt(arena, (error) =>
        lib().kmip_agility_guard_set_policy(this.life.handle, given, error),
      );
    });
  }

  /** The mode; setting it changes it for the requests from now on. */
  get mode(): Mode {
    return lib().kmip_agility_guard_mode(this.life.handle);
  }

  set mode(mode: Mode) {
    const as = number(mode, 'uint32_t', 'mode');
    withArena((arena) => {
      attempt(arena, (error) => lib().kmip_agility_guard_set_mode(this.life.handle, as, error));
    });
  }

  /** Where the guard writes the mark of the policies. */
  get tag(): PolicyTag {
    return lib().kmip_agility_guard_tag(this.life.handle);
  }

  set tag(tag: PolicyTag) {
    const as = number(tag, 'uint32_t', 'tag');
    withArena((arena) => {
      attempt(arena, (error) => lib().kmip_agility_guard_set_tag(this.life.handle, as, error));
    });
  }

  /** The policies in force, by name: copies, taken at once. */
  policies(): Policy[] {
    const stored = made((_, out, error) =>
      lib().kmip_agility_guard_policies(this.life.handle, out, error),
    );
    return storedPolicies(stored, (policy) => policy);
  }

  /** Calls `listener` with every finding from now on; null stops it, once told of those before. Nothing waits for it: it is told
   * a moment after, and may use its guard. What it throws is a warning of the process. */
  onFinding(listener: ((finding: Finding) => unknown) | null): void {
    const guard = this.life.handle;
    this.#listening.set(listener, (given, user, error) =>
      lib().kmip_agility_guard_on_finding(guard, given, user, error),
    );
  }

  /** What the policies say of `message`: the answer of the request hook. Nothing is sent. */
  decide(message: Item): Exclude<Verdict, string> | 'send' {
    const encoded = message.encode();
    try {
      return withArena((arena) => {
        const decision = arena.struct(ffi.kmip_agility_decision);
        attempt(arena, (error) =>
          lib().kmip_agility_guard_decide(
            // Read now: `message.encode` may be the program's, which may dispose of this.
            this.life.handle,
            arena.bytes(encoded),
            encoded.length,
            decision.address,
            error,
          ),
        );
        try {
          return verdictOf(decision);
        } finally {
          lib().kmip_agility_decision_free(decision.address);
        }
      });
    } finally {
      encoded.fill(0);
    }
  }

  /** The request `createKey` sends: the key the recipe `recipe` says, named `name`, in the KMIP
   * version `version`, with the mark of the policies; to send another way (in a batch, through a
   * pool). `AgilityError` with `REFUSED` if no policy in force has the recipe. */
  keyRequest(recipe: string, name: string, version: Version): CreateRequest | CreateKeyPairRequest {
    const guard = this.life.handle;
    const [of, named] = [text(recipe, 'the recipe'), text(name, 'the name')];
    const as = number(version, 'uint32_t', 'version');
    return withArena((arena) => {
      const request = arena.struct(ffi.kmip_agility_key_request);
      attempt(arena, (error) =>
        lib().kmip_agility_guard_key_request(
          guard,
          arena.text(of),
          arena.text(named),
          as,
          request.address,
          error,
        ),
      );
      try {
        return keyRequestOf(request);
      } finally {
        lib().kmip_agility_key_request_free(request.address);
      }
    });
  }

  /** Makes the key the recipe `recipe` of a policy in force says, named `name` (a pair: the private
   * key `name`, the public key `name` + `PUBLIC_SUFFIX`), with `client`, whose request hook this
   * guard should be. `AgilityError` with `INTERNAL` if the server answered without the text of an
   * identifier: it may have made the key. `signal` is looked at before the request is sent, and not
   * after: its answer is the identifier of the key. */
  async createKey(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<Created> {
    checkSignal(signal);
    throwIfCancelled(signal);
    const request = this.keyRequest(recipe, name, client.version);
    if (request instanceof CreateRequest) {
      const { uniqueIdentifier } = await client.send(request);
      return { uniqueIdentifier: identifierOf(uniqueIdentifier), publicKey: null };
    }
    const pair = await client.send(request);
    return {
      uniqueIdentifier: identifierOf(pair.privateKeyUniqueIdentifier),
      publicKey: identifierOf(pair.publicKeyUniqueIdentifier),
    };
  }

  /** The *Unique Identifier* of the *Active* key named `name`; of a pair, the private key's, and
   * `name` + `PUBLIC_SUFFIX` leads to the public one. `AgilityError` with `NOT_FOUND` or `SEVERAL` if
   * it is not one key, and `NOT_KNOWN` if the server did not look at the name. It asks the server
   * each time, so it follows a rotation. It is as the server wrote it: an `Id.reference` if as a
   * *Reference* of KMIP 3.0. `client`, a client or a pool, sends each request, and its
   * hook sees it, as in the methods that follow; `signal` stops it, as in them (docs/node/agility.md,
   * "With an AsyncPool, and stopping a task"). */
  async key(
    client: Client | AsyncPool,
    name: string,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<Identifier> {
    const task = ffi.KMIP_AGILITY_TASK_KEY;
    const { key } = await run(this.life, client, task, signal, (task, arena) => {
      task.set('name', arena.text(text(name, 'the name')));
    });
    return key ?? '';
  }

  /** `key` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  keySteps(version: Version, name: string): Steps<Identifier> {
    return new Steps(version, (by, signal) => this.key(by, name, { signal }));
  }

  /** The key in use named `name`, or a new one that the recipe `recipe` says if nobody has the
   * name: for a program that starts and wants its key. The key was read, and it is *Active* and
   * compared with the recipe. Unlike `createKey`, which leaves a key *Pre-Active*, this one gives
   * it *Active*. Symmetric keys only. From 2.0.0 on.
   *
   * What is compared with the recipe: the type, the algorithm, the length and the usage mask;
   * *Sensitive* and *Extractable*, if it says them; a *Protection Storage Mask* or a *NIST Key
   * Type* that the server gives; and the recipe that the mark of the key names. Nothing else that
   * the recipe sets is, as an *Object Group*: the server or somebody may have changed it since.
   *
   * It never destroys, renames nor activates what another made, and what it made stays. Nothing is made
   * if an archived object has the name, or if a key waits for it (`UNFINISHED`): `migrate`,
   * called again, ends that. More than 16 objects with the name are `NOT_KNOWN`.
   *
   * KMIP has no request that makes a key only if there is none. Where names are unique, as KMIP says, two
   * programs at once end with one key. On a server that repeats names (Eviden KMS does) they may make
   * two, and one of them at least gets `SEVERAL`: make the keys of such a server from one place, or before
   * the programs start.
   *
   * It fails as `rotate`, and with `INTERRUPTED` after a *Create* whose answer did not come, or if
   * something failed after it, `signal` included. */
  async keyOrCreate(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<KeyInUse> {
    const kind = ffi.KMIP_AGILITY_TASK_KEY_OR_CREATE;
    const { key, created, left } = await run(this.life, client, kind, signal, (task, arena) => {
      task.set('recipe', arena.text(text(recipe, 'the recipe')));
      task.set('name', arena.text(text(name, 'the name')));
    });
    return { key: key ?? '', created, left };
  }

  /** `keyOrCreate` a request at a time, which the program sends with a client of KMIP `version`. From
   * 2.0.0 on. */
  keyOrCreateSteps(version: Version, recipe: string, name: string): Steps<KeyInUse> {
    return new Steps(version, (by, signal) => this.keyOrCreate(by, recipe, name, { signal }));
  }

  /** Gives the key named `name`, made as the recipe `recipe` says, new material with *Re-key*
   * (*Re-key Key Pair* for a pair): a new key, *Active*, that has its name. With `offset`, in
   * seconds, it is *Active* only once they pass. The old key is left as the server leaves it.
   *
   * Look at `Rotated.problems`: once the server made the new key this does not fail, whatever happens
   * to the requests that follow (the connection, the client closed, a hook that refuses). Before it,
   * `AgilityError` (`NOT_FOUND`, `SEVERAL`, `NOT_AS_RECIPE`, `NOT_KNOWN`, `EXPIRED`; `REFUSED` if no
   * policy in force has the recipe), or what the request failed with. If that was the *Re-key*, and
   * not a refusal, the server may have made the key: ask `key` before trying again. */
  async rotate(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    offset?: number | null,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<Rotated> {
    const task = ffi.KMIP_AGILITY_TASK_ROTATE;
    const { json } = await this.#ofKey(client, task, signal, recipe, name, offset);
    return rotatedOf(json!);
  }

  /** `rotate` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  rotateSteps(
    version: Version,
    recipe: string,
    name: string,
    offset?: number | null,
  ): Steps<Rotated> {
    return new Steps(version, (by, signal) => this.rotate(by, recipe, name, offset, { signal }));
  }

  /** `rotate` if the key is older than the `rotate_every` of its recipe; null if it is not, or the
   * recipe has none. Nothing calls it by itself: call it from one program, or one scheduled task. */
  async rotateIfDue(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    offset?: number | null,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<Rotated | null> {
    const task = ffi.KMIP_AGILITY_TASK_ROTATE_IF_DUE;
    const { json } = await this.#ofKey(client, task, signal, recipe, name, offset);
    return json === null ? null : rotatedOf(json);
  }

  /** `rotateIfDue` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  rotateIfDueSteps(
    version: Version,
    recipe: string,
    name: string,
    offset?: number | null,
  ): Steps<Rotated | null> {
    return new Steps(version, (by, signal) =>
      this.rotateIfDue(by, recipe, name, offset, { signal }),
    );
  }

  /** Replaces the *Active* key named `name` with a new one, made as the recipe `recipe` says now, if
   * it is not what the recipe says (its algorithm, length or usage mask, of either key of a pair);
   * null if it is. The old key is left *Active* and without the name, for the data under it
   * (`reencrypt`); nothing here revokes or destroys a key.
   *
   * Look at `Rotated.problems`: once the server made the new key this does not fail. With `name not
   * moved` it stopped before its end: call it again, and it goes on with the same key. While the name
   * moves, for a moment no key has it.
   *
   * Before the new key, it fails as `rotate` does, and with `UNFINISHED` if there are keys of an
   * earlier migration it cannot go on with (`AgilityError.unfinished`). If the request that makes the
   * key fails without an answer, the server may have made it: the next call finds it and says so.
   *
   * A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets the name (from 2.0.0 on): it
   * signs a text of the library's own, and the server has to say that the signature is valid, and that
   * it is not of another text. So this program needs to be allowed to *Sign* and *Signature Verify*, or
   * to say `{ trial: false }`. `planMigration` says what this would do. */
  async migrate(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    { signal, trial = true }: MigrateOptions = {},
  ): Promise<Rotated | null> {
    const task = ffi.KMIP_AGILITY_TASK_MIGRATE;
    const without = flag(trial, 'trial') ? 0 : ffi.KMIP_AGILITY_OPTION_WITHOUT_TRIAL;
    const { json } = await this.#ofKey(client, task, signal, recipe, name, null, without);
    return json === null ? null : rotatedOf(json);
  }

  /** `migrate` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  migrateSteps(
    version: Version,
    recipe: string,
    name: string,
    { trial }: Pick<MigrateOptions, 'trial'> = {},
  ): Steps<Rotated | null> {
    return new Steps(version, (by, signal) => this.migrate(by, recipe, name, { signal, trial }));
  }

  /** What `migrate` would do to the key named `name`; null if there is nothing to do. It changes nothing:
   * it only looks for the keys and reads their attributes, and it fails where `migrate` would before it
   * makes a key. It is advice: `migrate` looks at everything again. From 2.0.0 on. */
  async planMigration(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<MigrationPlan | null> {
    const task = ffi.KMIP_AGILITY_TASK_PLAN_MIGRATION;
    const { json } = await this.#ofKey(client, task, signal, recipe, name);
    return json === null ? null : planOf(json);
  }

  /** `planMigration` a request at a time, which the program sends with a client of KMIP `version`. From
   * 2.0.0 on. */
  planMigrationSteps(version: Version, recipe: string, name: string): Steps<MigrationPlan | null> {
    return new Steps(version, (by, signal) => this.planMigration(by, recipe, name, { signal }));
  }

  #ofKey(
    client: Client | AsyncPool,
    kind: number,
    signal: AbortSignal | null | undefined,
    recipe: string,
    name: string,
    offset?: number | null,
    options = 0,
  ) {
    return run(this.life, client, kind, signal, (task, arena) => {
      task.set('recipe', arena.text(text(recipe, 'the recipe')));
      task.set('name', arena.text(text(name, 'the name')));
      task.set('options', options);
      if (offset !== undefined && offset !== null) {
        task.set('offset', arena.array('u', [number(offset, 'uint32_t', 'offset')]));
      }
    });
  }

  /** Encrypts `data`, which an old key did, under the key in use named `name`, which has to be what
   * the recipe says now; null if that key encrypted it already. Store what it gives whole before
   * letting go of `data`: nothing is given that was not checked, and if it fails `data` is as good as
   * before.
   *
   * The plaintext does not leave the server, and the `AgilityError` is `PLAINTEXT_NEEDED` if it cannot
   * do it, as Cosmian KMS 5.30.0: `throughTheClient` allows it to come. `WRONG_DATA` if what the
   * server encrypted is not the same data. `REFUSED`, and it is not decrypted, if its key or its
   * parameters are not among those that `ReencryptOptions.oldKeys` says. */
  async reencrypt(
    client: Client | AsyncPool,
    recipe: string,
    name: string,
    data: EncryptedFields,
    options: ReencryptOptions = {},
  ): Promise<Encrypted | null> {
    const {
      cryptographicParameters,
      throughTheClient = false,
      oldKeys = [],
      signal,
    } = fields(options, REENCRYPT, 'the options of reencrypt');
    const through = flag(throughTheClient, 'throughTheClient');
    const task = ffi.KMIP_AGILITY_TASK_REENCRYPT;
    const done = await run(this.life, client, task, signal, (task, arena) => {
      task.set('recipe', arena.text(text(recipe, 'the recipe')));
      task.set('name', arena.text(text(name, 'the name')));
      task.set('encrypted', encryptedToC(data, arena));
      lendParameters(cryptographicParameters, task.get('cryptographic_parameters'), arena);
      oldKeysToC(oldKeys, task, arena);
      if (through) task.set('options', ffi.KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT);
    });
    return done.encrypted;
  }

  /** `reencrypt` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  reencryptSteps(
    version: Version,
    recipe: string,
    name: string,
    data: EncryptedFields,
    options: Omit<ReencryptOptions, 'signal'> = {},
  ): Steps<Encrypted | null> {
    return new Steps(version, (by, signal) =>
      this.reencrypt(by, recipe, name, data, { ...options, signal }),
    );
  }

  /** Signs `data` with the keys in use of two recipes, of different kinds (algorithm or length): two
   * signatures, in the order of `keys`, for the program to keep both. If either fails it fails, and
   * gives none. */
  async signDual(
    client: Client | AsyncPool,
    keys: readonly [SignWith, SignWith],
    data: Uint8Array,
    { signal }: Pick<Call, 'signal'> = {},
  ): Promise<readonly [KeySignature, KeySignature]> {
    const [one, other] = two<SignWith>(keys, 'the keys');
    const task = ffi.KMIP_AGILITY_TASK_SIGN_DUAL;
    const done = await run(this.life, client, task, signal, (task, arena) => {
      task.set('keys_0', signWithToC(one, arena));
      task.set('keys_1', signWithToC(other, arena));
      lendBytes(bytes(data, 'data'), task.get('data'), arena, 'data');
    });
    return done.signatures!;
  }

  /** `signDual` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  signDualSteps(
    version: Version,
    keys: readonly [SignWith, SignWith],
    data: Uint8Array,
  ): Steps<readonly [KeySignature, KeySignature]> {
    return new Steps(version, (by, signal) => this.signDual(by, keys, data, { signal }));
  }

  /** Verifies the two signatures of `data`. It ends well only if they are what was asked for, by
   * default both valid; otherwise `AgilityError` with `NOT_VERIFIED`, and what each is in
   * `AgilityError.checks`. What it gives says, with `oneIsEnough`, which is valid.
   *
   * Whose the keys are is the program's to know: identifiers that came with the data from somebody
   * else prove nothing. */
  async verifyDual(
    client: Client | AsyncPool,
    data: Uint8Array,
    signatures: readonly [KeySignature, KeySignature],
    options: VerifyDualOptions = {},
  ): Promise<readonly [SignatureCheck, SignatureCheck]> {
    const {
      oneIsEnough = false,
      acceptDenied = false,
      withoutPrivateKey = false,
      signal,
    } = fields(options, VERIFY, 'the options of verifyDual');
    const bits =
      (flag(oneIsEnough, 'oneIsEnough') ? ffi.KMIP_AGILITY_OPTION_ONE_IS_ENOUGH : 0) |
      (flag(acceptDenied, 'acceptDenied') ? ffi.KMIP_AGILITY_OPTION_ACCEPT_DENIED : 0) |
      (flag(withoutPrivateKey, 'withoutPrivateKey')
        ? ffi.KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY
        : 0);
    const [one, other] = two<KeySignature>(signatures, 'the signatures');
    const task = ffi.KMIP_AGILITY_TASK_VERIFY_DUAL;
    const done = await run(this.life, client, task, signal, (task, arena) => {
      task.set('options', bits);
      task.set('signatures_0', signatureToC(one, arena));
      task.set('signatures_1', signatureToC(other, arena));
      lendBytes(bytes(data, 'data'), task.get('data'), arena, 'data');
    });
    return done.checks;
  }

  /** `verifyDual` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  verifyDualSteps(
    version: Version,
    data: Uint8Array,
    signatures: readonly [KeySignature, KeySignature],
    options: Omit<VerifyDualOptions, 'signal'> = {},
  ): Steps<readonly [SignatureCheck, SignatureCheck]> {
    return new Steps(version, (by, signal) =>
      this.verifyDual(by, data, signatures, { ...options, signal }),
    );
  }

  /** The keys `client` sees, and of each, which policies it was made under, whether the rules would
   * allow it today and whether it is due to rotate. It only reads: `pageSize` keys in each *Locate*
   * (500), then a request for each key. It fails only if the keys cannot be listed. */
  async inventory(
    client: Client | AsyncPool,
    pageSize = 500,
    options: InventoryOptions = {},
  ): Promise<Inventory> {
    return await readInventory(this.life, client, pageSize, options);
  }

  /** `inventory` a request at a time, which the program sends with a client of KMIP `version`. From
   * 1.6.0 on. */
  inventorySteps(
    version: Version,
    pageSize = 500,
    options: Omit<InventoryOptions, 'signal'> = {},
  ): Steps<Inventory> {
    return new Steps(version, (by, signal) => this.inventory(by, pageSize, { ...options, signal }));
  }
}

function two<T>(value: unknown, what: string): readonly [T, T] {
  const given = list(value, what);
  if (given.length !== 2) throw new RangeError(`${what} are two, not ${given.length}`);
  for (const each of given) {
    if (typeof each !== 'object' || each === null) {
      throw new TypeError(`${what} are two objects, not ${kindOf(each)}`);
    }
  }
  return given as [T, T];
}

/** What `read` makes of each policy of a `kmip_agility_stored`, which is then freed. */
export function storedPolicies<T>(
  stored: Pointer,
  read: (policy: Policy, fingerprint: string | null) => T,
): T[] {
  const c = lib();
  try {
    return Array.from({ length: c.kmip_agility_stored_count(stored) }, (_, index) =>
      read(
        Policy.copyOf(c.kmip_agility_stored_policy(stored, index)!),
        readText(c.kmip_agility_stored_fingerprint(stored, index)),
      ),
    );
  } finally {
    c.kmip_agility_stored_free(stored);
  }
}

/** The verdict of the guard's: sent as written only when it says so; any other than filled is
 * refused, one this package does not know too. */
export function verdictOf(
  decision: Struct<typeof ffi.kmip_agility_decision>,
): Exclude<Verdict, string> | 'send' {
  const verdict = decision.get('verdict');
  if (verdict === ffi.KMIP_AGILITY_VERDICT_SEND) return 'send';
  if (verdict === ffi.KMIP_AGILITY_VERDICT_FILL) {
    return { fill: readItem([decision.get('message'), decision.get('message_len')])! };
  }
  const said = readText(decision.get('reason'));
  return {
    refuse: said ?? `kmipkit-agility: a verdict this package does not know (${verdict})`,
  };
}

/** The *Unique Identifier* of a key made, as the server wrote it; one that has no text is refused. */
export function identifierOf(identifier: Identifier | null | undefined): Identifier {
  if (!identifier || !bare(identifier)) {
    throw unknown('the server named the key it made with what is no identifier');
  }
  return identifier;
}
