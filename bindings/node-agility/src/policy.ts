// Policies, and the keys that sign them.

import type { Call, Client, Item, Version } from 'kmipkit';
import {
  AsyncPool,
  Attributes,
  CreateKeyPairRequest,
  CreateRequest,
  QueryFunction,
  QueryRequest,
} from 'kmipkit';
import type { Arena, Memory, Pointer, Struct } from 'kmipkit/internal';
import {
  bytes,
  checkSignal,
  list,
  number,
  present,
  readText,
  text,
  throwIfCancelled,
  withArena,
} from 'kmipkit/internal';

import type { KmsReport, ReportJson } from './checks.ts';
import { ownedJson, reportOf } from './checks.ts';
import { attempt, unknown } from './errors.ts';
import * as ffi from './ffi.ts';
import { expect, Held, made, ownedText, readItem } from './held.ts';
import { lib } from './library.ts';

/** `pem` read by `read`, whose copy is erased. */
function fromPem(
  read: (pem: Memory, length: number, out: Memory, error: Memory) => number,
  pem: string | Uint8Array,
): Pointer {
  const given = typeof pem === 'string' ? Buffer.from(pem) : bytes(pem, 'a key in PEM');
  try {
    return made((arena, out, error) => read(arena.bytes(given), given.length, out, error));
  } finally {
    if (typeof pem === 'string') given.fill(0);
  }
}

/** A public key that signed policies are checked with. */
export class TrustedKey extends Held {
  /** The public key in `pem`. */
  constructor(pem: string | Uint8Array) {
    super(
      fromPem(lib().kmip_agility_trusted_key_from_pem, pem),
      (key) => lib().kmip_agility_trusted_key_free(key),
      'trusted key',
    );
  }
}

/** A private key that signs policies, of any algorithm OpenSSL signs with. */
export class SigningKey extends Held {
  /** The private key in `pem`. A `Buffer` that the program erases once this returns leaves no copy
   * behind (the library erases its own); a string cannot be erased. */
  constructor(pem: string | Uint8Array) {
    super(
      fromPem(lib().kmip_agility_signing_key_from_pem, pem),
      (key) => lib().kmip_agility_signing_key_free(key),
      'signing key',
    );
  }

  /** `policy`, the text of a policy, with its signature as its last line. A key that signs a digest
   * signs the SHA-256. */
  sign(policy: string): string {
    const given = text(policy, 'the policy');
    return ownedText(
      made((arena, out, error) =>
        lib().kmip_agility_signing_key_sign(this.life.handle, arena.text(given), out, error),
      ),
    );
  }

  /** As `sign`, with the digest named `digest`: `'sha256'`, `'sha384'`, `'sha512'`, `'sha3-256'`,
   * `'sha3-384'`, `'sha3-512'` or `'sm3'`; `null` for a key that signs the text itself (Ed25519,
   * ML-DSA). `AgilityError` with `SIGNATURE` for any other, or if the key does not sign that way.
   * From 1.4.0 on. */
  signWith(policy: string, digest: string | null): string {
    const given = text(policy, 'the policy');
    const named = digest === null ? null : text(digest, 'the digest');
    return ownedText(
      made((arena, out, error) =>
        lib().kmip_agility_signing_key_sign_with(
          this.life.handle,
          arena.text(given),
          named === null ? null : arena.text(named),
          out,
          error,
        ),
      ),
    );
  }
}

/** The keys of a call, which are not freed until `release`. */
export interface Lent {
  readonly array: Memory;
  readonly count: number;
  release(): void;
}

/** `keys` as an array of C in `arena`. */
export function lend(keys: readonly TrustedKey[] | null | undefined, arena: Arena): Lent {
  const given = list(keys ?? [], 'the keys that sign policies').map(
    (key) => expect(TrustedKey, key, 'a key that signs policies').life,
  );
  const handles = given.map((life) => life.handle);
  const holds = given.map((life) => life.hold());
  return {
    array: handles.length === 0 ? null : arena.array('p', handles),
    count: handles.length,
    release: () => {
      for (const release of holds) release();
    },
  };
}

/** The same of the keys of an option: none if they are not given, and a `RangeError` if they are an
 * empty array, which would ask for no signature. */
export function lendSigners(
  keys: readonly TrustedKey[] | null | undefined,
  what: string,
  arena: Arena,
): Lent {
  const given = present(keys) ? (list(keys, what) as readonly TrustedKey[]) : null;
  if (given?.length === 0) {
    throw new RangeError(`${what} is empty: to ask for no signature, leave it out`);
  }
  return lend(given, arena);
}

/** The request of a kind of key; any that is neither a key nor a pair is an error. */
export function keyRequestOf(
  c: Struct<typeof ffi.kmip_agility_key_request>,
): CreateRequest | CreateKeyPairRequest {
  const attributes = (at: Pointer | null, length: number) => {
    const items = length === 0 ? null : readItem([at, length]);
    return items === null ? null : new Attributes(...items);
  };
  const common = attributes(c.get('attributes'), c.get('attributes_len'));
  const kind = c.get('kind');
  if (kind === ffi.KMIP_AGILITY_KEY_OBJECT) {
    return new CreateRequest({ objectType: c.get('object_type'), attributes: common });
  }
  if (kind !== ffi.KMIP_AGILITY_KEY_PAIR) {
    throw unknown(`a kind of key request this package does not know (${kind})`);
  }
  return new CreateKeyPairRequest({
    commonAttributes: common,
    privateKeyAttributes: attributes(
      c.get('private_key_attributes'),
      c.get('private_key_attributes_len'),
    ),
    publicKeyAttributes: attributes(
      c.get('public_key_attributes'),
      c.get('public_key_attributes_len'),
    ),
  });
}

/** What a recipe of a policy says (`Policy.recipe`). */
export interface Recipe {
  readonly name: string;
  /** What it makes and the attributes it sets, as the request that makes it: a *Create*, or a
   * *Create Key Pair* for a pair. As written: it has no name nor the mark of the policies, which
   * `Guard.keyRequest` adds. */
  readonly makes: CreateRequest | CreateKeyPairRequest;
  /** Its `rotate_every`, in seconds: how old a key may be before `Guard.rotateIfDue` rotates it;
   * `null` if it is never due. */
  readonly rotateEverySeconds: number | null;
}

/**
 * A policy, read and checked (docs/agility/policy-format.md): what may be sent, and how each key of
 * a recipe is made. It does not change once read.
 */
export class Policy extends Held {
  /** What `checkAnswer` reads of a *Query*. */
  static readonly CHECK_ASKS: readonly QueryFunction[] = Object.freeze([
    QueryFunction.QUERY_OPERATIONS,
    QueryFunction.QUERY_OBJECTS,
    QueryFunction.QUERY_SERVER_INFORMATION,
  ]);

  readonly name: string;
  /** The first 16 hexadecimal digits of the SHA-256 of the text it was read from, signature
   * included. */
  readonly version: string;
  readonly serial: bigint;
  /** Whether it says `deprecated: true`. */
  readonly deprecated: boolean;
  /** The names of its recipes. */
  readonly recipes: readonly string[];

  /** @internal */
  constructor(handle: Pointer) {
    super(handle, (policy) => lib().kmip_agility_policy_free(policy), 'policy');
    const c = lib();
    this.name = readText(c.kmip_agility_policy_name(handle))!;
    this.version = readText(c.kmip_agility_policy_version(handle))!;
    this.serial = c.kmip_agility_policy_serial(handle);
    this.deprecated = c.kmip_agility_policy_deprecated(handle);
    this.recipes = Array.from({ length: c.kmip_agility_policy_recipe_count(handle) }, (_, index) =>
      readText(c.kmip_agility_policy_recipe_name(handle, index))!,
    );
  }

  /** Reads and checks the policy in `yaml`. An `AgilityError` with `INVALID_POLICY` says the line,
   * the column and the key of the problem. */
  static fromYaml(yaml: string): Policy {
    const given = text(yaml, 'the policy');
    return new Policy(
      made((arena, out, error) =>
        lib().kmip_agility_policy_from_yaml(arena.text(given), out, error),
      ),
    );
  }

  /** Reads and checks the policy in the file `path`, on this thread, as `readFileSync` would. */
  static fromFile(path: string): Policy {
    const given = text(path, 'the path of a policy');
    return new Policy(
      made((arena, out, error) =>
        lib().kmip_agility_policy_from_file(arena.text(given), out, error),
      ),
    );
  }

  /** Reads and checks the policy in `yaml`, which must be signed by one of `keys`. */
  static fromSignedYaml(yaml: string, keys: readonly TrustedKey[]): Policy {
    const given = text(yaml, 'the policy');
    return new Policy(
      made((arena, out, error) => {
        const lent = lend(keys, arena);
        try {
          return lib().kmip_agility_policy_from_signed_yaml(
            arena.text(given),
            lent.array,
            lent.count,
            out,
            error,
          );
        } finally {
          lent.release();
        }
      }),
    );
  }

  /** A copy of one that is lent. @internal */
  static copyOf(lent: Pointer): Policy {
    return new Policy(lib().kmip_agility_policy_clone(lent)!);
  }

  /** What its recipe `name` says; `null` if it does not have it. From 1.4.0 on. */
  recipe(name: string): Recipe | null {
    const { handle } = this.life;
    const of = text(name, 'the recipe');
    if (!this.recipes.includes(of)) return null;
    return withArena((arena) => {
      const request = arena.struct(ffi.kmip_agility_key_request);
      const every = arena.cell('U');
      attempt(arena, (error) =>
        lib().kmip_agility_policy_recipe(
          handle,
          arena.text(of),
          request.address,
          every.address,
          error,
        ),
      );
      try {
        const seconds = Number(every.get('value'));
        return {
          name: of,
          makes: keyRequestOf(request),
          rotateEverySeconds: seconds === 0 ? null : seconds,
        };
      } finally {
        lib().kmip_agility_key_request_free(request.address);
      }
    });
  }

  /** This policy limited by `floor`: the floor's rules come first and are always applied, with
   * `floor/` before their names, then this policy's own. The floor's recipes are not used, and of a
   * deprecated policy only the floor is left. `AgilityError` with `INVALID_POLICY` if a recipe of
   * this policy breaks a rule of the floor. From 1.4.0 on. */
  under(floor: Policy): Policy {
    const limit = expect(Policy, floor, 'the floor').life.handle;
    return new Policy(
      made((_, out, error) => lib().kmip_agility_policy_under(this.life.handle, limit, out, error)),
    );
  }

  /** Whether the server of `client`, a client or a pool, can make the key of each recipe, as far as can be known without
   * making one: a *Query* is sent and nothing else, and the policy is not applied. The *Query* passes
   * the client's request hook, as any other request. If it fails, that is the client's own error; an
   * answer that cannot be read is an `AgilityError`. `call` is what the *Query* is sent with (from
   * 1.4.0 on); its `signal` is looked at before it is sent, and cancels it if it is of a pool. */
  async check(client: Client | AsyncPool, call: Call = {}): Promise<KmsReport> {
    const { signal, ...rest } = call;
    checkSignal(signal);
    throwIfCancelled(signal);
    // Nothing is sent for a policy that was disposed of; one disposed of
    // meanwhile is checked to the end.
    const { handle } = this.life;
    const release = this.life.hold();
    try {
      const query = new QueryRequest({ queryFunctions: Policy.CHECK_ASKS });
      const answer = await client.sendRaw(query, client instanceof AsyncPool ? call : rest);
      return report(handle, answer, client.version);
    } finally {
      release();
    }
  }

  /** The report of `check` from the answer of a server to a *Query* of `CHECK_ASKS` that the program
   * sent itself, with an `AsyncPool` for example: nothing is sent. `answer` is its payload, as
   * `sendRaw` of a client or of a pool gives it, and `version` that of KMIP it was asked over. One
   * that cannot be read is an `AgilityError`. */
  checkAnswer(answer: Item, version: Version): KmsReport {
    const { handle } = this.life;
    // `answer.encode` may be the program's, which may dispose of this.
    const release = this.life.hold();
    try {
      return report(handle, answer, version);
    } finally {
      release();
    }
  }
}

/** What `answer`, the payload of a *Query*, says of the policy at `policy`. */
function report(policy: Pointer, answer: Item, version: Version): KmsReport {
  const payload = answer.encode();
  const over = number(version, 'uint32_t', 'version');
  return reportOf(
    ownedJson<ReportJson>(
      made((arena, out, error) =>
        lib().kmip_agility_policy_report(
          policy,
          over,
          arena.bytes(payload),
          payload.length,
          out,
          error,
        ),
      ),
    ),
  );
}
