// Policies, and the keys that sign them.

import type { Client, Item, Version } from 'kmipkit';
import { QueryFunction, QueryRequest } from 'kmipkit';
import type { Arena, Memory, Pointer } from 'kmipkit/internal';
import { bytes, list, number, readText, text } from 'kmipkit/internal';

import type { KmsReport, ReportJson } from './checks.ts';
import { ownedJson, reportOf } from './checks.ts';
import { expect, Held, made, ownedText } from './held.ts';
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

  /** `policy`, the text of a policy, with its signature as its last line. */
  sign(policy: string): string {
    const given = text(policy, 'the policy');
    return ownedText(
      made((arena, out, error) =>
        lib().kmip_agility_signing_key_sign(this.life.handle, arena.text(given), out, error),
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

  /** Whether the server of `client` can make the key of each recipe, as far as can be known without
   * making one: a *Query* is sent and nothing else, and the policy is not applied. The *Query* passes
   * the client's request hook, as any other request. If it fails, that is the client's own error; an
   * answer that cannot be read is an `AgilityError`. */
  async check(client: Client): Promise<KmsReport> {
    // Nothing is sent for a policy that was disposed of; one disposed of
    // meanwhile is checked to the end.
    const { handle } = this.life;
    const release = this.life.hold();
    try {
      const answer = await client.sendRaw(new QueryRequest({ queryFunctions: Policy.CHECK_ASKS }));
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
