// What a KMS can do of a policy, as the library's JSON says it (docs/c/agility.md).

import type { Version } from 'kmipkit';
import type { Pointer } from 'kmipkit/internal';
import { milliseconds } from 'kmipkit/internal';

import { ownedText } from './held.ts';

/**
 * Whether a KMS can make the key of a recipe. `yes`: the verification made such a key on this
 * product, over this version of KMIP. `no`: the server does not say it can, that version of KMIP
 * does not have what the recipe asks, or the verification was refused such a key. `unknown`: nothing
 * says; or an answer of a newer library that this package does not know.
 */
export type Capability = 'yes' | 'no' | 'unknown';

/**
 * How a program answered to a check:
 *
 * - `checked`: it checked its KMSs.
 * - `no connections`: it registered no connection to check.
 * - `invalid`: it cannot read the policy, which is valid for the server (another version of the
 *   library).
 * - `unsupported`: it does not know how to check.
 * - `not connected`: the server knows the program, and it has no connection that listens now.
 * - `no answer`: it did not answer in time, or its connection ended.
 * - `failed`: it refused the question, its answer cannot be read, or it has no line in clients.yaml
 *   any more and was not asked.
 * - `other`: a state of a newer library that this package does not know.
 */
export type CheckState =
  | 'checked'
  | 'no connections'
  | 'invalid'
  | 'unsupported'
  | 'not connected'
  | 'no answer'
  | 'failed'
  | 'other';

/** What a check found of a recipe. */
export interface RecipeCheck {
  readonly recipe: string;
  readonly can: Capability;
  readonly why: string;
}

/** What a KMS can do of what a policy asks. What the server does not say is null. */
export interface KmsReport {
  readonly vendorIdentification: string | null;
  readonly serverName: string | null;
  readonly productName: string | null;
  readonly serverVersion: string | null;
  /** The version of KMIP of the connection. */
  readonly version: Version;
  /** The version of a product whose verification the recipes were compared with: the server's own may
   * be another. Null if the product is not recognised, or was not verified over this version of
   * KMIP. */
  readonly measured: { readonly product: string; readonly version: string } | null;
  /** In the policy's order. */
  readonly recipes: readonly RecipeCheck[];
  /** The library's JSON of it, as it was read: the document that every language gives. It is not
   * enumerated: the rest says the same. From 1.6.0 on. */
  readonly json: string;
}

/** One connection registered with `Store.checkWith`, checked. */
export interface KmsCheck {
  readonly name: string;
  /** Null if the KMS could not be asked: `error` says why. */
  readonly report: KmsReport | null;
  readonly error: string | null;
}

/** What a program answered to a check, or why there is no answer. */
export interface CheckOutcome {
  readonly state: CheckState;
  /** With `checked`, each connection apart; otherwise empty. */
  readonly connections: readonly KmsCheck[];
  /** With `invalid` and `failed`. */
  readonly why: string | null;
}

/** What one program answered to `CentralServer.check`. */
export interface CheckAnswer {
  /** The Common Name of its certificate. */
  readonly cn: string;
  /** The number of its connection, as in the server's status; null if it is not connected. */
  readonly connection: number | null;
  readonly outcome: CheckOutcome;
  /** Whether it did not answer, or one of its KMSs could not be asked or cannot make the key of a
   * recipe. A recipe not known, or a program without connections to check, is not trouble. */
  readonly hasTrouble: boolean;
  /** The library's JSON of it, as it was read: the document that every language gives. It is not
   * enumerated: the rest says the same. From 1.6.0 on. */
  readonly json: string;
}

/** A report as the library writes it. */
export interface ReportJson {
  kmip: string;
  vendor: string | null;
  server: string | null;
  product: string | null;
  server_version: string | null;
  measured: { product: string; version: string } | null;
  recipes: { recipe: string; can: string; why: string }[];
}

/** An answer as the library writes it. */
export interface AnswerJson {
  cn: string;
  connection: number | null;
  trouble: boolean;
  outcome: {
    state: string;
    why?: string;
    connections?: ({ name: string; error: string } | ({ name: string } & ReportJson))[];
  };
}

/** `value` if it is one of `known`, and otherwise `other`: a newer library may say more. */
export function word<T extends string>(value: string, known: readonly T[], other: T): T {
  return known.find((each) => each === value) ?? other;
}

/** `value`, with the JSON of what it was read from. */
export function withJson<T extends object>(value: T, from: unknown): T & { readonly json: string } {
  return Object.defineProperty(value, 'json', { value: written(from) }) as T & {
    readonly json: string;
  };
}

/** The report the library's JSON says. */
export function reportOf(value: ReportJson): KmsReport {
  const [major, minor] = value.kmip.split('.').map(Number) as [number, number];
  const report = {
    vendorIdentification: value.vendor,
    serverName: value.server,
    productName: value.product,
    serverVersion: value.server_version,
    version: (major << 8) | minor,
    measured:
      value.measured === null
        ? null
        : { product: value.measured.product, version: value.measured.version },
    recipes: value.recipes.map(({ recipe, can, why }) => ({
      recipe,
      can: word<Capability>(can, ['yes', 'no'], 'unknown'),
      why,
    })),
  };
  // In the answer of a program it has the name of its connection too.
  return withJson(report, { ...value, name: undefined });
}

const STATES = [
  'checked',
  'no connections',
  'invalid',
  'unsupported',
  'not connected',
  'no answer',
  'failed',
] as const;

/** The answers the library's JSON says. */
export function answersOf(value: readonly AnswerJson[]): CheckAnswer[] {
  return value.map((said) => {
    const { cn, connection, trouble, outcome } = said;
    const answer = {
      cn,
      connection,
      outcome: {
        state: word<CheckState>(outcome.state, STATES, 'other'),
        connections: (outcome.connections ?? []).map((kms) =>
          'error' in kms
            ? { name: kms.name, report: null, error: kms.error }
            : { name: kms.name, report: reportOf(kms), error: null },
        ),
        why: outcome.why ?? null,
      },
      hasTrouble: trouble,
    };
    return withJson(answer, said);
  });
}

/** `serial` goes up to 2^64 - 1, more than a number holds: from the text of the JSON. */
export function serials(name: string, value: unknown, context?: { source?: string }): unknown {
  return name === 'serial' && typeof value === 'number' ? BigInt(context!.source!) : value;
}

/** `value` as JSON for the library: each bigint, a `serial`, whole. */
export function written(value: unknown): string {
  const { rawJSON } = JSON as unknown as { rawJSON: (text: string) => unknown };
  return JSON.stringify(value, (_, each: unknown) =>
    typeof each === 'bigint' ? rawJSON(String(each)) : each,
  );
}

/** The JSON the library gave at `at`, read; its text is freed. */
export function ownedJson<T>(at: Pointer): T {
  return JSON.parse(ownedText(at), serials) as T;
}

/** How long to wait for answers. */
export function wait(value: unknown): bigint {
  return milliseconds(value, 'uint64_t', 'waitMs');
}
