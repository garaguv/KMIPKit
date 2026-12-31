// What goes wrong in a call of kmipkit-agility.

import type { ErrorValues, Identifier } from 'kmipkit';
import type { Arena, Pointer } from 'kmipkit/internal';
import { constantName, ffi, readStruct, readText } from 'kmipkit/internal';

import { lib } from './library.ts';
import { namedFromC } from './migration.ts';

/** What is left in the server, as an error of the core has it. */
export type Left = ErrorValues['left'][number];

/** What kind of failure an `AgilityError` is: the same numbers in every language. */
export const AgilityStatus = {
  /** A server profile that does not exist, or a setting that cannot be used. */
  CONFIGURATION: 1,
  /** A request that cannot be made in the KMIP version asked for, such as a recipe's attribute that
   * version does not have. */
  INVALID_REQUEST: 5,
  /** The guard refused: no policy in force has the recipe, or its policy is deprecated. */
  REFUSED: 14,
  /** An argument that cannot be used. */
  INVALID_ARGUMENT: 100,
  /** What the library, or this package, did not expect, such as an answer of a newer library. */
  INTERNAL: 101,
  /** A policy that cannot be read or is not valid; a signed policy whose signature is missing, of a
   * key not trusted, or wrong. */
  INVALID_POLICY: 120,
  /** A file that cannot be read. */
  IO: 121,
  /** A key that cannot be read, or a signature that cannot be made. */
  SIGNATURE: 122,
  /** A store's source could not give its policies the first time. */
  UNAVAILABLE: 123,
  /** `deprecate` or `restore` could not write the new version; or `checkWithServer` has no
   * answers. */
  FAILED: 124,
  /** No *Active* key has the name; if a *Pre-Active* one has, the message has its identifier. */
  NOT_FOUND: 125,
  /** More than one *Active* key has the name; or, in `Guard.keyOrCreate`, more than one object and none
   * is *Active*. `AgilityError.several` has them. */
  SEVERAL: 126,
  /** The key is not what the recipe says (from 1.6.0 on, *Sensitive* and not *Extractable* too), or
   * its mark names another recipe. */
  NOT_AS_RECIPE: 127,
  /** The server did not say something that has to be known, or says what cannot be. */
  NOT_KNOWN: 128,
  /** The new key could not protect data, for the dates it takes from the old one. */
  EXPIRED: 129,
  /** There are keys of a migration that did not end: `AgilityError.unfinished` says which. */
  UNFINISHED: 131,
  /** The server does not re-encrypt without giving the plaintext to the program, which did not allow
   * it (`throughTheClient`). */
  PLAINTEXT_NEEDED: 132,
  /** What the server encrypted again is not the data, or cannot be decrypted: keep the old data. */
  WRONG_DATA: 133,
  /** The two signatures are not what was asked for: `AgilityError.checks` says what each is. */
  NOT_VERIFIED: 134,
  /** `Guard.keyOrCreate` stopped after its *Create*, which was done or may have been:
   * `AgilityError.left` says what is in the server, `during` what did not go well, and `mayRepeat`
   * whether to make the call again; `cause` is the error of the request that failed, if it is one. From
   * 2.0.0 on. */
  INTERRUPTED: 135,
} as const;
export type AgilityStatus = (typeof AgilityStatus)[keyof typeof AgilityStatus] | (number & {});

/** The keys of a migration that `Guard.migrate` does not go on with. Each is as the server wrote it: an
 * `Id.reference` if as a *Reference* of KMIP 3.0. */
export interface Unfinished {
  /** The *Active* one that has the name; null if none has it. */
  readonly named: Identifier | null;
  /** Those the new ones replace, which **have the data and are not to be destroyed**; empty if they
   * are not known. */
  readonly replaced: readonly Identifier[];
  /** The new ones, which wait for the name. */
  readonly waiting: readonly Identifier[];
}

/** What a signature is. Only `VALID` is good. */
export const SignatureState = {
  /** The server says it is valid. */
  VALID: 1,
  /** The server says it is not. */
  INVALID: 2,
  /** The policies refuse its key or its parameters; the server was not asked. */
  DENIED: 3,
  /** Not known: the server did not say, no policy is in force, a key of the pair is *Compromised*;
   * or an answer of a newer library that this package does not know. */
  UNKNOWN: 4,
} as const;
export type SignatureState = (typeof SignatureState)[keyof typeof SignatureState];

/** What `Guard.verifyDual` found of one signature. */
export interface SignatureCheck {
  readonly state: SignatureState;
  /** Why it is denied or unknown; otherwise empty. */
  readonly why: string;
}

/** What an `AgilityError` has besides its status and its message. */
export interface AgilityErrorFields {
  line?: number;
  column?: number;
  key?: string;
  unfinished?: Unfinished | null;
  checks?: readonly [SignatureCheck, SignatureCheck] | null;
  several?: readonly Identifier[];
  during?: number | null;
  mayRepeat?: boolean;
  left?: readonly Left[];
}

/**
 * A call of kmipkit-agility failed: its `status`, and for a policy that cannot be read, where in its
 * text. What a request to the KMS fails with is not one of these but the `KmipError` of the client.
 */
export class AgilityError extends Error {
  /** What kind of failure. */
  readonly status: AgilityStatus;
  /** The same by its name: `KMIP_AGILITY_INVALID_POLICY`. */
  readonly code: string;
  /** The line of the policy, from 1; 0 if none. */
  readonly line: number;
  /** The column, from 1; 0 if none. */
  readonly column: number;
  /** The key of the policy it is in (`rules[2].allow`), or `''`. */
  readonly key: string;
  /** With `UNFINISHED`, the keys; null otherwise. */
  readonly unfinished: Unfinished | null;
  /** With `NOT_VERIFIED`, what each signature is; null if they were not looked at (one key or one
   * signature twice, or two keys of the same algorithm and length). */
  readonly checks: readonly [SignatureCheck, SignatureCheck] | null;
  /** With `SEVERAL`, the objects that have the name. From 2.0.0 on. */
  readonly several: readonly Identifier[];
  /** With `INTERRUPTED`, the operation that did not go well (`Operation`); null otherwise. From 2.0.0
   * on. */
  readonly during: number | null;
  /** With `INTERRUPTED`, whether to make the same call again can make nothing twice. From 2.0.0 on. */
  readonly mayRepeat: boolean;
  /** What the call made and is in the server, or may be: with `INTERRUPTED`, and with `SEVERAL` if
   * `Guard.keyOrCreate` made one of the keys. From 2.0.0 on. */
  readonly left: readonly Left[];

  constructor(status: AgilityStatus, message: string, fields: AgilityErrorFields = {}) {
    super(message);
    this.status = status;
    this.code = `KMIP_AGILITY_${constantName(AgilityStatus, status) ?? `STATUS_${status}`}`;
    this.line = fields.line ?? 0;
    this.column = fields.column ?? 0;
    this.key = fields.key ?? '';
    this.unfinished = fields.unfinished ?? null;
    this.checks = fields.checks ?? null;
    this.several = fields.several ?? [];
    this.during = fields.during ?? null;
    this.mayRepeat = fields.mayRepeat ?? false;
    this.left = fields.left ?? [];
  }

  static {
    Object.defineProperty(AgilityError.prototype, 'name', {
      value: 'AgilityError',
      configurable: true,
      writable: true,
    });
  }
}

/** The error of something this package does not know how to read. */
export function unknown(what: string): AgilityError {
  return new AgilityError(AgilityStatus.INTERNAL, `kmipkit-agility: ${what}`);
}

/** What the library says of each signature: any number this package does not know, also that of one
 * nobody looked at, is `UNKNOWN`. */
export function checksOf(
  numbers: readonly [number, number],
  whys: readonly [string | null, string | null],
): readonly [SignatureCheck, SignatureCheck] {
  const one = (index: 0 | 1): SignatureCheck => ({
    state:
      Object.values(SignatureState).find((state) => state === numbers[index]) ??
      SignatureState.UNKNOWN,
    why: whys[index] ?? '',
  });
  return [one(0), one(1)];
}

/** A copy of the `kmip_left` at `at`. */
export function leftAt(at: Pointer): Left {
  const left = readStruct(ffi.kmip_left, at);
  return {
    object: left.get('has_object') ? namedFromC(left.get('object')) : null,
    name: readText(left.get('name')),
    objectType: left.get('object_type'),
    sure: left.get('sure'),
    why: readText(left.get('why')) ?? '',
  };
}

/** Which of the failures told to a task is the reason of its error, 1 being the last. */
const causes = new WeakMap<AgilityError, number>();
export const causeOf = (error: AgilityError): number => causes.get(error) ?? 0;

function errorOf(status: number, error: Pointer | null): AgilityError {
  if (error === null) return new AgilityError(status, `kmipkit-agility: status ${status}`);
  const c = lib();
  const identifierAt = (at: Pointer | null): Identifier | null =>
    at === null ? null : namedFromC(readStruct(ffi.kmip_id, at));
  const keys = (read: (error: Pointer, index: number) => Pointer | null): Identifier[] => {
    const found: Identifier[] = [];
    for (let its; (its = identifierAt(read(error, found.length))) !== null;) found.push(its);
    return found;
  };
  const numbers = [c.kmip_agility_error_check(error, 0), c.kmip_agility_error_check(error, 1)] as [
    number,
    number,
  ];
  const left: Left[] = [];
  for (let its; (its = c.kmip_agility_error_left(error, left.length)) !== null;) {
    left.push(leftAt(its));
  }
  const made = new AgilityError(status, readText(c.kmip_agility_error_message(error)) ?? '', {
    line: c.kmip_agility_error_line(error),
    column: c.kmip_agility_error_column(error),
    key: readText(c.kmip_agility_error_key(error)) ?? '',
    unfinished:
      status === AgilityStatus.UNFINISHED
        ? {
            named: identifierAt(c.kmip_agility_error_named(error)),
            replaced: keys(c.kmip_agility_error_replaced),
            waiting: keys(c.kmip_agility_error_waiting),
          }
        : null,
    checks: numbers.some((number) => number !== 0)
      ? checksOf(numbers, [
          readText(c.kmip_agility_error_check_why(error, 0)),
          readText(c.kmip_agility_error_check_why(error, 1)),
        ])
      : null,
    several: keys(c.kmip_agility_error_several),
    during: c.kmip_agility_error_during(error) || null,
    mayRepeat: c.kmip_agility_error_may_repeat(error),
    left,
  });
  causes.set(made, c.kmip_agility_error_cause(error));
  return made;
}

function check(status: number, error: Pointer | null): void {
  try {
    if (status !== 0) throw errorOf(status, error);
  } finally {
    if (error !== null) lib().kmip_agility_error_free(error);
  }
}

/** Makes a call that says how it went, on this thread. */
export function attempt(arena: Arena, call: (error: Pointer) => number): void {
  const error = arena.cell('p');
  const status = call(error.address);
  check(status, error.get('value'));
}

/** The same, on a thread of the addon. */
export async function attemptOff(
  arena: Arena,
  call: (error: Pointer) => Promise<number>,
): Promise<void> {
  const error = arena.cell('p');
  const status = await call(error.address);
  check(status, error.get('value'));
}
