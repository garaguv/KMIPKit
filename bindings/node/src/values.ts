// What is given to the library, checked before it crosses.
//
// C would take a number out of range modulo 2**n and a text with a zero byte
// cut short at it, and JavaScript would make a number of almost anything.
// Each value is checked against the C type it becomes, and a mistake is a
// `TypeError` or a `RangeError` that names the field. Neither says the value
// of a text or of bytes, which may be a secret.

import { addAbortListener } from 'node:events';

import type { Encoding } from './constants.ts';

const RANGES = {
  int32_t: [-(2n ** 31n), 2n ** 31n - 1n],
  int64_t: [-(2n ** 63n), 2n ** 63n - 1n],
  uint16_t: [0n, 2n ** 16n - 1n],
  uint32_t: [0n, 2n ** 32n - 1n],
  uint64_t: [0n, 2n ** 64n - 1n],
  size_t: [0n, 2n ** 53n - 1n],
} as const;

/** The integer types of C that a value is checked against. */
export type IntegerType = keyof typeof RANGES;

/** `signal` of the options of a call, checked. */
export function checkSignal(signal: unknown): void {
  if (signal !== undefined && signal !== null && !(signal instanceof AbortSignal)) {
    throw new TypeError(`signal is an AbortSignal, not ${kindOf(signal)}`);
  }
}

/** Calls `stop` when `signal` is aborted, whatever its other listeners do; what it gives ends that. */
export function whenAborted(signal: AbortSignal | null | undefined, stop: () => void): () => void {
  let waiting = true;
  const listening = signal ? addAbortListener(signal, () => waiting && stop()) : null;
  return () => {
    waiting = false;
    listening?.[Symbol.dispose]();
  };
}

/** What a value is, for the message of an error that says what it is not. */
export function kindOf(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'object') {
    const name = value.constructor?.name;
    return name && name !== 'Object' ? name : 'an object';
  }
  return typeof value;
}

function inRange(value: unknown, type: IntegerType, what: string): bigint {
  let whole: bigint;
  if (typeof value === 'bigint') {
    whole = value;
  } else if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new RangeError(`${what} is a whole number, not ${value}`);
    if (!Number.isSafeInteger(value)) {
      throw new RangeError(`${what}: ${value} is not exact as a number: give a bigint`);
    }
    whole = BigInt(value);
  } else {
    throw new TypeError(`${what} is a whole number, not ${kindOf(value)}`);
  }
  const [low, high] = RANGES[type];
  if (whole < low || whole > high) {
    throw new RangeError(`${what} must be from ${low} to ${high}, not ${whole}`);
  }
  return whole;
}

/** `value` as an integer of C that a number holds exactly. */
export function number(value: unknown, type: Exclude<IntegerType, `${string}64_t`>, what: string) {
  return Number(inRange(value, type, what));
}

/** `value` as an integer of C of 64 bits. */
export function long(value: unknown, type: 'int64_t' | 'uint64_t', what: string): bigint {
  return inRange(value, type, what);
}

/** `value`, a time in milliseconds, as an integer of C of 64 bits. A fraction goes away from zero: a
 * short time is not none, and a negative one goes on being so. */
export function milliseconds(value: unknown, type: 'int64_t' | 'uint64_t', what: string): bigint {
  const given = typeof value === 'number' && Number.isFinite(value);
  return inRange(given ? Math.sign(value) * Math.ceil(Math.abs(value)) : value, type, what);
}

/** How long a call waits for a connection, for C: there 0 is not given, not to wait is a number of its
 * own (`KMIP_NO_WAIT`), and any other negative is no limit. */
export function poolWait(value: unknown, what: string): bigint {
  const wait = milliseconds(value, 'int64_t', what);
  if (wait === 0n) return -(2n ** 63n);
  return wait < 0n ? -1n : wait;
}

/** A time for C, where 0 is one not given: undefined here. A 0 here would fail at once. */
export function limit(value: unknown, what: string): bigint {
  const given = milliseconds(value, 'int64_t', what);
  if (given === 0n) {
    throw new RangeError(
      `${what} cannot be 0: it would fail at once. Not given is the default, and a negative ` +
        'number is no limit',
    );
  }
  return given;
}

/** How much of an unread answer C keeps: there 0 is not given and a negative number is nothing. */
export function kept(value: unknown, what: string): bigint {
  const given = inRange(value, 'int64_t', what);
  if (given < 0n) throw new RangeError(`${what} cannot be negative: 0 keeps nothing`);
  return given === 0n ? -1n : given;
}

/** A version of KMIP for C, where 0 is one not given: undefined here. */
export function spoken(value: unknown, what: string): number {
  if (!present(value)) return 0;
  const given = number(value, 'uint32_t', what);
  if (given === 0) {
    throw new RangeError(`${what} is a Version, or not given to ask the server which`);
  }
  return given;
}

/** `value` as a `bool` of C: only `true` or `false`. */
export function flag(value: unknown, what: string): boolean {
  if (typeof value !== 'boolean') {
    throw new TypeError(`${what} is true or false, not ${kindOf(value)}`);
  }
  return value;
}

/** `value` as a text of C: without a zero byte, and with an UTF-8 form. */
export function text(value: unknown, what: string): string {
  if (typeof value !== 'string') throw new TypeError(`${what} is a string, not ${kindOf(value)}`);
  if (value.includes('\0')) throw new RangeError(`${what} cannot hold a zero byte`);
  if (!value.isWellFormed())
    throw new RangeError(`${what} has half of a character (a lone surrogate)`);
  return value;
}

/** `value` as bytes: a `Buffer` or another `Uint8Array`. */
export function bytes(value: unknown, what: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${what} is a Buffer or a Uint8Array, not ${kindOf(value)}`);
  }
  return value;
}

/** `value` as a list, copied: it is read once, whatever its getters do. */
export function list(value: unknown, what: string): readonly unknown[] {
  if (!Array.isArray(value)) throw new TypeError(`${what} is an array, not ${kindOf(value)}`);
  return [...(value as unknown[])];
}

/** Whether an option was given. Any other value that JavaScript takes for false is checked as every
 * value is: `requestHook: false` is a mistake, not a client without a hook. */
export function present<T>(value: T | null | undefined): value is T {
  return value !== undefined && value !== null;
}

/** The encoding with this number of C; null for `KMIP_ENCODING_UNKNOWN`. */
export const knownEncoding = (number: number): Encoding | null =>
  number === 0xffffffff ? null : number;

/** `value` as a function. */
export function callable<T>(value: T, what: string): T {
  if (typeof value !== 'function')
    throw new TypeError(`${what} is a function, not ${kindOf(value)}`);
  return value;
}

/** `value` as an object of options that has only fields of `known`: a name
 * that is not one of them is a mistake that would be passed over. `gone` says
 * of those that 2.0.0 took away what to write now. */
export function fields<T extends object>(
  value: T | null | undefined,
  known: ReadonlySet<string>,
  what: string,
  gone: Readonly<Record<string, string>> = {},
): T {
  if (value === undefined || value === null) return {} as T;
  if (typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${what} is an object, not ${kindOf(value)}`);
  }
  for (const name of Object.keys(value)) {
    if (known.has(name)) continue;
    if (Object.hasOwn(gone, name)) {
      throw new TypeError(`${what}.${name} is gone from 2.0.0 on: ${gone[name]}`);
    }
    throw new TypeError(`${what} has no field ${name}`);
  }
  return value;
}

/** `clientId` as C has it: `client_id`. */
export function snake(name: string): string {
  return name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
}

/** `client_id` as Node has it: `clientId`. */
export function camel(name: string): string {
  return name.replace(/_([a-z0-9])/g, (_, letter: string) => letter.toUpperCase());
}
