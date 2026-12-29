// The library's logs, given to a function of the program.

import { LogLevel } from './constants.ts';
import { check, constantName, hintInNode } from './errors.ts';
import { tell } from './life.ts';
import type { Callback, Pointer } from './native.ts';
import { callback, lib, readText } from './native.ts';
import { callable, kindOf } from './values.ts';

/** How detailed the logs are: from only the failures to each message, as text without its
 * secrets. */
export type Level = 'error' | 'warn' | 'info' | 'debug' | 'trace';

/** A line of the logs. */
export interface LogLine {
  readonly level: Level;
  /** The part of the library that says it: `'kmipkit::client'`, `'kmipkit::pool'`... */
  readonly target: string;
  /** What it says. Never a secret (keys, passwords, the data of cryptographic operations); it does
   * have host names and the identifiers and names of objects. */
  readonly text: string;
}

/** What comes before the hint in the line of a failure. */
const HINT = '; hint: ';

let current: Callback | undefined;

type LogSet = (level: number, function_: Pointer | null, user: Pointer | null) => unknown;

/** The `kmip_log_set` of the other libraries of KMIPKit in the program, and whether the program said
 * anything, for one that is loaded later. */
const others: LogSet[] = [];
let said: LogLevel | undefined;

/** The logs of another library of KMIPKit go where those of this one do, from now on. */
export function logsToo(set: LogSet): void {
  others.push(set);
  if (said !== undefined) set(said, current?.function ?? null, current?.user ?? null);
}

const named = (level: number): Level =>
  (constantName(LogLevel, level)?.toLowerCase() ?? 'trace') as Level;

/** The line of a failure with its hint, if it has one, in the names of Node; the rest as it is: it
 * may be the server's words. The first `; hint: ` of such a line is the library's: it escapes those
 * of the server. */
function lineText(level: number, text: string): string {
  const at = level === LogLevel.ERROR ? text.indexOf(HINT) : -1;
  return at < 0 ? text : text.slice(0, at) + HINT + hintInNode(text.slice(at + HINT.length));
}

function set(level: LogLevel, log: ((line: LogLine) => void) | null): void {
  const made =
    log === null
      ? undefined
      : callback('kmip_log_function', (of: number, target: Pointer, text: Pointer) => {
          tell('the function of the logs', log, {
            level: named(of),
            target: readText(target) ?? '',
            text: lineText(of, readText(text) ?? ''),
          });
        });
  try {
    check(lib().kmip_log_set(level, made?.function ?? null, made?.user ?? null), null);
  } catch (error) {
    made?.release();
    throw error;
  }
  for (const set of others) set(level, made?.function ?? null, made?.user ?? null);
  said = level;
  // When they return, no line is being written any more for what was set before.
  current?.release();
  current = made;
}

/**
 * Turns the library's logs on: each line, from `level` up, goes to `log`, or to the standard error if
 * none is given.
 *
 *     enableLogging('debug', ({ level, target, text }) => logger[level]({ target }, text));
 *
 * The logs are off by default. Without changing the program, the environment variable
 * `KMIPKIT_LOG=debug` turns them on to the standard error, and `KMIPKIT_LOG_FILE` to a file; what
 * this function sets wins over both. Nothing waits for `log`. They are of the whole process: once the
 * worker thread that turned them on ends, their lines go nowhere.
 */
export function enableLogging(level: Level = 'debug', log?: (line: LogLine) => void): void {
  const number =
    typeof level === 'string'
      ? (LogLevel as Readonly<Record<string, LogLevel>>)[level.toUpperCase()]
      : undefined;
  if (number === undefined || number === LogLevel.OFF) {
    const said = typeof level === 'string' ? JSON.stringify(level) : kindOf(level);
    throw new RangeError(`a level is error, warn, info, debug or trace, not ${said}`);
  }
  set(number, log === undefined ? toStderr : callable(log, 'the function of the logs'));
}

function toStderr({ level, target, text }: LogLine): void {
  process.stderr.write(`${level.toUpperCase()} ${target}: ${text}\n`);
}

/** Turns the library's logs off, whoever turned them on. */
export function disableLogging(): void {
  set(LogLevel.OFF, null);
}

/** The level the library's logs are at now, or null if they are off, which they are unless the
 * program or the environment turned them on. */
export function loggingLevel(): Level | null {
  const level = lib().kmip_log_level();
  return level === LogLevel.OFF ? null : named(level);
}
