// What the server applies to every request without being asked: its Constraints
// and its defaults. They change what a check gets, so they are looked at before
// the first one, whatever the suites, and again at the end: a run must not leave
// others, and whoever reads a failure must know that it may be theirs. It only
// reads (docs/decisions/0082).
//
// The counterpart of verifications/runners/rust/src/settings.rs.

import type { Client, Response } from 'kmipkit';
import { Item, KmipError, QueryFunction, ResultReason, Status, Tag, tagName } from 'kmipkit';

import type { Config } from './harness.ts';
import { enumName, hexadecimal, transportConnect, Way } from './harness.ts';

/** A part of an answer could not be read: the flexible way keeps it apart, and then the rest is not all
 * there is. */
export class Unread extends Error {}

/** What the answer has, if it is something and nothing was left unread. */
function some(answer: Response, had: Item | null): Item | null {
  if (answer.unreadAttributes.length > 0) {
    throw new Unread('a part of the answer could not be read');
  }
  return had !== null && had.length > 0 ? had : null;
}

/** The constraints of the server; null if it has none. */
export async function constraints(client: Client): Promise<Item | null> {
  const answer = await client.getConstraints();
  return some(answer, answer.constraints);
}

/** The defaults of the server; null if it says none. */
export async function defaults(client: Client): Promise<Item | null> {
  const queryFunctions = [QueryFunction.QUERY_DEFAULTS_INFORMATION];
  const answer = await client.query({ queryFunctions });
  return some(answer, answer.defaultsInformation);
}

type Found =
  /** The server says that it has none. */
  | { readonly is: 'none' }
  /** In words, to be shown, and whole, to be compared and never shown. */
  | { readonly is: 'some'; readonly words: string; readonly whole: Buffer }
  /** The server has no such function, or no version of the run has it. */
  | { readonly is: 'no function' }
  /** Nobody knows, and why. */
  | { readonly is: 'unreadable'; readonly why: string };

/** The constraints and the defaults, at one moment. */
export type Settings = readonly (readonly [what: string, found: Found])[];

/** What the screen and the report say of them. */
export interface Told {
  /** What may change the results, or did change during the run. */
  warnings: string[];
  /** That they were looked at, and there is nothing to warn of. */
  notes: string[];
}

/** Asks the server, in the newest version of the run that has each. */
export async function look(configs: readonly Config[]): Promise<Settings> {
  return [
    ['constraints', await lookAt(configs, constraints)],
    ['defaults', await lookAt(configs, defaults)],
  ];
}

/** Before the checks. */
export function before(settings: Settings): Told {
  const told: Told = { warnings: [], notes: [] };
  for (const [what, found] of settings) {
    if (found.is === 'none') {
      told.notes.push(
        `The server says that it has no ${what} of its own: it was asked before the checks.`,
      );
    } else if (found.is === 'no function') {
      told.notes.push(
        `The server has no way to say its ${what}: it was asked before the checks. If it has ` +
          'any, a failure may be theirs.',
      );
    } else if (found.is === 'some') {
      told.warnings.push(
        `The server has ${what} of its own: ${found.words}. They apply to what this program ` +
          'asks too: the server may refuse a request or fill it in, so a failure may be theirs.',
      );
    } else {
      told.warnings.push(
        `Nobody knows whether the server has ${what} of its own: they could not be read ` +
          `(${found.why}). If it has, a failure may be theirs.`,
      );
    }
  }
  return told;
}

/** After the checks: one warning for each that is not what it was. What was not known before cannot be
 * compared. */
export function changed(was: Settings, now: Settings): string[] {
  return was.flatMap(([what, one], index) => {
    const other = now[index]![1];
    if (one.is === 'no function' || one.is === 'unreadable') return [];
    if (one.is === 'none' && other.is === 'none') return [];
    if (one.is === 'some' && other.is === 'some' && one.whole.equals(other.whole)) return [];
    return [
      `The ${what} of the server are not those of before the run. Before: ${wordsOf(one)}. ` +
        `Now: ${wordsOf(other)}. If nobody else changed them, put them back by hand.`,
    ];
  });
}

function wordsOf(found: Found): string {
  if (found.is === 'none') return 'none';
  if (found.is === 'some') return found.words;
  if (found.is === 'no function') return 'the server no longer says';
  return `they could not be read (${found.why})`;
}

async function lookAt(
  configs: readonly Config[],
  read: (client: Client) => Promise<Item | null>,
): Promise<Found> {
  const versions = [...new Set(configs.map(({ version }) => version))].sort((a, b) => b - a);
  for (const version of versions) {
    // Over the first transport of the version.
    const { transport } = configs.find((config) => config.version === version)!;
    let why: string | null = '';
    for (const way of [Way.STANDARD, Way.FLEXIBLE]) {
      try {
        await using client = await transportConnect(transport, version, way);
        const had = await read(client);
        if (had === null) return { is: 'none' };
        return { is: 'some', words: [...had].map(words).join('; '), whole: had.encode() };
      } catch (error) {
        if (error instanceof Unread) why = error.message;
        else if (!(error instanceof KmipError)) throw error;
        else if (error.isNotInVersion) {
          why = null;
          break;
        } else if (
          error.kind === Status.SERVER &&
          (error.resultReason === ResultReason.OPERATION_NOT_SUPPORTED ||
            error.resultReason === ResultReason.FEATURE_NOT_SUPPORTED)
        ) {
          return { is: 'no function' };
        } else why = error.message || 'no details';
      }
    }
    if (why !== null) return { is: 'unreadable', why };
  }
  return { is: 'no function' };
}

/** A constraint, or a default, in words: the types of object and the attributes. The names of the groups,
 * and the values that may say something of somebody, are not in them. */
function words(one: Item): string {
  const several = one.child(Tag.OBJECT_TYPES)?.children(Tag.OBJECT_TYPE) ?? [];
  const types = [...one.children(Tag.OBJECT_TYPE), ...several];
  const groups = one.child(Tag.OBJECT_GROUPS);
  const attributes = [...(one.child(Tag.ATTRIBUTES) ?? [])];
  let text = types.map(nameOf).join(', ') || 'every type of object';
  if (groups !== null) text += ` in ${groups.length} object groups`;
  if (attributes.length > 0) text += ` (${attributes.map(attribute).join(', ')})`;
  return text;
}

/** The name of the value of an enumeration. */
function nameOf(item: Item): string {
  return enumName(item.tag, item.getEnumeration() ?? 0);
}

/** An attribute, with its value only if it says nothing of anybody. */
function attribute(one: Item): string {
  const name = tagName(one.tag) ?? hexadecimal(one.tag, 6);
  if (one.tag === Tag.CRYPTOGRAPHIC_ALGORITHM) return `${name} ${nameOf(one)}`;
  if (one.tag === Tag.CRYPTOGRAPHIC_LENGTH) return `${name} ${one.getInteger()}`;
  if (one.tag === Tag.SENSITIVE || one.tag === Tag.EXTRACTABLE) {
    return `${name} ${one.getBoolean()}`;
  }
  return `${name}, whose value is not shown`;
}
