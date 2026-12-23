// What holds something of the library, and what is read of what it gives.

import { Item } from 'kmipkit';
import type { Arena, ByValue, Memory, Pointer } from 'kmipkit/internal';
import {
  kindOf,
  Life,
  list,
  present,
  readBytes,
  readText,
  text,
  withArena,
  withArenaOff,
} from 'kmipkit/internal';

import { attempt, attemptOff } from './errors.ts';
import { lib } from './library.ts';

/**
 * An object of the library that is freed at once: by `dispose()`, by the end of the block of a
 * `using`, or some time after it is no longer used.
 */
export class Held {
  /** @internal */
  readonly life: Life;

  /** @internal */
  constructor(handle: Pointer, free: (handle: Pointer) => void, what: string) {
    this.life = new Life(
      this,
      handle,
      (freed) => {
        free(freed);
        return Promise.resolve();
      },
      what,
    );
  }

  /** Frees it, once the calls in progress that use it end: it cannot be used any more. Again, it
   * does nothing. */
  dispose(): void {
    void this.life.close();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }
}

/** Refuses a `value` of another class: the library would read its pointer as that of a `Class`. */
export function expect<T>(
  Class: abstract new (...given: never[]) => T,
  value: unknown,
  what: string,
): T {
  if (!(value instanceof Class)) {
    throw new TypeError(`${what} is a ${Class.name}, not ${kindOf(value)}`);
  }
  return value;
}

/** An option that is an array of `least` to `most` elements; none if it was not given. */
export function several(
  value: unknown,
  least: number,
  most: number,
  what: string,
): readonly unknown[] {
  if (!present(value)) return [];
  const given = list(value, what);
  if (given.length < least || given.length > most) {
    const wanted = least === most ? String(least) : `${String(least)} or ${String(most)}`;
    throw new RangeError(`${what} has ${wanted} elements, not ${String(given.length)}`);
  }
  return given;
}

/** What `call` puts in `out`, on this thread. */
export function made(call: (arena: Arena, out: Pointer, error: Pointer) => number): Pointer {
  return withArena((arena) => {
    const out = arena.cell('p');
    attempt(arena, (error) => call(arena, out.address, error));
    return out.get('value')!;
  });
}

/** The same, on a thread of the addon. */
export async function madeOff(
  call: (arena: Arena, out: Pointer, error: Pointer) => Promise<number>,
): Promise<Pointer> {
  return await withArenaOff(async (arena) => {
    const out = arena.cell('p');
    await attemptOff(arena, (error) => call(arena, out.address, error));
    return out.get('value')!;
  });
}

/** The text the library gave at `at`, which is then freed. */
export function ownedText(at: Pointer): string {
  try {
    return readText(at) ?? '';
  } finally {
    lib().kmip_agility_string_free(at);
  }
}

/** The texts of a `kmip_agility_strings`, which is then freed. */
export function ownedTexts(at: Pointer): string[] {
  try {
    return Array.from({ length: lib().kmip_agility_strings_count(at) }, (_, index) =>
      readText(lib().kmip_agility_strings_at(at, index))!,
    );
  } finally {
    lib().kmip_agility_strings_free(at);
  }
}

/** The item encoded at `at`, whose copy is erased: it may hold a key. */
export function readItem([at, length]: ByValue): Item | null {
  const copy = readBytes(at, length);
  if (copy === null) return null;
  try {
    return Item.decode(copy);
  } finally {
    copy.fill(0);
  }
}

/** `value` as a text for C, or null. */
export function optional(value: string | null | undefined, arena: Arena, what: string): Memory {
  return value === undefined || value === null ? null : arena.text(text(value, what));
}
