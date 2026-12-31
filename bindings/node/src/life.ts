// How an object that holds a handle of the library lives and ends.
//
// - Closing waits until no call is in progress, and a call that starts after
//   it fails: the handle is never freed under a call.
// - The handle is freed once, whoever closes it, and however many times: every
//   `close` ends when it is freed.
// - An object that is collected without having been closed has its handle freed
//   then, on a thread of the addon; when the process ends, the system does it.
//   When that is, nobody knows: a program closes what it opens.
// - A call made again from a function the library is running for the first one
//   (a transport, a request hook, a handler) fails, instead of waiting for
//   itself for ever.

import { AsyncLocalStorage } from 'node:async_hooks';

import { StateError } from './errors.ts';
import type { Pointer } from './native.ts';

const forgotten = new FinalizationRegistry<() => unknown>((free) => {
  free();
});

/** Refuses what a program in JavaScript gives to `new` of a class it does not make so. */
function ofLibrary(handle: unknown, what: string): void {
  if (typeof handle !== 'bigint') {
    throw new TypeError(
      `the ${what} is not made with new, but with a static function of its class`,
    );
  }
}

/** A handle freed on this thread, at once: of an item, a profile... */
export class Owned {
  #handle: Pointer | null;
  readonly #free: (handle: Pointer) => void;
  readonly #what: string;

  constructor(owner: object, handle: Pointer, free: (handle: Pointer) => void, what: string) {
    ofLibrary(handle, what);
    this.#handle = handle;
    this.#free = free;
    this.#what = what;
    forgotten.register(
      owner,
      () => {
        free(handle);
      },
      this,
    );
  }

  /** The handle, for a call that ends before anything else runs, or that keeps the owner alive. */
  get handle(): Pointer {
    if (this.#handle === null) throw new StateError(`the ${this.#what} was disposed of`);
    return this.#handle;
  }

  /** Whether it was taken or freed. */
  get gone(): boolean {
    return this.#handle === null;
  }

  /** The handle, which is of whoever takes it from now on. */
  take(): Pointer {
    const handle = this.handle;
    this.#handle = null;
    forgotten.unregister(this);
    return handle;
  }

  /** Frees it now; nothing if it was freed. */
  dispose(): void {
    if (this.#handle !== null) this.#free(this.take());
  }
}

interface Inside {
  readonly lives: ReadonlySet<Life>;
  running: boolean;
}

/** The objects that wait for what runs: the calls in whose context (`native.ts`) it runs. */
const inside = new AsyncLocalStorage<Inside>();

/** Where nothing waits for what runs. Not `exit` of the storage: in Node.js 22 what runs is inside
 * again after its first `await`. */
const nobodyWaits: Inside = { lives: new Set(), running: false };

/** The functions the library calls for an object, which live as long as it does although they refer
 * to it: the library's side does not keep them. */
export const keptBy = new WeakMap<object, unknown>();

/** A handle whose calls wait: of a client, a pool, a listener... */
export class Life {
  #handle: Pointer | null;
  #calls = 0;
  #closing: Promise<void> | undefined;
  #drained: (() => void) | undefined;
  readonly #free: (handle: Pointer) => Promise<unknown>;
  readonly #what: string;
  readonly #of: Life | undefined;

  /** `free` frees the handle and what was given with it. It must not refer to `owner`, which
   * would never be collected. `of` is what the owner was taken from, whose thread it shares: a
   * function that one waits for, the other waits for too. */
  constructor(
    owner: object,
    handle: Pointer,
    free: (handle: Pointer) => Promise<unknown>,
    what: string,
    of?: Life,
  ) {
    ofLibrary(handle, what);
    this.#handle = handle;
    this.#free = free;
    this.#what = what;
    this.#of = of;
    // Its calls may outlast it: what waits for them does not refer to it.
    // One that cannot be freed then has nobody to tell.
    forgotten.register(owner, () => this.close().catch(() => undefined), this);
  }

  get closed(): boolean {
    return this.#closing !== undefined;
  }

  /** The handle, for a call on this thread that never waits. */
  get handle(): Pointer {
    if (this.#handle === null || this.#closing !== undefined) {
      throw new StateError(`the ${this.#what} is closed`);
    }
    return this.#handle;
  }

  /** What `body` counts of the handle, also while it closes: 0 once it is freed. */
  count(body: (handle: Pointer) => number): number {
    return this.#handle === null ? 0 : body(this.#handle);
  }

  /** Whether this is called from a function that a call of this object is waiting for. */
  get inside(): boolean {
    const now = inside.getStore();
    return now?.running === true && (now.lives.has(this) || now.lives.has(this.#of!));
  }

  /** Fails if this is called from a function that a call of this object is waiting for. */
  outside(): void {
    if (this.inside) {
      throw new StateError(
        `the ${this.#what} is waiting for the function that calls it: it can be used again when ` +
          'that function ends',
        'ERR_KMIP_REENTRANT',
      );
    }
  }

  /** Runs `body`, a call that uses the handle, which is not freed until it ends. */
  async use<T>(body: (handle: Pointer) => Promise<T>): Promise<T> {
    this.outside();
    const handle = this.handle;
    const release = this.hold();
    try {
      return await this.during(() => body(handle));
    } finally {
      release();
    }
  }

  /** The handle is not freed until what this returns is called, once. */
  hold(): () => void {
    this.#calls += 1;
    return () => {
      this.#calls -= 1;
      if (this.#calls === 0) this.#drained?.();
    };
  }

  /** Runs `body`, during which a function of the program may run that must not wait for this. */
  async during<T>(body: () => T | Promise<T>): Promise<T> {
    const outer = inside.getStore();
    const lives = new Set<Life>(outer?.running === true ? outer.lives : []);
    lives.add(this);
    if (this.#of !== undefined) lives.add(this.#of);
    const now: Inside = { lives, running: true };
    try {
      return await inside.run(now, body);
    } finally {
      now.running = false;
    }
  }

  /** The handle, and how it is freed with what was given with it: both are of whoever takes them, and
   * to the program it is closed from now on. */
  take(): { handle: Pointer; free: () => Promise<unknown> } {
    this.outside();
    const { handle } = this;
    if (this.#calls > 0) throw new StateError(`the ${this.#what} is in use`);
    this.#handle = null;
    this.#closing = Promise.resolve();
    forgotten.unregister(this);
    const free = this.#free;
    return { handle, free: () => free(handle) };
  }

  /** Closes it once the calls in progress end. From a function that one of them waits for, it
   * rejects: it would wait for itself. */
  async close(): Promise<void> {
    this.outside();
    this.#closing ??= this.#end();
    await this.#closing;
  }

  /** Runs `body`, which must not wait, with the handle, also while this waits for the calls in
   * progress to free it; nothing once it is being freed. */
  whileOpen(body: (handle: Pointer) => unknown): void {
    if (this.#handle !== null) body(this.#handle);
  }

  /** `close` from such a function: it does not wait for the call that waits for it. */
  closeInside(): void {
    this.#closing ??= this.#end();
    this.#closing.catch(() => undefined);
  }

  async #end(): Promise<void> {
    if (this.#calls > 0) {
      await new Promise<void>((resolve) => {
        this.#drained = resolve;
      });
    }
    const handle = this.#handle!;
    this.#handle = null;
    forgotten.unregister(this);
    await this.#free(handle);
  }
}

/** The words of every language for a trace that throws. */
export const TRACE = 'a trace failed; the call goes on';

/** Runs a function of the program that the library only tells something: nothing waits for it, so it
 * may use what called it. What it throws is a warning of the process, and goes no further. `what` is
 * its name, or, for one every language has (a trace), the whole of the words they share. */
export function tell<A extends unknown[]>(
  what: string,
  body: (...given: A) => unknown,
  ...given: A
) {
  const failed = (error: unknown) => {
    const said = what.includes(' failed') ? what : `${what} failed`;
    const reason = reasonOf(error);
    // Node.js writes both as they are, and the reason may quote the server: it stays on its line.
    process.emitWarning(`${said}: ${onOneLine(reason)}`, {
      type: 'KmipkitWarning',
      detail: stackOf(error).replace(reason, onOneLine).split('\n').map(onOneLine).join('\n'),
    });
  };
  // The warning too: a listener of the process hears it where it was made.
  inside.run(nobodyWaits, () => {
    try {
      const returned = body(...given);
      if (returned instanceof Promise) returned.catch(failed);
    } catch (error) {
      failed(error);
    }
  });
}

/** The stack of what was thrown, if it is a text: `Error.prepareStackTrace` makes it anything. */
function stackOf(error: unknown): string {
  try {
    const stack: unknown = error instanceof Error ? error.stack : undefined;
    return typeof stack === 'string' ? stack : '';
  } catch {
    return '';
  }
}

const SHORT: Readonly<Record<string, string>> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' };

/** `text` with each character that could break or hide a line escaped, as the library writes it. */
function onOneLine(text: string): string {
  return text.replace(
    /[\p{Cc}\u2028\u2029]/gu,
    (each) => SHORT[each] ?? `\\u{${each.codePointAt(0)!.toString(16)}}`,
  );
}

/** The text of what was thrown, as C can have it. */
export function reasonOf(error: unknown): string {
  let said: string;
  try {
    said = String(error instanceof Error ? error.message || error.name : error);
  } catch {
    said = 'an error without a text';
  }
  return said.replaceAll('\0', ' ').toWellFormed();
}

/** One at a time, in the order they came. */
export class Turns {
  #last: Promise<unknown> = Promise.resolve();

  async take<T>(body: () => Promise<T>): Promise<T> {
    const before = this.#last;
    const { promise, resolve } = Promise.withResolvers<void>();
    this.#last = promise;
    await before;
    try {
      return await body();
    } finally {
      resolve();
    }
  }
}
