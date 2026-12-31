// Data that goes to the server in several requests, for what is not whole in memory:
// `client.encryptParts(...)`, `client.hashParts(...)` and the others.

import { inspect } from 'node:util';

import type { Response } from './core.ts';
import type { DecryptResponse, EncryptResponse } from './operations.ts';
import { long, text } from './values.ts';

/** The data of a request whose data goes in parts. */
export const NOTHING = new Uint8Array(0);

/** The class of a response. */
export type Made<R extends Response> = new (values: never) => R;

/** What carries the parts: a client, or one of an asynchronous pool. */
export interface Line {
  add(data: Uint8Array, unverified: boolean): Promise<Buffer>;
  addFile(path: string, partSize: bigint): Promise<void>;
  finish<R extends Response>(response: Made<R>): Promise<R>;
  /** Takes nothing more: at once, and whatever is under way. */
  shut(): void;
  close(): Promise<void>;
  readonly closed: boolean;
}

/** A piece of plaintext that nobody has verified: what `add` gives of a *Decrypt*.
 *
 * A server may give it before it looks at the tag, and if `finish` is refused all of it is false.
 * Without a tag (CBC, CTR) nothing ever says that it is right. Its text does not show it. From 2.0.0
 * on. */
export class Unverified {
  readonly #data: Buffer;

  /** @internal */
  constructor(data: Buffer) {
    this.#data = data;
  }

  /** The plaintext: to keep apart until `finish` ends well. Without a tag, nothing verifies it. */
  get unverifiedBytes(): Buffer {
    return this.#data;
  }

  toString(): string {
    return '<unverified>';
  }

  toJSON(): string {
    return this.toString();
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

/** The parts of a request: what the three classes share. */
export abstract class PartsOf<R extends Response> {
  /** @internal */
  protected readonly line: Line;
  readonly #response: Made<R>;

  /** @internal */
  constructor(line: Line, response: Made<R>) {
    this.line = line;
    this.#response = response;
    Object.defineProperty(this, 'line', { enumerable: false });
  }

  /** Runs what adds. Unless it ends well the parts are closed: with what comes after, the result
   * would be of other data.
   * @internal */
  protected async adding<T>(body: () => Promise<T>): Promise<T> {
    try {
      return await body();
    } catch (error) {
      this.line.shut();
      throw error;
    }
  }

  /** Sends the last part, and gives the answer of the operation: what was left of the output, and the
   * tag and the IV, the signature, the MAC, the digest or whether it is valid. Those are never
   * missing: if the server gives none, it is an error. */
  async finish(): Promise<R> {
    return await this.line.finish(this.#response);
  }

  /** Ends the parts, finished or not. Closing again does nothing. */
  async close(): Promise<void> {
    await this.line.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  /** Whether `close` was called. */
  get closed(): boolean {
    return this.line.closed;
  }
}

/** Data in parts of an operation that gives its result at the end.
 *
 *     await using parts = await client.hashParts({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
 *     for await (const block of blocks) await parts.add(block);
 *     const { data: digest } = await parts.finish();
 *
 * One part is always held back here. Meanwhile the client sends nothing else (one that
 * `pool.acquire()` gave may). What comes back is checked, and no part is ever sent twice, whatever
 * `Retry` says. What could not be added, for any reason, closes the parts: the data has to begin
 * again. From 2.0.0 on. */
export class Parts<R extends Response> extends PartsOf<R> {
  /** Adds data, of any length. The part before leaves. */
  async add(data: Uint8Array): Promise<void> {
    await this.adding(() => this.line.add(data, false));
  }

  /** Adds a file, from its beginning to its end, in parts of `partSize` bytes (from 16 to 16 MiB; 0:
   * 64 KiB), and finishes. */
  async file(source: string, partSize = 0): Promise<R> {
    await this.adding(async () => {
      await this.line.addFile(text(source, 'source'), long(partSize, 'uint64_t', 'partSize'));
    });
    return await this.finish();
  }
}

/** An *Encrypt* in parts. The ciphertext is what each `add` gave, one after another, and then the
 * `data` of `finish`, which has the IV and the tag too. For a file, `Envelope.sealFile` keeps them
 * together. The rest is as in `Parts`. From 2.0.0 on. */
export class EncryptParts extends PartsOf<EncryptResponse> {
  /** Adds data, of any length. The part before leaves, and what the server gave for it comes back:
   * often nothing, which is no sign of a failure. */
  async add(data: Uint8Array): Promise<Buffer> {
    return await this.adding(() => this.line.add(data, false));
  }
}

/** A *Decrypt* in parts, whose plaintext is not verified until `finish` ends well. The rest is as in
 * `Parts`. From 2.0.0 on. */
export class DecryptParts extends PartsOf<DecryptResponse> {
  /** Adds ciphertext, of any length. The part before leaves, and the plaintext the server gave for it
   * comes back. */
  async add(data: Uint8Array): Promise<Unverified> {
    return new Unverified(await this.adding(() => this.line.add(data, true)));
  }
}
