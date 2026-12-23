// Fields of a database sealed with an envelope (docs/node/field-encryption.md).

import type { Envelope } from './envelope.ts';
import type { Pool } from './pool.ts';
import { kindOf, text } from './values.ts';

abstract class Encrypted {
  readonly #envelope: Envelope;
  readonly #pool: Pool;
  protected readonly context: string;

  /** The values of one column. `context` says where they live, such as `customers.iban`: a value
   * copied to a column of another context does not open there (`Integrity`). Each value takes a client
   * of `pool`; the envelope and the pool are the program's to close, once nothing uses them. */
  constructor(envelope: Envelope, pool: Pool, context: string) {
    this.#envelope = envelope;
    this.#pool = pool;
    this.context = text(context, 'context');
  }

  protected sealed(value: Uint8Array): Promise<Buffer> {
    const context = Buffer.from(this.context);
    return this.#pool.use((client) => this.#envelope.seal(client, value, context));
  }

  protected opened(value: Uint8Array): Promise<Buffer> {
    const context = Buffer.from(this.context);
    return this.#pool.use((client) => this.#envelope.open(client, value, context));
  }
}

/** Bytes, sealed in a binary column. */
export class EncryptedBytes extends Encrypted {
  /** Seals a value to store; null stays null. */
  async seal<T extends Uint8Array | null>(value: T): Promise<T extends null ? null : Buffer>;
  async seal(value: Uint8Array | null): Promise<Buffer | null> {
    return value === null ? null : await this.sealed(value);
  }

  /** Opens a value that was stored; null stays null. */
  async open<T extends Uint8Array | null>(value: T): Promise<T extends null ? null : Buffer>;
  async open(value: Uint8Array | null): Promise<Buffer | null> {
    return value === null ? null : await this.opened(value);
  }
}

/** A text, sealed in a text column in base64, as the other languages of KMIPKit store it. No error of
 * it has the value. */
export class EncryptedString extends Encrypted {
  /** Seals a value to store; null stays null. */
  async seal<T extends string | null>(value: T): Promise<T extends null ? null : string>;
  async seal(value: string | null): Promise<string | null> {
    if (value === null) return null;
    if (typeof value !== 'string') {
      throw new TypeError(`${this.context}: the value is a string, not ${kindOf(value)}`);
    }
    if (!value.isWellFormed()) {
      throw new RangeError(`${this.context}: the value is not valid Unicode text`);
    }
    const data = Buffer.from(value);
    try {
      return (await this.sealed(data)).toString('base64');
    } finally {
      data.fill(0);
    }
  }

  /** Opens a value that was stored; null stays null. */
  async open<T extends string | null>(value: T): Promise<T extends null ? null : string>;
  async open(value: string | null): Promise<string | null> {
    if (value === null) return null;
    if (typeof value !== 'string') {
      throw new TypeError(`${this.context}: the stored value is a string, not ${kindOf(value)}`);
    }
    // `Buffer.from` passes over what is not base64.
    const sealed = Buffer.from(value, 'base64');
    if (sealed.toString('base64') !== value) {
      throw new RangeError(`${this.context}: the stored value is not base64`);
    }
    const opened = await this.opened(sealed);
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(opened);
    } catch {
      throw new RangeError(`${this.context}: the value is not valid Unicode text`);
    } finally {
      opened.fill(0);
    }
  }
}
