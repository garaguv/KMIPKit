// Finding a row by the exact value of an encrypted column: a second column
// holds a keyed fingerprint of the value. docs/blind-index.md says what it
// reveals and when not to use it.

import type { Client } from './client.ts';
import { keepingNow } from './convert.ts';
import { Envelope } from './envelope.ts';
import { attempt } from './errors.ts';
import * as ffi from './ffi.ts';
import { takeBuffer, takeText } from './item.ts';
import { Owned } from './life.ts';
import type { Pointer } from './native.ts';
import { lib, off } from './native.ts';
import { bytes } from './values.ts';

/**
 * The fingerprints of one column: an HMAC-SHA-256 of each value, always the same for the same value.
 *
 *     const context = Buffer.from('customers.iban');
 *     const sealedKey = await BlindIndex.newKey(envelope, client, context); // once, and kept
 *     const ibans = await BlindIndex.open(envelope, client, sealedKey, context);
 *     ibans.fingerprint('ES9121000418450200051332');
 *
 * **Equal values are seen as equal** by whoever reads the table, and how often each appears: a column
 * of few possible values must not have one. The KMS is asked only by `newKey`, `bindKey` and
 * `open`, and less than each says if the envelope reuses its data keys or keeps them in its cache.
 */
export class BlindIndex {
  readonly #owned: Owned;

  /** @internal */
  constructor(handle: Pointer) {
    this.#owned = new Owned(
      this,
      handle,
      (freed) => {
        lib().kmip_blind_index_free(freed);
      },
      'blind index',
    );
  }

  /** A new random key for the fingerprints of the column that `context` names, as `customers.iban`,
   * sealed by `envelope` with one *Encrypt* of `client`: it opens for that column alone. The program
   * keeps it, and every program that uses the column needs the same: if it is lost, every fingerprint
   * must be computed again. `Envelope.rewrap` moves it to another KMS key, and the fingerprints do not
   * change. For a key of no column, `newKeyForAnyColumn`. */
  static async newKey(envelope: Envelope, client: Client, context: Uint8Array): Promise<Buffer> {
    // In JavaScript nothing else says it, and without it the key was of any column in 1.x.
    if ((context as Uint8Array | null | undefined) == null)
      throw new TypeError(
        'context is required: give the name of the column, or call BlindIndex.newKeyForAnyColumn',
      );
    const bound = bytes(context, 'context');
    return await Envelope.within(envelope, client, (keep) => {
      const out = keep.struct(ffi.kmip_buffer);
      // Its length with its copy: the program may grow its buffer before the call.
      const [c, cl] = [keep.bytes(bound), bound.length];
      return {
        call: (given, of, error) =>
          off().kmip_blind_index_new_key(given, of, c, cl, out.address, error),
        read: () => takeBuffer(out),
      };
    });
  }

  /** A new random key that opens for any column, as those of 1.5: for one that several columns share,
   * or that a program older than 1.6.0 reads. For any other, `newKey`. From 2.0.0 on. */
  static async newKeyForAnyColumn(envelope: Envelope, client: Client): Promise<Buffer> {
    return await Envelope.within(envelope, client, (keep) => {
      const out = keep.struct(ffi.kmip_buffer);
      return {
        call: (given, of, error) =>
          off().kmip_blind_index_new_key_for_any_column(given, of, out.address, error),
        read: () => takeBuffer(out),
      };
    });
  }

  /** The key `sealedKey`, of no column or already of the one `context` names, sealed again for that
   * column alone, with one *Decrypt* and one *Encrypt* of `client`. **The fingerprints do not
   * change.** One key that several columns share gives one for each. From 1.6.0 on. */
  static async bindKey(
    envelope: Envelope,
    client: Client,
    sealedKey: Uint8Array,
    context: Uint8Array,
  ): Promise<Buffer> {
    const [sealed, bound] = [bytes(sealedKey, 'sealedKey'), bytes(context, 'context')];
    return await Envelope.within(envelope, client, (keep) => {
      const [s, sl, c, cl] = [keep.bytes(sealed), sealed.length, keep.bytes(bound), bound.length];
      const out = keep.struct(ffi.kmip_buffer);
      return {
        call: (given, of, error) =>
          off().kmip_blind_index_bind_key(given, of, s, sl, c, cl, out.address, error),
        read: () => takeBuffer(out),
      };
    });
  }

  /** The index of one column, with one *Decrypt* of `client`. `sealedKey` is what `newKey` gave, and
   * `context` names the column, as `customers.iban`: equal values of columns with different contexts
   * have different fingerprints, and the key of another column does not open. The envelope and the
   * client are not needed after this. An `Integrity` if it is not such a key. A key of no column opens
   * for any, and a line of the logs says so: `openBound` takes none. */
  static async open(
    envelope: Envelope,
    client: Client,
    sealedKey: Uint8Array,
    context: Uint8Array,
  ): Promise<BlindIndex> {
    return await opened(envelope, client, sealedKey, context, (...given) =>
      off().kmip_blind_index_open(...given),
    );
  }

  /** The index with a key that is of the column `context` names, and no other: one of no column, as
   * every key before 1.6.0, is an `Integrity` until `bindKey` binds it. From 1.6.0 on. */
  static async openBound(
    envelope: Envelope,
    client: Client,
    sealedKey: Uint8Array,
    context: Uint8Array,
  ): Promise<BlindIndex> {
    return await opened(envelope, client, sealedKey, context, (...given) =>
      off().kmip_blind_index_open_bound(...given),
    );
  }

  /** The fingerprint of a value, a string being its UTF-8: 64 hexadecimal digits in lower case; null
   * for null. Upper case, accents and spaces count: write a value in one way before this, when it is
   * stored and when it is looked for. No request is sent. */
  fingerprint<T extends string | Uint8Array | null>(value: T): T extends null ? null : string;
  fingerprint(value: string | Uint8Array | null): string | null {
    if (value === null) return null;
    const index = this.#owned.handle;
    const isText = typeof value === 'string';
    if (isText && !value.isWellFormed()) {
      throw new RangeError('the value is not valid Unicode text');
    }
    const given = isText ? Buffer.from(value) : bytes(value, 'value');
    try {
      return keepingNow((keep) => {
        const out = keep.cell('p');
        const at = keep.bytes(given);
        attempt(keep, (error) =>
          lib().kmip_blind_index_fingerprint(index, at, given.length, out.address, error),
        );
        return takeText(out.get('value'));
      });
    } finally {
      if (isText) given.fill(0);
    }
  }

  /** Frees the index and erases its key. */
  dispose(): void {
    this.#owned.dispose();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }
}

/** The index that one of the two functions of C gives. */
async function opened(
  envelope: Envelope,
  client: Client,
  sealedKey: Uint8Array,
  context: Uint8Array,
  open: ReturnType<typeof off>['kmip_blind_index_open'],
): Promise<BlindIndex> {
  const [sealed, bound] = [bytes(sealedKey, 'sealedKey'), bytes(context, 'context')];
  return await Envelope.within(envelope, client, (keep) => {
    const [s, sl, c, cl] = [keep.bytes(sealed), sealed.length, keep.bytes(bound), bound.length];
    const out = keep.cell('p');
    return {
      call: (given, of, error) => open(given, of, s, sl, c, cl, out.address, error),
      read: () => new BlindIndex(out.get('value')!),
    };
  });
}
