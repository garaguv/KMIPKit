// Envelope encryption: data sealed here with a key of its own, used once,
// that a key of the KMS protects. The KMS sees 32 bytes per message, never
// the data, and its key never leaves it. docs/envelope.md says what it is and
// what each setting costs.

import { Readable, Writable } from 'node:stream';

import { Client } from './client.ts';
import type { Keep } from './convert.ts';
import { identifier, idPointer, keeping, keepingNow } from './convert.ts';
import type { Id } from './core.ts';
import { attempt, attemptOff, errorFrom, KmipError } from './errors.ts';
import * as ffi from './ffi.ts';
import { takeBuffer } from './item.ts';
import { Life } from './life.ts';
import type { Pointer } from './native.ts';
import { callbacks, lib, off, readBytes, readStruct, readText, writeBytes } from './native.ts';
import {
  bytes,
  fields,
  flag,
  kindOf,
  list,
  long,
  milliseconds,
  number,
  present,
  text,
} from './values.ts';

/** What sealed data says of itself, read without the KMS. Nothing of it is authenticated until the
 * data is opened. */
export interface SealedInfo {
  /** The *Unique Identifier* of the KMS key it names. */
  readonly key: string;
  /** The size of its segments. */
  readonly segmentSize: number;
  /** The size of its header. */
  readonly headerSize: number;
  /** Its size, header included. */
  readonly sealedSize: number;
  /** The size of the data once opened. */
  readonly plaintextSize: number;
}

/** What `Envelope.rewrapFiles` did. */
export interface RewrapReport {
  /** How many files this run rewrapped. */
  readonly rewrapped: number;
  /** How many were already under the envelope's key. */
  readonly already: number;
  /** Each file that failed, in order, with its error (one given twice is here once, with its last);
   * it was left as it was, unless the error says that it was replaced. */
  readonly failed: ReadonlyMap<string, KmipError>;
}

/** What a stream is read from: a `Readable` of Node.js, a `ReadableStream` of the web, or any
 * iterable of bytes, asynchronous or not. */
export type ByteSource =
  Readable | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | Iterable<Uint8Array>;

/** What a stream is written to: a `Writable` of Node.js or a `WritableStream` of the web. */
export type ByteTarget = Writable | WritableStream<Uint8Array>;

/** What an envelope does besides sealing with its key and opening what it sealed. */
export interface EnvelopeOptions {
  /** Other KMS keys it opens (and rewraps) data of: older ones, after a rotation. */
  accept?: readonly (string | Id)[] | undefined;
  /** Whether it opens data sealed with any KMS key the client may use. Off by default: whoever can
   * write sealed data then chooses the key it is opened with. */
  acceptAnyKey?: boolean | undefined;
  /** The suite of what it seals: 1, the default, or 2, for a program that must use approved
   * cryptography (docs/fips.md). From 1.5.0 on. */
  suite?: number | undefined;
  /** The size of the segments it seals, 16 bytes to 16 MiB; 64 KiB by default. */
  segmentSize?: number | undefined;
  /** Seals up to `messages` messages with one data key, within `ms` milliseconds and up to the bytes
   * of `reuseDataKeyBytes`. Off by default; zero for either turns it off. */
  reuseDataKey?: { messages: number | bigint; ms: number } | undefined;
  /** How many bytes of data one data key of `reuseDataKey` seals: 1 GiB by default. */
  reuseDataKeyBytes?: number | bigint | undefined;
  /** Keeps up to `entries` data keys the KMS opened, each for at most `ms` milliseconds. Off by
   * default; zero for either turns it off. */
  cacheDataKeys?: { entries: number; ms: number } | undefined;
}
const OPTIONS: ReadonlySet<string> = new Set([
  'accept',
  'acceptAnyKey',
  'suite',
  'segmentSize',
  'reuseDataKey',
  'reuseDataKeyBytes',
  'cacheDataKeys',
]);

/** Sets something of an envelope that no call is using. */
type Setting = (envelope: Pointer, keep: Keep, error: Pointer) => number;

const accept = (key: string | Id): Setting => {
  const given = identifier(key, 'key');
  return (envelope, keep, error) =>
    lib().kmip_envelope_accept(envelope, idPointer(given, keep, 'key'), error);
};
const acceptAnyKey = (): Setting => (envelope, _, error) =>
  lib().kmip_envelope_accept_any_key(envelope, error);
const suite = (which: number): Setting => {
  const given = number(which, 'uint32_t', 'suite');
  return (envelope, _, error) => lib().kmip_envelope_set_suite(envelope, given, error);
};
const segmentSize = (size: number): Setting => {
  const given = number(size, 'uint32_t', 'segmentSize');
  return (envelope, _, error) => lib().kmip_envelope_set_segment_size(envelope, given, error);
};
const reuseDataKey = (messages: number | bigint, ms: number): Setting => {
  const count = long(messages, 'uint64_t', 'messages');
  const time = milliseconds(ms, 'uint64_t', 'ms');
  return (envelope, _, error) =>
    lib().kmip_envelope_set_reuse_data_key(envelope, count, time, error);
};
const reuseDataKeyBytes = (size: number | bigint): Setting => {
  const given = long(size, 'uint64_t', 'reuseDataKeyBytes');
  return (envelope, _, error) =>
    lib().kmip_envelope_set_reuse_data_key_bytes(envelope, given, error);
};
const cacheDataKeys = (entries: number, ms: number): Setting => {
  const count = number(entries, 'size_t', 'entries');
  const time = milliseconds(ms, 'uint64_t', 'ms');
  return (envelope, _, error) =>
    lib().kmip_envelope_set_cache_data_keys(envelope, count, time, error);
};

/**
 * Seals and opens data with a KMS key.
 *
 *     const envelope = new Envelope(key);
 *     const context = Buffer.from('users.iban');
 *     const sealed = await envelope.seal(client, data, context);
 *     const opened = await envelope.open(client, sealed, context);
 *
 * The context is bytes of the caller's, not stored, that must be the same to open. Data that was
 * changed, or a context or KMS key that is another, is an `Integrity`. It opens only with its own key
 * and those given to `accept`: the identifier in the data is not trusted. One envelope serves any
 * number of calls at once, each with its own client (a `Pool` gives them).
 */
export class Envelope {
  /** The size of the segments unless `segmentSize` says another: 64 KiB. */
  static readonly SEGMENT_SIZE: number = ffi.KMIP_ENVELOPE_SEGMENT_SIZE;
  /** The smallest size `segmentSize` takes: 16 bytes. */
  static readonly MIN_SEGMENT_SIZE: number = ffi.KMIP_ENVELOPE_MIN_SEGMENT_SIZE;
  /** The largest size `segmentSize` takes: 16 MiB. */
  static readonly MAX_SEGMENT_SIZE: number = ffi.KMIP_ENVELOPE_MAX_SEGMENT_SIZE;
  /** How many bytes a reused data key seals unless `reuseDataKeyBytes` says another number: 1 GiB. */
  static readonly REUSE_BYTES: number = ffi.KMIP_ENVELOPE_REUSE_BYTES;
  /** The most messages one data key seals, whatever `reuseDataKey` is told: 2^32. */
  static readonly MAX_REUSE_MESSAGES: number = ffi.KMIP_ENVELOPE_MAX_REUSE_MESSAGES;
  /** The most bytes one reused data key seals, whatever `reuseDataKeyBytes` is told: 1 TiB. */
  static readonly MAX_REUSE_BYTES: number = ffi.KMIP_ENVELOPE_MAX_REUSE_BYTES;

  /** The *Unique Identifier* of the KMS key it seals with, as the constructor was given it. From
   * 1.4.0 on. */
  readonly key: string | Id;
  readonly #life: Life;
  readonly #running = new Set<Promise<unknown>>();
  #setting: Promise<unknown> = Promise.resolve();

  /** An envelope that seals with the KMS key `key` (its *Unique Identifier*: an AES key, *Active*,
   * that may *Encrypt* and *Decrypt*) and opens only what it sealed, unless `options` say more. */
  constructor(key: string | Id, options: EnvelopeOptions = {}) {
    const given = fields(options, OPTIONS, 'EnvelopeOptions');
    const settings: Setting[] = [];
    if (present(given.accept)) {
      for (const each of list(given.accept, 'accept')) settings.push(accept(each as string | Id));
    }
    if (given.acceptAnyKey !== undefined && flag(given.acceptAnyKey, 'acceptAnyKey')) {
      settings.push(acceptAnyKey());
    }
    if (given.suite !== undefined) settings.push(suite(given.suite));
    if (given.segmentSize !== undefined) settings.push(segmentSize(given.segmentSize));
    if (present(given.reuseDataKey)) {
      settings.push(reuseDataKey(given.reuseDataKey.messages, given.reuseDataKey.ms));
    }
    if (given.reuseDataKeyBytes !== undefined) {
      settings.push(reuseDataKeyBytes(given.reuseDataKeyBytes));
    }
    if (present(given.cacheDataKeys)) {
      settings.push(cacheDataKeys(given.cacheDataKeys.entries, given.cacheDataKeys.ms));
    }
    const of = identifier(key, 'key');
    this.key = of;
    const handle = keepingNow((keep) => {
      const [named, out] = [idPointer(of, keep, 'key'), keep.cell('p')];
      attempt(keep, (error) => lib().kmip_envelope_new(named, out.address, error));
      return out.get('value')!;
    });
    this.#life = new Life(this, handle, (freed) => off().kmip_envelope_free(freed), 'envelope');
    for (const each of settings) apply(each, handle);
  }

  /** Changes a setting once the calls running have ended; those made after it wait for it. */
  async #set(setting: Setting): Promise<void> {
    this.#life.outside();
    const before = Promise.allSettled([this.#setting, ...this.#running]);
    const done = before.then(() => {
      apply(setting, this.#life.handle);
    });
    this.#setting = done.catch(() => undefined);
    await done;
  }

  /** Also opens (and rewraps) data sealed with the KMS key `key`: an older one, after a rotation. */
  async accept(key: string | Id): Promise<void> {
    await this.#set(accept(key));
  }

  /** Opens data sealed with any KMS key the client may use. Off by default: whoever can write sealed
   * data then chooses the key it is opened with. */
  async acceptAnyKey(): Promise<void> {
    await this.#set(acceptAnyKey());
  }

  /** The suite of what it seals: 1, the default, or 2, for a program that must use approved
   * cryptography (docs/fips.md). A library before 1.5.0 does not open 2. Any other number makes
   * sealing fail. Opening reads the suite from the data, and rewrapping keeps it (docs/envelope.md).
   * From 1.5.0 on. */
  async suite(which: number): Promise<void> {
    await this.#set(suite(which));
  }

  /** The size of the segments it seals, 16 bytes to 16 MiB; 64 KiB by default. */
  async segmentSize(size: number): Promise<void> {
    await this.#set(segmentSize(size));
  }

  /** Seals up to `messages` messages with one data key, within `ms` milliseconds and up to the bytes
   * of `reuseDataKeyBytes`. Off by default; zero for either turns it off, and more than 2^32 messages
   * count as 2^32. A KMS key revoked still seals until the time passes, or `clearDataKeys`. */
  async reuseDataKey(messages: number | bigint, ms: number): Promise<void> {
    await this.#set(reuseDataKey(messages, ms));
  }

  /** How many bytes of data a data key reused by `reuseDataKey` seals: 1 GiB by default, and more than
   * 1 TiB counts as 1 TiB. A message that would pass it gets a new data key; the size of a stream
   * counts at its end. Zero turns the reuse off. */
  async reuseDataKeyBytes(size: number | bigint): Promise<void> {
    await this.#set(reuseDataKeyBytes(size));
  }

  /** Keeps up to `entries` data keys the KMS opened, each for at most `ms` milliseconds. Off by
   * default; zero for either turns it off. A KMS key revoked, or a permission withdrawn, still opens
   * until the time passes, or `clearDataKeys`; and the keys kept open for every client the envelope is
   * used with. */
  async cacheDataKeys(entries: number, ms: number): Promise<void> {
    await this.#set(cacheDataKeys(entries, ms));
  }

  /** Erases the data keys kept to seal and to open with, at once, without waiting for the calls
   * running: the next message of each kind asks the KMS. For when the KMS key was revoked or a
   * permission withdrawn. */
  clearDataKeys(): void {
    const envelope = this.#life.handle;
    keepingNow((keep) => {
      attempt(keep, (error) => lib().kmip_envelope_clear_data_keys(envelope, error));
    });
  }

  /** A call with an envelope and a client, for what is made over an envelope.
   *
   * @internal */
  static within<T>(
    envelope: Envelope,
    client: Client,
    prepare: (keep: Keep) => {
      call: (envelope: Pointer, client: Pointer, error: Pointer) => Promise<number>;
      read: () => T;
    },
  ): Promise<T> {
    if (!(envelope instanceof Envelope)) {
      throw new TypeError(`expected an Envelope, not ${kindOf(envelope)}`);
    }
    return envelope.#call(client, prepare);
  }

  async #call<T>(
    client: Client,
    prepare: (keep: Keep) => {
      call: (envelope: Pointer, client: Pointer, error: Pointer) => Promise<number>;
      read: () => T;
    },
  ): Promise<T> {
    if (!(client instanceof Client))
      throw new TypeError(`expected a Client, not ${kindOf(client)}`);
    return await keeping(async (keep) => {
      // What is given is copied before anything waits.
      const { call, read } = prepare(keep);
      const running = this.#life.use(async (envelope) => {
        // The setting asked for before this call, which has the envelope for itself.
        await this.#setting;
        await Client.within(client, (handle) =>
          attemptOff(keep, (error) => call(envelope, handle, error)),
        );
        return read();
      });
      return await this.#track(running);
    });
  }

  async #track<T>(running: Promise<T>): Promise<T> {
    this.#running.add(running);
    try {
      return await running;
    } finally {
      this.#running.delete(running);
    }
  }

  /** A call that leaves bytes in a buffer of the library. */
  #bytes(
    client: Client,
    prepare: (
      keep: Keep,
      out: Pointer,
    ) => (envelope: Pointer, client: Pointer, error: Pointer) => Promise<number>,
  ): Promise<Buffer> {
    return this.#call(client, (keep) => {
      const out = keep.struct(ffi.kmip_buffer);
      return { call: prepare(keep, out.address), read: () => takeBuffer(out) };
    });
  }

  #nothing(
    client: Client,
    prepare: (
      keep: Keep,
    ) => (envelope: Pointer, client: Pointer, error: Pointer) => Promise<number>,
  ): Promise<void> {
    return this.#call(client, (keep) => ({ call: prepare(keep), read: () => undefined }));
  }

  /** Seals `data`, bound to `context`, with one *Encrypt* of `client`. */
  async seal(client: Client, data: Uint8Array, context: Uint8Array): Promise<Buffer> {
    const [given, bound] = [bytes(data, 'data'), bytes(context, 'context')];
    return await this.#bytes(client, (keep, out) => {
      const [d, c] = [keep.bytes(given), keep.bytes(bound)];
      const [dl, cl] = [given.length, bound.length];
      return (envelope, of, error) =>
        off().kmip_envelope_seal(envelope, of, d, dl, c, cl, out, error);
    });
  }

  /** Opens `sealed`, which must have been sealed with `context`, with one *Decrypt* (none if its data
   * key is in the cache). What it gives is the caller's to erase (`opened.fill(0)`). An `Integrity` if
   * the data was changed, or the context or the key is another. */
  async open(client: Client, sealed: Uint8Array, context: Uint8Array): Promise<Buffer> {
    const [given, bound] = [bytes(sealed, 'sealed'), bytes(context, 'context')];
    return await this.#bytes(client, (keep, out) => {
      const [s, c] = [keep.bytes(given), keep.bytes(bound)];
      const [sl, cl] = [given.length, bound.length];
      return (envelope, of, error) =>
        off().kmip_envelope_open(envelope, of, s, sl, c, cl, out, error);
    });
  }

  /** The same sealed data for the KMS key `newKey`: only its key part changes, the data is copied, and
   * the context is not needed. Its key must be one this envelope accepts. */
  async rewrap(client: Client, sealed: Uint8Array, newKey: string | Id): Promise<Buffer> {
    const [given, key] = [bytes(sealed, 'sealed'), identifier(newKey, 'newKey')];
    return await this.#bytes(client, (keep, out) => {
      const [s, k, sl] = [keep.bytes(given), idPointer(key, keep, 'newKey'), given.length];
      return (envelope, of, error) =>
        off().kmip_envelope_rewrap(envelope, of, s, sl, k, out, error);
    });
  }

  /** Seals what `source` gives until its end to `target`, a segment at a time. Neither is closed. What
   * one of them fails with is the error of this. */
  async sealStream(
    client: Client,
    source: ByteSource,
    target: ByteTarget,
    context: Uint8Array,
  ): Promise<void> {
    await this.#stream(client, source, target, context, 'kmip_envelope_seal_stream');
  }

  /** Opens what `source` gives to `target`, a segment at a time. **Bytes are written to `target`
   * before the end is verified**: if this fails, discard everything it wrote. `openFile` does that for
   * files. */
  async openStream(
    client: Client,
    source: ByteSource,
    target: ByteTarget,
    context: Uint8Array,
  ): Promise<void> {
    await this.#stream(client, source, target, context, 'kmip_envelope_open_stream');
  }

  async #stream(
    client: Client,
    source: ByteSource,
    target: ByteTarget,
    context: Uint8Array,
    name: 'kmip_envelope_seal_stream' | 'kmip_envelope_open_stream',
  ): Promise<void> {
    const bound = bytes(context, 'context');
    const writer = writerOf(target);
    let reader: ReturnType<typeof readerOf>;
    try {
      reader = readerOf(source);
    } catch (error) {
      writer.release();
      throw error;
    }
    let failure: { error: unknown } | undefined;
    // What a stream fails with is thrown once C returns.
    const guarded = async (body: () => Promise<void>): Promise<number> => {
      try {
        await body();
        return 0;
      } catch (error) {
        failure ??= { error };
        return 1;
      }
    };
    const called = callbacks({
      kmip_read_function: (out: Pointer, capacity: number, read: Pointer) =>
        guarded(async () => {
          const chunk = await reader.read(capacity);
          if (chunk.length > 0) writeBytes(out, chunk);
          const size = Buffer.alloc(8);
          size.writeBigUInt64LE(BigInt(chunk.length));
          writeBytes(read, size);
        }),
      kmip_write_function: (data: Pointer, length: number) =>
        guarded(() => writer.write(readBytes(data, length) ?? Buffer.alloc(0))),
    });
    const { user } = called;
    const [read, write] = [
      called.function('kmip_read_function'),
      called.function('kmip_write_function'),
    ];
    try {
      await this.#nothing(client, (keep) => {
        const [c, cl] = [keep.bytes(bound), bound.length];
        return (envelope, of, error) =>
          off()[name](envelope, of, read, user, write, user, c, cl, error);
      });
    } catch (error) {
      if (failure === undefined) throw error;
      // One of the library is of another call: what was sent, the envelope says.
      if (error instanceof KmipError && failure.error instanceof KmipError) {
        const cause = { value: failure.error, configurable: true, writable: true };
        throw Object.defineProperty(error, 'cause', cause);
      }
    } finally {
      called.release();
      writer.release();
      await reader.release();
    }
    if (failure !== undefined) throw failure.error;
  }

  /** Seals the file `source` into the file `target`, written beside it and renamed at the end: whole or
   * not at all. If all that fails is to write that rename to the disk (Unix), the error says that
   * `target` was replaced. */
  async sealFile(
    client: Client,
    source: string,
    target: string,
    context: Uint8Array,
  ): Promise<void> {
    await this.#file(client, source, target, context, 'kmip_envelope_seal_file');
  }

  /** Opens the file `source` into the file `target`, written to a new file beside it that only its
   * owner may read (on Unix) and renamed only once the last segment is verified: a failure leaves
   * `target` as it was and removes what was written, but for the one after the rename, whose error
   * says that `target` was replaced. */
  async openFile(
    client: Client,
    source: string,
    target: string,
    context: Uint8Array,
  ): Promise<void> {
    await this.#file(client, source, target, context, 'kmip_envelope_open_file');
  }

  async #file(
    client: Client,
    source: string,
    target: string,
    context: Uint8Array,
    name: 'kmip_envelope_seal_file' | 'kmip_envelope_open_file',
  ): Promise<void> {
    const [from, to, bound] = [
      text(source, 'source'),
      text(target, 'target'),
      bytes(context, 'context'),
    ];
    await this.#nothing(client, (keep) => {
      const [s, t, c, cl] = [keep.text(from), keep.text(to), keep.bytes(bound), bound.length];
      return (envelope, of, error) => off()[name](envelope, of, s, t, c, cl, error);
    });
  }

  /** `rewrap` of the file `source` into the file `target`, which may be `source`: whole or not at
   * all. An error after the rename says that `target` was replaced. A `target` that is a link to
   * another file is an error. */
  async rewrapFile(
    client: Client,
    source: string,
    target: string,
    newKey: string | Id,
  ): Promise<void> {
    const [from, to, key] = [
      text(source, 'source'),
      text(target, 'target'),
      identifier(newKey, 'newKey'),
    ];
    await this.#nothing(client, (keep) => {
      const [s, t, k] = [keep.text(from), keep.text(to), idPointer(key, keep, 'newKey')];
      return (envelope, of, error) => off().kmip_envelope_rewrap_file(envelope, of, s, t, k, error);
    });
  }

  /** Moves the sealed `files` to this envelope's key, in place: what a rotation of the KMS key needs. A
   * file already under it is left alone; any other is rewrapped, so its key must be one the envelope
   * accepts. The header of each file is read, every time, so a run that was stopped goes on where it
   * was when it is run again. A file that fails is in the report with its error, and the others go on.
   * A path given twice is done, and counted, once. */
  async rewrapFiles(client: Client, files: readonly string[]): Promise<RewrapReport> {
    const paths = list(files, 'files').map((file) => text(file, 'a path of files'));
    return await this.#call(client, (keep) => {
      const out = keep.cell('p');
      const given = keep.array(
        'p',
        paths.map((path) => keep.text(path)),
      );
      return {
        call: (envelope, of, error) =>
          off().kmip_envelope_rewrap_files(envelope, of, given, paths.length, out.address, error),
        read: () => takeReport(out.get('value')!),
      };
    });
  }

  /** What `sealed` says of itself, without the KMS. */
  static info(sealed: Uint8Array): SealedInfo {
    const given = bytes(sealed, 'sealed');
    return infoOf((keep, out, error) =>
      lib().kmip_envelope_info(keep.bytes(given), given.length, out, error),
    );
  }

  /** What the sealed file `path` says of itself, without the KMS: only its header is read. */
  static infoFile(path: string): SealedInfo {
    const given = text(path, 'path');
    return infoOf((keep, out, error) =>
      lib().kmip_envelope_info_file(keep.text(given), out, error),
    );
  }

  /** Frees the envelope and erases the data keys it kept, after the calls running. Closing again does
   * nothing more. */
  close(): Promise<void> {
    return this.#life.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  /** Whether `close` was called. */
  get closed(): boolean {
    return this.#life.closed;
  }
}

function apply(setting: Setting, envelope: Pointer): void {
  keepingNow((keep) => {
    attempt(keep, (error) => setting(envelope, keep, error));
  });
}

function infoOf(call: (keep: Keep, out: Pointer, error: Pointer) => number): SealedInfo {
  return keepingNow((keep) => {
    const out = keep.cell('p');
    attempt(keep, (error) => call(keep, out.address, error));
    const at = out.get('value')!;
    try {
      const c = readStruct(ffi.kmip_sealed_info, at);
      return {
        key: readText(c.get('key')) ?? '',
        segmentSize: c.get('segment_size'),
        headerSize: Number(c.get('header_size')),
        sealedSize: Number(c.get('sealed_size')),
        plaintextSize: Number(c.get('plaintext_size')),
      };
    } finally {
      lib().kmip_sealed_info_free(at);
    }
  });
}

function takeReport(report: Pointer): RewrapReport {
  const c = lib();
  try {
    const failed = new Map<string, KmipError>();
    const count = c.kmip_rewrap_report_failed_count(report);
    for (let index = 0; index < count; index += 1) {
      const lent = c.kmip_rewrap_report_failed_error(report, index);
      const path = readText(c.kmip_rewrap_report_failed_path(report, index)) ?? '';
      failed.set(path, errorFrom(c.kmip_error_status(lent), lent));
    }
    return {
      rewrapped: c.kmip_rewrap_report_rewrapped(report),
      already: c.kmip_rewrap_report_already(report),
      failed,
    };
  } finally {
    c.kmip_rewrap_report_free(report);
  }
}

/** Hears the errors of a stream while a call uses it, since the call tells them and Node.js ends the
 * process for one that nobody hears. What it gives ends that; a stream that is being destroyed may
 * tell its error until its 'close', so it is heard until then. */
function hearing(stream: Readable | Writable): () => void {
  const heard = () => undefined;
  const deaf = () => void stream.off('error', heard);
  stream.on('error', heard);
  return () => {
    if (stream.destroyed && !stream.closed) stream.once('close', deaf);
    else deaf();
  };
}

/** Reads any source, at most so many bytes each time; no bytes at its end. */
function readerOf(source: ByteSource): {
  read(most: number): Promise<Uint8Array>;
  release(): Promise<void>;
} {
  let iterator: AsyncIterator<unknown, undefined> | Iterator<unknown, undefined>;
  let deaf = () => undefined as void;
  // Leaving either of these two before its end does not close it.
  if (source instanceof ReadableStream) iterator = source.values({ preventCancel: true });
  else if (source instanceof Readable) {
    // The iterator hears nothing until it is first read, and the KMS is asked before that.
    deaf = hearing(source);
    iterator = source.iterator({ destroyOnReturn: false });
  } else if (typeof source === 'object' && source !== null && Symbol.asyncIterator in source) {
    iterator = source[Symbol.asyncIterator]();
  } else if (typeof source === 'object' && source !== null && Symbol.iterator in source) {
    iterator = source[Symbol.iterator]();
  } else {
    throw new TypeError(`the source is a stream or an iterable of bytes, not ${kindOf(source)}`);
  }
  let rest: Uint8Array = Buffer.alloc(0);
  return {
    async read(most) {
      while (rest.length === 0) {
        const { value, done } = await iterator.next();
        if (done === true) return rest;
        if (typeof value === 'string') {
          throw new TypeError('the source gives strings, not bytes: read it without an encoding');
        }
        rest = bytes(value, 'what the source gives');
      }
      const chunk = rest.subarray(0, most);
      rest = rest.subarray(chunk.length);
      return chunk;
    },
    async release() {
      try {
        await iterator.return?.();
      } catch {
        // It is only let go: what it failed with was thrown by `next`.
      }
      deaf();
    },
  };
}

/** Writes to any target, each time once the target has taken the bytes. */
function writerOf(target: ByteTarget): { write(chunk: Buffer): Promise<void>; release(): void } {
  if (target instanceof Writable) {
    return {
      write: (chunk) =>
        new Promise((resolve, reject) => {
          // One that is destroyed does not call back for the write it was at, and may tell only
          // its error, or only that it closed.
          const ended = () => {
            settle(target.errored ?? new Error('the target was closed before it took the data'));
          };
          const settle = (error?: Error | null) => {
            target.off('error', settle).off('close', ended);
            if (error) reject(error);
            else resolve();
          };
          target.once('error', settle).once('close', ended);
          target.write(chunk, settle);
        }),
      release: hearing(target),
    };
  }
  if (target instanceof WritableStream) {
    const writer = target.getWriter();
    // The same: `write` gives it.
    writer.closed.catch(() => undefined);
    return { write: (chunk) => writer.write(chunk), release: () => writer.releaseLock() };
  }
  throw new TypeError(`the target is a Writable or a WritableStream, not ${kindOf(target)}`);
}
