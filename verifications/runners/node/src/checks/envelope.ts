// Envelope encryption (`Envelope` of kmipkit, docs/envelope.md) against the
// server: data sealed here with a data key that a KMS key protects with
// Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
// moved to another KMS key, one message or a folder of files at once. The
// library does the work: a check that does not pass says what a program that
// seals data cannot do on this server.
//
// The counterpart of verifications/runners/rust/src/checks/envelope.rs: the same
// checks, in the same order, with the same rows, variants and texts.

import { existsSync } from 'node:fs';
import { mkdtemp, open, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { inspect } from 'node:util';

import type { ByteSource, ByteTarget, Client, EnvelopeOptions } from 'kmipkit';
import { Envelope, Integrity, KmipError, Operation, Tag } from 'kmipkit';

import { Area } from '../catalogue.ts';
import type { Session } from '../harness.ts';
import { isTransportFailure } from '../harness.ts';
import * as kit from '../kit.ts';
import { commonData, unhex } from '../local.ts';
import { numberOf } from '../options.ts';

const AREA = Area.ENVELOPE;

// What the server has to have for any of it.
export const NEEDS = ['Encrypt', 'Decrypt'] as const;

// The data the checks seal.
const PLAINTEXT = Buffer.from('kmipkit envelope');
// The context the data is sealed with.
const CONTEXT = Buffer.from('table=users;column=iban');

/** The check ends here: its failure is recorded in the session. */
export class Stop extends Error {}

/** What a step of `kit` gave; the check ends if it failed. */
export function need<T>(value: T | null): T {
  if (value === null) throw new Stop();
  return value;
}

export function ensure(s: Session, condition: boolean, what: string): void {
  if (!s.ensure(condition, what)) throw new Stop();
}

/** An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends. */
export async function kmsKey(s: Session): Promise<string> {
  return need(await kit.activeAes(s, 256, kit.CIPHER_USAGE));
}

export async function stepFailed(s: Session, name: string, error: unknown): Promise<never> {
  if (!(error instanceof KmipError)) throw error;
  if (isTransportFailure(error.kind)) await s.reconnect();
  s.failStep(name, error);
  throw new Stop();
}

/** A step of the envelope on the session's client. */
export async function step<T>(
  s: Session,
  name: string,
  call: (client: Client) => Promise<T>,
): Promise<T> {
  const client = need(await s.client());
  try {
    return await call(client);
  } catch (error) {
    return stepFailed(s, name, error);
  }
}

function seal(s: Session, envelope: Envelope): Promise<Buffer> {
  return step(s, 'Seal', (c) => envelope.seal(c, PLAINTEXT, CONTEXT));
}

/** What must be refused as not authentic, and not for another reason. */
export async function refused(
  s: Session,
  name: string,
  call: (client: Client) => Promise<unknown>,
): Promise<void> {
  const client = need(await s.client());
  try {
    await call(client);
  } catch (error) {
    if (error instanceof Integrity) return;
    await stepFailed(s, name, error);
  }
  s.failWrong(`${name} was not refused`);
  throw new Stop();
}

/** The body of a check: `body` with envelopes it opens through `envelope()`, closed when it ends. */
export function checked(
  body: (
    s: Session,
    envelope: (key: string, options?: EnvelopeOptions) => Envelope,
  ) => Promise<void>,
) {
  return async (s: Session): Promise<boolean> => {
    const opened: Envelope[] = [];
    try {
      await body(s, (key, options) => {
        const envelope = new Envelope(key, options);
        opened.push(envelope);
        return envelope;
      });
      return true;
    } catch (error) {
      if (error instanceof Stop) return false;
      throw error;
    } finally {
      await Promise.all(opened.map((envelope) => envelope.close()));
    }
  };
}

const sealAndOpen = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  const sealed = await seal(s, envelope);
  const opened = await step(s, 'Open', (c) => envelope.open(c, sealed, CONTEXT));
  ensure(s, opened.equals(PLAINTEXT), 'the data opened is not the data sealed');
});

const changed = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  const sealed = await seal(s, envelope);
  await refused(s, 'Open with another context', (c) =>
    envelope.open(c, sealed, Buffer.from('another context')),
  );
  sealed[sealed.length - 1]! ^= 1;
  await refused(s, 'Open of a changed byte', (c) => envelope.open(c, sealed, CONTEXT));
});

const rewrap = checked(async (s, envelopeWith) => {
  const firstKey = await kmsKey(s);
  const secondKey = await kmsKey(s);
  const [first, second] = [envelopeWith(firstKey), envelopeWith(secondKey)];
  const sealed = await seal(s, first);
  const rewrapped = await step(s, 'Rewrap', (c) => first.rewrap(c, sealed, secondKey));
  const opened = await step(s, 'Open with the second key', (c) =>
    second.open(c, rewrapped, CONTEXT),
  );
  ensure(s, opened.equals(PLAINTEXT), 'the data opened after the rewrap is not the data sealed');
});

/** Seals three files with one key, rewraps them to another, and runs the rewrap again. */
const rewrapFiles = checked(async (s, envelopeWith) => {
  const oldKey = await kmsKey(s);
  const newKey = await kmsKey(s);
  const [first, moving] = [envelopeWith(oldKey), envelopeWith(newKey, { accept: [oldKey] })];
  await inFolder(async (folder) => {
    const files = ['0.sealed', '1.sealed', '2.sealed'].map((name) => join(folder, name));
    for (const file of files) await writeFile(file, await seal(s, first));
    const report = await step(s, 'Rewrap the files', (c) => moving.rewrapFiles(c, files));
    const [failed] = report.failed;
    ensure(
      s,
      failed === undefined,
      `${report.failed.size} of the files failed, ${failed?.[0]}: ${failed?.[1].message}`,
    );
    ensure(
      s,
      report.rewrapped === files.length,
      `${report.rewrapped} files rewrapped of ${files.length}`,
    );
    const again = await step(s, 'Rewrap the files again', (c) => moving.rewrapFiles(c, files));
    ensure(
      s,
      again.rewrapped === 0 && again.failed.size === 0,
      `the second run rewrapped ${again.rewrapped} files and failed ${again.failed.size}`,
    );
    const sealed = await readFile(files[0]!);
    const onlyNew = envelopeWith(newKey);
    const opened = await step(s, 'Open with the new key', (c) => onlyNew.open(c, sealed, CONTEXT));
    ensure(s, opened.equals(PLAINTEXT), 'a file opened after the rewrap is not the data sealed');
  });
});

const twoSuites = checked(async (s, envelopeWith) => {
  const key = await kmsKey(s);
  for (const [suite, takes] of [
    [1, 16],
    [2, 28],
  ] as const) {
    const sealed = await seal(s, envelopeWith(key, { suite }));
    const info = Envelope.info(sealed);
    // The tag of its only segment and, in the suite 2, the nonce.
    const more = info.sealedSize - info.headerSize - info.plaintextSize;
    ensure(s, more === takes, `the suite ${suite} takes ${more} bytes in a segment, not ${takes}`);
    // Who opens does not say which: the data does.
    const opened = await step(s, 'Open', (c) => envelopeWith(key).open(c, sealed, CONTEXT));
    ensure(
      s,
      opened.equals(PLAINTEXT),
      `what was sealed with the suite ${suite} is not what was opened`,
    );
  }
});

/** A data key for more than one message. */
const dataKeyAgain = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s), { reuseDataKey: { messages: 5, ms: 60_000 } });
  let encrypts = 0;
  const sealed: Buffer[] = [];
  const client = need(await s.client());
  await client.setRequestHook((message) => {
    for (const item of message.children(Tag.BATCH_ITEM)) {
      if (item.child(Tag.OPERATION)?.getEnumeration() === Operation.ENCRYPT) encrypts += 1;
    }
    return 'send';
  });
  try {
    for (let i = 0; i < 5; i += 1) sealed.push(await seal(s, envelope));
  } finally {
    // The connection has the hook: no other check has to inherit it.
    await s.reconnect();
  }
  ensure(s, encrypts === 1, `5 messages asked the server to encrypt ${encrypts} data keys, not 1`);
  for (const one of sealed) {
    const opened = await step(s, 'Open', (c) => envelope.open(c, one, CONTEXT));
    ensure(s, opened.equals(PLAINTEXT), 'a message is not what was sealed');
  }
});

// ---- Streams that give or take what they want ------------------------------

/** The bytes 0, 1, 2... 255, 0... */
function data(size: number): Buffer {
  return Buffer.from(Uint8Array.from({ length: size }, (_, index) => index % 256));
}

/** Gives at most `most` bytes each time. */
function* pieces(of: Buffer, most: number): Generator<Buffer> {
  for (let at = 0; at < of.length; at += most) yield of.subarray(at, at + most);
}

/** Keeps what it is given, after `before`. */
class Taken extends Writable {
  readonly #before: () => void;
  #taken: Buffer[] = [];

  constructor(before: () => void = () => undefined) {
    super();
    this.#before = before;
  }

  get bytes(): Buffer {
    return Buffer.concat(this.#taken);
  }

  override _write(chunk: Buffer, _: string, done: (error?: Error) => void): void {
    this.#before();
    this.#taken.push(Buffer.from(chunk));
    done();
  }
}

function sealStream(
  s: Session,
  envelope: Envelope,
  source: ByteSource,
  target: ByteTarget,
  context: Buffer = Buffer.alloc(0),
): Promise<void> {
  return step(s, 'Seal', (c) => envelope.sealStream(c, source, target, context));
}

/** A failure that has to have these words, in it or in its cause. */
async function says(
  s: Session,
  call: (client: Client) => Promise<unknown>,
  words: string,
): Promise<void> {
  const client = need(await s.client());
  try {
    await call(client);
  } catch (error) {
    if (error instanceof KmipError && isTransportFailure(error.kind)) await s.reconnect();
    ensure(
      s,
      inspect(error).includes(words),
      `the error does not say "${words}": ${String(error)}`,
    );
    return;
  }
  s.failWrong(`it did not fail with "${words}"`);
  throw new Stop();
}

const inPieces = checked(async (s, envelopeWith) => {
  const key = await kmsKey(s);
  for (const row of commonData('envelope_streams_in_pieces')) {
    const [segment, size, most] = row.map(Number) as [number, number, number];
    const context = unhex(row[3]!);
    const plain = data(size);
    const [sealed, opened] = [new Taken(), new Taken()];
    const envelope = envelopeWith(key, { segmentSize: segment });
    await sealStream(s, envelope, pieces(plain, most), sealed, context);
    const whole = sealed.bytes;
    await step(s, 'Open', (c) => envelope.openStream(c, pieces(whole, most), opened, context));
    ensure(
      s,
      opened.bytes.equals(plain),
      `${row.join(' ')}: what was opened is not what was sealed`,
    );
    const info = Envelope.info(whole);
    ensure(
      s,
      info.segmentSize === segment && info.plaintextSize === size,
      `${row.join(' ')}: the header says others`,
    );
    await refused(s, 'Open with a byte more of context', (c) =>
      envelope.open(c, whole, Buffer.concat([context, Buffer.alloc(1)])),
    );
  }
});

const writerFails = checked(async (s, envelopeWith) => {
  const words = 'the disk is full';
  const envelope = envelopeWith(await kmsKey(s));
  let left = 1000;
  const target = new Writable({
    write(chunk: Buffer, _, done) {
      left -= chunk.length;
      done(left < 0 ? new Error(words) : null);
    },
  });
  // It is told by the call, and by the stream itself.
  target.on('error', () => undefined);
  await says(s, (c) => envelope.sealStream(c, [data(100_000)], target, Buffer.alloc(0)), words);
});

const readerFails = checked(async (s, envelopeWith) => {
  const words = 'the line was cut';
  const envelope = envelopeWith(await kmsKey(s));
  const source = function* (): Generator<Buffer> {
    yield data(1000);
    throw new Error(words);
  };
  await says(s, (c) => envelope.sealStream(c, source(), new Taken(), Buffer.alloc(0)), words);
});

const cleared = checked(async (s, envelopeWith) => {
  const plain = data(1000);
  const envelope = envelopeWith(await kmsKey(s), { reuseDataKey: { messages: 10, ms: 60_000 } });
  const target = new Taken(() => {
    envelope.clearDataKeys();
  });
  await sealStream(s, envelope, [plain], target);
  const opened = await step(s, 'Open', (c) => envelope.open(c, target.bytes, Buffer.alloc(0)));
  ensure(s, opened.equals(plain), 'what was opened is not what was sealed');
});

// ---- Files -------------------------------------------------------------------

/** Runs `body` with a folder of its own, which is removed at the end. */
export async function inFolder<T>(body: (folder: string) => Promise<T>): Promise<T> {
  const folder = await mkdtemp(join(tmpdir(), 'kmipkit-verify-'));
  try {
    return await body(folder);
  } finally {
    await rm(folder, { recursive: true });
  }
}

/** Whether two files have the same bytes. Up to 1 GiB, so not in memory. */
async function sameFiles(one: string, other: string): Promise<boolean> {
  await using a = await open(one);
  await using b = await open(other);
  const size = 1 << 16;
  if ((await a.stat()).size !== (await b.stat()).size) return false;
  const left = Buffer.alloc(size);
  const right = Buffer.alloc(size);
  for (let position = 0; ; position += size) {
    // A read of a file gives less than it was asked for only at its end.
    const { bytesRead } = await a.read(left, 0, size, position);
    await b.read(right, 0, size, position);
    if (!left.subarray(0, bytesRead).equals(right.subarray(0, bytesRead))) return false;
    if (bytesRead < size) return true;
  }
}

const largeFile = checked(async (s, envelopeWith) => {
  const envelope = envelopeWith(await kmsKey(s));
  await inFolder(async (folder) => {
    const [plain, sealed, opened, none] = ['plain', 'sealed', 'opened', 'none'].map((name) =>
      join(folder, name),
    ) as [string, string, string, string];
    {
      await using file = await open(plain, 'w');
      const piece = data(1 << 16);
      for (let left = numberOf('file-size', 5 * 1024 * 1024 + 1); left > 0;) {
        left -= (await file.write(piece, 0, Math.min(left, piece.length))).bytesWritten;
      }
    }
    const context = Buffer.from('a file');
    await step(s, 'Seal', (c) => envelope.sealFile(c, plain, sealed, context));
    await step(s, 'Open', (c) => envelope.openFile(c, sealed, opened, context));
    ensure(
      s,
      await sameFiles(plain, opened),
      'the file that was opened is not the one that was sealed',
    );
    await refused(s, 'Open with another context', (c) =>
      envelope.openFile(c, sealed, none, Buffer.from('another')),
    );
    ensure(s, !existsSync(none), 'a file that does not open was left');
  });
});

const sameFileTwice = checked(async (s, envelopeWith) => {
  const oldKey = await kmsKey(s);
  const newKey = await kmsKey(s);
  const moving = envelopeWith(newKey, { accept: [oldKey] });
  await inFolder(async (folder) => {
    const [sealed, broken] = [join(folder, 'sealed'), join(folder, 'broken')];
    await writeFile(sealed, await seal(s, envelopeWith(oldKey)));
    await writeFile(broken, 'no sealed data');
    const report = await step(s, 'Rewrap the files', (c) =>
      moving.rewrapFiles(c, [sealed, broken, sealed, broken]),
    );
    const numbers = [report.rewrapped, report.already, report.failed.size].join(', ');
    ensure(
      s,
      numbers === '1, 0, 1',
      `rewrapped, already and failed are (${numbers}), not (1, 0, 1)`,
    );
  });
});

export async function run(s: Session): Promise<void> {
  // [data-envelope/seal-and-open]
  // What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: seal and open',
    'an Active AES-256 key',
    'Create; Activate; Encrypt (the data key, AES-GCM); Decrypt',
    sealAndOpen,
    undefined,
    NEEDS,
  );
  // [data-envelope/a-changed-byte-or-another-context]
  // Sealed data are refused if one byte changes, or if they are opened for something else than they
  // were sealed for.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Decrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: a changed byte or another context is refused',
    'an Active AES-256 key',
    'Create; Activate; Encrypt; Decrypt (twice)',
    changed,
    undefined,
    NEEDS,
  );
  // [data-envelope/rewrap-to-another-key]
  // The data key goes to another key of the KMS, and the data are opened with it without being
  // encrypted again.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: rewrap to another key',
    'two Active AES-256 keys',
    'Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); ' + 'Decrypt',
    rewrap,
    undefined,
    NEEDS,
  );
  // [data-envelope/rewrap-of-files-resumable]
  // Files that are moved to another key of the KMS, and a run that was stopped goes on where it
  // was.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Decrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: rewrap of files, resumable',
    'three files sealed with one Active AES-256 key, moved to another',
    'Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each ' +
      'file); Decrypt',
    rewrapFiles,
    undefined,
    NEEDS,
  );
  // [data-envelope/the-two-suites]
  // Both formats of sealed data are opened, and each has the size that is documented.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: the two suites',
    'an Active AES-256 key',
    'Create; Activate; Encrypt and Decrypt (for each suite)',
    twoSuites,
    undefined,
    NEEDS,
  );
  // [data-envelope/a-data-key-used-again]
  // Five messages with one data key ask the KMS to encrypt once, and the five are opened.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: a data key used again',
    '5 messages with one data key',
    'Create; Activate; Encrypt (one data key); Decrypt (5 times)',
    dataKeyAgain,
    undefined,
    NEEDS,
  );
  // [data-envelope/streams-read-in-pieces]
  // A stream of any size, read in pieces of any length, is opened as it was, and is refused in
  // another context.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000000010"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: streams read in pieces',
    'the 11 sizes of the common test',
    'Create; Activate; Encrypt; Decrypt (for each size)',
    inPieces,
    undefined,
    NEEDS,
  );
  // docs/languages.md, note 24.
  // [data-envelope/a-writer-that-takes-a-part-each-time]
  // A destination that takes a part of what it is given each time has it all at the end.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  s.notRun(
    AREA,
    'Envelope: a writer that takes a part each time',
    '100000 bytes, 1000 at most each time',
    'Create; Activate; Encrypt; Decrypt',
    'Node.js has no such thing',
  );
  // [data-envelope/a-writer-that-fails]
  // When the destination fails, the program has its error, and not one of the library.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: a writer that fails',
    'after 1000 bytes of 100000',
    'Create; Activate; Encrypt',
    writerFails,
    undefined,
    NEEDS,
  );
  // [data-envelope/a-reader-that-fails]
  // When the source fails, the program has its error, and not one of the library.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: a reader that fails',
    'after 1000 bytes',
    'Create; Activate; Encrypt',
    readerFails,
    undefined,
    NEEDS,
  );
  // [data-envelope/data-keys-forgotten-in-the-middle]
  // A stream that began goes on though the program tells the envelope to forget its data keys.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: data keys forgotten in the middle of a stream',
    'a writer that forgets them each time',
    'Create; Activate; Encrypt; Decrypt',
    cleared,
    undefined,
    NEEDS,
  );
  // [data-envelope/a-large-file]
  // A file of --file-size bytes is sealed and opened in pieces, the same. In another context it is
  // refused, and nothing is left of it.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Encrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: a large file',
    'of --file-size bytes',
    'Create; Activate; Encrypt; Decrypt (twice)',
    largeFile,
    undefined,
    NEEDS,
  );
  // [data-envelope/the-same-file-twice-in-a-rewrap]
  // A file that is named twice is moved once, and one that is no sealed data is told as a failure
  // each time.
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Decrypt"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <CryptographicParameters>
  //       <BlockCipherMode type="Enumeration" value="GCM"/>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <IVLength type="Integer" value="96"/>
  //       <TagLength type="Integer" value="16"/>
  //     </CryptographicParameters>
  //     <Data type="ByteString" value="(32 bytes)"/>
  //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
  //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="4B4B45560101000000010000"/>
  //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Envelope: the same file twice in a rewrap',
    'with a file that is no sealed data, twice',
    'Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)',
    sameFileTwice,
    undefined,
    NEEDS,
  );
}
