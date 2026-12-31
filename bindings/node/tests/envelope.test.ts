// Envelope encryption, against the server that authenticates its Encrypt and
// Decrypt (it says it is Acme KMS).

import assert from 'node:assert/strict';
import { createReadStream, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough, Readable, Writable } from 'node:stream';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { closing, ROOT, Server } from './server.ts';
import {
  Client,
  ConfigurationError,
  CryptographicUsageMask,
  EncryptedBytes,
  EncryptedString,
  Envelope,
  Integrity,
  InvalidArgument,
  KeyPurpose,
  KmipError,
  Pool,
  revocationReason,
  RevocationReasonCode,
  ServerError,
} from '../src/index.ts';

const CONTEXT = Buffer.from('table=users;column=iban');
const data = (size: number) => Buffer.from(Array.from({ length: size }, (_, i) => i % 256));

let server: Server;
let client: Client;
let folder: string;
before(async () => {
  server = await Server.start();
  client = await Client.connect(server.options({ port: server.identity[2]! }));
  folder = mkdtempSync(join(tmpdir(), 'kmipkit-envelope-'));
});
after(async () => {
  await client.close();
  await server.stop();
  rmSync(folder, { recursive: true });
});

async function kmsKey(): Promise<string> {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const { uniqueIdentifier } = await client.createAesKey(256, KeyPurpose.ENCRYPT, { usage });
  await client.activate(uniqueIdentifier);
  return String(uniqueIdentifier);
}

class Sink extends Writable {
  readonly chunks: Buffer[] = [];
  override _write(chunk: Buffer, _: string, done: (error?: Error) => void) {
    this.chunks.push(chunk);
    done();
  }
  get data(): Buffer {
    return Buffer.concat(this.chunks);
  }
}

test('every size opens, and every change is refused', async () => {
  const envelope = closing(new Envelope(await kmsKey(), { segmentSize: 16 }));
  for (const size of [0, 1, 15, 16, 17, 33, 100]) {
    const sealed = await envelope.seal(client, data(size), CONTEXT);
    assert.deepEqual(await envelope.open(client, sealed, CONTEXT), data(size));
    const info = Envelope.info(sealed);
    assert.deepEqual(
      [info.plaintextSize, info.segmentSize, info.sealedSize],
      [size, 16, sealed.length],
    );
  }
  const changed = await envelope.seal(client, data(17), CONTEXT);
  for (let bit = 0; bit < changed.length * 8; bit += 1) {
    const at = bit >> 3;
    changed[at] = changed[at]! ^ (1 << (bit % 8));
    await assert.rejects(
      envelope.open(client, changed, CONTEXT),
      (error) => error instanceof Integrity || error instanceof ConfigurationError,
    );
    changed[at] = changed[at] ^ (1 << (bit % 8));
  }
  await assert.rejects(envelope.open(client, changed, Buffer.from('elsewhere')), {
    name: 'Integrity',
    message: /it was changed, or the context or the key/,
  });
});

test('another key is accepted only when said, and rewrap moves the data', async () => {
  const [old, rotated] = [await kmsKey(), await kmsKey()];
  const first = closing(new Envelope(old));
  const sealed = await first.seal(client, data(40), CONTEXT);
  const strict = closing(new Envelope(rotated));
  const accepting = closing(new Envelope(rotated, { accept: [old] }));
  const anyone = closing(new Envelope(rotated));
  await anyone.acceptAnyKey();
  await assert.rejects(strict.open(client, sealed, CONTEXT), ConfigurationError);
  assert.deepEqual(await accepting.open(client, sealed, CONTEXT), data(40));
  assert.deepEqual(await anyone.open(client, sealed, CONTEXT), data(40));
  const rewrapped = await accepting.rewrap(client, sealed, rotated);
  assert.equal(Envelope.info(rewrapped).key, rotated);
  assert.deepEqual(await strict.open(client, rewrapped, CONTEXT), data(40));
});

test('streams of Node.js and of the web, and iterables', async () => {
  const envelope = closing(new Envelope(await kmsKey(), { segmentSize: 64 }));
  const sealed = new Sink();
  await envelope.sealStream(client, Readable.from([data(400), data(600)]), sealed, CONTEXT);
  const plain = Buffer.concat([data(400), data(600)]);

  const opened: Uint8Array[] = [];
  const web = new WritableStream<Uint8Array>({ write: (chunk) => void opened.push(chunk) });
  await envelope.openStream(client, new Blob([sealed.data]).stream(), web, CONTEXT);
  assert.deepEqual(Buffer.concat(opened), plain);
  // Neither is closed, and the target is let go.
  assert.equal(web.locked, false);
  assert.equal(sealed.writableEnded, false);

  const again = new Sink();
  await envelope.openStream(
    client,
    [sealed.data.subarray(0, 100), sealed.data.subarray(100)],
    again,
    CONTEXT,
  );
  assert.deepEqual(again.data, plain);

  // More than C asks for at once is given in pieces.
  const large = Buffer.alloc(3 * 1024 * 1024 + 5, 7);
  const [there, back] = [new Sink(), new Sink()];
  await envelope.sealStream(client, [large], there, CONTEXT);
  await envelope.openStream(client, [there.data], back, CONTEXT);
  assert.ok(back.data.equals(large));
});

test('common_envelope_stream_fails_with_another_call', async () => {
  for (const keeps of [false, true]) {
    const envelope = closing(new Envelope(await kmsKey()));
    if (keeps) {
      await envelope.reuseDataKey(100, 3_600_000);
      await envelope.seal(client, data(5), CONTEXT);
    }
    const failure = new InvalidArgument('of another call', { nothingWasSent: !keeps });
    Object.freeze(failure);
    const writer = new WritableStream<Uint8Array>({
      write: () => {
        throw failure;
      },
    });
    await assert.rejects(
      envelope.sealStream(client, [data(10)], writer, CONTEXT),
      (error) =>
        error instanceof ConfigurationError &&
        error.nothingWasSent === keeps &&
        error.cause === failure,
    );
  }
});

test('what a stream fails with is the error, as it is', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  const full = new Error('disk full');
  const broken = new Writable({
    write(_, __, done) {
      done(full);
    },
  });
  await assert.rejects(
    envelope.sealStream(client, [data(10)], broken, CONTEXT),
    (error) => error === full,
  );
  const cut = new Error('cut');
  const source = (async function* () {
    yield await Promise.resolve(data(10));
    throw cut;
  })();
  await assert.rejects(
    envelope.sealStream(client, source, new Sink(), CONTEXT),
    (error) => error === cut,
  );
  await assert.rejects(
    envelope.sealStream(client, Readable.from(['text']), new Sink(), CONTEXT),
    /gives strings, not bytes/,
  );
  await assert.rejects(envelope.sealStream(client, 3 as never, new Sink(), CONTEXT), TypeError);
  await assert.rejects(envelope.sealStream(client, [], 3 as never, CONTEXT), TypeError);
  // Neither stream is left taken for what is wrong with the other.
  const [web, sink] = [new ReadableStream(), new WritableStream()];
  await assert.rejects(envelope.sealStream(client, web, 3 as never, CONTEXT), TypeError);
  await assert.rejects(envelope.sealStream(client, 3 as never, sink, CONTEXT), TypeError);
  assert.deepEqual([web.locked, sink.locked], [false, false]);
  // The client is still good.
  await envelope.seal(client, data(1), CONTEXT);
});

test('files: whole or not at all', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  const own = mkdtempSync(join(folder, 'files-'));
  const [plain, file, target] = ['plain', 'sealed', 'opened'].map((name) => join(own, name)) as [
    string,
    string,
    string,
  ];
  writeFileSync(plain, data(1000));
  await envelope.sealFile(client, plain, file, CONTEXT);
  await envelope.openFile(client, file, target, CONTEXT);
  assert.deepEqual(readFileSync(target), data(1000));
  assert.equal(Envelope.infoFile(file).plaintextSize, 1000);
  writeFileSync(target, 'before');
  await assert.rejects(envelope.openFile(client, file, target, Buffer.from('x')), Integrity);
  assert.equal(readFileSync(target, 'utf8'), 'before');
  assert.deepEqual(readdirSync(own).sort(), ['opened', 'plain', 'sealed']);
});

test('files move to the new key, and a stopped run goes on', async () => {
  const [old, rotated] = [await kmsKey(), await kmsKey()];
  const own = mkdtempSync(join(folder, 'rotated-'));
  const files = [0, 1, 2].map((n) => join(own, `file${String(n)}`));
  const first = closing(new Envelope(old));
  for (const file of files) writeFileSync(file, await first.seal(client, data(40), CONTEXT));
  const broken = join(own, 'broken');
  writeFileSync(broken, 'not sealed data');
  const envelope = closing(new Envelope(rotated));
  await envelope.accept(old);
  assert.equal((await envelope.rewrapFiles(client, files.slice(0, 1))).rewrapped, 1);
  // One given twice is done, and reported, once.
  const all = [files[0]!, broken, ...files.slice(1), broken, files[0]!];
  const report = await envelope.rewrapFiles(client, all);
  assert.deepEqual([report.rewrapped, report.already], [2, 1]);
  assert.deepEqual([...report.failed.keys()], [broken]);
  assert.ok(report.failed.get(broken) instanceof Integrity);
  for (const file of files) {
    assert.equal(Envelope.infoFile(file).key, rotated);
    assert.deepEqual(await envelope.open(client, readFileSync(file), CONTEXT), data(40));
  }
  await envelope.rewrapFile(client, files[0]!, join(own, 'copy'), rotated);
});

test('the limits and the key are public', () => {
  assert.equal(closing(new Envelope('a-key')).key, 'a-key');
  assert.deepEqual(
    [Envelope.SEGMENT_SIZE, Envelope.MIN_SEGMENT_SIZE, Envelope.MAX_SEGMENT_SIZE],
    [65536, 16, 2 ** 24],
  );
  assert.deepEqual(
    [Envelope.REUSE_BYTES, Envelope.MAX_REUSE_MESSAGES, Envelope.MAX_REUSE_BYTES],
    [2 ** 30, 2 ** 32, 2 ** 40],
  );
});

test('common_envelope_vectors', () => {
  const vectors = join(ROOT, 'docs/envelope/vectors');
  let checked = 0;
  for (const line of readFileSync(join(vectors, 'vectors.txt'), 'utf8').split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    const words = line.split(' ');
    if (words[0] === 'invalid') {
      assert.throws(() => Envelope.info(readFileSync(join(vectors, words[1]!))), Integrity);
    } else {
      const info = Envelope.infoFile(join(vectors, words[1]!));
      assert.equal(info.key, 'vector-kms-key');
      assert.equal(info.segmentSize, Number(words[2]));
      assert.equal(info.plaintextSize, words[6] === '-' ? 0 : words[6]!.length / 2);
    }
    checked += 1;
  }
  assert.ok(checked >= 17);
});

test('a suite is written when set, and read without saying', async () => {
  const [key, other] = [await kmsKey(), await kmsKey()];
  const plain = closing(new Envelope(key));
  const second = closing(new Envelope(key, { suite: 2, segmentSize: 16 }));
  assert.equal((await plain.seal(client, data(40), CONTEXT))[5], 1);
  const sealed = await second.seal(client, data(40), CONTEXT);
  assert.equal(sealed[5], 2);
  const info = Envelope.info(sealed);
  assert.deepEqual([info.plaintextSize, info.sealedSize - info.headerSize], [40, 40 + 3 * 28]);
  assert.deepEqual(await plain.open(client, sealed, CONTEXT), data(40));
  const moved = await plain.rewrap(client, sealed, other);
  assert.equal(moved[5], 2);
  assert.deepEqual(await closing(new Envelope(other)).open(client, moved, CONTEXT), data(40));
  await second.suite(3);
  await assert.rejects(second.seal(client, data(1), CONTEXT), ConfigurationError);
  assert.throws(() => new Envelope(key, { suite: 2 ** 32 + 2 }), RangeError);
});

test('the vectors of suite 2 open through a KMS', async () => {
  const vectors = join(ROOT, 'docs/envelope/vectors/suite-2');
  const fromHex = (digits: string) => Buffer.from(digits === '-' ? '' : digits, 'hex');
  const [port] = await server.tell('envelope', 'envelope');
  const kms = closing(await Client.connect(server.options({ port: port! })));
  const envelope = closing(new Envelope('vector-kms-key'));
  let opened = 0;
  let refused = 0;
  for (const line of readFileSync(join(vectors, 'vectors.txt'), 'utf8').split(/\r?\n/)) {
    const words = line.split(' ');
    if (['#', 'kms-key', ''].includes(words[0]!)) continue;
    const sealed = readFileSync(join(vectors, words[1]!));
    if (words[0] === 'valid') {
      assert.deepEqual(await envelope.open(kms, sealed, fromHex(words[5]!)), fromHex(words[6]!));
      opened += 1;
    } else {
      const context = fromHex(words[2]!);
      await assert.rejects(envelope.open(kms, sealed, context), Integrity, line);
      refused += 1;
    }
  }
  assert.deepEqual([opened, refused], [11, 19]);
});

test('many calls share an envelope and a pool, and a setting waits for them', async () => {
  const pool = closing(await Pool.connect(server.options({ port: server.identity[2]! }), 3));
  const envelope = new Envelope(await kmsKey(), {
    reuseDataKey: { messages: 5, ms: 60_000 },
    cacheDataKeys: { entries: 5, ms: 60_000 },
  });
  const work = Array.from({ length: 30 }, (_, i) =>
    pool.use(async (lent) => {
      const sealed = await envelope.seal(lent, data(i), CONTEXT);
      assert.deepEqual(await envelope.open(lent, sealed, CONTEXT), data(i));
    }),
  );
  await envelope.segmentSize(32);
  await Promise.all(work);
  assert.equal(Envelope.info(await envelope.seal(client, data(1), CONTEXT)).segmentSize, 32);
  await envelope.close();
  await envelope.close();
  await assert.rejects(envelope.seal(client, data(1), CONTEXT), { code: 'ERR_KMIP_CLOSED' });
});

test('a call made after a setting waits for it', async () => {
  const gate = Promise.withResolvers<'send'>();
  const slow = closing(
    await Client.connect(
      server.options({ port: server.identity[2]!, requestHook: () => gate.promise }),
    ),
  );
  const envelope = closing(new Envelope(await kmsKey()));
  const before = envelope.seal(slow, data(1), CONTEXT);
  const setting = envelope.segmentSize(32);
  const after = envelope.seal(client, data(1), CONTEXT);
  setTimeout(() => {
    gate.resolve('send');
  }, 100);
  assert.equal(Envelope.info(await after).segmentSize, 32);
  await setting;
  assert.equal(Envelope.info(await before).segmentSize, 65536);
});

test('what is given is checked before anything is sent', async () => {
  const key = await kmsKey();
  assert.throws(() => new Envelope(3 as never), TypeError);
  assert.throws(() => new Envelope(key, { nope: 1 } as never), /nope/);
  for (const name of ['accept', 'reuseDataKey', 'cacheDataKeys']) {
    assert.throws(() => new Envelope(key, { [name]: false }), TypeError);
  }
  assert.throws(() => new Envelope(key, { segmentSize: 2 ** 32 + 16 }), RangeError);
  const envelope = closing(new Envelope(key));
  for (const wrong of [-1, 2 ** 64, 1.5]) {
    await assert.rejects(envelope.reuseDataKey(wrong, 60), RangeError);
  }
  for (const wrong of [-1, 2 ** 64, NaN]) {
    await assert.rejects(envelope.reuseDataKey(5, wrong), RangeError);
    await assert.rejects(envelope.cacheDataKeys(5, wrong), RangeError);
  }
  await assert.rejects(envelope.seal(client, 'text' as never, CONTEXT), TypeError);
  await assert.rejects(envelope.seal({} as never, data(1), CONTEXT), /expected a Client/);
  await assert.rejects(envelope.rewrapFiles(client, 'one' as never), TypeError);
});

test('fields of a database', async () => {
  const pool = closing(await Pool.connect(server.options({ port: server.identity[2]! }), 2));
  const envelope = closing(new Envelope(await kmsKey()));
  const iban = new EncryptedString(envelope, pool, 'customers.iban');
  const stored: string = await iban.seal('ES91 2100 ñ');
  assert.match(stored, /^[A-Za-z0-9+/]+=*$/);
  assert.equal(await iban.open(stored), 'ES91 2100 ñ');
  assert.equal(await iban.seal(null), null);
  assert.equal(await iban.open(null), null);
  await assert.rejects(
    new EncryptedString(envelope, pool, 'customers.name').open(stored),
    Integrity,
  );
  // The value is in no error.
  await assert.rejects(
    iban.seal('\ud800secret'),
    (error: Error) => !error.message.includes('secret'),
  );
  await assert.rejects(
    iban.open('not base64!'),
    (error: Error) => !error.message.includes('not base64!'),
  );
  const photo = new EncryptedBytes(envelope, pool, 'customers.photo');
  assert.deepEqual(await photo.open(await photo.seal(data(300))), data(300));
  await assert.rejects(photo.open(data(300)), KmipError);
});

/** The same bytes in two sealed values when they share a data key. */
const keyPart = (sealed: Buffer) =>
  sealed.subarray(76, Envelope.info(sealed).headerSize).toString('hex');

test('data keys are kept up to their bytes and until they are cleared', async () => {
  const key = await kmsKey();
  const envelope = closing(
    new Envelope(key, {
      reuseDataKey: { messages: 100, ms: 3_600_000 },
      reuseDataKeyBytes: 20,
      cacheDataKeys: { entries: 100, ms: 3_600_000 },
    }),
  );
  const sealed: Buffer[] = [];
  for (let each = 0; each < 3; each += 1)
    sealed.push(await envelope.seal(client, data(10), CONTEXT));
  const [first, second, third] = sealed as [Buffer, Buffer, Buffer];
  assert.equal(keyPart(first), keyPart(second));
  assert.notEqual(keyPart(second), keyPart(third));
  await envelope.open(client, first, CONTEXT);
  await client.retire(key, revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION));
  // The window docs/envelope.md warns of: until it is cleared.
  assert.deepEqual(await envelope.open(client, second, CONTEXT), data(10));
  envelope.clearDataKeys();
  await assert.rejects(envelope.open(client, second, CONTEXT), ServerError);
});

test('common_envelope_time_under_a_millisecond', async () => {
  const envelope = closing(
    new Envelope(await kmsKey(), { reuseDataKey: { messages: 200, ms: 0.9 } }),
  );
  // A busy machine can take more than the 0.9 ms from call to call: together, and some more times.
  for (let turn = 0; turn < 20; turn += 1) {
    const sealed = await Promise.all(
      Array.from({ length: 200 }, () => envelope.seal(client, data(0), data(0))),
    );
    if (new Set(sealed.map(keyPart)).size < 200) return;
  }
  assert.fail('no data key was used twice');
});

test('common_envelope_cleared_while_calls_run', async () => {
  const pool = closing(await Pool.connect(server.options({ port: server.identity[2]! }), 5));
  const envelope = closing(
    new Envelope(await kmsKey(), { reuseDataKey: { messages: 100, ms: 3_600_000 } }),
  );
  const [reading, cleared] = [Promise.withResolvers<void>(), Promise.withResolvers<boolean>()];
  let inTime: boolean | undefined;
  // Data that comes when the data keys are cleared, or after 10 seconds.
  const late = Readable.from(
    (async function* () {
      reading.resolve();
      const timer = setTimeout(() => cleared.resolve(false), 10_000);
      inTime = await cleared.promise;
      clearTimeout(timer);
      yield data(10);
    })(),
  );
  const sink = new Sink();
  const stream = pool.use((own) => envelope.sealStream(own, late, sink, CONTEXT));
  await reading.promise;
  const others = Array.from({ length: 20 }, () =>
    pool.use((own) => envelope.seal(own, data(10), CONTEXT)),
  );
  // It waits for the calls running.
  const setting = envelope.segmentSize(1024);
  await sleep(200);
  envelope.clearDataKeys();
  cleared.resolve(true);
  await Promise.all([stream, setting, ...others]);
  assert.equal(inTime, true, 'clearDataKeys waited for the calls running or for the setting');
  assert.deepEqual(await envelope.open(client, sink.data, CONTEXT), data(10));
});

test('a source that fails before it is read fails the call with its error', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  // A file that is not there says so while the KMS is asked for the data key.
  await assert.rejects(
    envelope.sealStream(client, createReadStream('/nowhere/at/all'), new Sink(), CONTEXT),
    { code: 'ENOENT' },
  );
  const cut = new PassThrough();
  const sealing = envelope.sealStream(client, cut, new Sink(), CONTEXT);
  cut.destroy(new Error('the line was cut'));
  await assert.rejects(sealing, /the line was cut/);
});

test('a target that is closed while it takes the data ends the call', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  for (const error of [new Error('the reader went away'), undefined]) {
    const begun = Promise.withResolvers<void>();
    // It never says that it took what it was given.
    const target = new Writable({ write: () => begun.resolve() });
    const sealing = envelope.sealStream(client, Readable.from([data(100)]), target, CONTEXT);
    await begun.promise;
    target.destroy(error);
    await assert.rejects(sealing, error ?? /the target was closed/);
    assert.equal(target.listenerCount('error'), 0);
    assert.equal(target.listenerCount('close'), 0);
  }
  // One that tells its error and not that it closed.
  const begun = Promise.withResolvers<void>();
  const target = new Writable({ emitClose: false, write: () => begun.resolve() });
  const sealing = envelope.sealStream(client, Readable.from([data(100)]), target, CONTEXT);
  await begun.promise;
  target.destroy(new Error('the reader went away'));
  await assert.rejects(sealing, /the reader went away/);
  // The client is free.
  await envelope.seal(client, data(1), CONTEXT);
});

test('the error a target tells when it is closed is heard', async () => {
  const envelope = closing(new Envelope(await kmsKey()));
  // As a file does: the write fails, and it tells its error once it is closed.
  const closed = Promise.withResolvers<void>();
  const target = new Writable({
    write: (_chunk, _encoding, done) => done(new Error('the disk is full')),
    destroy: (error, done) => void setTimeout(() => done(error), 300),
  });
  target.once('close', () => closed.resolve());
  await assert.rejects(
    envelope.sealStream(client, Readable.from([data(100)]), target, CONTEXT),
    /the disk is full/,
  );
  // An 'error' that nobody hears would end the process here.
  await closed.promise;
  assert.equal(target.listenerCount('error'), 0);
});
