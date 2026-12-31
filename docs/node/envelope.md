# Envelope encryption

Part of the [Node.js guide](../node.md). Data is sealed in the program with a
key of its own, used once, and the KMS encrypts only that key. When to use it
and when not, and what each setting costs, are in
[envelope.md](../envelope.md); the bytes, in [the format](../envelope/format.md).
The program is [`envelope.ts`](../../bindings/node/examples/envelope.ts).

```ts
import { Envelope } from 'kmipkit';

const envelope = new Envelope(key); // an Active AES key that may Encrypt and Decrypt
const context = Buffer.from('table=users;column=iban');
const sealed = await envelope.seal(client, data, context); // one Encrypt of 32 bytes
const opened = await envelope.open(client, sealed, context); // one Decrypt
opened.fill(0); // the plaintext is the program's to erase
await envelope.close(); // erases the data keys it kept
```

- The **context** is bytes of yours, not stored, that must be the same to
  open: it binds the data to its place.
- Data that was changed, or a context or a key that is not the one it was
  sealed with, is an `Integrity` error, with one message that does not say
  which. Data sealed with a key that the envelope does not accept is a
  `ConfigurationError`, before anything is sent.
- One envelope serves many calls at once, each with its own client:
  `pool.use((client) => envelope.seal(client, data, context))`. It takes a
  `Client` and not an `AsyncPool`.
- The encryption runs off the event loop, with the rest of the call.

## Settings

The second argument of `new Envelope(key, options)` (`EnvelopeOptions`), or
a method of the envelope. Each method gives a promise, which waits for the
calls running (`await envelope.accept(key)`):

| Option | Method | What it does | Default |
|---|---|---|---|
| `accept: [key]` | `accept(key)`, one key in each call | Also opens data sealed with another KMS key: an older one, after a rotation | Only the envelope's key |
| `acceptAnyKey: true` | `acceptAnyKey()` | Opens data sealed with any key the client may use | Off |
| `segmentSize` | `segmentSize(size)` | The size of the segments it seals, 16 bytes to 16 MiB | 64 KiB |
| `suite` | `suite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on, in the C library too | 1 |
| `reuseDataKey: { messages, ms }` | `reuseDataKey(messages, ms)` | One data key for up to so many messages (2^32 at most), for so long. Zero for either turns it off | Off |
| `reuseDataKeyBytes` | `reuseDataKeyBytes(size)` | How many bytes that data key seals, up to 1 TiB. Zero turns the reuse off | 1 GiB |
| `cacheDataKeys: { entries, ms }` | `cacheDataKeys(entries, ms)` | Keeps so many opened data keys, each for so long. Zero for either turns it off | Off |

Reusing and caching save calls to the KMS.
The numbers of the table are constants: `Envelope.SEGMENT_SIZE`, `MIN_SEGMENT_SIZE` and `MAX_SEGMENT_SIZE` (the default size
of a segment and its two ends), `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`.
`envelope.key` is the identifier of the KMS key it seals with,
a `string`, or an `Id` if it was given one. All are from 1.4.0 on.

Each `ms` is a whole number: a fraction, or a negative one, is a `RangeError`.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.clearDataKeys()`
erases the data keys kept, so that the next call asks the KMS. Unlike a setting, it does
not wait for the calls running. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

```ts
import { Envelope } from 'kmipkit';

const envelope = new Envelope(key, {
  reuseDataKey: { messages: 1_000, ms: 60_000 },
  reuseDataKeyBytes: 64 * 1024 * 1024,
  cacheDataKeys: { entries: 1_000, ms: 60_000 },
});
process.on('SIGHUP', () => {
  envelope.clearDataKeys(); // the KMS key was revoked: do not wait the minute
});
```

## Large data and files

```ts
import { Envelope } from 'kmipkit';

const envelope = new Envelope(key);
const context = Buffer.from('report');
await envelope.sealFile(client, 'report.pdf', 'report.sealed', context);
await envelope.openFile(client, 'report.sealed', 'report.pdf', context);
await envelope.close();
```

The target is written to a new file beside it and renamed at the end: whole
or not at all. When opening, only its owner can read that file (on Unix), and
a failure leaves the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

### Streams

`sealStream` and `openStream` read a source to its end and write a target, a
segment at a time. **Both kinds of streams are taken**: a source is a
`Readable` of Node.js, a `ReadableStream` of the web, or any iterable of
bytes (`ByteSource`); a target is a `Writable` or a `WritableStream`
(`ByteTarget`). Neither is closed.

```ts
import { createReadStream, createWriteStream } from 'node:fs';
import { finished } from 'node:stream/promises';

import { Envelope } from 'kmipkit';

const envelope = new Envelope(key);
const target = createWriteStream('backup.sealed');
await envelope.sealStream(
  client,
  createReadStream('backup.tar'),
  target,
  Buffer.from('backup'),
);
target.end();
await finished(target);
await envelope.close();
```

**Opening a stream writes data before its end is verified.** Each segment is
authenticated before it is written, but data cut short is found only at the
end: when `openStream` fails, discard everything it wrote. `openFile` does
that for you.

A stream that fails, fails the call with its own error, also before it is
first read; and so does a target that is closed while it takes the data. If that
error is a `KmipError`, it is of another call: the call fails then with its own,
which says what it had sent, and its `cause` is the other. The
client is taken while the stream runs: use one of a pool. A stream of the
program that asks the same client for something would wait for itself: a
`StateError`.

## Rotating the KMS key: rewrap

`rewrap` gives the same sealed data for another KMS key: only its data key is
encrypted again, the data is copied and the context is not needed.
`rewrapFile` does it for a file. It takes no link to another file, and no function
here a pipe or a device, from 1.6.0 on ([files](../envelope.md#files)).
`rewrapFiles` moves many files, in place, to the envelope's own key:

```ts
import { Envelope } from 'kmipkit';

const rotated = new Envelope(wrappingKey, { accept: [key] }); // the new key, and the old one
const files = ['invoices/march.sealed', 'invoices/april.sealed'];
const report = await rotated.rewrapFiles(client, files);
console.log(report.rewrapped, 'rewrapped', report.already, 'already done');
for (const [file, error] of report.failed) console.error(file, String(error));
await rotated.close();
```

A file already under the new key is left alone, so after a stop it is run
again and goes on. One that fails is in the report (`RewrapReport`) and the
others still move. What to check before the old key is destroyed:
[envelope.md](../envelope.md#rotating-the-kms-key).

## A blind index

`BlindIndex` gives a keyed fingerprint of a value, always the same for
the same value, for a second column that finds the rows of an encrypted one.
**It shows which rows have equal values**: [what it reveals, and when not to use
it](../blind-index.md). [Encrypted fields](field-encryption.md#finding-a-row-by-its-value)
has it with a table.

```ts
import { BlindIndex, Envelope } from 'kmipkit';

const envelope = new Envelope(key);
// Once, and kept with the settings of every program that uses the column.
const context = Buffer.from('customers.iban');
const sealedKey = await BlindIndex.newKey(envelope, client, context);
// When the program starts, for each column: one Decrypt.
const ibans = await BlindIndex.open(envelope, client, sealedKey, context);
const fingerprint = ibans.fingerprint('ES9121000418450200051332'); // 64 hexadecimal digits
ibans.dispose(); // erases its key
await envelope.close();
```

It is of one column, and asks the KMS only when it is opened: `fingerprint` is synchronous,
and gives `null` for `null`.

From 1.6.0 on the sealed key opens for its column alone. `newKeyForAnyColumn` makes
one that opens for any, as those of 1.5, which `open` still reads.
`BlindIndex.bindKey(envelope, client, sealedKey, context)` seals one of those again for its
column, with the same fingerprints, and `BlindIndex.openBound` takes no other:
[of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## What sealed data says of itself

`Envelope.info(sealed)` and `Envelope.infoFile(path)` read the header without
the KMS: a `SealedInfo` with the `key` it names, `segmentSize`, `headerSize`,
`sealedSize` and `plaintextSize`. Nothing of it is authenticated until the
data is opened. Both are synchronous: `infoFile` reads the header of the file
on the event loop.
