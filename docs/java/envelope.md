# Envelope encryption

Part of the [Java guide](../java.md). From 1.1.0 on. Data is sealed in the
program with a key of its own, used once, and the KMS encrypts only that
key with one of its keys. What it is, when to use it and when not, and
what each setting costs, are in [envelope.md](../envelope.md); the bytes,
in [the format](../envelope/format.md). This page is the Java of it.

It is synchronous only. The example is
[`EnvelopeExample.java`](../../bindings/java/examples/EnvelopeExample.java).

## Sealing and opening bytes

`new Envelope(key)` makes an envelope for the KMS key (its *Unique
Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*).
`seal` seals bytes with one *Encrypt* of the client, bound to a
*context*: bytes of yours, not stored, that must be the same to open; null is none, as
an empty array.
`open` opens them with one *Decrypt*; the array it returns is yours to
erase. `close` frees the envelope and the data keys it kept.

```java
byte[] context = "table=users;column=iban".getBytes(StandardCharsets.UTF_8);
try (Envelope envelope = new Envelope(key)) {
    byte[] sealed = envelope.seal(client, data, context);
    byte[] opened = envelope.open(client, sealed, context);
    Arrays.fill(opened, (byte) 0);
}
```

Data that was changed, or a context or a KMS key that is not the one it
was sealed with, fail with a `KmipException` of kind
`ErrorKind.INTEGRITY`, with one message that does not say which. Data
sealed with a KMS key the envelope does not accept fails with
`ErrorKind.CONFIGURATION` before anything is sent.

An envelope is used by many threads at once, each with its own client:
`pool.acquire()` gives them ([threads and pools](concurrency.md)).

## A blind index

From 1.3.0 on. `BlindIndex` gives a keyed fingerprint of a value, always the same for
the same value, for a second column that finds the rows of an encrypted one.
**It shows which rows have equal values**: [what it reveals, and when not to use
it](../blind-index.md). [Encrypted columns](field-encryption.md#finding-a-row-by-its-value)
use it with a database library.

```java
byte[] column = "customers.iban".getBytes(StandardCharsets.UTF_8);
try (Envelope envelope = new Envelope(key)) {
    // Once, and kept with the settings of every program that uses the column.
    byte[] sealedKey = BlindIndex.newKey(envelope, client, column);
    // When the program starts, for each column: one Decrypt.
    try (BlindIndex ibans = new BlindIndex(envelope, client, sealedKey, column)) {
        String fingerprint = ibans.fingerprint("ES9121000418450200051332"); // 64 hexadecimal digits
    }
}
```

It is of one column, serves many threads at once, and asks the KMS only when it is
opened. `fingerprint` takes a text or a `byte[]`, and gives null for null.

From 1.6.0 on the sealed key opens for its column alone. `newKeyForAnyColumn` makes
one that opens for any, as those of 1.5, which the constructor still reads.
`BlindIndex.bindKey(envelope, client, sealedKey, column)` seals one of those again for its
column, with the same fingerprints, and `BlindIndex.openBound` takes no other:
[of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Settings

Each returns the envelope, and waits for the calls running.

| Method | What it does | Default |
|---|---|---|
| `accept(key)` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `acceptAnyKey()` | Opens data sealed with any key the client may use. | Off. |
| `segmentSize(bytes)` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `suite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on, in the C library too. | 1. |
| `reuseDataKey(messages, time)` | One data key for up to `messages` messages (2^32 at most) and a `Duration`. Zero for either turns it off; less than a millisecond counts as one. | Off. |
| `reuseDataKeyBytes(bytes)` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `cacheDataKeys(entries, time)` | Keeps up to `entries` opened data keys, each for a `Duration`. Zero for either turns it off; less than a millisecond counts as one. | Off. |

A negative number or time is an `IllegalArgumentException`.
The numbers of the table are constants: `Envelope.SEGMENT_SIZE`, `MIN_SEGMENT_SIZE` and `MAX_SEGMENT_SIZE` (the default size
of a segment and its two ends), `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`.
`envelope.key()` is the identifier of the KMS key it seals with,
an `Id`. All are from 1.4.0 on.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.clearDataKeys()` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS. Unlike a setting, it does
not wait for the calls running. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

```java
try (Envelope envelope = new Envelope(key)
        .reuseDataKey(1000, Duration.ofMinutes(5))
        .reuseDataKeyBytes(64 * 1024 * 1024)
        .cacheDataKeys(100, Duration.ofMinutes(5))) {
    envelope.seal(client, data, new byte[0]);
}
```

## Streams

`sealStream` and `openStream` read an `InputStream` to its end and write
an `OutputStream`, a segment at a time; neither is closed. What a stream
throws, the call throws, unchecked exceptions too (from 1.1.1 on). A
`KmipException` of the stream is of another call: the call throws then its own,
which says what it had sent, and whose cause is the other. A stream
can use neither the client of the call nor `close` and the settings of the
envelope: `IllegalStateException` (up to 1.3.0, those two of the envelope waited
for the call for ever). So it is in a trace or a request hook of that client.

**Opening a stream writes data before its end is verified.** Each segment
is authenticated before it is written, but data cut short is found only
at the end: when `openStream` throws, discard everything it wrote.

```java
static void sealReport(Client client, Envelope envelope, Path report) throws java.io.IOException {
    try (var in = Files.newInputStream(report);
         var out = Files.newOutputStream(report.resolveSibling("report.sealed"))) {
        envelope.sealStream(client, in, out, "report".getBytes(StandardCharsets.UTF_8));
    }
}
```

## Files

`sealFile` and `openFile` take two paths. The target is written to a new
file beside it and renamed only at the end; when opening, that file can
be read only by its owner (on Unix), and a failure removes it and leaves
the target as it was. One failure comes later, on Unix: the rename that
cannot be written to the disk. Its error says that the target was replaced
([more](../envelope.md#files)). A file that cannot be read or written is a
`KmipException` of kind `ErrorKind.CONFIGURATION`, not an `IOException`.

```java
try (Envelope envelope = new Envelope(key)) {
    envelope.openFile(client, Path.of("report.sealed"), Path.of("report.pdf"),
        "report".getBytes(StandardCharsets.UTF_8));
}
```

## Rotating the KMS key: rewrap

`rewrap` gives the same sealed data for another KMS key: the KMS decrypts
the data key with the old key and encrypts it with the new one. Only the
key part changes; the data is copied, not decrypted, and the context is
not needed. `rewrapFile` does it for a file (the target may be the
source). The old key must be one the envelope accepts. It takes no link
to another file, and no function here a pipe or a device, from 1.6.0 on
([files](../envelope.md#files)).

```java
static byte[] rotate(Client client, byte[] sealed, String oldKey, String newKey) {
    try (Envelope rotated = new Envelope(newKey).accept(oldKey)) {
        return rotated.rewrap(client, sealed, newKey);
    }
}
```

### Many files, and a run that can stop

`rewrapFiles` (from 1.2.0 on) moves many sealed files to the envelope's own
key, in place. A file already under it is left alone; the others must be
under a key the envelope accepts. The header of each file is read, every
time, so after a stop you run it again and it goes on where it was. A file
that fails is in the report's `failed` map with its exception, and the other
files still move. What the file keeps, and what to check before you destroy
the old key: [envelope.md](../envelope.md#rotating-the-kms-key).

```java
static void rotateFiles(Client client, List<Path> files, String oldKey, String newKey) {
    try (Envelope rotated = new Envelope(newKey).accept(oldKey)) {
        RewrapReport report = rotated.rewrapFiles(client, files);
        System.out.println(report.rewrapped() + " rewrapped, " + report.already() + " already done");
        report.failed().forEach((file, error) -> System.out.println(file + ": " + error.getMessage()));
    }
}
```

## What sealed data says of itself

`Envelope.info` reads the header of bytes or of a file without the KMS: a
`SealedInfo` with the KMS key it names, `segmentSize`, `headerSize`,
`sealedSize` and `plaintextSize`. Nothing of it is authenticated until
the data is opened.

```java
static String describe(byte[] sealed) {
    SealedInfo info = Envelope.info(sealed);
    return info.key() + ", " + info.plaintextSize() + " bytes";
}
```
