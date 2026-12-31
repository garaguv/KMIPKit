# Envelope encryption

Part of the [C# guide](../csharp.md). From 1.1.0 on. Data is sealed in the
program with a key of its own, used once, and the KMS encrypts only that
key with one of its keys. What it is, when to use it and when not, and
what each setting costs, are in [envelope.md](../envelope.md); the bytes,
in [the format](../envelope/format.md). This page is the C# of it.

It is synchronous only. The example is
[`EnvelopeExample.cs`](../../bindings/csharp/examples/EnvelopeExample.cs).

## Sealing and opening bytes

`new Envelope(key)` makes an envelope for the KMS key (its *Unique
Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*).
`Seal` seals bytes with one *Encrypt* of the client, bound to a
*context*: bytes of yours, not stored, that must be the same to open.
`Open` opens them with one *Decrypt*; the array it returns is yours to
erase. `Dispose` frees the envelope and the data keys it kept, and
`IsClosed` (from 1.3.0 on) says whether it was called.

```csharp
using var envelope = new Envelope(key);
byte[] sealedData = envelope.Seal(client, data, "table=users;column=iban"u8);
byte[] opened = envelope.Open(client, sealedData, "table=users;column=iban"u8);
Array.Clear(opened);
```

Data that was changed, or a context or a KMS key that is not the one it
was sealed with, fail with a `KmipException` of kind
`ErrorKind.Integrity`, with one message that does not say which. Data
sealed with a KMS key the envelope does not accept fails with
`ErrorKind.Configuration` before anything is sent.

An envelope is used by many threads at once, each with its own client:
`pool.Acquire()` gives them ([threads and pools](concurrency.md)).

## A blind index

From 1.3.0 on. `BlindIndex` gives a keyed fingerprint of a value, always the same for
the same value, for a second column that finds the rows of an encrypted one.
**It shows which rows have equal values**: [what it reveals, and when not to use
it](../blind-index.md). [Encrypted columns](field-encryption.md#finding-a-row-by-its-value)
use it with a database library.

```csharp
using var envelope = new Envelope(key);
// Once, and kept with the settings of every program that uses the column.
byte[] sealedKey = BlindIndex.NewKey(envelope, client, "customers.iban"u8);
// When the program starts, for each column: one Decrypt.
using var ibans = new BlindIndex(envelope, client, sealedKey, "customers.iban"u8);
string fingerprint = ibans.Fingerprint("ES9121000418450200051332"); // 64 hexadecimal digits
```

It is of one column, serves many threads at once, and asks the KMS only when it is
opened. `Fingerprint` takes a text or a `byte[]`, and gives null for null; a text with
half of a surrogate pair fails with `ErrorKind.InvalidArgument`.

From 1.6.0 on the sealed key opens for its column alone. `NewKeyForAnyColumn` makes
one that opens for any, as those of 1.5, which the constructor still reads.
`BlindIndex.BindKey(envelope, client, sealedKey, "customers.iban"u8)` seals one of those
again for its column, with the same fingerprints, and `BlindIndex.OpenBound` takes no other:
[of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Settings

Each returns the envelope, and waits for the calls running.

| Method | What it does | Default |
|---|---|---|
| `Accept(key)` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `AcceptAnyKey()` | Opens data sealed with any key the client may use. | Off. |
| `WithSegmentSize(bytes)` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `WithSuite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on, in the C library too. | 1. |
| `WithReuseDataKey(messages, time)` | One data key for up to `messages` messages (2^32 at most) and a `TimeSpan`. Zero for either turns it off; less than a millisecond counts as one. | Off. |
| `WithReuseDataKeyBytes(bytes)` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `WithCacheDataKeys(entries, time)` | Keeps up to `entries` opened data keys, each for a `TimeSpan`. Zero for either turns it off; less than a millisecond counts as one. | Off. |

A negative number or time is an `ArgumentOutOfRangeException`.
The numbers of the table are constants: `Envelope.DefaultSegmentSize`, `MinSegmentSize` and `MaxSegmentSize` (the default size
of a segment and its two ends), `DefaultReuseBytes`, `MaxReuseMessages` and `MaxReuseBytes`.
`envelope.Key` is the identifier of the KMS key it seals with,
an `Id`. All are from 1.4.0 on.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.ClearDataKeys()` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS. Unlike a setting, it does
not wait for the calls running. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

```csharp
using var envelope = new Envelope(key)
    .WithReuseDataKey(1000, TimeSpan.FromMinutes(5))
    .WithReuseDataKeyBytes(64 * 1024 * 1024)
    .WithCacheDataKeys(100, TimeSpan.FromMinutes(5));
envelope.Seal(client, data, []);
```

## Streams

`SealStream` and `OpenStream` read a `Stream` to its end and write
another, a segment at a time; neither is closed. What a stream throws,
the call throws. A `KmipException` of the stream is of another call: the call
throws then its own, which says what it had sent, and whose `InnerException` is
the other.

**Opening a stream writes data before its end is verified.** Each segment
is authenticated before it is written, but data cut short is found only
at the end: when `OpenStream` throws, discard everything it wrote.

```csharp
using var envelope = new Envelope(key);
using (FileStream input = File.OpenRead("report.pdf"), output = File.Create("report.sealed"))
{
    envelope.SealStream(client, input, output, "report"u8);
}
```

## Files

`SealFile` and `OpenFile` take two paths. The target is written to a new
file beside it and renamed only at the end; when opening, that file can
be read only by its owner (on Unix), and a failure removes it and leaves
the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

```csharp
using var envelope = new Envelope(key);
envelope.OpenFile(client, "report.sealed", "report.pdf", "report"u8);
```

## Rotating the KMS key: rewrap

`Rewrap` gives the same sealed data for another KMS key: the KMS decrypts
the data key with the old key and encrypts it with the new one. Only the
key part changes; the data is copied, not decrypted, and the context is
not needed. `RewrapFile` does it for a file (the target may be the
source). The old key must be one the envelope accepts. It takes no link
to another file, and no function here a pipe or a device, from 1.6.0 on
([files](../envelope.md#files)).

```csharp
static byte[] Rotate(Client client, byte[] sealedData, string oldKey, string newKey)
{
    using var rotated = new Envelope(newKey).Accept(oldKey);
    return rotated.Rewrap(client, sealedData, newKey);
}
```

### Many files, and a run that can stop

`RewrapFiles` (from 1.2.0 on) moves many sealed files to the envelope's own
key, in place. A file already under it is left alone; the others must be
under a key the envelope accepts. The header of each file is read, every
time, so after a stop you run it again and it goes on where it was. A file
that fails is in the report's `Failed` with its exception, and the other
files still move. What the file keeps, and what to check before you destroy
the old key: [envelope.md](../envelope.md#rotating-the-kms-key).

```csharp
static void RotateFiles(Client client, IReadOnlyList<string> files, string oldKey, string newKey)
{
    using var rotated = new Envelope(newKey).Accept(oldKey);
    RewrapReport report = rotated.RewrapFiles(client, files);
    Console.WriteLine($"{report.Rewrapped} rewrapped, {report.Already} already done");
    foreach (var (file, error) in report.Failed)
    {
        Console.WriteLine($"{file}: {error.Message}");
    }
}
```

## What sealed data says of itself

`Envelope.Info` (bytes) and `Envelope.InfoFile` (a path) read the header
without the KMS: a `SealedInfo` with the KMS key it names,
`SegmentSize`, `HeaderSize`, `SealedSize` and `PlaintextSize`. Nothing of
it is authenticated until the data is opened.

```csharp
static string Describe(byte[] sealedData)
{
    SealedInfo info = Envelope.Info(sealedData);
    return $"{info.Key}, {info.PlaintextSize} bytes";
}
```
