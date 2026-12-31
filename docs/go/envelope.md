# Envelope encryption

Part of the [Go guide](../go.md). From 1.1.0 on. Data is sealed in the
program with a key of its own, used once, and the KMS encrypts only that
key with one of its keys. What it is, when to use it and when not, and
what each setting costs, are in [envelope.md](../envelope.md); the bytes,
in [the format](../envelope/format.md). This page is the Go of it.

It is synchronous only: it takes no `context.Context`, and a call cannot
be cancelled. The example is
[`envelope`](../../bindings/go/examples/envelope/main.go).

## Sealing and opening bytes

`kmipkit.NewEnvelope(id)` makes an envelope for the KMS key (its *Unique
Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*).
`Seal` seals bytes with one *Encrypt* of the client, bound to a
*context*: bytes of yours, not stored, that must be the same to open.
`Open` opens them with one *Decrypt*, into a `Secret` (`Wipe` erases it).
`Close` frees the envelope and the data keys it kept; `Closed` (from 1.3.0
on) is whether it is closed.

```go
func sealIBAN(client *kmipkit.Client, key kmipkit.ID, iban []byte) ([]byte, error) {
	envelope, err := kmipkit.NewEnvelope(key)
	if err != nil {
		return nil, err
	}
	defer envelope.Close()
	sealed, err := envelope.Seal(client, iban, []byte("table=users;column=iban"))
	if err != nil {
		return nil, err
	}
	opened, err := envelope.Open(client, sealed, []byte("table=users;column=iban"))
	if err != nil {
		return nil, err
	}
	defer opened.Wipe()
	return sealed, nil
}
```

Data that was changed, or a context or a KMS key that is not the one it
was sealed with, fail with an `*Error` of kind `StatusIntegrity`, with one
message that does not say which. Data sealed with a KMS key the envelope
does not accept fails with `StatusConfiguration` before anything is sent.

An envelope is used by many goroutines at once, each with its own client:
`pool.Acquire` gives them ([concurrency](concurrency.md)).

## A blind index

From 1.3.0 on. `BlindIndex` gives a keyed fingerprint of a value, always the same for
the same value, for a second column that finds the rows of an encrypted one.
**It shows which rows have equal values**: [what it reveals, and when not to use
it](../blind-index.md). [Encrypted columns](field-encryption.md#finding-a-row-by-its-value)
use it with a database library.

```go
func fingerprintOf(envelope *kmipkit.Envelope, client *kmipkit.Client, iban string) (string, error) {
	// Once, and kept with the settings of every program that uses the column.
	column := []byte("customers.iban")
	sealedKey, err := kmipkit.NewBlindIndexKey(envelope, client, column)
	if err != nil {
		return "", err
	}
	// When the program starts, for each column: one Decrypt.
	ibans, err := kmipkit.OpenBlindIndex(envelope, client, sealedKey, column)
	if err != nil {
		return "", err
	}
	defer ibans.Close()
	return ibans.Fingerprint([]byte(iban)) // 64 hexadecimal digits
}
```

It is of one column, serves many goroutines at once, and asks the KMS only when it is
opened. `Close` erases its key. The fingerprint of `nil` is that of an empty value: for a
column that can be `NULL`, use [`sqlfield`](field-encryption.md), whose `NullString` and
`Bytes` keep `NULL` in both columns, or do not ask for one.

From 1.6.0 on the sealed key opens for its column alone. `NewBlindIndexKeyForAnyColumn`
makes one that opens for any, as those of 1.5, which `OpenBlindIndex` still reads.
`BindBlindIndexKey(envelope, client, sealedKey, column)` seals one of those again for its
column, with the same fingerprints, and `OpenBoundBlindIndex` takes no other:
[of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Settings

Each waits for the calls running.

| Method | What it does | Default |
|---|---|---|
| `Accept(key)` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `AcceptAnyKey()` | Opens data sealed with any key the client may use. | Off. |
| `SetSegmentSize(bytes)` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `SetSuite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on, in the C library too. | 1. |
| `ReuseDataKey(messages, time)` | One data key for up to `messages` messages (2^32 at most) and a `time.Duration`. | Off. |
| `ReuseDataKeyBytes(bytes)` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `CacheDataKeys(entries, time)` | Keeps up to `entries` opened data keys, each for a `time.Duration`. | Off. |

Zero for the number or the time of `ReuseDataKey` or `CacheDataKeys` turns it
off. A time above zero and under a millisecond counts as one, and a negative one is an
error of kind `StatusInvalidArgument`: here it is not "for ever", as in
[`Options`](settings.md#timeouts-and-retries). Up to 1.3.0 both turned it off.

The numbers of the table are constants: `EnvelopeSegmentSize`, `EnvelopeMinSegmentSize` and `EnvelopeMaxSegmentSize` (the default size
of a segment and its two ends), `EnvelopeReuseBytes`, `EnvelopeMaxReuseMessages` and `EnvelopeMaxReuseBytes`.
`envelope.Key()` is the identifier of the KMS key it seals with,
an `ID`. All are from 1.4.0 on.

`Seal` seals `nil` as empty data, as any empty slice: look at the error of what
read the data before sealing it.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.ClearDataKeys()` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS. Unlike a setting, it does
not wait for the calls running. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

```go
func busyEnvelope(key kmipkit.ID) (*kmipkit.Envelope, error) {
	envelope, err := kmipkit.NewEnvelope(key)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(envelope.ReuseDataKey(1000, 5*time.Minute),
		envelope.ReuseDataKeyBytes(64<<20),
		envelope.CacheDataKeys(100, 5*time.Minute)); err != nil {
		envelope.Close()
		return nil, err
	}
	return envelope, nil
}
```

## Streams

`SealStream` and `OpenStream` read an `io.Reader` to its end and write an
`io.Writer`, a segment at a time. What a stream fails with, the call fails
with; what it panics with, the call panics with (from 1.1.1 on). An `*Error`
of the stream is of another call: the call fails then with its own, which
says what it had sent, and `Unwrap` gives the other. A stream
can use neither the client of the call nor `Close` and the settings of the
envelope: an error of kind `StatusInvalidArgument` (up to 1.3.0, those two of the
envelope waited for the call for ever). So it is in a trace or a request hook of
that client.

A writer that takes fewer bytes than it was given and says no error breaks the rule of
`io.Writer`: the call fails with `io.ErrShortWrite`. A reader ends with `io.EOF` only: its
`io.ErrUnexpectedEOF`, that of the body of an HTTP answer cut short, is a failure
(up to 1.3.0 what had come was sealed as if it were whole).

**Opening a stream writes data before its end is verified.** Each segment
is authenticated before it is written, but data cut short is found only
at the end: when `OpenStream` fails, discard everything it wrote.

```go
func sealReport(client *kmipkit.Client, envelope *kmipkit.Envelope, in io.Reader, out io.Writer) error {
	return envelope.SealStream(client, in, out, []byte("report"))
}
```

## Files

`SealFile` and `OpenFile` take two paths. The target is written to a new
file beside it and renamed only at the end; when opening, that file can
be read only by its owner (on Unix), and a failure removes it and leaves
the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

```go
func openReport(client *kmipkit.Client, envelope *kmipkit.Envelope) error {
	return envelope.OpenFile(client, "report.sealed", "report.pdf", []byte("report"))
}
```

## Rotating the KMS key: rewrap

`Rewrap` gives the same sealed data for another KMS key: the KMS decrypts
the data key with the old key and encrypts it with the new one. Only the
key part changes; the data is copied, not decrypted, and the context is
not needed. `RewrapFile` does it for a file (the target may be the
source). The old key must be one the envelope accepts. It takes no link
to another file, and no function here a pipe or a device, from 1.6.0 on
([files](../envelope.md#files)).

```go
func rotate(client *kmipkit.Client, sealed []byte, oldKey, newKey string) ([]byte, error) {
	rotated, err := kmipkit.NewEnvelope(kmipkit.TextID(newKey))
	if err != nil {
		return nil, err
	}
	defer rotated.Close()
	if err := rotated.Accept(kmipkit.TextID(oldKey)); err != nil {
		return nil, err
	}
	return rotated.Rewrap(client, sealed, kmipkit.TextID(newKey))
}
```

### Many files, and a run that can stop

`RewrapFiles` (from 1.2.0 on) moves many sealed files to the envelope's own
key, in place. A file already under it is left alone; the others must be
under a key the envelope accepts. The header of each file is read, every
time, so after a stop you run it again and it goes on where it was. A file
that fails is in the report (a `RewrapReport`) under `Failed`, a
`RewrapFailure` with the file and its error, and the other files still move.
What the file keeps, and what to check before you destroy the old key:
[envelope.md](../envelope.md#rotating-the-kms-key).

```go
func rotateFiles(client *kmipkit.Client, files []string, oldKey, newKey string) error {
	rotated, err := kmipkit.NewEnvelope(kmipkit.TextID(newKey))
	if err != nil {
		return err
	}
	defer rotated.Close()
	if err := rotated.Accept(kmipkit.TextID(oldKey)); err != nil {
		return err
	}
	report, err := rotated.RewrapFiles(client, files)
	if err != nil {
		return err
	}
	fmt.Println(report.Rewrapped, "rewrapped,", report.Already, "already done")
	for _, failed := range report.Failed {
		fmt.Println(failed.File+":", failed.Err)
	}
	return nil
}
```

## What sealed data says of itself

`kmipkit.EnvelopeInfo` (bytes) and `kmipkit.EnvelopeInfoFile` (a path)
read the header without the KMS: a `SealedInfo` with the KMS `Key` it
names, `SegmentSize`, `HeaderSize`, `SealedSize` and `PlaintextSize`.
Nothing of it is authenticated until the data is opened.

```go
func describe(sealed []byte) (string, error) {
	info, err := kmipkit.EnvelopeInfo(sealed)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s, %d bytes", info.Key, info.PlaintextSize), nil
}
```
