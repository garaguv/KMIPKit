# Envelope encryption

Part of the [Python guide](../python.md). From 1.1.0 on. Data is sealed in
the program with a key of its own, used once, and the KMS encrypts only
that key with one of its keys. What it is, when to use it and when not,
and what each setting costs, are in [envelope.md](../envelope.md); the
bytes, in [the format](../envelope/format.md). This page is the Python of
it.

It is synchronous only: from asyncio, run it in a thread
(`asyncio.to_thread`). The example is
[`envelope.py`](../../bindings/python/examples/envelope.py).

## Sealing and opening bytes

`kmipkit.Envelope(key)` makes an envelope for the KMS key (its *Unique
Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*).
`seal` seals bytes with one *Encrypt* of the client, bound to a
*context*: bytes of yours, not stored, that must be the same to open.
`open` opens them with one *Decrypt*, into a `bytearray` that is yours to
erase. `close` (or leaving a `with`) frees the envelope and the data keys
it kept.

```python
import kmipkit

with kmipkit.Envelope(key) as envelope:
    sealed = envelope.seal(client, data, b"table=users;column=iban")
    opened = envelope.open(client, sealed, b"table=users;column=iban")
    opened[:] = bytes(len(opened))
```

Data that was changed, or a context or a KMS key that is not the one it
was sealed with, raise `kmipkit.Integrity` (`Status.INTEGRITY`), with one
message that does not say which. Data sealed with a KMS key the envelope
does not accept raises `ConfigurationError` before anything is sent.

An envelope is used by many threads at once, each with its own client:
`pool.acquire()` gives them ([threads and pools](concurrency.md)).

## A blind index

From 1.3.0 on. `BlindIndex` gives a keyed fingerprint of a value, always the same for
the same value, for a second column that finds the rows of an encrypted one.
**It shows which rows have equal values**: [what it reveals, and when not to use
it](../blind-index.md). [Encrypted columns](field-encryption.md#finding-a-row-by-its-value)
use it with a database library.

```python
from kmipkit import BlindIndex, Envelope

with Envelope(key) as envelope:
    # Once, and kept with the settings of every program that uses the column.
    sealed_key = BlindIndex.new_key(envelope, client, b"customers.iban")
    # When the program starts, for each column: one Decrypt.
    ibans = BlindIndex(envelope, client, sealed_key, b"customers.iban")
with ibans:  # at the end, its key is erased; or ibans.close()
    fingerprint = ibans.fingerprint("ES9121000418450200051332")  # 64 hexadecimal digits
```

It is of one column, serves many threads at once, and asks the KMS only when it is
opened. `fingerprint` takes a `str` or bytes, and gives `None` for `None`.

From 1.6.0 on the sealed key opens for its column alone. `new_key_for_any_column` makes
one that opens for any, as those of 1.5, which `BlindIndex(...)` still reads.
`BlindIndex.bind_key(envelope, client, sealed_key, b"customers.iban")` seals one of those
again for its column, with the same fingerprints, and `BlindIndex.open_bound` takes no other:
[of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Settings

Each returns the envelope, and waits for the calls running.

| Method | What it does | Default |
|---|---|---|
| `accept(key)` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `accept_any_key()` | Opens data sealed with any key the client may use. | Off. |
| `segment_size(size)` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `suite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on, in the C library too. | 1. |
| `reuse_data_key(messages, seconds)` | One data key for up to `messages` messages (2^32 at most) and `seconds`. Zero for either turns it off; less than a millisecond counts as one. | Off. |
| `reuse_data_key_bytes(size)` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `cache_data_keys(entries, seconds)` | Keeps up to `entries` opened data keys, each for `seconds`. Zero for either turns it off; less than a millisecond counts as one. | Off. |

A negative number or time is a `ValueError`.
The numbers of the table are constants: `Envelope.SEGMENT_SIZE`, `MIN_SEGMENT_SIZE` and `MAX_SEGMENT_SIZE` (the default size
of a segment and its two ends), `REUSE_BYTES`, `MAX_REUSE_MESSAGES` and `MAX_REUSE_BYTES`.
`envelope.key` is the identifier of the KMS key it seals with,
a `str`, or an `Id` if it was given one. All are from 1.4.0 on.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.clear_data_keys()` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS. Unlike a setting, it does
not wait for the calls running, and a function that one of them calls (a stream, a
trace, a request hook) may call it (from 1.4.0 on). What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

```python
import kmipkit

envelope = kmipkit.Envelope(key).reuse_data_key(1000, 300).cache_data_keys(100, 300)
envelope.reuse_data_key_bytes(64 * 1024 * 1024)
```

## Streams

`seal_stream` and `open_stream` read a binary file object (`read`) to its
end and write another (`write`), a segment at a time; neither is closed
(`kmipkit.envelope.Reader` and `Writer` are their types, for a type checker).
What a stream raises, the call raises, and so does what the handler of a signal
raises meanwhile (Ctrl-C, a time limit of the program): the call ends, and what it
wrote is not whole. A `KmipError` of the stream is of another call: the call raises
then its own, which says what it had sent, `from` the other. A stream cannot use the client of the
call, nor close the envelope or change its settings: `RuntimeError` (up to 1.3.0,
a change waited for the call for ever). So it is in a trace or a request hook of
that client.

`write` gives how many bytes it took, as in Python's `io`, and is called again with
the rest until it has taken all (from 1.4.0 on; before, the rest was lost). One that
takes none is an `OSError`. `None` from an `io.RawIOBase` says that it can take none now:
`BlockingIOError`. `None` from any other object says nothing, and counts as all.

**Opening a stream writes data before its end is verified.** Each segment
is authenticated before it is written, but data cut short is found only
at the end: when `open_stream` raises, discard everything it wrote.

```python
import kmipkit

with kmipkit.Envelope(key) as envelope, open("report.pdf", "rb") as reader, open(
    "report.sealed", "wb"
) as writer:
    envelope.seal_stream(client, reader, writer, b"report")
```

## Files

`seal_file` and `open_file` take two paths. The target is written to a
new file beside it and renamed only at the end; when opening, that file
can be read only by its owner (on Unix), and a failure removes it and
leaves the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

```python
import kmipkit

with kmipkit.Envelope(key) as envelope:
    envelope.open_file(client, "report.sealed", "report.pdf", b"report")
```

## Rotating the KMS key: rewrap

`rewrap` gives the same sealed data for another KMS key: the KMS decrypts
the data key with the old key and encrypts it with the new one. Only the
key part changes; the data is copied, not decrypted, and the context is
not needed. `rewrap_file` does it for a file (the target may be the
source). The old key must be one the envelope accepts. It takes no link
to another file, and no function here a pipe or a device, from 1.6.0 on
([files](../envelope.md#files)).

```python
import kmipkit

with kmipkit.Envelope(wrapping_key).accept(key) as rotated:
    rewrapped = rotated.rewrap(client, ciphertext, wrapping_key)
```

### Many files, and a run that can stop

`rewrap_files` (from 1.2.0 on) moves many sealed files to the envelope's own
key, in place. A file already under it is left alone; the others must be
under a key the envelope accepts. The header of each file is read, every
time, so after a stop you run it again and it goes on where it was. A file
that fails is in the report (a `RewrapReport`) under `failed` with its
exception, and the other files still move. What the file keeps, and what to
check before you destroy the old key:
[envelope.md](../envelope.md#rotating-the-kms-key).

```python
import kmipkit

with kmipkit.Envelope(wrapping_key).accept(key) as rotated:
    report = rotated.rewrap_files(
        client, ["invoices/march.sealed", "invoices/april.sealed"],
    )
    print(f"{report.rewrapped} rewrapped, {report.already} already done")
    for file, error in report.failed.items():
        print(f"{file}: {error}")
```

## What sealed data says of itself

`Envelope.info` (bytes) and `Envelope.info_file` (a path) read the header
without the KMS: a `SealedInfo` with the KMS `key` it names,
`segment_size`, `header_size`, `sealed_size` and `plaintext_size`.
Nothing of it is authenticated until the data is opened.

```python
import kmipkit

info = kmipkit.Envelope.info(ciphertext)
print(info.key, info.plaintext_size)
```
