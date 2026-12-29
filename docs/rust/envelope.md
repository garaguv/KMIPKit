# Envelope encryption

Part of the [Rust guide](../rust.md). From 1.1.0 on. Data is sealed in the
program with a key of its own, used once, and the KMS encrypts only that
key with one of its keys. What it is, when to use it and when not, and
what each setting costs, are in [envelope.md](../envelope.md); the bytes,
in [the format](../envelope/format.md). This page is the Rust of it: the
module [`kmipkit::envelope`](../../crates/kmipkit/src/envelope.rs).

It is synchronous only: `kmipkit::aio::Client` has no envelope in this
version. The example is
[`envelope.rs`](../../crates/kmipkit/examples/envelope.rs).

## Sealing and opening bytes

`Envelope::new` takes the *Unique Identifier* of the KMS key (an AES key,
*Active*, that may *Encrypt* and *Decrypt*). `seal` makes the sealed bytes
with one *Encrypt* of the client; `open` gives the data back as a
`Secret`, erased when dropped, with one *Decrypt*. The context is bytes of
yours, not stored, that must be the same to open.

```rust
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(key.to_string());
let sealed: Vec<u8> = envelope.seal(&mut client, b"ES91 2100 0418 4502 0005 1332", b"users.iban.42")?;
let opened = envelope.open(&mut client, &sealed, b"users.iban.42")?;
assert_eq!(&opened[..], b"ES91 2100 0418 4502 0005 1332");
```

An `Envelope` is `Send + Sync`: one serves many threads, each with its own
client. A `PooledClient` is a client (`&mut *pooled`):

```rust
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(key.to_string());
let mut lent = pool.get()?;
let sealed = envelope.seal(&mut lent, b"row 7", b"orders.note.7")?;
```

## A column of a database

There is no adapter for sqlx or Diesel ([why](../decisions/0049-field-encryption.md)):
seal before `bind` and open after the fetch, with the column in the context.
What to know about a sealed column (size, `NULL`, no search, rotation) is on
the [page for every language](../field-encryption.md).

```rust
use kmipkit::client::Pool;
use kmipkit::envelope::Envelope;
use kmipkit::Secret;

/// A binary column sealed on write and opened on read.
struct Column<'a> {
    envelope: &'a Envelope,
    pool: &'a Pool,
    context: &'a str, // "customers.iban"
}

impl Column<'_> {
    fn seal(&self, value: &[u8]) -> Result<Vec<u8>, kmipkit::Error> {
        self.envelope.seal(&mut *self.pool.get()?, value, self.context.as_bytes())
    }

    fn open(&self, stored: &[u8]) -> Result<Secret<Vec<u8>>, kmipkit::Error> {
        self.envelope.open(&mut *self.pool.get()?, stored, self.context.as_bytes())
    }
}
```

With sqlx, `.bind(column.seal(iban.as_bytes())?)` to write, and
`column.open(row.get("iban"))?` to read. Both wait for the KMS: in an async
program call them in `spawn_blocking`.

### Finding a row by its value

From 1.3.0 on. A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

```rust
use kmipkit::blind_index::BlindIndex;
use kmipkit::envelope::Envelope;

/// One way to write an IBAN, to store it and to look for it.
fn normalised(iban: &str) -> String {
    iban.replace(' ', "").to_uppercase()
}

let envelope = Envelope::new(key.to_string());
// Once, and kept with the settings of every program that uses the column.
let sealed_key: Vec<u8> = BlindIndex::new_key_for(&envelope, &mut client, b"customers.iban")?;
// When the program starts, for each column: one Decrypt.
let ibans = BlindIndex::open(&envelope, &mut client, &sealed_key, b"customers.iban")?;

// INSERT INTO customers (iban, iban_fingerprint) VALUES (?, ?)
let iban = normalised("ES91 2100 0418 4502 0005 1332");
let _sealed = envelope.seal(&mut client, iban.as_bytes(), b"customers.iban")?;
let stored = ibans.fingerprint(iban.as_bytes())?; // 64 hexadecimal digits

// SELECT iban FROM customers WHERE iban_fingerprint = ?
let looked_for = ibans.fingerprint(normalised("es9121000418450200051332").as_bytes())?;
assert_eq!(looked_for, stored);
```

A `BlindIndex` is of one column, and many threads use it at once (`&self`). It
does not ask the KMS again. A missing value is `NULL` in both columns. To add it
to a column with data, or to change its key:
[the steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key).

From 1.6.0 on the sealed key opens for its column alone. `BlindIndex::new_key`, without
a column, makes one that opens for any, as those of 1.5, which `open` still reads.
`BlindIndex::bind_key(&envelope, &mut client, &sealed_key, b"customers.iban")` seals
one of those again for its column, with the same fingerprints, and
`BlindIndex::open_bound` takes no other: [of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Errors

```rust
use kmipkit::envelope::Envelope;
use kmipkit::ErrorKind;

let envelope = Envelope::new(key.to_string());
let sealed = envelope.seal(&mut client, b"secret", b"here")?;
match envelope.open(&mut client, &sealed, b"elsewhere") {
    Err(error) if error.kind() == ErrorKind::Integrity => println!("{error}"),
    other => println!("{:?}", other.map(|data| data.len())),
}
```

| Error | Kind | When |
|---|---|---|
| `Error::Integrity` | `Integrity` | The data was changed, or the context or the KMS key is another (one text for all), or it is not sealed data (with what). |
| `Error::Envelope` | `Configuration` | A KMS key the envelope does not accept, a segment size out of bounds, a file or stream that cannot be read or written. |
| Any other | its own | From the *Encrypt* or *Decrypt* of the client: the server, the connection, the request hook. |

## Settings

Each is a method that takes and returns the envelope:

| Method | What it does | Default |
|---|---|---|
| `accept(key)` | Also opens data sealed with this KMS key: an older one, after a rotation. | Only the envelope's key. |
| `accept_any_key()` | Opens data sealed with any key the client may use. | Off. |
| `segment_size(bytes)` | The size of the segments it seals, `MIN_SEGMENT_SIZE` (16) to `MAX_SEGMENT_SIZE` (16 MiB). Out of those, sealing fails. | `SEGMENT_SIZE`, 64 KiB. |
| `suite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on. | 1. |
| `reuse_data_key(messages, time)` | One data key for up to `messages` messages, `MAX_REUSE_MESSAGES` (2^32) at most, within `time`. Zero for either turns it off. | Off. |
| `reuse_data_key_bytes(bytes)` | How many bytes a reused data key seals, up to `MAX_REUSE_BYTES`, 1 TiB (from 1.3.0 on). Zero turns the reuse off. | `REUSE_BYTES`, 1 GiB. |
| `cache_data_keys(entries, time)` | Keeps up to `entries` opened data keys, each for `time`. Zero for either turns it off. | Off. |

```rust
use std::time::Duration;
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(new_key.to_string())
    .accept(old_key.to_string())
    .reuse_data_key(500, Duration::from_secs(300))
    .reuse_data_key_bytes(64 * 1024 * 1024)
    .cache_data_keys(100, Duration::from_secs(300));
```

`envelope.key()` is the identifier of the KMS key it seals with, an
`Identifier`.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.clear_data_keys()` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS; any thread may call it. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

## Streams and files

`seal_stream` and `open_stream` take any `Read` and `Write`, a segment at a
time; `seal_file` and `open_file` take two paths.

```rust
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(key.to_string());
envelope.seal_file(&mut client, "report.pdf", "report.pdf.sealed", b"report")?;
envelope.open_file(&mut client, "report.pdf.sealed", "report-copy.pdf", b"report")?;
```

A target file is written to a new file beside it and renamed at the end.
When opening, that file can be read only by its owner (on Unix), and a
failure removes it and leaves the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

**`open_stream` writes data before its end is verified**: each segment is
authenticated before it is written, but data cut short is found only at
the end. When it fails, discard everything it wrote.

## Rotating the KMS key: rewrap

`rewrap(client, sealed, new_key)` gives the same sealed data for another
KMS key: only the key part changes, the data is copied, and the context is
not needed. The old key must be one the envelope accepts. `rewrap_file`
does it for a file; the target may be the source. It takes no link
to another file, and no function here a pipe or a device, from 1.6.0 on
([files](../envelope.md#files)).

```rust
use kmipkit::envelope::{self, Envelope};

let envelope = Envelope::new(new_key.to_string()).accept(old_key.to_string());
let sealed: Vec<u8> = Vec::new(); // sealed with old_key, as stored
if envelope::info(&sealed)?.key == old_key.to_string() {
    let _rewrapped = envelope.rewrap(&mut client, &sealed, &new_key.to_string())?;
}
```

### Many files, and a run that can stop

`rewrap_files(client, files)` (from 1.2.0 on) moves many sealed files to the
envelope's own key, in place. A file already under it is left alone; the
others must be under a key the envelope accepts. The header of each file is
read, every time, so after a stop you run it again and it goes on where it
was. A file that fails is in the report's `failed` with its error, and the
other files still move. What the file keeps, and what to check before you
destroy the old key: [envelope.md](../envelope.md#rotating-the-kms-key).

```rust
use kmipkit::envelope::{Envelope, RewrapReport};

let envelope = Envelope::new(new_key.to_string()).accept(old_key.to_string());
let files = ["invoices/march.sealed", "invoices/april.sealed"];
let report: RewrapReport = envelope.rewrap_files(&mut client, files);
println!("{} rewrapped, {} already done", report.rewrapped, report.already);
for (file, error) in &report.failed {
    println!("{}: {error}", file.display());
}
```

## What sealed data says of itself

`envelope::info(&sealed)` and `envelope::info_file(path)` read the header
without the KMS: an `Info` with `key` (the KMS key it names),
`segment_size`, `header_size`, `sealed_size` and `plaintext_size`. Nothing
of it is authenticated until the data is opened.
