# Envelope encryption

Part of the [C++ guide](../cpp.md). From 1.1.0 on. Data is sealed in the
program with a key of its own, used once, and the KMS encrypts only that
key with one of its keys. What it is, when to use it and when not, and
what each setting costs, are in [envelope.md](../envelope.md); the bytes,
in [the format](../envelope/format.md). This page is the C++ of it.

It is synchronous only. The example is
[`envelope.cpp`](../../bindings/cpp/examples/envelope.cpp).

## Sealing and opening bytes

`kmipkit::Envelope envelope{key}` makes an envelope for the KMS key (its
*Unique Identifier*: an AES key, *Active*, that may *Encrypt* and
*Decrypt*). `seal` seals bytes with one *Encrypt* of the client, bound to
a *context*: bytes of yours in a `std::string_view`, not stored, that must
be the same to open. `open` opens them with one *Decrypt*, into a
`Secret`, which erases itself. The destructor frees the envelope and the
data keys it kept.

```cpp
const kmipkit::Envelope envelope{key};
const std::vector<std::uint8_t> sealed = envelope.seal(client, data, "table=users;column=iban");
const kmipkit::Secret opened = envelope.open(client, sealed, "table=users;column=iban");
```

Data that was changed, or a context or a KMS key that is not the one it
was sealed with, throw `IntegrityError` (`ErrorKind::Integrity`), with
one message that does not say which. Data sealed with a KMS key the
envelope does not accept throws `ConfigurationError` before anything is
sent.

An envelope is used by many threads at once, each with its own client:
`Pool::acquire` gives them ([threads and pools](concurrency.md)).

## A column of a database

Seal the value before it is bound to the statement and open it after it is
read, with the table and the column in the context, so that a value copied
to another column does not open there. The sealed bytes go to a binary
column (`BYTEA`, `BLOB`), a missing value as `NULL`. What to know about a
sealed column (its size, no search, rotation) is on the
[page for every language](../field-encryption.md).

```cpp
const kmipkit::Envelope envelope{key};
// Write: bind these bytes to the statement.
const std::vector<std::uint8_t> stored = envelope.seal(client, data, "customers.iban");
// Read: the bytes of the column, with the same context.
const kmipkit::Secret opened = envelope.open(client, stored, "customers.iban");
```

### Finding a row by its value

From 1.3.0 on. A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

```cpp
const kmipkit::Envelope envelope{key};
// Once, and kept with the settings of every program that uses the column.
const std::vector<std::uint8_t> sealed_key =
    kmipkit::BlindIndex::new_key(envelope, client, "customers.iban");
// When the program starts, for each column: one Decrypt.
const kmipkit::BlindIndex ibans{envelope, client, sealed_key, "customers.iban"};

// 64 hexadecimal digits, to bind as text, of a value always written the same way:
// INSERT INTO customers (iban, iban_fingerprint) VALUES (?, ?)
// SELECT iban FROM customers WHERE iban_fingerprint = ?
const std::string fingerprint = ibans.fingerprint("ES9121000418450200051332");
```

A `BlindIndex` is of one column, and many threads use it at once. It does not ask
the KMS again. A missing value is `NULL` in both columns, and the program sees to
it: an empty view is the empty text, which has a fingerprint. To add it to a column
with data, or to change its key:
[the steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key).

From 1.6.0 on the sealed key opens for its column alone. `BlindIndex::new_key_for_any_column`
makes one that opens for any, as those of 1.5, which the constructor still
reads. `BlindIndex::bind_key(envelope, client, sealed_key, "customers.iban")` seals one
of those again for its column, with the same fingerprints, and `BlindIndex::open_bound`
takes no other: [of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Settings

Each returns the envelope, and waits for the calls running.

| Method | What it does | Default |
|---|---|---|
| `accept(key)` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `accept_any_key()` | Opens data sealed with any key the client may use. | Off. |
| `segment_size(bytes)` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `suite(number)` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on, in the C library too. | 1. |
| `reuse_data_key(messages, time)` | One data key for up to `messages` messages (2^32 at most) and a `std::chrono::milliseconds`. Zero for either turns it off; a negative time throws `InvalidArgumentError`. | Off. |
| `reuse_data_key_bytes(bytes)` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `cache_data_keys(entries, time)` | Keeps up to `entries` opened data keys, each for a `std::chrono::milliseconds`. Zero for either turns it off; a negative time throws `InvalidArgumentError`. | Off. |

The numbers of the table are constants: `Envelope::default_segment_size`, `min_segment_size` and `max_segment_size` (the default size
of a segment and its two ends), `default_reuse_bytes`, `max_reuse_messages` and `max_reuse_bytes`.
A time in something smaller has to be rounded up, with `std::chrono::ceil`: zero is off.
`envelope.key()` is the identifier of the KMS key it seals with,
an `Id`. All are from 1.4.0 on.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `envelope.clear_data_keys()` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS. Unlike a setting, it does
not wait for the calls running. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

```cpp
kmipkit::Envelope envelope{key};
envelope.reuse_data_key(1000, std::chrono::minutes(5))
    .reuse_data_key_bytes(64 * 1024 * 1024)
    .cache_data_keys(100, std::chrono::minutes(5));
```

## Streams

`seal_stream` and `open_stream` read a `std::istream` to its end and write
a `std::ostream`, a segment at a time. What a stream throws, or a stream
that fails, the call throws. An `Error` of the stream is of another call: the
call throws then its own `ConfigurationError`, which says what it had sent, and
`std::rethrow_if_nested` throws the other. A stream can use neither the client of the call nor
the settings of the envelope: a `LibraryError` of kind `InvalidArgument` (up to
1.3.0, a setting waited for the call for ever). So it is in a trace or a request
hook of that client.

**Opening a stream writes data before its end is verified.** Each segment
is authenticated before it is written, but data cut short is found only
at the end: when `open_stream` throws, discard everything it wrote.

```cpp
const kmipkit::Envelope envelope{key};
std::ifstream in("report.pdf", std::ios::binary);
if (!in) {
    throw std::runtime_error("report.pdf cannot be opened");
}
std::ofstream out("report.sealed", std::ios::binary);
envelope.seal_stream(client, in, out, "report");
```

A stream that failed, as one whose file did not open, throws
`std::ios_base::failure` (from 1.4.0 on; before, it was sealed as an empty
document).

## Files

`seal_file` and `open_file` take two paths. The target is written to a
new file beside it and renamed only at the end; when opening, that file
can be read only by its owner (on Unix), and a failure removes it and
leaves the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

```cpp
const kmipkit::Envelope envelope{key};
envelope.open_file(client, "report.sealed", "report.pdf", "report");
```

## Rotating the KMS key: rewrap

`rewrap` gives the same sealed data for another KMS key: the KMS decrypts
the data key with the old key and encrypts it with the new one. Only the
key part changes; the data is copied, not decrypted, and the context is
not needed. `rewrap_file` does it for a file (the target may be the
source). The old key must be one the envelope accepts. It takes no link
to another file, and no function here a pipe or a device, from 1.6.0 on
([files](../envelope.md#files)).

```cpp
kmipkit::Envelope rotated{next_key};
rotated.accept(key);
const std::vector<std::uint8_t> rewrapped = rotated.rewrap(client, ciphertext, next_key);
```

### Many files, and a run that can stop

`rewrap_files` (from 1.2.0 on) moves many sealed files to the envelope's own
key, in place. A file already under it is left alone; the others must be
under a key the envelope accepts. The header of each file is read, every
time, so after a stop you run it again and it goes on where it was. A file
that fails is in the report's `failed` with its error, as a
`std::exception_ptr` to rethrow, and the other files still move. What the
file keeps, and what to check before you destroy the old key:
[envelope.md](../envelope.md#rotating-the-kms-key).

```cpp
kmipkit::Envelope rotated{next_key};
rotated.accept(key);
const kmipkit::RewrapReport report =
    rotated.rewrap_files(client, {"invoices/march.sealed", "invoices/april.sealed"});
std::cout << report.rewrapped << " rewrapped, " << report.already << " already done\n";
for (const auto& [file, error] : report.failed) {
    try {
        std::rethrow_exception(error);
    } catch (const kmipkit::Error& failed) {
        std::cout << file << ": " << failed.what() << "\n";
    }
}
```

## What sealed data says of itself

`Envelope::info` (bytes) and `Envelope::info_file` (a path) read the
header without the KMS: a `SealedInfo` with the KMS `key` it names,
`segment_size`, `header_size`, `sealed_size` and `plaintext_size`.
Nothing of it is authenticated until the data is opened.

```cpp
const kmipkit::SealedInfo info = kmipkit::Envelope::info(ciphertext);
std::cout << info.key << ", " << info.plaintext_size << " bytes\n";
```
