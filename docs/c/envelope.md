# Envelope encryption

Part of the [C guide](../c-abi.md). From 1.1.0 on.

With envelope encryption the program seals the data itself, with a key of
its own that it uses once, and the KMS encrypts only that key with one of
its keys. This page is how to do it in C. What it is, when to use it and
when not, and what each setting costs, are in [envelope.md](../envelope.md);
the bytes, in [the format](../envelope/format.md).

It is synchronous only. The example is
[`examples/envelope.c`](../../crates/kmipkit-ffi/examples/envelope.c).

## Sealing and opening bytes

| Function | What it does |
|---|---|
| `kmip_envelope_new` | Makes an envelope for a KMS key, named by its *Unique Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*. |
| `kmip_envelope_seal` | Seals bytes, with one *Encrypt* of the client. |
| `kmip_envelope_open` | Opens them, with one *Decrypt* of the client. |

Sealing binds the data to a *context*: bytes of yours that say where the
data belongs. The context is not stored, and the same bytes are needed to
open.

Sealing and opening fill a `kmip_buffer`. The opened data is erased when
`kmip_buffer_free` frees it.

```c
static const char iban[] = "ES91 2100 0418 4502 0005 1332";
static const char context[] = "table=users;column=iban";
kmip_envelope *envelope = NULL;
kmip_buffer sealed = KMIP_BUFFER_INIT;
kmip_buffer opened = KMIP_BUFFER_INIT;
if (kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error) == KMIP_STATUS_OK &&
    kmip_envelope_seal(envelope, client, (const uint8_t *)iban, sizeof iban - 1,
                       (const uint8_t *)context, sizeof context - 1, &sealed,
                       &error) == KMIP_STATUS_OK &&
    kmip_envelope_open(envelope, client, sealed.data, sealed.len, (const uint8_t *)context,
                       sizeof context - 1, &opened, &error) == KMIP_STATUS_OK) {
    printf("%.*s\n", (int)opened.len, (const char *)opened.data);
}
kmip_buffer_free(&opened);
kmip_buffer_free(&sealed);
kmip_envelope_free(envelope);
```

An envelope is used by many threads at once, each with its own client:
`kmip_pool_get` gives them ([pools](pools.md)). Set it up before it is
shared: its settings must not change while another thread uses it.

## Errors

| Status | When |
|---|---|
| `KMIP_STATUS_INTEGRITY` | The data was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong. |
| `KMIP_STATUS_CONFIGURATION` | The data was sealed with a KMS key the envelope does not accept: it fails before anything is sent. Also a segment size out of its bounds, and a file or a stream that cannot be read or written. |
| Any other | From the *Encrypt* or *Decrypt* of the client: the server, the connection, the request hook ([every status](errors.md#every-status)). |

## A column of a database

Seal the value before it is bound to the statement, and open it after it is
read. Put the table and the column in the context, so that a value copied
to another column does not open there.

The sealed bytes go to a binary column (`BYTEA`, `BLOB`), and a missing
value is `NULL`. What to know about a sealed column (its size, no search,
rotation) is on the [page for every language](../field-encryption.md).

```c
static const char column[] = "customers.iban";
static const char value[] = "ES91 2100 0418 4502 0005 1332";
kmip_envelope *envelope = NULL;
kmip_buffer stored = KMIP_BUFFER_INIT;
kmip_buffer opened = KMIP_BUFFER_INIT;
if (kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error) == KMIP_STATUS_OK &&
    kmip_envelope_seal(envelope, client, (const uint8_t *)value, sizeof value - 1,
                       (const uint8_t *)column, sizeof column - 1, &stored,
                       &error) == KMIP_STATUS_OK) {
    /* Write: bind stored.data, stored.len (sqlite3_bind_blob, PQexecParams...).
       Read: the bytes of the column, with the same context. */
    if (kmip_envelope_open(envelope, client, stored.data, stored.len, (const uint8_t *)column,
                           sizeof column - 1, &opened, &error) == KMIP_STATUS_OK) {
        printf("%.*s\n", (int)opened.len, (const char *)opened.data);
    } else { /* KMIP_STATUS_INTEGRITY: it was changed, or is of another column */
        fprintf(stderr, "%s\n", kmip_error_message(error));
    }
}
kmip_buffer_free(&opened);
kmip_buffer_free(&stored);
kmip_envelope_free(envelope);
```

### Finding a row by its value

From 1.3.0 on. A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

**Once**, by hand or when the column is made, make the key of the fingerprints
and store it, sealed, with the settings of every program that uses the column.
**Do not make another**: it gives other fingerprints, and the rows already
written are not found any more.

```c
static const char column[] = "customers.iban"; /* the key opens for no other */
kmip_envelope *envelope = NULL;
kmip_buffer sealed_key = KMIP_BUFFER_INIT;
if (kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error) == KMIP_STATUS_OK &&
    kmip_blind_index_new_key_for(envelope, client, (const uint8_t *)column, sizeof column - 1,
                                 &sealed_key, &error) == KMIP_STATUS_OK) {
    FILE *file = fopen("iban-index.key", "wbx"); /* x: fail if there is one already */
    bool stored = file != NULL && fwrite(sealed_key.data, 1, sealed_key.len, file) == sealed_key.len;
    if ((file != NULL && fclose(file) != 0) || !stored) {
        fprintf(stderr, "the new key was not stored: do not use it\n");
    }
}
kmip_buffer_free(&sealed_key);
kmip_envelope_free(envelope);
```

**When the program starts**, read those bytes and open them, once for each
column: it is one *Decrypt*.

```c
static const char column[] = "customers.iban";
static const char iban[] = "ES9121000418450200051332"; /* always written the same way */
uint8_t sealed_key[4096];
FILE *file = fopen("iban-index.key", "rb"); /* the stored one, never a new one */
size_t sealed_len = file != NULL ? fread(sealed_key, 1, sizeof sealed_key, file) : 0;
if (file != NULL) {
    fclose(file);
}
kmip_envelope *envelope = NULL;
kmip_blind_index *ibans = NULL;
char *fingerprint = NULL;
if (kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error) == KMIP_STATUS_OK &&
    kmip_blind_index_open(envelope, client, sealed_key, sealed_len,
                          (const uint8_t *)column, sizeof column - 1, &ibans,
                          &error) == KMIP_STATUS_OK &&
    kmip_blind_index_fingerprint(ibans, (const uint8_t *)iban, sizeof iban - 1, &fingerprint,
                                 &error) == KMIP_STATUS_OK) {
    /* 64 hexadecimal digits, to bind as text:
       INSERT INTO customers (iban, iban_fingerprint) VALUES (?, ?)
       SELECT iban FROM customers WHERE iban_fingerprint = ? */
    printf("%s\n", fingerprint);
}
kmip_string_free(fingerprint);
kmip_blind_index_free(ibans);
kmip_envelope_free(envelope);
```

An index is of one column, and many threads use it at once. It does not ask the
KMS again. A missing value is `NULL` in both columns, and the program sees to it:
a `value` of `NULL` with a length of 0 is the empty text, which has a fingerprint. To add it to a column with
data, or to change its key:
[the steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key).

From 1.6.0 on the sealed key opens for its column alone. `kmip_blind_index_new_key`, without
a column, makes one that opens for any, as those of 1.5, which `kmip_blind_index_open` still
reads. `kmip_blind_index_bind_key` seals one of those again for its column, with the same
fingerprints, and `kmip_blind_index_open_bound` takes no other:
[of one column, or of any](../blind-index.md#of-one-column-or-of-any).

## Settings

Each is a function that takes the envelope. Call them before the envelope
is shared between threads.

| Function | What it does | Default |
|---|---|---|
| `kmip_envelope_accept` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `kmip_envelope_accept_any_key` | Opens data sealed with any key the client may use. | Off. |
| `kmip_envelope_set_segment_size` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `kmip_envelope_set_suite` | How it encrypts what it seals, 1 or 2 ([the two suites](../envelope.md#the-two-suites)). It reads both. From 1.5.0 on. | 1. |
| `kmip_envelope_set_reuse_data_key` | One data key for up to `messages` messages (2^32 at most) and `time_ms` milliseconds. Zero for either turns it off. | Off. |
| `kmip_envelope_set_reuse_data_key_bytes` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `kmip_envelope_set_cache_data_keys` | Keeps up to `entries` opened data keys, each for `time_ms` milliseconds. Zero for either turns it off. | Off. |

A `time_ms` of a program that counts in something smaller has to be rounded up:
0 is off. The numbers of the table are constants: `KMIP_ENVELOPE_SEGMENT_SIZE`,
`KMIP_ENVELOPE_MIN_SEGMENT_SIZE`, `KMIP_ENVELOPE_MAX_SEGMENT_SIZE`,
`KMIP_ENVELOPE_REUSE_BYTES`, `KMIP_ENVELOPE_MAX_REUSE_MESSAGES` and
`KMIP_ENVELOPE_MAX_REUSE_BYTES`. `kmip_envelope_key(envelope)` is the identifier of the
KMS key it seals with, a `kmip_id` lent by the envelope. All are from 1.4.0 on.

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `kmip_envelope_clear_data_keys`
(from 1.3.0 on) erases the data keys kept, so that the next call asks the
KMS. Unlike the settings, any thread may call it. What else these settings
cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

## Streams

`kmip_envelope_seal_stream` and `kmip_envelope_open_stream` work a segment
at a time. They read through a function of yours, a `kmip_read_function`,
and write through another, a `kmip_write_function`. Each is given a context
pointer of yours. It returns 0, or any other number to fail the call
(`KMIP_STATUS_CONFIGURATION`). The one that writes takes all the bytes it is
given or fails: it cannot say that it took a part, so one that writes to a
socket or a pipe goes round until it has written them all.

```c
static int32_t read_file(void *context, uint8_t *buffer, size_t capacity, size_t *read)
{
    *read = fread(buffer, 1, capacity, (FILE *)context);
    return ferror((FILE *)context) ? 1 : 0;
}

static int32_t write_file(void *context, const uint8_t *bytes, size_t length)
{
    return fwrite(bytes, 1, length, (FILE *)context) == length ? 0 : 1;
}

static kmip_status seal_to(kmip_envelope *envelope, kmip_client *client, FILE *in, FILE *out,
                           kmip_error **error)
{
    return kmip_envelope_seal_stream(envelope, client, read_file, in, write_file, out,
                                     (const uint8_t *)"report", 6, error);
}
```

**Opening a stream writes data before its end is verified.** Each segment
is authenticated before it is written, but data cut short is found only
at the end: when `kmip_envelope_open_stream` fails, discard everything it
wrote.

`KMIP_STATUS_OK` says that your function took the bytes. A `FILE` may still hold
the last of them: check that `fclose(out)` returns 0 before you trust the file.

## Files

`kmip_envelope_seal_file` and `kmip_envelope_open_file` take two paths: the
source and the target. The target is written whole or not at all: the bytes
go to a new file beside it, renamed only at the end. When opening, only its
owner can read that new file (on Unix), and a failure removes it and leaves
the target as it was. One
failure comes later, on Unix: the rename that cannot be written to the disk.
Its error says that the target was replaced ([more](../envelope.md#files)).

```c
kmip_envelope *envelope = NULL; /* made as above */
if (kmip_envelope_open_file(envelope, client, "report.sealed", "report.pdf",
                            (const uint8_t *)"report", 6, &error) != KMIP_STATUS_OK) {
    fprintf(stderr, "%s\n", kmip_error_message(error));
}
```

## Rotating the KMS key: rewrap

`kmip_envelope_rewrap` gives the same sealed data for another KMS key. The
KMS decrypts the data key with the old key and encrypts it with the new
one. Only the key part changes: the data is copied, not decrypted, and the
context is not needed. The old key must be one the envelope accepts.

`kmip_envelope_rewrap_file` does it for a file. The target may be the
source.

```c
kmip_buffer sealed = KMIP_BUFFER_INIT; /* sealed with old-key-id */
kmip_envelope *rotated = NULL;
kmip_buffer rewrapped = KMIP_BUFFER_INIT;
if (kmip_envelope_new(&(kmip_id){.text = "new-key-id"}, &rotated, &error) == KMIP_STATUS_OK &&
    kmip_envelope_accept(rotated, &(kmip_id){.text = "old-key-id"}, &error) == KMIP_STATUS_OK) {
    if (kmip_envelope_rewrap(rotated, client, sealed.data, sealed.len,
                             &(kmip_id){.text = "new-key-id"}, &rewrapped, &error) ==
        KMIP_STATUS_OK) {
        printf("%zu bytes to store in place of the old ones\n", rewrapped.len);
    } else { /* keep the old ones: there is nothing to replace them with */
        fprintf(stderr, "%s\n", kmip_error_message(error));
    }
}
kmip_buffer_free(&rewrapped);
kmip_envelope_free(rotated);
```

### Many files, and a run that can stop

`kmip_envelope_rewrap_files` (from 1.2.0 on) moves many sealed files to the
envelope's own key, in place:

- A file already under that key is left alone. The others must be under a
  key the envelope accepts.
- The header of each file is read, every time. So after a stop you run it
  again and it goes on where it was.
- A file that fails is in the report with its error, and the other files
  still move. The error is lent with the report: never free it.

What the file keeps, and what to check before you destroy the old key:
[envelope.md](../envelope.md#rotating-the-kms-key).

```c
const char *files[] = {"invoices/march.sealed", "invoices/april.sealed"};
kmip_envelope *rotated = NULL;
kmip_rewrap_report *report = NULL;
if (kmip_envelope_new(&(kmip_id){.text = "new-key-id"}, &rotated, &error) == KMIP_STATUS_OK &&
    kmip_envelope_accept(rotated, &(kmip_id){.text = "old-key-id"}, &error) == KMIP_STATUS_OK &&
    kmip_envelope_rewrap_files(rotated, client, files, 2, &report, &error) == KMIP_STATUS_OK) {
    printf("%zu rewrapped, %zu already done\n", kmip_rewrap_report_rewrapped(report),
           kmip_rewrap_report_already(report));
    for (size_t i = 0; i < kmip_rewrap_report_failed_count(report); i++) {
        printf("%s: %s\n", kmip_rewrap_report_failed_path(report, i),
               kmip_error_message(kmip_rewrap_report_failed_error(report, i)));
    }
}
kmip_rewrap_report_free(report);
kmip_envelope_free(rotated);
```

## What sealed data says of itself

`kmip_envelope_info` (bytes) and `kmip_envelope_info_file` (a path) read
the header without the KMS. They give a `kmip_sealed_info`, freed with
`kmip_sealed_info_free`: the KMS key the data names (`key`),
`segment_size`, `header_size`, `sealed_size` and `plaintext_size`. Nothing
of it is authenticated until the data is opened.

```c
kmip_buffer sealed = KMIP_BUFFER_INIT; /* sealed as above */
kmip_sealed_info *info = NULL;
if (kmip_envelope_info(sealed.data, sealed.len, &info, &error) == KMIP_STATUS_OK) {
    printf("%s, %llu bytes\n", info->key, (unsigned long long)info->plaintext_size);
}
kmip_sealed_info_free(info);
```
