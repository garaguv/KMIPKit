# Envelope encryption

Part of the [C guide](../c-abi.md). From 1.1.0 on. Data is sealed in the
program with a key of its own, used once, and the KMS encrypts only that
key with one of its keys. What it is, when to use it and when not, and
what each setting costs, are in [envelope.md](../envelope.md); the bytes,
in [the format](../envelope/format.md). This page is the C of it.

It is synchronous only. The example is
[`examples/envelope.c`](../../crates/kmipkit-ffi/examples/envelope.c).

## Sealing and opening bytes

`kmip_envelope_new` makes an envelope for the KMS key (its *Unique
Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*).
`kmip_envelope_seal` seals bytes with one *Encrypt* of the client, bound
to a *context*: bytes of yours, not stored, that must be the same to open.
`kmip_envelope_open` opens them with one *Decrypt*. Both fill a
`kmip_buffer`; the opened data is erased when `kmip_buffer_free` frees
it.

```c
static const char iban[] = "ES91 2100 0418 4502 0005 1332";
static const char context[] = "table=users;column=iban";
kmip_envelope *envelope = NULL;
kmip_buffer sealed = KMIP_BUFFER_INIT;
kmip_buffer opened = KMIP_BUFFER_INIT;
if (kmip_envelope_new(key, &envelope, &error) == KMIP_STATUS_OK &&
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

Data that was changed, or a context or a KMS key that is not the one it
was sealed with, fail with `KMIP_STATUS_INTEGRITY`, with one message that
does not say which. Data sealed with a KMS key the envelope does not
accept fails with `KMIP_STATUS_CONFIGURATION` before anything is sent.

An envelope is used by many threads at once, each with its own client:
`kmip_pool_get` gives them ([pools](pools.md)). Set it up before it is
shared: its settings must not change while another thread uses it.

## A column of a database

Seal the value before it is bound to the statement and open it after it is
read, with the table and the column in the context, so that a value copied
to another column does not open there. The sealed bytes go to a binary
column (`BYTEA`, `BLOB`), a missing value as `NULL`. What to know about a
sealed column (its size, no search, rotation) is on the
[page for every language](../field-encryption.md).

```c
static const char column[] = "customers.iban";
static const char value[] = "ES91 2100 0418 4502 0005 1332";
kmip_envelope *envelope = NULL;
kmip_buffer stored = KMIP_BUFFER_INIT;
kmip_buffer opened = KMIP_BUFFER_INIT;
if (kmip_envelope_new(key, &envelope, &error) == KMIP_STATUS_OK &&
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
kmip_envelope *envelope = NULL;
kmip_buffer sealed_key = KMIP_BUFFER_INIT;
if (kmip_envelope_new(key, &envelope, &error) == KMIP_STATUS_OK &&
    kmip_blind_index_new_key(envelope, client, &sealed_key, &error) == KMIP_STATUS_OK) {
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
if (kmip_envelope_new(key, &envelope, &error) == KMIP_STATUS_OK &&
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
KMS again. A missing value is `NULL` in both columns. To add it to a column with
data, or to change its key:
[the steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key).

## Settings

| Function | What it does | Default |
|---|---|---|
| `kmip_envelope_accept` | Also opens data sealed with another KMS key: an older one, after a rotation. | Only the envelope's key. |
| `kmip_envelope_accept_any_key` | Opens data sealed with any key the client may use. | Off. |
| `kmip_envelope_set_segment_size` | The size of the segments it seals, 16 bytes to 16 MiB. | 64 KiB. |
| `kmip_envelope_set_reuse_data_key` | One data key for up to `messages` messages (2^32 at most) and `time_ms` milliseconds. Zero for either turns it off. | Off. |
| `kmip_envelope_set_reuse_data_key_bytes` | How many bytes a reused data key seals, up to 1 TiB (from 1.3.0 on). Zero turns the reuse off. | 1 GiB. |
| `kmip_envelope_set_cache_data_keys` | Keeps up to `entries` opened data keys, each for `time_ms` milliseconds. Zero for either turns it off. | Off. |

**While a data key is reused or cached, a KMS key that was revoked goes on
working**, until the time given passes. `kmip_envelope_clear_data_keys` (from 1.3.0 on)
erases the data keys kept, so that the next call asks the KMS; any thread may call it, unlike the settings. What
else these settings cost, and how to choose the numbers, is in
[envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones).

## Streams

`kmip_envelope_seal_stream` and `kmip_envelope_open_stream` read through a
`kmip_read_function` and write through a `kmip_write_function`, a segment
at a time, each with a context pointer of yours. A function returns 0, or
any other number to fail the call (`KMIP_STATUS_CONFIGURATION`).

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

`kmip_envelope_seal_file` and `kmip_envelope_open_file` take two paths.
The target is written to a new file beside it and renamed only at the
end; when opening, that file can be read only by its owner (on Unix), and
a failure removes it and leaves the target as it was.

```c
kmip_envelope *envelope = NULL; /* made as above */
if (kmip_envelope_open_file(envelope, client, "report.sealed", "report.pdf",
                            (const uint8_t *)"report", 6, &error) != KMIP_STATUS_OK) {
    fprintf(stderr, "%s\n", kmip_error_message(error));
}
```

## Rotating the KMS key: rewrap

`kmip_envelope_rewrap` gives the same sealed data for another KMS key:
the KMS decrypts the data key with the old key and encrypts it with the
new one. Only the key part changes; the data is copied, not decrypted,
and the context is not needed. `kmip_envelope_rewrap_file` does it for a
file (the target may be the source). The old key must be one the
envelope accepts.

```c
kmip_buffer sealed = KMIP_BUFFER_INIT; /* sealed with old-key-id */
kmip_envelope *rotated = NULL;
kmip_buffer rewrapped = KMIP_BUFFER_INIT;
if (kmip_envelope_new("new-key-id", &rotated, &error) == KMIP_STATUS_OK &&
    kmip_envelope_accept(rotated, "old-key-id", &error) == KMIP_STATUS_OK) {
    if (kmip_envelope_rewrap(rotated, client, sealed.data, sealed.len, "new-key-id", &rewrapped,
                             &error) == KMIP_STATUS_OK) {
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
envelope's own key, in place. A file already under it is left alone; the
others must be under a key the envelope accepts. The header of each file is
read, every time, so after a stop you run it again and it goes on where it
was. A file that fails is in the report with its error (lent with the
report: never free it), and the other files still move. What the file keeps,
and what to check before you destroy the old key:
[envelope.md](../envelope.md#rotating-the-kms-key).

```c
const char *files[] = {"invoices/march.sealed", "invoices/april.sealed"};
kmip_envelope *rotated = NULL;
kmip_rewrap_report *report = NULL;
if (kmip_envelope_new("new-key-id", &rotated, &error) == KMIP_STATUS_OK &&
    kmip_envelope_accept(rotated, "old-key-id", &error) == KMIP_STATUS_OK &&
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
the header without the KMS: a `kmip_sealed_info` with the KMS key it
names, `segment_size`, `header_size`, `sealed_size` and
`plaintext_size`, freed with `kmip_sealed_info_free`. Nothing of it is
authenticated until the data is opened.

```c
kmip_buffer sealed = KMIP_BUFFER_INIT; /* sealed as above */
kmip_sealed_info *info = NULL;
if (kmip_envelope_info(sealed.data, sealed.len, &info, &error) == KMIP_STATUS_OK) {
    printf("%s, %llu bytes\n", info->key, (unsigned long long)info->plaintext_size);
}
kmip_sealed_info_free(info);
```
