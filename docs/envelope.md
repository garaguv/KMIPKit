# Envelope encryption

From 1.1.0 on. Encrypt data in the program, with a key of its own that a
key of the KMS protects. The KMS never sees the data, its key never leaves
it, and changing that key does not mean encrypting the data again.

- **Sealing** makes a random *data key* (32 bytes, from OpenSSL), encrypts
  the data with it here (AES-256-GCM, in segments), and asks the KMS to
  encrypt the data key with the *KMS key* (one *Encrypt*). The sealed data
  holds both: the data encrypted, and the data key that only the KMS can
  open.
- **Opening** asks the KMS to decrypt the data key (one *Decrypt*) and
  decrypts the data here.
- **The context** is bytes of yours, such as `table=users;column=iban;id=42`,
  that are not stored and must be the same to open. Sealed data copied to
  another row, column or file does not open there.

The format of what is sealed, and its cryptography, are in
[envelope/format.md](envelope/format.md); why it is made so, in
[decision 0043](decisions/0043-envelope-encryption.md).

## When to use it, and when not

| Use it for | Rather not for |
|---|---|
| Fields of a database: an IBAN, a document number, a column of personal data. | A few bytes that the KMS can encrypt itself, if a call per value is acceptable: *Encrypt* with the KMS key is simpler ([the operation](kmip.md)). |
| Files, backups, exports, of any size: the KMS sees 32 bytes per file. | Data that must be searched or sorted while encrypted: it is opaque. |
| Many messages at a rate the KMS would not take one by one (with [reuse](#reusing-a-data-key-and-caching-opened-ones)). | Keys of a protocol (TLS, signatures): those are the KMS's keys, not data. |
| Rotating the KMS key without touching the data ([rewrap](#rotating-the-kms-key)). | Data another program must open without KMIPKit: the format is KMIPKit's own, documented, but no other tool reads it today. |

The KMS key is an AES key, *Active*, whose *Cryptographic Usage Mask* has
*Encrypt* and *Decrypt*, on a server that does AES-GCM with additional data
([which servers](#servers)).

## The simplest example

Seal a field and open it, in each language. The client is a connected
client (or one taken from a pool), and `key` the *Unique Identifier* of the
KMS key.

Rust ([`envelope.rs`](../crates/kmipkit/examples/envelope.rs)):

```rust
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(key.to_string());
let sealed = envelope.seal(&mut client, b"ES91 2100 0418 4502 0005 1332", b"users.iban")?;
let opened = envelope.open(&mut client, &sealed, b"users.iban")?; // a Secret
```

C ([`envelope.c`](../crates/kmipkit-ffi/examples/envelope.c)):

```c
kmip_envelope *envelope = NULL;
kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
kmip_envelope_new(key, &envelope, &error);
kmip_envelope_seal(envelope, client, data, data_len, (const uint8_t *)"users.iban", 10,
                   &sealed, &error);
kmip_envelope_open(envelope, client, sealed.data, sealed.len, (const uint8_t *)"users.iban",
                   10, &opened, &error);
```

Java ([`EnvelopeExample.java`](../bindings/java/examples/EnvelopeExample.java)):

```java
try (Envelope envelope = new Envelope(key)) {
    byte[] sealed = envelope.seal(client, data, "users.iban".getBytes(UTF_8));
    byte[] opened = envelope.open(client, sealed, "users.iban".getBytes(UTF_8));
}
```

C# ([`EnvelopeExample.cs`](../bindings/csharp/examples/EnvelopeExample.cs)):

```csharp
using var envelope = new Envelope(key);
byte[] sealedData = envelope.Seal(client, data, "users.iban"u8);
byte[] opened = envelope.Open(client, sealedData, "users.iban"u8);
```

C++ ([`envelope.cpp`](../bindings/cpp/examples/envelope.cpp)):

```cpp
kmipkit::Envelope envelope{key};
auto sealed = envelope.seal(client, data, "users.iban");
auto opened = envelope.open(client, sealed, "users.iban");
```

Python ([`envelope.py`](../bindings/python/examples/envelope.py)):

```python
envelope = kmipkit.Envelope(key)
sealed = envelope.seal(client, data, b"users.iban")
opened = envelope.open(client, sealed, b"users.iban")
```

Go ([`envelope`](../bindings/go/examples/envelope/main.go)):

```go
envelope, err := kmipkit.NewEnvelope(key)
defer envelope.Close()
sealed, err := envelope.Seal(client, data, []byte("users.iban"))
opened, err := envelope.Open(client, sealed, []byte("users.iban"))
```

Every language goes through the C library: the cryptography is written
once, in Rust. Each language's page: [Rust](rust/envelope.md),
[C](c/envelope.md), [Java](java/envelope.md), [C#](csharp/envelope.md),
[C++](cpp/envelope.md), [Python](python/envelope.md), [Go](go/envelope.md), [Node.js](node/envelope.md).

It is **synchronous only**, in every language: the asynchronous clients
have no envelope in this version. With a pool, take a client from it for
each call; one envelope serves many threads at once.

## Fields of a database

Seal each value with a context that names where it lives, and store the
sealed bytes (a `BYTEA`, a `VARBINARY`, base64 in a text column). A value of
up to 64 KiB takes one segment: the sealed bytes are the value plus 16
bytes of tag, plus a header of about 160 bytes (76, and the key's
identifier, IV, tag and data key encrypted by the KMS).

- **The context**: the table, the column and the row's own key
  (`users.iban.42`). A value copied to another row does not open there.
  Do not put in it what changes (a version, a date): the same context is
  needed to open.
- **One call to the KMS per value**, to seal and to open. For many values
  at once, [reuse and cache](#reusing-a-data-key-and-caching-opened-ones)
  cut that, at a cost.

To mark a column once and have it sealed and opened by JPA, Entity
Framework Core, SQLAlchemy or `database/sql`:
[encrypted columns](field-encryption.md) (from 1.2.0 on).

## Files

`seal_file` and `open_file` (with each language's spelling) take two
paths, and stream: memory stays at two segments whatever the size.

- The target is written to a new file beside it, with a random name, and
  renamed to the target only at the end: it is whole or untouched.
- Opening writes that new file with permissions for its owner only (on
  Unix; on Windows it gets those of its directory) and renames it only
  once the last segment is verified. A failure removes it and leaves the
  target as it was: no plaintext is left behind.
- Sealing writes its new file for its owner only too: a target that others
  could read is the owner's alone afterwards (`chmod` it again if a group
  must read the sealed file).
- Rewrapping keeps, from 1.2.0 on, what the target had: its permissions, its
  owner and its group (on Unix). Only root may give a file to another user,
  and another user only a group it is in: a file whose owner, or whose group
  if it has any permission on it, cannot be kept is **left as it was**, and
  the call fails (in `rewrap_files`, that file is among the failed) and says
  as whom to run it. Otherwise whoever used the file could not open it any
  more. Access lists and extended attributes are not kept. If the target is a
  link, the file it points to is the one replaced; a link to nothing is an
  error. A target that did not exist is its owner's alone.

The streams (`seal_stream`, `open_stream`) are for data that is not a
file: a socket, an upload. **Opening a stream writes data before its end
is verified**: each segment is authenticated before it is written, but
data cut short at a segment's edge is found only at the end. When it
fails, discard everything it wrote.

## Rotating the KMS key

The KMS key can be replaced by a new one without stopping the programs
that use it and without decrypting any data:

1. Make the new KMS key: `kmipkit key rotate OLD` ([command line](cli.md)),
   *Re-key* from a program, or `rotate` of
   [crypto-agility](agility.md#rotating-a-key), which does it by name. The
   old key stays in the KMS.
2. Make the envelope with the new key and `accept` the old one, and deploy
   the programs: what they seal uses the new key, and they open what
   either key sealed.
3. Rewrap the stored data, when convenient. `rewrap(client, sealed,
   new_key)` asks the KMS to decrypt the data key with the old key and
   encrypt it with the new one. Only the key part changes: the data is
   copied, not decrypted, and the context is not needed. `rewrap_file`
   does it for one file, in place if asked. `rewrap_files(client, files)`
   (from 1.2.0 on) does it for many files, as the next part says.
4. Prove that nothing is left: rewrap everything again. It must find
   nothing to move. It reads the header of every file, every time, so its
   answer is about the files as they are now. If it moved one, a program
   still seals with the old key: find it, and repeat.
5. Revoke the old key in the KMS (`kmipkit key revoke OLD --reason
   superseded`) and stop accepting it. It becomes *Deactivated*: KMIP lets
   it decrypt but never encrypt, so nothing new is sealed with it. From a
   program, in KMIP 3.0 send *Deactivate* and not *Revoke*, which there makes
   the key *Compromised* whatever the reason is (`kmipkit key revoke` does it
   for you).
6. **Before you destroy the old key, repeat step 4**, over every place that
   holds sealed data: what was put back from a backup since then is under
   the old key again. Backups themselves are not rewrapped: keep the key
   while you may need one. What it sealed never opens again once it is
   destroyed.

The command line does steps 3 and 4 for files:
[the whole rotation](cli.md#kmipkit-rewrap-all-path), command by command.

`info(sealed)` and `info_file(path)` say which KMS key a piece of sealed
data names, and its sizes, without the KMS: to find what is left to
rewrap.

### Many files, and a run that can stop

`rewrap_files` takes a list of sealed files:

- The header of each file is read. A file that names the envelope's key is
  left alone and counted as already done; any other is rewrapped in place
  (to a new file beside it, renamed over it at the end), so its key must be
  one the envelope accepts. Nothing but the file itself says that it is
  done: files put back from a backup, a second rotation and paths relative
  to another folder are all seen as they are.
- If the run stops (the program killed, the machine restarted), run it
  again: each file is whole, under the old key or the new one, and those
  already moved cost one small read. On Unix the rename is written to the
  disk before the file is counted.
- A program killed while it writes leaves the new file, hidden and maybe
  half written: `.NAME.kmipkit-....tmp`. A program that walks a folder to
  make its list leaves those out, as `kmipkit rewrap-all` does; delete them
  when no run is going on.
- A file that fails (not sealed data, under a key the envelope does not
  accept, refused by the KMS) is put in the report with its error and left
  as it was; the other files still move.
- The report says how many files were rewrapped and how many were already
  done, and lists each failure. Run again until it lists none and rewraps
  none.
- A link in the list is followed: the file it points to moves. A file with
  several hard links stops being shared: give every name of it, and each
  gets a copy of its own under the new key.
- Do not rewrap a file while a program seals it again: the one that ends
  last wins, and that can be the old content.

The same in every language: [Rust](rust/envelope.md#many-files-and-a-run-that-can-stop),
[C](c/envelope.md#many-files-and-a-run-that-can-stop),
[Java](java/envelope.md#many-files-and-a-run-that-can-stop),
[C#](csharp/envelope.md#many-files-and-a-run-that-can-stop),
[C++](cpp/envelope.md#many-files-and-a-run-that-can-stop),
[Python](python/envelope.md#many-files-and-a-run-that-can-stop),
[Go](go/envelope.md#many-files-and-a-run-that-can-stop),
[Node.js](node/envelope.md#rotating-the-kms-key-rewrap). From the
terminal, `kmipkit rewrap-all` walks folders
([cli.md](cli.md#kmipkit-rewrap-all-path)).

### From the terminal

The command line [`kmipkit`](cli.md) (from 1.1.0 on) seals, opens, rewraps
and inspects files in the same format:

```bash
kmipkit encrypt q4.pdf --key-id OLD --out q4.pdf.sealed --context q4
kmipkit inspect q4.pdf.sealed                    # which KMS key, without the KMS
kmipkit rewrap q4.pdf.sealed --to NEW            # after rotating the KMS key
kmipkit rewrap-all archive/ --from OLD --to NEW
kmipkit decrypt q4.pdf.sealed --out q4.pdf --context q4
```

## Which keys it opens with

The identifier of the KMS key is written in the sealed data, and anyone
who can write the data can change it. So an envelope opens only with its
own key and those added with `accept`: data that names another fails
before anything is sent (kind `Configuration`). `accept_any_key` opens
with whatever key the data names, among those the client may use: for a
program that only ever talks to a KMS whose keys are all for this.

## Reusing a data key and caching opened ones

Both are off by default, and both trade the KMS's view of each message for
fewer calls to it.

| Setting | What it saves | What it costs |
|---|---|---|
| `reuse_data_key(messages, time)` | One *Encrypt* of the KMS for up to `messages` messages sealed within `time`. Each message still has a key of its own, derived with a fresh salt, so no two messages share a payload key. | If that data key leaks (it is in the program's memory while reused), every message it sealed opens. The KMS no longer sees, logs or can refuse each message. |
| `cache_data_keys(entries, time)` | One *Decrypt* of the KMS per data key, for up to `entries` keys each kept for `time`. The context and the data are still checked every time. | Data keys stay in the program's memory, in `Secret`s erased when evicted. The KMS no longer sees or can refuse those opens; a KMS key revoked or a user's rights removed still opens until the entry expires. An entry past its time is erased at the next open, or when the cache is turned off or the envelope freed. |

Choose the limits by the harm one leaked key would do: a few hundred
messages and a few minutes, not millions and days. Zero for either number
turns the setting off.

## Errors

| What | Kind | Message |
|---|---|---|
| The data was changed, cut, reordered or extended; the context is another; the KMS key is another one the envelope accepts | `Integrity` | One text for all, which does not say which: "the sealed data does not open: it was changed, or the context or the key is not the one it was sealed with". |
| The part of the header the KMS opens (the wrapped data key, its IV or tag) was changed | `Integrity`, or `Server` | `Integrity` with the same text when the KMS answers *Cryptographic Failure*, as Cosmian KMS does; a KMS that refuses with another reason gives its own, as for any call. |
| It is not sealed data: another magic, an unknown version, suite, flag or wrapping method, a length out of bounds, a header cut short | `Integrity` | "this is not sealed data KMIPKit can open: ..." with what. |
| A KMS key the envelope does not accept; a segment size out of bounds; a file or stream that cannot be read or written | `Configuration` | What, and which. |
| The KMS refused (a key that is not *Active*, not allowed to *Encrypt*) | `Server` | The server's reason, as for any call. |
| The request hook or a policy refused the *Encrypt* or *Decrypt* | `Refused` | The reason. |

What does not open must not be used. `Integrity` from data that should
open is worth an alert: data at rest was changed, or the program mixed
contexts.

## With crypto-agility policies

Sealing and opening are calls of the client like any other, so the
[request hook and the policies](agility.md#how-it-is-applied) apply to
them. What a policy must allow for an envelope to work:

- *Encrypt* and *Decrypt* on the KMS key, with *Cryptographic Algorithm*
  AES, *Block Cipher Mode* GCM, an *IV/Counter/Nonce* of 12 bytes chosen
  by the client, and *Authenticated Encryption Additional Data*.
- No rule that fills *Random IV* in those requests: the envelope gives its
  own IV.
- The KMS key's recipe with *Cryptographic Usage Mask* [Encrypt, Decrypt]
  (the KMS checks it).

A policy that refuses AES-GCM refuses envelopes; one that only reports
(Warn) lets them through and says so. The data's own encryption, here in
the program, is AES-256-GCM whatever the policy says: the suite is in the
format, and a policy cannot change it.

## Servers

The data key is wrapped by *Encrypt* with AES-GCM and additional data,
and the IV chosen by the client: Utimaco ESKM 8.54.9 and PQCToday KMIP
0.17.0 refuse additional data without an IV, and Cosmian KMS 5.30.0 takes
either ([the interop reports](interop.md)). AES Key Wrap is not offered:
no server measured needs it. Each language's example is the check to run
against a server.

Sealing, opening and the refusal of another context were tried on Cosmian KMS
5.30.0 (KMIP 2.1), Utimaco ESKM 8.54.9 (2.1 and 3.0) and PQCToday KMIP 0.17.0
(3.0). Rewrapping to another key, one envelope and many files,
was tried on the three.

## Limits

- The format is version 1, suite 1 (AES-256-GCM, HKDF-SHA-256). Another
  suite would be a new number; data sealed today keeps opening.
- A message has at most 2^32 segments: 256 TiB with 64 KiB segments.
- One KMS key should protect at most 2^32 data keys (one for each message,
  without reuse): its IVs are random, and that is the limit NIST SP 800-38D
  gives for them. Change to a new KMS key before.
- Segments of 16 bytes to 16 MiB. The KMS key's identifier up to 1024
  bytes.
- Synchronous only.
- The opened bytes are erased where the language lets the library do it
  (Rust's `Secret`, C's `kmip_buffer`); a copy the program makes is its to
  erase ([secrets.md](secrets.md)).
- The threat model is in [what it protects against](evaluating/security.md#envelope-encryption).
