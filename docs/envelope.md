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
| Files, backups, exports, of any size: the KMS sees 32 bytes per file. | Data that must be searched or sorted while encrypted: it is opaque. Only an exact value can be found, with [a second column](blind-index.md). |
| Many messages at a rate the KMS would not take one by one (with [reuse](#reusing-a-data-key-and-caching-opened-ones)). | Keys of a protocol (TLS, signatures): those are the KMS's keys, not data. |
| Rotating the KMS key without touching the data ([rewrap](#rotating-the-kms-key)). | Data another program must open without KMIPKit: the format is KMIPKit's own, documented, but no other tool reads it today. |

The KMS key is an AES key, *Active*, whose *Cryptographic Usage Mask* has
*Encrypt* and *Decrypt*, on a server that does AES-GCM with additional data
([which servers](#servers)).

## The simplest example

Seal a field and open it, in each language. The client is a connected
client (or one taken from a pool), and `key` the *Unique Identifier* of the
KMS key.

A server of KMIP 3.0 may name its keys by a *Reference*, and take nothing else
back: give the envelope the identifier as the server gave it. The sealed data
keeps only its text, so the program that opens it says the kind: with the key of
the envelope, or with each older key that it accepts. An envelope that accepts any
key takes the kind of its own.

Rust ([`envelope.rs`](../crates/kmipkit/examples/envelope.rs)):

```rust
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(&key);
let sealed = envelope.seal(&mut client, b"ES91 2100 0418 4502 0005 1332", b"users.iban")?;
let opened = envelope.open(&mut client, &sealed, b"users.iban")?; // a Secret
```

C ([`envelope.c`](../crates/kmipkit-ffi/examples/envelope.c)):

```c
kmip_envelope *envelope = NULL;
kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
kmip_envelope_new(&key, &envelope, &error);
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

Node.js ([`envelope.ts`](../bindings/node/examples/envelope.ts)):

```ts
const envelope = new Envelope(key);
const sealed = await envelope.seal(client, data, Buffer.from('users.iban'));
const opened = await envelope.open(client, sealed, Buffer.from('users.iban'));
await envelope.close();
```

Every language goes through the C library: the cryptography is written
once, in Rust. Each language's page: [Rust](rust/envelope.md),
[C](c/envelope.md), [Java](java/envelope.md), [C#](csharp/envelope.md),
[C++](cpp/envelope.md), [Python](python/envelope.md), [Go](go/envelope.md), [Node.js](node/envelope.md).

It is **synchronous only**, in every language but Node.js, where every call
gives a promise: the asynchronous clients have no envelope in this version.
With a pool, take a client from it for
each call; one envelope serves many threads at once.

## Fields of a database

Seal each value with a context that names where it lives, and store the
sealed bytes (a `BYTEA`, a `VARBINARY`, base64 in a text column). A value of
up to 64 KiB takes one segment: the sealed bytes are the value plus 16
bytes of tag (28 bytes with [suite 2](#the-two-suites)), plus a header of 179 bytes when the key's identifier is a UUID
(76 fixed; then the method, and the key's identifier, IV, tag and data key encrypted by the KMS, each with its length).

- **The context**: the table, the column and the row's own key
  (`users.iban.42`). A value copied to another row does not open there.
  Do not put in it what changes (a version, a date): the same context is
  needed to open.
- **One call to the KMS per value**, to seal and to open. For many values
  at once, [reuse and cache](#reusing-a-data-key-and-caching-opened-ones)
  cut that, at a cost.

To mark a column once and have it sealed and opened by JPA, Entity
Framework Core, SQLAlchemy or `database/sql`:
[encrypted columns](field-encryption.md) (from 1.2.0 on). To find a row by the
exact value of one: [a blind index](blind-index.md) (from 1.3.0 on), and what
it reveals.

## Files

`seal_file` and `open_file` (with each language's spelling) take two
paths, and stream: memory stays at two segments whatever the size.

- The target is written to a new file beside it, with a random name, and
  renamed to the target only at the end: it is whole or untouched.
- Opening writes that new file with permissions for its owner only (on
  Unix; on Windows it gets those of its directory) and renames it only
  once the last segment is verified. A failure removes it and leaves the
  target as it was: no plaintext is left behind.
- One failure comes after the rename. On Unix the folder is then written to the
  disk, so that a power cut does not undo the rename. If that fails, the call
  fails and its error says that the target **was replaced** and is whole: what
  is not known is whether it outlasts a power cut. Sealing, opening or
  rewrapping again is safe.
- Windows does not replace a file that another program has open: from 1.3.0 on it is
  tried for a second, and then the call fails.
- Sealing writes its new file for its owner only too: a target that others
  could read is the owner's alone afterwards (`chmod` it again if a group
  must read the sealed file).
- Rewrapping keeps, from 1.2.0 on, what the target had: its permissions, its
  owner and its group (on Unix). Only root may give a file to another user,
  and another user only a group it is in: a file whose owner, or whose group
  if it has any permission on it, cannot be kept is **left as it was**, and
  the call fails (in `rewrap_files`, that file is among the failed) and says
  as whom to run it. Otherwise whoever used the file could not open it any
  more. Access lists and extended attributes are not kept. A target that did
  not exist is its owner's alone.
- Rewrapping in place (the target is the source) follows a link once: the file
  it leads to is read, and replaced in the folder where it is, whatever the path
  leads to by then. On Unix the name is looked at again just before the rename: if
  another file has taken its place, that file **is left as it is** and the call
  fails. From 1.6.0 on, any other target that is a link is an error: give the file
  it leads to.
- **There is no lock: programs that write the same file have to take turns.** Of two that
  rewrap it at once, the one that ends later usually fails, and the file is whole and
  under its new key. No system looks and renames in one step, so if both do it in the same
  instant the later one replaces the other: two rewraps have the same data, for
  the key of the later, but what another program had just put there is lost.
- What is opened or rewrapped, and what `info_file` reads, is a regular file:
  from 1.6.0 on a pipe or a device is an error, and is not waited for. Use the
  streams for one. `seal_file` takes a pipe as its source.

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
[the whole rotation](cli/envelope.md#kmipkit-rewrap-all-path), command by command.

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
  as it was, unless its error says that it was replaced
  ([Files](#files)); the other files still move.
- The report says how many files were rewrapped and how many were already
  done, and lists each failure. Run again until it lists none and rewraps
  none.
- A link in the list is followed: the file it leads to moves, as
  [Files](#files) says. A pipe is among the failed. A file with
  several hard links stops being shared: give every name of it, and each
  gets a copy of its own under the new key.
- A path given twice to the call that takes many files is done, and counted, once.
- Do not rewrap a file while a program seals it again. On Unix the rewrap
  sees that another file is there and fails, but for an instant before it ends;
  on Windows the one that ends last wins, and that can be the old content.

The same in every language: [Rust](rust/envelope.md#many-files-and-a-run-that-can-stop),
[C](c/envelope.md#many-files-and-a-run-that-can-stop),
[Java](java/envelope.md#many-files-and-a-run-that-can-stop),
[C#](csharp/envelope.md#many-files-and-a-run-that-can-stop),
[C++](cpp/envelope.md#many-files-and-a-run-that-can-stop),
[Python](python/envelope.md#many-files-and-a-run-that-can-stop),
[Go](go/envelope.md#many-files-and-a-run-that-can-stop),
[Node.js](node/envelope.md#rotating-the-kms-key-rewrap). From the
terminal, `kmipkit rewrap-all` walks folders
([cli.md](cli/envelope.md#kmipkit-rewrap-all-path)).

### From the terminal

The command line [`kmipkit`](cli.md) (from 1.1.0 on) seals, opens, rewraps
and inspects files in the same format:

```bash
kmipkit encrypt q4.pdf --key-id OLD --out q4.pdf.sealed --context q4
kmipkit inspect q4.pdf.sealed                    # which KMS key, without the KMS
kmipkit rewrap q4.pdf.sealed --from OLD --to NEW # after rotating the KMS key
kmipkit rewrap-all archive/ --from OLD --to NEW
kmipkit decrypt q4.pdf.sealed --key-id NEW --out q4.pdf --context q4
```

From 1.6.0 on, `rewrap` needs `--from` and `decrypt` needs `--key-id`: like an envelope, they take only
what that key sealed ([below](#which-keys-it-opens-with)).

## Which keys it opens with

The identifier of the KMS key is written in the sealed data, and anyone
who can write the data can change it. So an envelope opens only with its
own key and those added with `accept`: data that names another fails
before anything is sent (kind `Configuration`). `accept_any_key` opens
with whatever key the data names, among those the client may use: for a
program that only ever talks to a KMS whose keys are all for this.

## Reusing a data key and caching opened ones

By default every message has a data key of its own, and sealing or opening
it is one call to the KMS. A busy program can keep data keys in memory, for
a time, and call the KMS once for many messages. Two settings, both off by
default:

- `reuse_data_key(messages, time)`: sealing uses one data key for up to
  `messages` messages, for up to `time`, and for up to 1 GiB of data
  (`reuse_data_key_bytes(bytes)` changes it, from 1.3.0 on). Whichever comes
  first, the next message gets a new one. It saves *Encrypt*.
- `cache_data_keys(entries, time)`: opening keeps up to `entries` data keys
  the KMS opened, each for up to `time`. It saves *Decrypt*, for values
  sealed with a reused data key or opened again and again.

> **While a data key is kept, the KMS is not asked.** If the KMS key is
> revoked, destroyed or rotated, or the program's permission is withdrawn, an
> envelope with these settings **goes on sealing and opening until `time`
> passes**. `time` is that window: choose the longest you accept. To close it
> at once, call `clear_data_keys()` in every program (from 1.3.0 on), or
> restart them.

There is no default for the messages, the entries and the times: the program
says them. A prudent start is 1000 messages, 100 entries and 5 minutes for
both.

| Limit | Default | Not beyond | Why |
|---|---|---|---|
| Messages of a reused data key | off | 2^32; more counts as 2^32 | [The arithmetic](decisions/0054-limits-of-a-reused-data-key.md#the-numbers). |
| Bytes of a reused data key | 1 GiB | 1 TiB; more counts as 1 TiB | A data key that leaks opens all it sealed: 1 GiB bounds that, and one call per GiB is not noticed. |
| Time of a reused or an opened data key | off | none | It is the window above. |
| Opened data keys | off | none | Memory: about 250 bytes each. When full, the oldest goes. |

Zero for any of them turns its setting off.

What it costs in safety, and what stays as it was:

- **A leaked data key opens every message it sealed**, instead of one. It is
  in the program's memory while it is kept.
- **The KMS sees fewer calls**: its log no longer shows each message, and it
  cannot refuse one. Nor can a [policy or a request
  hook](#with-crypto-agility-policies) of the client, which look at calls.
- **The cache is the envelope's, not the client's.** A data key opened with
  one client's credentials opens for every client the envelope is used with.
  If your clients have different rights, or talk to different servers, give
  each its own envelope.
- Each message still has an encryption key of its own, derived with a fresh
  random salt, and its context is checked every time: values that share a data
  key do not open in each other's place.
- The format does not change: what is sealed with these settings opens
  without them, and, in suite 1, with 1.1.0 and 1.2.0.

Details that matter sometimes:

- **Bytes.** What `seal` and `seal_file` are given counts before it is
  sealed, so it never passes the limit: a message that does not fit gets a
  new data key. The size of a stream is known only at its end and counts
  then. Until then nothing else uses its data key, so only that one stream can
  pass the limit, and streams sealed at the same moment ask the KMS for a data
  key each (one *Encrypt*). A file that grows while it is sealed is sealed again
  as a stream.
- **Threads** share the kept keys. When a data key runs out, those sealing at
  that moment ask for one each, and one is kept.
- **Processes.** A process made with `fork` starts with no data key, whatever
  its parent had (from 1.3.0 on), so each limit is for one process. Call
  `fork` while no other thread uses the envelope, and give the child clients
  of its own.
- **Erasing.** A data key is overwritten in memory when it is let go: replaced,
  pushed out, cleared, or the envelope freed. One past a limit is let go at the
  next seal or open with the envelope: a program that does neither for a while
  and must not hold it calls `clear_data_keys()`.
- **Sleep.** On Linux and macOS the time does not run while the machine is
  suspended.
- **Rewrapping** always asks the KMS. Values that shared a data key each get a
  key part of their own, so opening them afterwards is one *Decrypt* for each,
  the first time.

How much it saves is in [performance.md](performance.md#envelope-encryption);
how many calls a program makes, in the [metrics](telemetry.md) of *Encrypt*
and *Decrypt*.

## The two suites

From 1.5.0 on, sealed data can be written in two ways. Both encrypt with
AES-256-GCM, and both are read by every language with no setting: which one it is,
the data says.

| | Suite 1, the default | Suite 2 |
|---|---|---|
| The nonce of each segment | Made by KMIPKit: a prefix derived from the data key, and the number of the segment | Made inside the cryptographic module of OpenSSL, at random, and written with the segment |
| Two equal nonces in one message | Cannot happen | Can happen, by chance: less than 2^-49 for a message of 1 TiB |
| Read by | 1.1.0 and later | 1.5.0 and later |
| Each segment adds | 16 bytes | 28 bytes |

**When to choose suite 2.** When you have to work with a validated module (FIPS
140), whose rules want the module to make the nonce of AES-GCM:
[what was measured](fips.md#sealing-an-envelope). For anything else, stay with suite 1.
Suite 2 is not safer: it is for who needs that approval.

**How to choose it.** One setting of the envelope, which decides what it seals from
then on:

| Language | Setting |
|---|---|
| Rust | `Envelope::new(key).suite(2)` |
| C | `kmip_envelope_set_suite(envelope, 2, &error)` |
| Java | `new Envelope(key).suite(2)` |
| C# | `new Envelope(key).WithSuite(2)` |
| C++ | `envelope.suite(2)` |
| Python | `Envelope(key).suite(2)` |
| Go | `envelope.SetSuite(2)` |
| Node.js | `new Envelope(key, { suite: 2 })`, or `await envelope.suite(2)` |
| The command line | `kmipkit encrypt FILE --suite 2` |
| Spring Boot | `kmipkit.envelope.suite: 2` |
| ASP.NET Core | `KmipKit:Envelope:Suite`: 2 |

Another number is refused when something is sealed, with the kind `Configuration`, and by the two frameworks
when the envelope is made.

**Update every reader first.** A program with KMIPKit 1.1.0 to 1.4.0 does not open suite 2.
It fails before asking the KMS, with the kind `Integrity` and this message:

```text
this is not sealed data KMIPKit can open: its suite, 2, is not known
```

So update every program that reads, then set the suite in those that write.

**To move data from one suite to the other**, open it and seal it again. A
[rewrap](#rotating-the-kms-key) changes the KMS key and leaves the data in the suite it has,
whatever the setting says.

**OpenSSL.** Suite 2 needs two things of it: a nonce that it makes itself, and the key
derivation KBKDF. Every OpenSSL from 3.0 on has both, unless it was built without them.
If the one in use does not, sealing and opening suite 2 fail with the kind `Configuration` and
`the OpenSSL in use cannot do the envelope's suite 2`. Nothing is then sealed in another way, and suite 1
goes on working.

**The limits.** Three keys take part, and each has its own:

| Key | What it encrypts | Limit |
|---|---|---|
| The key of the message | Its segments. Each message has another. | 2^32 segments. The probability that two of its nonces are equal is less than n² / 2^97 for n segments: with segments of 64 KiB, 2^-69 for 1 GiB and 2^-49 for 1 TiB. Larger segments make it smaller. Two equal ones would show the difference between two segments, and let them be forged. |
| The data key | Nothing: the others are derived from it | Those of [reuse](#reusing-a-data-key-and-caching-opened-ones), as in suite 1. |
| The KMS key | The data keys, one for each message without reuse and one for each rewrap | 2^32 in all, of all the programs that use it, as in suite 1. KMIPKit cannot count them: change the KMS key before. |

Byte by byte: [the format](envelope/format.md#suite-2). Why it is so:
[decision 0071](decisions/0071-envelope-suite-2.md).

## Errors

| What | Kind | Message |
|---|---|---|
| The data was changed, cut, reordered or extended; the context is another; the KMS key is another one the envelope accepts | `Integrity` | One text for all, which does not say which: "the sealed data does not open: it was changed, or the context or the key is not the one it was sealed with". |
| The part of the header the KMS opens (the wrapped data key, its IV or tag) was changed | `Integrity`, or `Server` | `Integrity` with the same text when the KMS answers *Cryptographic Failure*, as Eviden KMS (formerly Cosmian KMS) does; a KMS that refuses with another reason gives its own, as for any call. |
| It is not sealed data: another magic, an unknown version, suite, flag or wrapping method, a length out of bounds, a header cut short | `Integrity` | "this is not sealed data KMIPKit can open: ..." with what. |
| A KMS key the envelope does not accept; a segment size out of bounds; a suite that is not known, to seal; a file or stream that cannot be read or written | `Configuration` | What, and which. |
| The OpenSSL in use lacks what suite 2 needs | `Configuration` | "the OpenSSL in use cannot do the envelope's suite 2: ..." with its reason. |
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
  AES, *Block Cipher Mode* GCM, *Tag Length* 16 and *IV Length* 96, an
  *IV/Counter/Nonce* of 12 bytes chosen by the client, and *Authenticated
  Encryption Additional Data*.
- No rule that fills *Random IV* in those requests: the envelope gives its
  own IV.
- The KMS key's recipe with *Cryptographic Usage Mask* [Encrypt, Decrypt]
  (the KMS checks it).

A policy that refuses AES-GCM refuses envelopes; one that only reports
(Warn) lets them through and says so. The data's own encryption, here in
the program, is AES-256-GCM whatever the policy says: [the
suite](#the-two-suites) is the envelope's setting, and a policy neither sees it nor changes it.

## Servers

The data key is wrapped by *Encrypt* with AES-GCM and additional data,
and the IV chosen by the client, and with the *Tag Length* and the *IV
Length* that KMIP 2.1 §4.16 has go with GCM. Utimaco ESKM 8.54.9 and PQCToday KMIP
0.17.0 refuse additional data without an IV, and Eviden KMS 5.30.0 takes
either ([the interop reports](interop.md)). AES Key Wrap is not offered:
no server measured needs it. Each language's example is the check to run
against a server.

Sealing, opening and the refusal of another context were tried on Eviden KMS
5.30.0 (KMIP 2.1), Utimaco ESKM 8.54.9 (2.1 and 3.0) and PQCToday KMIP 0.17.0
(3.0). Rewrapping to another key, one envelope and many files,
was tried on the three.

## Limits

- The format is version 1, with [two suites](#the-two-suites): 1 (AES-256-GCM,
  HKDF-SHA-256) and 2 (AES-256-GCM, KBKDF with HMAC-SHA-256). Data sealed today keeps opening.
- A message has at most 2^32 segments: 256 TiB with 64 KiB segments.
- One KMS key should protect at most 2^32 data keys (one for each message,
  without reuse): its IVs are random, and that is the limit NIST SP 800-38D
  gives for them. Change to a new KMS key before.
- Segments of 16 bytes to 16 MiB. The KMS key's identifier up to 1024
  bytes.
- Synchronous only, except in Node.js.
- The opened bytes are erased where the language lets the library do it
  (Rust's `Secret`, C's `kmip_buffer`); a copy the program makes is its to
  erase ([secrets.md](secrets.md)).
- The threat model is in [what it protects against](evaluating/security.md#envelope-encryption).
