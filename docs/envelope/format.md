# The format of sealed data

What [envelope encryption](../envelope.md) writes, byte by byte, version 1.
Every number is big-endian. The code is
[`crates/kmipkit/src/envelope.rs`](../../crates/kmipkit/src/envelope.rs);
why it is so, [decision 0043](../decisions/0043-envelope-encryption.md).

```text
+------------------- fixed part, 76 bytes --------------------+
| magic "KKEV" (4) | version 1 (1) | suite 1 (1) | flags 0 (2) |
| segment size (4) | salt (32) | key commitment (32)          |
+------------------- key part, replaced by a rewrap ----------+
| method 1 (1) | identifier length (2) | identifier (UTF-8)    |
| IV length (1) | IV | tag length (1) | tag                    |
| wrapped key length (2) | wrapped data key                    |
+------------------- payload --------------------------------+
| segment 0 | segment 1 | ... | last segment                  |
+-----------------------------------------------------------+
```

## The fixed part

| Bytes | Field | Value |
|---|---|---|
| 0-3 | Magic | `KKEV` (`4b 4b 45 56`). |
| 4 | Version | 1. Another is refused. |
| 5 | Suite | 1: AES-256-GCM for the payload, HKDF-SHA-256 to derive its keys. Another is refused. |
| 6-7 | Flags | 0. Any bit set is refused. |
| 8-11 | Segment size | Bytes of data per segment, 16 to 16 777 216 (16 MiB); 65 536 by default. |
| 12-43 | Salt | 32 random bytes from OpenSSL, new for every message. |
| 44-75 | Key commitment | 32 bytes derived from the data key ([below](#keys)). |

The first 12 bytes (magic to segment size) are the **bound part**: the
additional data of the KMS's encryption of the data key.

## The key part

| Field | Size | Bounds |
|---|---|---|
| Method | 1 | 1: the data key encrypted by the KMS with *Encrypt*, AES-GCM. Another is refused. |
| Identifier length, identifier | 2, then that many | The *Unique Identifier* of the KMS key, 1 to 1024 bytes, UTF-8, without a zero byte. |
| IV length, IV | 1, then that many | 1 to 64 bytes: the *IV/Counter/Nonce* of the KMS's *Encrypt* (12 bytes, chosen by the client). |
| Tag length, tag | 1, then 16 | Always 16 bytes: its *Authenticated Encryption Tag*, whole. A shorter one is refused: a KMS may accept it, and it is easier to guess. |
| Wrapped key length, wrapped key | 2, then that many | 1 to 1024 bytes: the data key as the KMS encrypted it (32 bytes with GCM). |

A length of zero or beyond its bound, and data that ends inside the
header, are refused before the KMS is asked anything. A rewrap writes a
new key part and leaves the fixed part and the payload as they are.

The data key is wrapped by *Encrypt* with the KMS key, *Cryptographic
Parameters* {AES, GCM}, the IV, and the bound part as *Authenticated
Encryption Additional Data*; it is unwrapped by *Decrypt* with the same.
The bound part and not the whole fixed part, so that a data key reused for
several messages ([envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones))
needs one *Encrypt* only: the salt and the commitment differ from message
to message. What ties the key part to its message is the commitment.

## Keys

The data key is 32 random bytes from OpenSSL. Three values are derived
from it with HKDF-SHA-256 (RFC 5869), the salt of the fixed part as salt,
and as *info* the ASCII text

```text
KMIPKit envelope|version 1|suite 1|segment <segment size in decimal>|<label>
```

| Label | Length | What it is |
|---|---|---|
| `payload key` | 32 | The AES-256-GCM key of the segments. |
| `key commitment` | 32 | Written in the fixed part. |
| `nonce prefix` | 7 | The first 7 bytes of every nonce. |

Opening derives the commitment from the data key the KMS gave back and
compares it with the fixed part's in constant time, before anything is
decrypted: a key part taken from other data, or a data key that is not
this data's, fails there. The commitment also makes the payload open with
one data key only, which AES-GCM alone does not promise.

## The payload: STREAM

The data is cut in segments of the segment size; the last has from 1 byte
to the segment size, or is empty if the data is. Each segment is
encrypted with AES-256-GCM:

- **key**: the payload key;
- **nonce** (12 bytes): the nonce prefix (7), the number of the segment
  counting from 0 (4, big-endian), and 1 for the last segment or 0 for any
  other (1);
- **additional data**: the fixed part (76 bytes) followed by the SHA-256
  of the context (32 bytes). The context itself is not stored;
- **written**: the ciphertext, then its 16-byte tag.

So every segment but the last is `segment size + 16` bytes, and the last
from 16 to that. What this refuses, and how:

| Change | Why it fails |
|---|---|
| A bit of the payload, of the salt or of the commitment | Its tag, or the commitment. |
| A bit of the bound part | The KMS's tag (its additional data), or the format. |
| The context | The SHA-256 of the context is in every segment's additional data. |
| Data cut at a segment's edge | The segment that is now last was sealed as not last. |
| A segment lost, repeated or moved | Its number is in its nonce. |
| Bytes added after the end | They become part of the last segment, whose tag fails. |
| No segment at all | Every message has at least one, the last. |
| Another key part (another message's, another key) | The commitment; or the envelope does not accept the key. |

A message has at most 2^32 segments.

## Test vectors

[`vectors/`](vectors/vectors.txt) holds sealed data with its data key, salt,
context and plaintext, written by the test `write_vectors` of
`crates/kmipkit/src/envelope.rs` with fixed salts and keys, so that they
are the same each time:

- `valid <file> <segment size> <data key> <salt> <context> <plaintext>`
  (hexadecimal; `-` is empty): data of 0, 1, 15, 16, 17, 48 and 52 bytes
  in segments of 16, and 52 bytes in segments of 64 KiB. Their KMS key is
  `vector-kms-key`, and their key part has a stand-in IV, tag and wrapped
  key: the data key is given instead.
- `invalid <file> <what>`: a magic, a version, a suite, flags, a segment
  size, a method, an identifier length, an identifier with a zero byte or a
  tag length that are refused, a header cut short, and a header with no
  payload.

The Rust tests seal each valid vector again from its data key and salt and
get the same bytes, and open it; the tests of every language read each
file's `info` and check what it says, and that the invalid ones are
refused with the kind `Integrity`.
