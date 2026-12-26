# 0054. The limits of a data key that is kept: how much it seals, for how long, and what lets it go

**Status:** Accepted · 2026-12-22. Adds to
[0043](0043-envelope-encryption.md) (point 7: reuse and a cache, off by
default) and [0047](0047-metrics-and-traces.md) (no metric is added)

## Context

Since 1.1.0 an envelope can seal several messages with one data key
(`reuse_data_key`) and keep the ones it opened (`cache_data_keys`), each
limited by a count and a time. A program that calls the KMS for every value
of a database needs exactly that. Four things were open: nothing limited the
bytes under one data key; a program could ask for any number of messages;
nothing but the time or a restart let a data key go after its KMS key was
revoked; and what happens after a `fork` was not said.

## Decision

1. **The two settings of 1.1.0 stay as they are**, and stay off by default. No
   second cache beside them. The program says the count and the time, as
   before: there is no number right for everyone, above all for the time.
2. **A third limit, bytes**: `reuse_data_key_bytes`, 1 GiB unless told
   otherwise. It applies to who already had the reuse on: at most one more
   *Encrypt* per GiB.
3. **Ceilings no setting raises**: 2^32 messages and 2^40 bytes (1 TiB) for
   one shared data key. More is taken as the ceiling and not refused, since a
   program of 1.1.0 may pass a huge number to say "no limit".
4. **`clear_data_keys` empties both**, on demand, from any thread. A data key
   the KMS was asked for before the call is used for its message and not kept.
5. **The age runs from before the KMS is asked**, not from its answer: the
   window after a revocation is never longer than the time given.
6. **A forked process starts with no data key.** The envelope remembers which
   process its keys are of. Parent and child would not repeat a nonce (the
   salts are random, and OpenSSL reseeds after a fork), but they would share
   one data key and each count alone, so a limit of N would be N for each
   process.
7. **No event, metric or counter.** The metrics are of calls and of pools. A
   use of a kept data key makes no call, and the calls that remain are already
   counted, as *Encrypt* and *Decrypt*.

## The numbers

**Nonces.** AES-GCM breaks if a nonce repeats under one key. In this format
the data key never encrypts data. Each message has its own AES key, derived
from the data key and a random salt of 32 bytes, and inside a message the
nonce holds the segment's number, so it cannot repeat. Two messages can only
collide if their salts do. For n messages that is at most n^2 / 2^257:

| Messages, n | Two equal salts (this format) | Two equal nonces, if they were 12 random bytes under one key |
|---|---|---|
| 1000 | 2^-237 | 2^-77 |
| 2^32 | 2^-193 | 2^-33 |

The ceiling is 2^32, the most NIST SP 800-38D (section 8.3) allows for one key
with random nonces of 96 bits. This format would bear more. The ceiling is the
one that would still be safe without the derivation, so the limit does not rest
on it.

**Bytes.** Encrypting s blocks of 16 bytes under one AES key can be told from
random with a probability of about s^2 / 2^129 (AES is a permutation: its blocks
never repeat, and random ones would). For 2^40 bytes, s is 2^36 and that is
2^-57, the margin TLS 1.3 takes for AES-GCM (RFC 8446, section 5.5). Again, this
counts all the messages as if they were under one key; each has its own, so the
real number is smaller. The ceiling is for sharing: one message larger than it
is sealed as without reuse, under a data key of its own, up to the 2^32
segments of the format.

**1 GiB** by default is not cryptography. It bounds what one leaked data key
opens, and one call per GiB costs nothing that can be noticed.

**The KMS key** encrypts data keys with random nonces of 96 bits, so for it the
2^32 of SP 800-38D is the real limit. Reuse moves it away: fewer data keys for
the same messages.

## What a kept data key is bound to

- **The KMS key**: an envelope seals with one. An opened data key is found by
  the whole key part of the data (the KMS key's identifier, the IV, the tag and
  the encrypted data key), and the envelope checks each time that it accepts
  that KMS key.
- **The algorithm**: by the bound part of the header (version, suite, flags,
  segment size), which is the KMS's additional data. Changing the segment size
  lets the data key go.
- **The context**: not bound to the data key, on purpose. The KMS never sees
  it, and its SHA-256 is in the additional data of every segment, so a value
  does not open under another context whether its data key is cached or not. A
  data key for each context would save nothing when the context names the row.
- **Not to the client.** The envelope does not know what each client may do.
  The page says to give each identity its own envelope.

## When the KMS key changes under it

| What happens in the KMS | With a data key kept |
|---|---|
| Revoked, deactivated, destroyed; the permission withdrawn | Seals and opens until its time passes or `clear_data_keys`. Then the KMS refuses. |
| Rotated | The program goes on with the key its envelope names, as without the cache. An envelope for the new key starts with none. |
| The stored values rewrapped | `rewrap` never uses the cache. It works on values that share a data key: the salt and the commitment of each stay. Each gets a key part of its own, so the cache no longer sees them as one. |

## What was considered and left out

- **Refusing a stream when its size is not known**, or giving each its own data
  key. The byte limit would then be exact. It would take the reuse away from
  programs that have it for streams since 1.1.0. A stream counts at its end;
  the nonces do not depend on it, since the number of messages is exact.
  Corrected in 1.5.0: streams sealed at once could pass the limit together. Now
  nothing shares the data key of a stream until it ends, so only one can.
- **A thread that erases data keys when their time comes.** The library starts
  no threads. They are erased at the next seal or open, or by
  `clear_data_keys`.
- **Emptying the cache when the KMS refuses a call.** A program with data keys
  for everything it does makes no call that could be refused, so it would only
  seem to close the window.
- **Holding the other threads while one gets a new data key.** A slow KMS would
  stop them all. Each asks for its own, and one is kept.

## Consequences

- Nothing changes for who sets nothing. The format is version 1, untouched.
- Every language has `reuse_data_key_bytes` and `clear_data_keys`, in its
  spelling. They need a C library of 1.3.0; the rest of the envelope works with
  an older one, whose data keys have no limit of bytes.
- A revocation in the KMS is not immediate for programs that keep data keys. The
  pages say so where the settings are.
