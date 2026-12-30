# 0056. A blind index: an equality fingerprint with a key of its own, sealed by the envelope

**Status:** Accepted · 2026-12-22. Adds to
[0049](0049-field-encryption.md) (its point 4, no deterministic encryption,
stands: the sealed column does not change). Amended 2026-12-28: a sealed key
is of [one column](#amendment-2026-12-28-the-sealed-key-is-of-one-column)

## Context

An encrypted column cannot be searched: each sealing is different, and the
query finds nothing. Programs need to find a customer by an account or document
number. The usual answer is a second column with a keyed hash of the value.
What there was: *MAC* as an operation of the KMS, and nothing that says how to
use it for this, with which key, bound to what.

## Decision

1. **HMAC-SHA-256, computed in the program**, with a random key of 32 bytes made
   for this. The key is **sealed by the program's envelope** and kept by the
   program; opening it is one *Decrypt* at the start.
2. **It never encrypts.** It is not a data key nor derived from one, and it is
   sealed with a fixed context of its own (`kmipkit blind index key 1`), so that
   a sealed value of a column is not taken for a key, nor the other way round.
3. **The context of the column is part of what is hashed**, with its length
   first, and is given once, when the index is opened: a query cannot name
   another one by mistake.
4. **The whole fingerprint, as 64 hexadecimal digits.** Text, because every
   database compares and indexes it (Oracle does neither with a `BLOB`, and MySQL
   indexes one only by a prefix), and hexadecimal because a collation that
   ignores case compares it right.
5. **No truncation.** The page says what changes for a program that cuts it.
6. **No normalisation.** What counts as the same value is the program's.
7. **Changing the key is a rebuild in a new column**, and no code: the page gives
   the steps, which are those of adding an index to a column with data.
8. **The adapters**, each with what its library gives:
   - EF Core: a property that returns the encrypted one, with a converter. The
     change tracker sees both change, and a query compares with the value. A
     property that holds its own value is refused: the fingerprint that was read
     would be written as the fingerprint of a fingerprint.
   - SQLAlchemy: a listener of the attribute sets the other one.
   - JPA: `@PrePersist` and `@PreUpdate`, four lines of the entity. The same
     trick as in EF Core would make Hibernate see every entity it reads as
     changed. The starter keeps the keys and opens the indexes, since JPA makes
     the entities itself.
   - Go: a value of the statement, as the sealed one.
9. **Rust, C and C++ get `BlindIndex` alone**, as 0049 gave them the envelope
   alone.

## Who computes: the options

| | A call per value | Works with | The key | An intruder in the program |
|---|---|---|---|---|
| **The KMS's *MAC*** | One per write **and per search** | A KMS with *MAC*: the three measured have it, under settings of their own (Eviden KMS, formerly Cosmian KMS, over JSON needs its profile) | Never leaves the KMS | Asks the KMS for each guess, and is seen in its log |
| **A key registered in the KMS and read with *Get*** | None | Any KMS with *Get* for that client | In the memory of the program; whoever may *Get* it has it | Tries guesses at the speed of the machine |
| **A key sealed by the envelope** (chosen) | None | Any KMS that already works with the envelope | In the memory of the program; whoever may *Decrypt* with the KMS key has it | The same, but may open the column too, which is worse |

The third needs nothing of the KMS that the encrypted column did not need, no new
permission and no second key to manage. What it gives up is the first one's
strength: with *MAC* in the KMS, a stolen copy of the program's memory does not
let anyone test guesses later, away from the KMS. That is said in the page, with
the way to do it.

## What it leaks

Which rows are equal and how often each value appears, to anyone with the table;
the value, for a column with few values or uneven ones; and a guess confirmed, to
anyone who can also write through the program. No choice above changes this: it is
what equality search means. So the page starts with it and says for which columns
not to use it.

## What was considered and left out

- **Deterministic encryption** (AES-SIV) of the column itself: the same leak, and
  in every encrypted column instead of the ones that ask for it.
- **Making `iban == value` go to the other column by itself**, in the ORMs. It
  would hide that there is a second column with a leak of its own, and work only
  in some queries.
- **A key for each column.** The context already keeps them apart; it would be
  more keys to keep, with the same protection.
- **Truncation as a setting.** It does not protect the columns that need it (few
  values), it makes every query need a second check, and a unique index wrong.
- **Ranges, prefixes and tokenisation.** They leak more or are another product.

## Consequences

- The C ABI gets four functions, `kmip_blind_index_*`; every binding has
  `BlindIndex`, which needs a C library of 1.3.0.
- A wrong key or context finds nothing and gives no error. It cannot be told from
  a value that is not there.
- `verifications/` gets no check: the KMS sees one *Encrypt* and one *Decrypt* of
  the envelope, whose checks are there.

## Amendment, 2026-12-28: the sealed key is of one column

From 1.6.0 on. Point 2 sealed every key with one fixed context, so a sealed key
opened for any column, and nothing said that it was in the place of another. What
was left out above, a key for each column, is what a program should have.

1. **A second sealed form**, whose context is `kmipkit blind index key 2 ` and the
   context of the column. It is written when the program gives the column to
   `new_key`. It is an envelope as the first one, so `rewrap`, the files and the
   command line do with it what they did.
2. **The first form is read for ever**, and written when no column is given: for a
   key that columns share, and for programs older than 1.6.0. Opening tries both
   contexts with one *Decrypt*, since the context is checked in the program. One of
   the first form is said in the logs, at `info`.
3. **`bind_key`** goes from the first form to the second with the same key, so no
   fingerprint changes and no row is written.
4. **`open_bound`** takes only the second form. It is not what `open` does, because
   what 1.x wrote is read by every 1.x; it is what the pages show.
5. **The name is not empty** in the new calls: a key of no name would be of any
   column again. `open` still takes an empty one.
6. **Spring Boot has a setting by column**, `column-index-keys`, and takes only the
   second form there. `index-keys` is one list for all, and stays as it was. EF
   Core, SQLAlchemy and Go had a key for each column already.
7. **No mark of the time a key was made.** A former key of the same column opens.
   The page says how a program notices it, with the fingerprint of a fixed text,
   which needs nothing new.
