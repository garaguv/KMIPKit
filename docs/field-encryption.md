# Encrypted columns of a database

From 1.2.0 on. Mark a column in the program: it is sealed when it is
written and opened when it is read, and the database, its backups and its
administrators see only sealed bytes. It is the
[envelope](envelope.md) put where each language's database library
converts values, with the envelope and the pool the program already has.

| Language | What it plugs into | In |
|---|---|---|
| [Java](java/field-encryption.md) | JPA: an `AttributeConverter` for `String` and `byte[]` | the [Spring Boot starter](java/spring-boot.md), usable without Spring |
| [C#](csharp/field-encryption.md) | Entity Framework Core: `.IsEncryptedWithKmip(...)` | [`KmipKit.AspNetCore`](csharp/aspnetcore.md) |
| [Python](python/field-encryption.md) | SQLAlchemy: the types `EncryptedString` and `EncryptedBytes` | `kmipkit[sqlalchemy]` |
| [Go](go/field-encryption.md) | `database/sql`: `sqlfield.Column`, with any driver | the module, package `sqlfield` |
| [Node.js](node/field-encryption.md) | Any library: the classes `EncryptedString` and `EncryptedBytes`, whose `seal` and `open` are awaited around the query | the package `kmipkit` |
| [Rust](rust/envelope.md#a-column-of-a-database), [C](c/envelope.md#a-column-of-a-database), [C++](cpp/envelope.md#a-column-of-a-database) | Nothing: a few lines around `seal` and `open` | the page shows them |

None adds a dependency to a program that does not use it. Why it is made
so: [decision 0049](decisions/0049-field-encryption.md).

## The context: which column a value belongs to

Each column is given a context, by custom `table.column`:
`customers.iban`. It is not stored. A value copied to a column with another
context does not open there: the read fails with the kind `Integrity`.

- **Choose it once.** What was sealed under a context opens only under it.
  Renaming the table or the column later is fine, as long as the context in
  the program stays as it was.
- **It does not name the row.** A JPA, EF Core or SQLAlchemy converter is
  not told which row it converts for, so who can write to the database can
  copy the sealed IBAN of one customer to another, and it opens. Where that
  matters, put the row's key in the context too (`customers.iban.42`): in Go
  with a `Column` for each row, in the other languages with the
  envelope directly, before the value reaches the ORM.

## What is stored

| In the program | In the column | Size |
|---|---|---|
| Text | The sealed bytes in base64: a text column (`TEXT`, `VARCHAR`) | 4/3 of the value's UTF-8 bytes plus about 200: an IBAN takes about 300 characters |
| Bytes | The sealed bytes: a binary column (`BYTEA`, `VARBINARY`, `BLOB`) | The value plus about 200 bytes (more if the KMS key's identifier is longer than a UUID) |
| Null | `NULL` | Nothing |

- Make the column long enough: a value cut short by the database never
  opens again.
- **NULL is not sealed**: the database shows which rows have no value. An
  empty text is sealed as any other.
- An envelope that seals with [suite 2](envelope.md#the-two-suites) (from 1.5.0 on) takes 12
  bytes more for a value of up to 64 KiB: 16 characters in base64.
- The length of a sealed value tells the length of the value.
- The five languages store the same: what a Java service wrote, a Go one
  reads, with the same context and KMS key.
- **A text is Unicode, sealed as UTF-8.** What UTF-8 cannot hold (half a
  surrogate pair in Java, C#, Python and Node.js, a Go string of other bytes) is refused
  with an error in the five languages, before the KMS is called. Nothing is
  replaced in silence. Seal other bytes as bytes.

## No search, no order, no unique

Two sealings of the same value are different bytes, on purpose: equal
values would otherwise be seen as equal. So the database cannot compare
them. A query such as `WHERE iban = ?` seals the parameter again and
**finds nothing, without an error**; `ORDER BY`, `LIKE`, joins, unique
constraints and indexes on the column are of no use either. Find the row by
another column. There is no deterministic mode.

**To find a row by the exact value**, from 1.3.0 on, give the column a second
one with a keyed fingerprint of the value: a [blind index](blind-index.md). It
shows which rows have equal values, so it is not for every column: that page
starts with what it reveals.

## How many calls to the KMS

One *Encrypt* for each value written and one *Decrypt* for each value read:
a list of 100 customers is 100 calls. For more than a few, let the envelope
[reuse a data key and cache the opened ones](envelope.md#reusing-a-data-key-and-caching-opened-ones);
each page shows it. A revoked KMS key then still works for the time you
give it, and rewrapped values are one call each again, the first time.
Select the encrypted column only where it is needed,
and remember that with the KMS out of reach those columns are neither
written nor read.

## Encrypting a column that already has data

The converters open everything they read: a value in clear fails as not
sealed data. Add a new column, copy each value to it through the program
(which seals it), and drop the old one when every row is copied. The old
values stay in the backups made before.

## Rotating the KMS key

[As for any sealed data](envelope.md#rotating-the-kms-key): the envelope
gets the new key and accepts the old one, so new values are sealed with the
new key and old ones still open. Then move the stored values, whose data is
not decrypted nor their context needed. For each row:

1. Read the column as it is stored, without the converter (decode the
   base64 of a text column).
2. Skip it if `info` says it is already under the new key. This is why the
   walk can stop and start again.
3. `rewrap` it, and write it back **only if the column still holds what was
   read**: `UPDATE customers SET iban = :new WHERE id = :id AND iban = :old`.
   A value the program wrote meanwhile is then not overwritten; if an older
   copy of the program sealed it with the old key, the next walk finds it.

Walk the table in batches by its primary key, with no transaction open while
the KMS answers (it would keep the rows locked), and stop accepting the old
key when a walk finds nothing to move. Java, C#, Python, Go and Node.js show the
code in their page.

## Errors

| What | Kind |
|---|---|
| The value was changed or comes from another column, or it is not sealed data | `Integrity` |
| It is under a KMS key the envelope does not accept | `Configuration` |
| The KMS refused, or cannot be reached | Its own, as for [any call](envelope.md#errors) |

No error of the adapters has the clear value, or a part of it, in the five
languages. One of the KMS or of the pool is KMIPKit's own, and in Go it also
says the column. A text that is not valid Unicode, when it is written or when
what was sealed is read, is an error with the column and nothing of the text.

A text column whose content is not base64 fails without a request to the KMS:
`IllegalArgumentException` in Java, `FormatException` in C#, `binascii.Error`
in Python, `RangeError` in Node.js and an error in Go. An ORM may wrap any of these in an exception of its
own: look at its cause.
