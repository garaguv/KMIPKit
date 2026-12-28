# Searching an encrypted column by its exact value

From 1.3.0 on. A query by an [encrypted column](field-encryption.md) finds
nothing, because each sealing of a value is different. A *blind index* is a
second column beside it, with a **fingerprint** of the value: a keyed hash
(HMAC-SHA-256) that is always the same for the same value. The program stores
it when it writes the value, and looks for it in its queries:

```sql
SELECT id, iban FROM customers WHERE iban_fingerprint = :fingerprint
```

The fingerprint does not give the value back, and without its key nobody can
compute the one of a guess. **But it is not encryption: read the next part
before you use it.**

| Language | How a column gets one |
|---|---|
| [Java, JPA](java/field-encryption.md#finding-a-row-by-its-value) | `KmipFieldEncryption.index("customers.iban").fingerprint(...)` in a callback of the entity |
| [C#, Entity Framework Core](csharp/field-encryption.md#finding-a-row-by-its-value) | `.IsFingerprintedWithKmip(...)` |
| [Python, SQLAlchemy](python/field-encryption.md#finding-a-row-by-its-value) | `fingerprint_of(Customer.iban, Customer.iban_fingerprint, index)` |
| [Go, `database/sql`](go/field-encryption.md#finding-a-row-by-its-value) | `column.String(&iban).Fingerprint(index)` |
| [Node.js](node/field-encryption.md#finding-a-row-by-its-value) | `ibans.fingerprint(...)` beside `iban.seal(...)`, in the query: there is no adapter |
| [Rust](rust/envelope.md#finding-a-row-by-its-value), [C](c/envelope.md#finding-a-row-by-its-value), [C++](cpp/envelope.md#finding-a-row-by-its-value), and each language without its adapter | `BlindIndex`: a fingerprint of bytes |

Why it is made so: [decision 0056](decisions/0056-blind-index.md).

## What it reveals

> **Equal values are seen as equal.** Whoever can read the table (an
> administrator, a stolen backup) sees which rows have the same value and how
> many times each value appears, without any key.

| Who | What they learn |
|---|---|
| **Has the table** | Which rows share a value, and how often each value appears. If they know how often each real value is expected (surnames, cities, diagnoses), they match the two lists and **learn values**. The other columns of the rows help them. |
| **Has the table and can write through your program** (signs up, edits a profile) | They write a guess, look at its fingerprint and find who else has it. One guess each time, no key needed. |
| **Has the table and the key of the fingerprints** (took it from the memory of the program, or may use the KMS key) | They try every possible value, millions each second. All the phone numbers of a country take minutes; so do dates of birth, postcodes and most document numbers. With the KMS key they can open the column itself, so this adds nothing; with the key of the fingerprints alone, it does. |

**Do not use it** for:

- a column with few possible values: a sex, a yes or no, a country, a
  postcode, a year, a state of health. Counting is enough to read it;
- a column where a few values are much more common than the rest;
- a column where knowing that two rows are equal is already the secret (two
  patients with the same rare diagnosis);
- a password. That needs a password hash (Argon2id, scrypt), not this.

It suits values that are nearly all different and hard to guess from outside:
an account number, a document number, an e-mail address, the number of a
contract. If you can find the row by another column, do, and have none.

A row found is a **hint, not a proof**: who can write to the table can copy a
fingerprint to another row. If much depends on it (a login, a payment), compare
the value of the row, once opened, with the one that was looked for.

## The key

The fingerprints have a key of their own, 32 random bytes, which encrypts
nothing. `new_key`, given [the name of the column](#the-context-which-column-it-is-of),
makes it and gives it **sealed by your
[envelope](envelope.md)**, so it can be kept with the settings of the program
or in a table: only the KMS can open it, and from 1.6.0 on **it opens for that
column alone**.

- **Make it once.** Every program that writes or searches the column needs the
  same one, in whatever language.
- **Do not lose it.** The values would still open, but nothing would be found
  until every fingerprint is [computed again](#adding-it-to-a-column-with-data-and-changing-its-key).
- **Opening it is one *Decrypt*** for each column, when the program starts.
  After that a fingerprint is computed in memory, in microseconds, and the KMS
  is not asked. If the KMS key is revoked, a program that is running goes on
  finding rows, though it opens none; one that starts does not.
- **When the KMS key is rotated**, [`rewrap`](envelope.md#rotating-the-kms-key)
  the sealed key as any other sealed value. The fingerprints stay as they are.

Each language makes it with one call. The [command line](cli.md) does it too,
since what is sealed is only 32 random bytes with a context that has the name of
the column at its end (this is for Linux and macOS):

```bash
openssl rand 32 | kmipkit encrypt /dev/stdin --key-id KMS-KEY-ID --context "kmipkit blind index key 2 customers.iban" --out index.key
base64 -w0 index.key     # for a setting in text
```

### Of one column, or of any

| The sealed key | Who makes it | What it opens for |
|---|---|---|
| **Of one column**, from 1.6.0 on | `new_key` with the name of the column (`new_key_for` in Rust, `kmip_blind_index_new_key_for` in C, `NewBlindIndexKeyFor` in Go); `bind_key` | That column. For another it is an error, `Integrity` |
| **Of any column** | `new_key` without a name; every version before 1.6.0 | Any column. For a key that several columns share, or that a program older than 1.6.0 reads: those do not open the other form |

`open` reads both, and for ever. When the key is of any column it says so in a line
of the [logs](diagnostics.md#the-librarys-logs), at `info`. `open_bound` takes only
a key of the column: use it once yours are.

**To move the keys you have to the new form**, `bind_key` opens the sealed key and
seals it again for one column, with one *Decrypt* and one *Encrypt*. The key inside
is the same: **the fingerprints do not change, and no row is written**.

1. Update every program that uses the column to 1.6.0.
2. For each column, `bind_key(envelope, client, sealed_key, "customers.iban")`, and
   keep what it gives in the place of the old one. If several columns shared the
   key, each has its own from then on: in Spring Boot,
   [`column-index-keys`](java/field-encryption.md#finding-a-row-by-its-value).
3. Open them with `open_bound` (`bound: true` in `IsFingerprintedWithKmip`), and
   delete every copy of the old one.

### Knowing that it is the key of the column

A former key made with the same name opens too, and then nothing is found, without
an error. To notice it when the program starts, make the fingerprint of a fixed text,
such as `check`, when the key is new. Keep it in the program, and not beside the
sealed key; it says nothing of the key. Then compare it each time the index is
opened, and stop if it is another:

```text
index.fingerprint("check") == "5f0c...the 64 digits it gave when the key was made"
```

## The context: which column it is of

An index is opened for one column, by the name given as its context,
`customers.iban` by custom. The context goes into every fingerprint, so equal
values of two columns do not match. As with sealing, choose it once. Under
another context a key [of one column](#of-one-column-or-of-any) does not open; one
of any column does, nothing is found, **and there is no error**.

To join two columns by their value, give both the same context, knowing that
the equal values of the two then show.

## Values that must match must be the same bytes

`ES91 2100 0418` and `ES9121000418` are two values, and so are `García` and
`garcía`. Decide how a value is written (upper case, no spaces, no accents)
and apply it in **one function of the program**, both before storing the
fingerprint and before looking for it. KMIPKit does not guess: what is the same
name or the same number depends on your data.

Text is fingerprinted as its UTF-8 bytes. Unicode writes some characters in two
ways that look the same (`í` as one character, or `i` and an accent): if the
text comes from people, normalise it first (NFC is the usual form), which the
standard library of Java, C# and Python does, and `golang.org/x/text` in Go.

If you store the normalised value too, what is found is what is shown. If you
store it as it was typed, seal that, and give the fingerprint the normalised
one.

## What is stored

64 hexadecimal digits in lower case, in a text column of that length
(`CHAR(64)`, `VARCHAR(64)`), the same in every language: a row a Java service
wrote is found by a Go one. Index the column as any other.

- **NULL stays NULL**, and as always in SQL `= NULL` finds nothing: use
  `IS NULL`.
- **An empty text is a value**, with a fingerprint.
- **A unique index on the column works**: it refuses a second row with the same
  value. It also tells whoever may insert that the value exists already.
- **Only equality.** No `LIKE`, no ranges, no order, no part of a value.

### A shorter fingerprint

KMIPKit does not cut fingerprints. A shorter one makes different values share
it, which blurs who is equal to whom, but does not save a column with few
values, and has a price. A program that wants it can store the first digits of
the fingerprint (4 digits are 65,536 groups), and then:

- a query finds rows of other values too: **the program must open each and
  compare**, one *Decrypt* each;
- **a unique index is wrong**: it refuses values that are different.

## Adding it to a column with data, and changing its key

Both are the same work. A fingerprint cannot be computed from another one, only
from the value: **changing the key is a rebuild**, one *Decrypt* for each row
(fewer if the envelope [keeps data
keys](envelope.md#reusing-a-data-key-and-caching-opened-ones)). It is done
without stopping the program, with a new column:

1. Make the key and add an empty column, `iban_fingerprint_2`, that takes
   `NULL`. If the key is changed because someone may have seen it, give the new
   index a name of its own, `customers.iban.2`: the old key does not open for it.
2. Deploy the program writing **both** columns, and still searching by the old
   one (if there was one). Wait until no older copy of the program runs: it
   would change a value and leave its new fingerprint behind.
3. Walk the table by its primary key. For each row, read the sealed value as it
   is stored, open it, compute the new fingerprint and, if the column has
   another, write it **only if the sealed value is still the one that was
   read**: `UPDATE customers SET iban_fingerprint_2 = :new WHERE id = :id AND
   iban = :stored`. Compare every row, not only those with `NULL`. When a walk
   changes nothing, it is done; it may stop and start again at any point.
4. Make the unique index, if there is one, and deploy the program searching by
   the new column, still writing both.
5. When no copy searches by the old column, stop writing it, drop it, and
   delete the old key, with every copy of it, sealed too: it still opens for
   the name it was made with.

Do it when the key may have been seen by someone. The backups made before keep
the old fingerprints. There is no need to change it on a calendar, nor when the
KMS key is rotated.

The page of each adapter shows the walk.

## What keeps the fingerprint right

The fingerprint is a second value that must follow the first. The adapters fill
it when an object is saved. **What does not pass through an object must write
both columns**: SQL by hand, an update of many rows, an import, another
program. A row whose fingerprint was left behind is not found, without an
error. The walk above finds and repairs those rows.

## Why the KMS does not compute it

The KMS could compute each fingerprint with its *MAC* operation, and the key
would never be in the program's memory. It would cost one call for each value
written and for **each search**, so nothing would be found with the KMS out of
reach, and the KMS would see every value. The program already sees the values
and may open all of them, so the key in its memory gives an intruder little
more. A program that prefers it can call *MAC* itself (each language's page of
the operation) and store the result: it is only another way to fill the column.

## The format

`HMAC-SHA-256(key, n || context || value)`, where `n` is the length of the
context in bytes, as 8 bytes, big-endian. It is written in hexadecimal, in
lower case. The key is 32 bytes, [sealed](envelope/format.md) with one of two
contexts: do not use one that starts like them for anything else.

| Context of the sealed key | Written | Read |
|---|---|---|
| `kmipkit blind index key 2 ` (with the space), and the bytes of the context of the column | For a key of one column, from 1.6.0 on | From 1.6.0 on |
| `kmipkit blind index key 1` | For a key of any column | Always |

Opening is one *Decrypt* whichever it is: the KMS gives the data key, and the
context is checked in the program.

[`vectors.txt`](blind-index/vectors.txt) has values with their fingerprints,
computed with Python's `hmac` and not with KMIPKit. The tests of the eight
languages check all of them.

## Errors

| What | Kind |
|---|---|
| The sealed key is not one: another sealed value, or changed | `Integrity` |
| It is of another column | `Integrity` |
| It is of any column, and only one of the column was asked for (`open_bound`) | `Integrity` |
| The name of the column is empty, for a new key, `bind_key` or `open_bound` | `Configuration` |
| It is under a KMS key the envelope does not accept | `Configuration` |
| The KMS refused, or cannot be reached | Its own, as for [any call](envelope.md#errors) |
| Another key of the same column, or a key of any column under another context than the one it was written with | **None: nothing is found** ([how to notice](#knowing-that-it-is-the-key-of-the-column)) |

## What there is not

Searching by a range, by the start or by a part of a value; ordering;
tokenisation (a stand-in value that can be exchanged for the real one). Each
reveals more than equality.
