# Encrypted fields of a database

Part of the [Node.js guide](../node.md). A value is sealed before it is
written and opened after it is read, so that the database, its backups and
its administrators see only sealed bytes. What is stored, what cannot be done
with it and how the key is rotated are the same in every language:
[field-encryption.md](../field-encryption.md). Read there **why a search by
an encrypted column finds nothing**; to look for a value, give the table
[a column with its fingerprint](#finding-a-row-by-its-value).

```ts
import { EncryptedString, Envelope, Pool } from 'kmipkit';

const connections = await Pool.connect(options, 4);
const envelope = new Envelope(key, {
  reuseDataKey: { messages: 1_000, ms: 60_000 },
  cacheDataKeys: { entries: 1_000, ms: 60_000 },
});
const iban = new EncryptedString(envelope, connections, 'customers.iban');

const stored = await iban.seal('ES91 2100 0418 4502 0005 1332'); // to a TEXT column
const read = await iban.open(stored); // what it was
```

- `EncryptedString` seals a text into base64, for a text column, and
  `EncryptedBytes` bytes, for a binary one. `null` stays `null`. The other
  languages of KMIPKit read what it wrote.
- The third argument is the **context**: the column the value belongs to. A
  value copied to another one does not open there. To bind it to its row too,
  put the row's key in the context: `` new EncryptedString(envelope,
  connections, `customers.iban.${id}`) `` is cheap to make.
- The two options of the envelope save calls to the KMS: without them, each
  value written or read is one ([what they cost](../envelope.md#reusing-a-data-key-and-caching-opened-ones)).
- The envelope and the pool are the program's to close, once nothing uses
  them.
- No error has the clear value. One that does not open is an `Integrity`; a
  stored text that is not base64, or a value that is not valid Unicode, a
  `RangeError` that names the context.

[`examples/field-encryption.ts`](../../bindings/node/examples/field-encryption.ts)
is a whole program with `node:sqlite`.

## With a database library

There is no adapter for one, on purpose: the converters of the libraries most
used (the transformers of TypeORM, the custom types of Drizzle, the getters
and setters of Sequelize) are synchronous, and sealing asks the KMS. So the
two calls go around the query, in the function that reads or writes the
table, and work with any library:

```ts
import type { EncryptedString } from 'kmipkit';

interface Database {
  query(sql: string, values: unknown[]): Promise<{ rows: { iban: string }[] }>; // as in `pg`
}

async function addCustomer(database: Database, iban: EncryptedString, clear: string) {
  await database.query('insert into customers (iban) values ($1)', [await iban.seal(clear)]);
}

async function ibansOf(database: Database, iban: EncryptedString, city: string) {
  const { rows } = await database.query('select iban from customers where city = $1', [city]);
  return await Promise.all(rows.map((row) => iban.open(row.iban)));
}
```

A library whose hooks may be asynchronous can have the two calls there: the
query extensions of Prisma, the hooks of Knex. Those were not tried with this
package.

## Finding a row by its value

A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

```ts
import type { BlindIndex, EncryptedString } from 'kmipkit';

interface Database {
  query(sql: string, values: unknown[]): Promise<{ rows: { id: string; iban: string }[] }>;
}

/** One way to write an IBAN, to store it and to look for it. */
const normalised = (iban: string): string => iban.replaceAll(' ', '').toUpperCase();

async function setIban(db: Database, iban: EncryptedString, ibans: BlindIndex, id: string, to: string) {
  const clear = normalised(to);
  // Always both columns: a row without its fingerprint is not found.
  await db.query('update customers set iban = $1, iban_fingerprint = $2 where id = $3', [
    await iban.seal(clear),
    ibans.fingerprint(clear),
    id,
  ]);
}

async function customerOf(db: Database, ibans: BlindIndex, looked: string) {
  const { rows } = await db.query('select id, iban from customers where iban_fingerprint = $1', [
    ibans.fingerprint(normalised(looked)),
  ]);
  return rows;
}
```

- The key of the fingerprints is made once, with `BlindIndex.newKey(envelope,
  client, context)` or [the command line](../blind-index.md#the-key), and kept with the
  settings of the program.
- `BlindIndex.openBound(envelope, client, sealedKey, context)` asks the KMS, once: when the
  program starts. It takes only a key of that column; `BlindIndex.open` takes one of any
  column too, as those of 1.5
  ([of one column, or of any](../blind-index.md#of-one-column-or-of-any)).
- `fingerprint` asks nothing, gives `null` for `null`, and is
  synchronous, so the hook or the transformer of any library can call it.
- `dispose()` erases its key, once nothing uses it.

### Adding it to a column with data, or changing its key

[The steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key)
are the same for both. Another key is another column. The walk:

```ts
import type { BlindIndex, EncryptedString } from 'kmipkit';

interface Row {
  id: string;
  iban: string;
  iban_fingerprint_2: string | null;
}
interface Database {
  query(sql: string, values?: unknown[]): Promise<{ rows: Row[] }>;
}

async function fillFingerprints(db: Database, iban: EncryptedString, ibans: BlindIndex) {
  const { rows } = await db.query(
    'select id, iban, iban_fingerprint_2 from customers where iban is not null',
  );
  for (const row of rows) {
    const fingerprint = ibans.fingerprint(await iban.open(row.iban));
    if (fingerprint === row.iban_fingerprint_2) continue;
    // Only if the value is still the one that was read.
    await db.query('update customers set iban_fingerprint_2 = $1 where id = $2 and iban = $3', [
      fingerprint,
      row.id,
      row.iban,
    ]);
  }
}
```

The values here were normalised before they were sealed; if yours were not,
normalise each one before its fingerprint. Read a large table in batches, by its
primary key.

## Rotating the KMS key

The new envelope has the new key and accepts the old one, so new values are
sealed with the new and the old ones open. Then each stored value moves,
without its data being decrypted:

```ts
import { Envelope } from 'kmipkit';

const rotated = new Envelope(wrappingKey, { accept: [key] });

/** The value to store in place of `stored`, or null if it is already under the new key. */
async function moved(stored: string): Promise<string | null> {
  const sealed = Buffer.from(stored, 'base64');
  if (Envelope.info(sealed).key === wrappingKey) return null;
  return (await rotated.rewrap(client, sealed, wrappingKey)).toString('base64');
}
```

Write it back only if the column still holds what was read (`update customers
set iban = $1 where id = $2 and iban = $3`), in batches by primary key, with
no transaction open meanwhile
([the rest](../field-encryption.md#rotating-the-kms-key)).
