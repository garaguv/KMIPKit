# Encrypted fields of a database

Part of the [Node.js guide](../node.md). A value is sealed before it is
written and opened after it is read, so that the database, its backups and
its administrators see only sealed bytes. What is stored, what cannot be done
with it and how the key is rotated are the same in every language:
[field-encryption.md](../field-encryption.md). Read there **why a search by
an encrypted column finds nothing**.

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
