// A column of a database sealed on write and opened on read, on SQLite in
// memory (`node:sqlite`, which Node.js brings).
//
// `EncryptedString` holds the envelope, the pool and the context
// "customers.iban", which binds each value to its column: copied to another one
// it does not open. A second column, with a keyed fingerprint of the value, finds
// the row: docs/blind-index.md says what it reveals.
// docs/node/field-encryption.md says the rest, and how to use it with a query
// builder or an ORM.
//
//     node field-encryption.ts

import { DatabaseSync } from 'node:sqlite';

import { BlindIndex, CryptographicUsageMask, EncryptedString, Envelope, Pool } from 'kmipkit';

import { createAesKey, main, options, retire, uniqueName } from './_common.ts';

/** One way to write an IBAN, to store it and to look for it. */
const normalised = (iban: string): string => iban.replaceAll(' ', '').toUpperCase();

async function example(envelope: Envelope, pool: Pool): Promise<void> {
  const iban = new EncryptedString(envelope, pool, 'customers.iban');
  // Once: a real program keeps it, sealed as it is, with its settings.
  const column = Buffer.from('customers.iban');
  const sealedKey = await pool.use((client) => BlindIndex.newKey(envelope, client, column));
  // When the program starts, for each column.
  const ibans = await pool.use((client) =>
    BlindIndex.openBound(envelope, client, sealedKey, column),
  );
  const database = new DatabaseSync(':memory:');
  try {
    database.exec('create table customers (id integer primary key, iban text, iban_print text)');
    database.exec('create index by_iban on customers (iban_print)');
    // Each time the IBAN of a customer is set, so is its fingerprint.
    const written = normalised('ES91 2100 0418 4502 0005 1332');
    database
      .prepare('insert into customers (id, iban, iban_print) values (?, ?, ?)')
      .run(1, await iban.seal(written), ibans.fingerprint(written));

    const { iban: stored } = database
      .prepare('select iban from customers where iban_print = ?')
      .get(ibans.fingerprint(normalised('es9121000418450200051332'))) as { iban: string };
    console.log(`stored: ${stored.slice(0, 20)}...`);
    console.log(`found: ${await iban.open(stored)}`);
  } finally {
    database.close();
    ibans.dispose();
  }
}

await main(async () => {
  const pool = await Pool.connect(options(), 2);
  try {
    const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
    const key = await pool.use((client) => createAesKey(client, uniqueName('fields'), usage));
    try {
      await pool.use((client) => client.activate(key));
      const envelope = new Envelope(key);
      try {
        await example(envelope, pool);
      } finally {
        await envelope.close();
      }
    } finally {
      await pool.use((client) => retire(client, key));
    }
  } finally {
    await pool.close();
  }
});
