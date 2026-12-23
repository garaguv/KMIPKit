// A column of a database sealed on write and opened on read, on SQLite in
// memory (`node:sqlite`, which Node.js brings).
//
// `EncryptedString` holds the envelope, the pool and the context
// "customers.iban", which binds each value to its column: copied to another one
// it does not open. docs/node/field-encryption.md says the rest, and how to use
// it with a query builder or an ORM.
//
//     node field-encryption.ts

import { DatabaseSync } from 'node:sqlite';

import { CryptographicUsageMask, EncryptedString, Envelope, Pool } from 'kmipkit';

import { createAesKey, main, options, retire, uniqueName } from './_common.ts';

async function example(envelope: Envelope, pool: Pool): Promise<void> {
  const iban = new EncryptedString(envelope, pool, 'customers.iban');
  const database = new DatabaseSync(':memory:');
  try {
    database.exec('create table customers (id integer primary key, iban text)');
    database
      .prepare('insert into customers (id, iban) values (?, ?)')
      .run(1, await iban.seal('ES91 2100 0418 4502 0005 1332'));

    const { iban: stored } = database.prepare('select iban from customers where id = ?').get(1) as {
      iban: string;
    };
    console.log(`stored: ${stored.slice(0, 20)}...`);
    console.log(`read: ${await iban.open(stored)}`);
  } finally {
    database.close();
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
