# Node.js Usage Guide

## Connecting, pools & the event loop

All KMIPKit I/O executes on native worker threads and never blocks the Node.js event loop. Always close `Client`, `Pool`, or `AsyncPool` in a `finally` block (or with `await using`):

```ts
import { AsyncPool, Encoding, Profile } from 'kmipkit';

const pool = await AsyncPool.create(
  {
    host: 'kms.example.com',
    port: 9998,
    caFile: 'ca.pem',
    certificateFile: 'client.pem',
    keyFile: 'client.key',
    https: true,
    encoding: Encoding.JSON,
    profile: Profile.find('Cosmian KMS', '5.30.0'),
    timeoutMs: 15_000,
  },
  8,
);

try {
  const created = await pool.createAesKey(256, { name: 'session-key' });
  await pool.destroy(created.uniqueIdentifier);
} finally {
  await pool.close();
}
```

## Batches & errors

```ts
const batch = client.batch();
const created = batch.add(client.createAesKeyRequest(256, { name: 'temp' }));
const got = batch.add(client.getRequest('')); // uses ID Placeholder
const results = await batch.send();
const id = results.get(created).uniqueIdentifier;
```

Errors reject with `KmipError` (`KmipServerError` when the KMS refused):

```ts
import { KmipError, KmipServerError } from 'kmipkit';

try {
  await client.get('missing-id');
} catch (err) {
  if (err instanceof KmipServerError) {
    console.error('KMS refused:', err.reason, err.message);
  } else if (err instanceof KmipError) {
    console.error('Client error:', err.status, err.message);
    if (err.hint) console.error('Hint:', err.hint);
  }
}
```

## Encrypted database fields

`EncryptedString` and `EncryptedBytes` wrap envelope encryption for any database client (Prisma, Drizzle, Knex, `pg`, `mysql2`):

```ts
import { EncryptedString, Envelope } from 'kmipkit';

const envelope = new Envelope(kmsKeyId);
const ibanField = new EncryptedString(envelope, pool, 'customers.iban');

const sealed = await ibanField.seal('ES91 2100 0418 4502 0005 1332');
const plain = await ibanField.open(sealed);
```

## References

- **TypeScript types**: Full `.d.ts` definitions are bundled inside `kmipkit` (both ESM `import` and CommonJS `require` work).
- **OpenTelemetry**: Import `kmipkit/telemetry` with optional peer `@opentelemetry/api`.
- **Runnable examples**: [`bindings/node/examples/`](../../../bindings/node/examples/README.md)
