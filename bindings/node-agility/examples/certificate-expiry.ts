// The certificates of the server that end within 30 days and, if one is named,
// its renewal for the same key pair. Without an argument it changes nothing. No
// policy is needed.
//
// The server is named as for every example (_common.ts).
//
//     node certificate-expiry.ts [CERTIFICATE]

import { inspect } from 'node:util';

import type { Identifier } from 'kmipkit';
import { Client } from 'kmipkit';
import { certificates, renewCertificate } from 'kmipkit-agility';

import { options } from './_common.ts';

// [expiring]
async function expiring(client: Client): Promise<void> {
  const month = 30 * 24 * 60 * 60 * 1000;
  const found = await certificates(client, month);
  if (!found.complete) console.log('the server did not give every certificate it says it has');
  for (const one of found.certificates) {
    // `inspect` escapes the server's text.
    const [id, subject] = [inspect(one.uniqueIdentifier), inspect(one.subject)];
    if (one.expiring === null) {
      // Not a no: somebody has to look at it.
      console.log(`not known: ${id}: ${inspect(one.error)}`);
    } else if (one.expiring) {
      console.log(`expires: ${id}, ${subject}, at ${one.notAfter!.toISOString()}`);
    }
  }
}
// [/expiring]

// [renew]
async function renew(client: Client, identifier: Identifier): Promise<void> {
  // Of a new key: with its publicKey, or a certificateRequest.
  const { created, problems } = await renewCertificate(client, identifier);
  console.log(`renewed: ${inspect(created.uniqueIdentifier)} replaces ${inspect(identifier)}`);
  for (const { kind, message } of problems) {
    console.log(`look at it before you install it: ${kind}: ${inspect(message)}`);
  }
  // The old one is still in the server, and Active: revoke it once the new one
  // is installed everywhere.
}
// [/renew]

const client = await Client.connect(options());
try {
  const [certificate] = process.argv.slice(2);
  if (certificate === undefined) await expiring(client);
  else await renew(client, certificate);
} finally {
  await client.close();
}
