// What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys and
// its certificates on standard output, and on standard error the keys that could
// not be read. It changes nothing.
//
// The server is named as for every example (_common.ts).
//
//     node kms-cbom.ts > cbom.json

import { inspect } from 'node:util';

import { Client } from 'kmipkit';
import { certificates, inventory } from 'kmipkit-agility';

import { options } from './_common.ts';

// [cbom]
async function cbom(client: Client): Promise<string> {
  const keys = await inventory(client);
  for (const { uniqueIdentifier, error } of keys.keys) {
    // `inspect` escapes the server's text.
    if (error !== null) console.error(`not read: ${inspect(uniqueIdentifier)}: ${inspect(error)}`);
  }
  // The time is for `expiring`, which a CBOM does not say.
  return keys.cbom(await certificates(client, 0));
}
// [/cbom]

const client = await Client.connect(options());
try {
  console.log(await cbom(client));
} finally {
  await client.close();
}
