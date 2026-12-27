// Accept only policies signed by whoever administers them: a store given a
// public key refuses a version that is not signed with its private key, or that
// was changed after it was signed, and keeps the previous one. The policy is
// docs/agility/samples/payments.yaml, copied to a folder of the example's own.
//
// The two keys are PEM files, of any algorithm OpenSSL signs with:
//
//     openssl genpkey -algorithm ed25519 -out signing.pem
//     openssl pkey -in signing.pem -pubout -out trusted.pem
//     node policy-signed.ts signing.pem trusted.pem
//
// A real program has only the public key; whoever signs the policies has the
// private one, and signs them elsewhere.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { Client, CryptographicAlgorithm, Refused } from 'kmipkit';
import { ChangeKind, Mode, SigningKey, Source, Store, TrustedKey } from 'kmipkit-agility';

import {
  inFolder,
  kindName,
  options,
  retire,
  SAMPLE,
  symmetricKey,
  uniqueName,
  write,
} from './_common.ts';

async function example(folder: string, signing: SigningKey, trusted: TrustedKey): Promise<void> {
  const first = readFileSync(SAMPLE, 'utf8');
  // [signed]
  // 1. The policy, signed: its last line is the signature.
  await write(folder, signing.sign(first));

  // 2. A store that takes only what the trusted key signed.
  const store = new Store(Source.folder(folder), { signedBy: [trusted] });
  let client: Client | undefined;
  try {
    const guard = await store.guard(Mode.ENFORCE);
    client = await Client.connect(options(guard.hook));
    const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
    console.log(`made ${String(key.uniqueIdentifier)} as the signed recipe says`);
    await retire(client, key.uniqueIdentifier);

    // 3. Someone changes the file without the private key, to let 128-bit AES
    //    keys in: refused, and the signed version stays.
    const signed = readFileSync(join(folder, 'payments.yaml'), 'utf8');
    await write(folder, signed.replace('at_least: 256', 'at_least: 128'));
    const [change] = await store.refresh();
    if (change?.kind !== ChangeKind.INVALID) throw new Error('an unsigned change is in force');
    console.log(`the store says: ${change.message}`);
    try {
      const made = await client.send(symmetricKey(CryptographicAlgorithm.AES, 128));
      await retire(client, String(made.uniqueIdentifier));
      throw new Error('an unsigned change is in force');
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      console.log('AES-128 is still refused');
    }

    // 4. A new version, with a higher serial, signed with the private key: put
    //    in force. A signed version is replaced only by a later one.
    const following = first
      .replace('serial: 1', 'serial: 2')
      .replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]');
    await write(folder, signing.sign(following));
    for (const { kind } of await store.refresh()) {
      console.log(`the store says of the new signed version: ${kindName(kind)}`);
    }

    // 5. The first version again, as whoever took the folder over would put it
    //    back: its signature is good, its serial is not higher. Refused.
    await write(folder, signing.sign(first));
    for (const { message } of await store.refresh()) {
      console.log(`the store says of the older signed version: ${message}`);
    }
  } finally {
    await client?.close();
    await store.close();
  }
  // [/signed]
}

const [, , signingFile, trustedFile] = process.argv;
if (signingFile === undefined || trustedFile === undefined) {
  console.error('usage: node policy-signed.ts <signing.pem> <trusted.pem>');
  process.exit(2);
}
// The file is the one that who runs this names, with their own permissions. SonarCloud S8707.
const pem = readFileSync(signingFile); // NOSONAR
const signing = new SigningKey(pem);
pem.fill(0); // The library erases its own copy; this one is the program's.
await inFolder('signed', (folder) =>
  example(folder, signing, new TrustedKey(readFileSync(trustedFile))),
);
signing.dispose();
