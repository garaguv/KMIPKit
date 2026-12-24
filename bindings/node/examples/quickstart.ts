// The first request: connect, have the server make a key, read it back and
// destroy it.
//
// This file is a whole program and uses nothing of the other examples, so
// that it can be copied as the first file of a new project.
//
//     KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//         node quickstart.ts
//
// With a server the library has a profile for, say which it is, its product
// and version: KMIP_PROFILE="Cosmian KMS 5.30.0".

import type { Options } from 'kmipkit';
import { Client, CryptographicUsageMask, KmipError, Profile, versionName } from 'kmipkit';

async function run(): Promise<void> {
  const { KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT, KMIP_KEY, KMIP_PROFILE } = process.env;
  const options: Options = {
    // Where the server is, from the environment.
    host: KMIP_HOST ?? 'localhost',
    port: Number(KMIP_PORT ?? 5696),
    // Whom to trust (the authority that signed the server's certificate) and
    // who we are (a client certificate and its private key).
    caFile: KMIP_CA,
    certificateFile: KMIP_CERT,
    keyFile: KMIP_KEY,
  };
  // Which server it is, if it is a product the library has a profile for: the
  // profile sets what that server needs where it reads only some of the forms
  // KMIP allows. A server that follows KMIP needs none.
  if (KMIP_PROFILE) {
    const at = KMIP_PROFILE.lastIndexOf(' ');
    options.profile =
      at < 0
        ? Profile.find(KMIP_PROFILE, '')
        : Profile.find(KMIP_PROFILE.slice(0, at), KMIP_PROFILE.slice(at + 1));
  }

  // Connecting agrees on the KMIP version the server prefers of those both
  // ends speak.
  const client = await Client.connect(options);
  try {
    console.log(`connected, speaking KMIP ${versionName(client.version)}`);

    // The server makes a 256-bit AES key that may encrypt and decrypt, and
    // answers with its identifier.
    const { uniqueIdentifier: key } = await client.createAesKey(256, {
      usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    });
    console.log(`created ${String(key)}`);

    try {
      // Get returns the object. The library's copy of the key is erased when
      // the call returns; `keyBytes` gives a Buffer of the program, which the
      // program erases.
      const { object } = await client.get(key);
      const material = object.keyBytes(client.version);
      console.log(`read it back: ${String(material.length)} bytes of key`);
      material.fill(0);
    } finally {
      // Also if the Get failed.
      await client.destroy(key);
      console.log(`destroyed ${String(key)}`);
    }
  } finally {
    await client.close();
  }
}

try {
  await run();
} catch (error) {
  if (!(error instanceof KmipError)) throw error;
  // An error says what happened; its hint, what may fix it.
  console.error(`error: ${error.message}`);
  if (error.hint !== null) console.error(`hint: ${error.hint}`);
  process.exitCode = 1;
}
