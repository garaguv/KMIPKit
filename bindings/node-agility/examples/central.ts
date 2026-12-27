// A central server of policies and a program that listens to it: the server
// reads the policies from its folder and pushes each new version to the
// program, which puts it in force; the keys are still made on the KMS, as the
// policy says.
//
// The server's folder is a new one, with the sample policy payments.yaml and a
// clients.yaml that gives it to every program; a real server is given a folder
// of its own. Besides the variables of every example (KMIP_HOST, KMIP_CA,
// KMIP_CERT, KMIP_KEY...), for the KMS: CENTRAL_CERT and CENTRAL_KEY, the
// central server's certificate for localhost and its key, signed by the
// authority of KMIP_CA, which also signed the program's certificate (KMIP_CERT).
//
//     node central.ts

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { Client, CryptographicAlgorithm, Refused } from 'kmipkit';
import { CentralServer, Mode, Source, Store } from 'kmipkit-agility';

import {
  centralFolder,
  inFolder,
  options,
  required,
  retire,
  symmetricKey,
  uniqueName,
  write,
} from './_common.ts';

await inFolder('central', async (folder) => {
  centralFolder(folder);
  // [server]
  // 1. The central server: its certificate, the authority the programs'
  //    certificates are signed by, and its folder. Port 0 is any free port.
  const central = await CentralServer.start({
    folder,
    certificateFile: required('CENTRAL_CERT'),
    keyFile: required('CENTRAL_KEY'),
    caFile: required('KMIP_CA'),
    address: '127.0.0.1:0',
  });
  // 2. The program: a store of the central server, which reads each policy from
  //    it and listens to what it pushes, on a connection of its own.
  const store = new Store(
    Source.central({
      host: 'localhost',
      port: central.port,
      caFile: required('KMIP_CA'),
      certificateFile: required('KMIP_CERT'),
      keyFile: required('KMIP_KEY'),
    }),
  );
  let client: Client | undefined;
  try {
    const guard = await store.guard(Mode.ENFORCE);
    client = await Client.connect(options(guard.hook));
    console.log(`the central server listens on ${central.address}`);
    // [/server]
    const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
    console.log(`made ${String(key.uniqueIdentifier)} as the recipe says`);
    await retire(client, key.uniqueIdentifier);

    // [push]
    // 3. Whoever administers the policies writes a new version, which also
    //    refuses ChaCha20, in the server's folder. The server reads it within a
    //    second and pushes it; here it is asked to now.
    const following = readFileSync(join(folder, 'payments.yaml'), 'utf8')
      .replace('serial: 1', 'serial: 2')
      .replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]');
    await write(folder, following);
    console.log(`the server pushed ${String((await central.refresh()).length)} new version(s)`);
    // The program takes it as it arrives; a refresh makes sure it has.
    await store.refresh();
    // [/push]

    try {
      const made = await client.send(symmetricKey(CryptographicAlgorithm.CHACHA20, 256));
      await retire(client, String(made.uniqueIdentifier));
      throw new Error('the new version did not refuse ChaCha20');
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      console.log(`refused, as the new version says: ${error.message}`);
    }

    // 4. What the server knows: each program, and the state of each policy there
    //    (status.json in its state folder says the same).
    console.log('what the server knows:');
    // A serial is a bigint, which JSON.stringify does not write.
    const plain = (_: string, each: unknown) => (typeof each === 'bigint' ? String(each) : each);
    console.log(JSON.stringify(await central.status(), plain, 2));
  } finally {
    await client?.close();
    await store.close();
    await central.close();
  }
});
