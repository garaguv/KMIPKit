// Find out why something does not work: see the messages, check a request
// before sending it, read where an error comes from and what it suggests, and
// turn the library's logs on.
//
//     node diagnostics.ts
//     KMIPKIT_LOG=debug node diagnostics.ts        # the logs, without changing it
//     KMIP_LOG_TO_CONSOLE=1 node diagnostics.ts    # the logs, to a function

import type { Client as KmipClient } from 'kmipkit';
import {
  Attributes,
  Client,
  CreateRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  enableLogging,
  GetRequest,
  Id,
  KmipError,
  KmipLibraryError,
  KmipServerError,
  ObjectType,
  statusName,
  Tag,
  versionName,
} from 'kmipkit';

import { main, nameOf, options, retire, uniqueName, variable } from './_common.ts';

async function example(client: KmipClient): Promise<void> {
  // The request form: the request as an object, every field by its name in the
  // specification, the attributes one by one. It is what the methods and their
  // shortcuts (`client.createAesKey(256, KeyPurpose.ENCRYPT, { name })` builds this same request)
  // build and send; a program writes it itself to keep a request, check or
  // preview it before sending it, put it in a batch later, or give a field no
  // shortcut has (docs/node/requests.md).
  const create = new CreateRequest({
    objectType: ObjectType.SYMMETRIC_KEY,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
      .addName(uniqueName('diagnostics'))
      .addUsage(CryptographicUsageMask.ENCRYPT),
  });

  // 2. A request can be seen and checked before it is sent. The preview is the
  //    message as it would travel; validating says whether it can be written in
  //    the KMIP version of the connection.
  console.log(`--- what would be sent ---\n${await client.previewRequest(create)}`);
  await client.validateRequest(create);
  const { uniqueIdentifier: key } = await client.send(create);
  try {
    // Something this version of KMIP does not have is found without the server:
    // before KMIP 3.0 an object cannot be fetched by its name.
    const byName = new GetRequest({ uniqueIdentifier: Id.byName('backups') });
    try {
      await client.validateRequest(byName);
    } catch (refusal) {
      if (!(refusal instanceof KmipError)) throw refusal;
      console.log(`--- not valid in KMIP ${versionName(client.version)} ---\n${refusal.message}\n`);
    }

    // 3. An error says where it comes from and what happened; its hint, when
    //    there is one, what to try; its detail, what is technical. The first
    //    question: did the server answer, or was there nothing to act on?
    try {
      await client.get('there is no such object');
    } catch (error) {
      if (error instanceof KmipServerError) {
        console.log(`--- an error ---\n${error.message}`);
        if (error.hint !== null) console.log(`hint: ${error.hint}`);
        // Errors are data, too: a program can tell them apart.
        const reason = nameOf(Tag.RESULT_REASON, error.resultReason);
        console.log(`the server refused; code: ${error.code}, result reason: ${reason}`);
      } else if (error instanceof KmipLibraryError) {
        console.log(`--- an error ---\n${error.message}`);
        if (error.detail !== null) console.log(`detail: ${error.detail}`);
        console.log(`the library's error; kind: ${statusName(error.kind) ?? '?'}`);
      } else throw error;
    }

    // 4. A response keeps the message it was read from, exactly as it arrived,
    //    for when even the trace is not enough.
    const got = await client.get(key);
    const size = got.rawTtlv?.length ?? 0;
    console.log(`\n--- the raw response: ${String(size)} bytes of TTLV ---`);
  } finally {
    await retire(client, key);
  }
}

await main(async () => {
  // 5. The library's logs: off unless asked for. KMIPKIT_LOG turns them on
  //    without changing the program; here the program does, and gives them to a
  //    function. What a program sets wins over the environment.
  if (variable('KMIP_LOG_TO_CONSOLE') !== undefined) {
    enableLogging('info', ({ level, target, text }) => {
      console.error(`${level} ${target}: ${text}`);
    });
  }
  const client = await Client.connect({
    ...options(),
    // 1. A trace: every message, as it is exchanged. The text has no secrets in
    //    it (keys and data are shown as their size, a password as "(hidden)"),
    //    so it can go to a log. The function is called soon after: nothing
    //    waits for it.
    trace: (event) => {
      console.error(`${event.text}\n`);
    },
  });
  try {
    await example(client);
  } finally {
    await client.close();
  }
});
