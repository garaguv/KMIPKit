// Whether a KMS can make the keys of a policy, before the policy is published:
// asked by the program of its own KMS, and by a central server of the KMSs each
// program registered. The KMS is sent a *Query* and nothing else, and no
// program applies the policy.
//
// The variables are those of the example central.ts.
//
//     node policy-check.ts

import { setTimeout } from 'node:timers/promises';

import { Client } from 'kmipkit';
import type { CentralServer, CheckAnswer, Connection, KmsReport } from 'kmipkit-agility';
import { Policy, Store, Mode } from 'kmipkit-agility';

import {
  centralFolder,
  centralServer,
  centralSource,
  inFolder,
  options,
  required,
} from './_common.ts';

/** The policy its author thinks of publishing. */
const NEXT = `format: 1
name: next
recipes:
  next-dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  next-legacy:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  next-signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
`;

/** Names and reasons come from the programs and their KMSs, and may hold anything: this escapes what
 * would reach the terminal. */
const quoted = (text: string | null): string => JSON.stringify(text);

function show(indent: string, { recipes }: KmsReport): void {
  for (const { recipe, can, why } of recipes) {
    console.log(`${indent}${quoted(recipe)}: ${can}, ${quoted(why)}`);
  }
}

async function ask(central: CentralServer, store: Store, kms: Connection): Promise<void> {
  // [ask]
  // The program says which of its KMSs may be checked: here two names for one
  // KMS.
  for (const name of ['main', 'backup']) await store.checkWith(name, kms);
  const guard = await store.guard(Mode.ENFORCE);
  // The server asks every program, for 30 seconds at most. Just started, the
  // program may not listen yet: asked again, for 10 seconds.
  let answers: CheckAnswer[] = [];
  for (let tries = 0; tries < 100; tries += 1) {
    answers = await central.check(NEXT, '*', 30_000);
    if (answers.some(({ outcome }) => outcome.state !== 'not connected')) break;
    await setTimeout(100);
  }
  for (const { cn, outcome } of answers) {
    console.log(`${quoted(cn)}: ${outcome.state}`);
    for (const { name, report, error } of outcome.connections) {
      if (report === null) console.log(`  ${quoted(name)}: not checked: ${quoted(error)}`);
      else {
        // 0x201 is KMIP 2.1.
        const [major, minor] = [report.version >> 8, report.version & 0xff];
        console.log(`  ${quoted(name)}: KMIP ${String(major)}.${String(minor)}`);
        show('    ', report);
      }
    }
  }
  guard.dispose();
  // [/ask]
}

const core = options();
// [alone]
const client = await Client.connect(core);
try {
  show('', await Policy.fromYaml(NEXT).check(client));
} finally {
  await client.close();
}
// [/alone]

await inFolder('check', async (folder) => {
  centralFolder(folder);
  const central = await centralServer(folder);
  const store = new Store(centralSource(central));
  try {
    await ask(central, store, {
      host: core.host,
      port: core.port,
      caFile: required('KMIP_CA'),
      certificateFile: required('KMIP_CERT'),
      keyFile: required('KMIP_KEY'),
    });
  } finally {
    await store.close();
    await central.close();
  }
});
