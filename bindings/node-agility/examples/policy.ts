// Make keys as a policy kept outside the program says, and see the policy
// refuse what it forbids. The policy is docs/agility/samples/payments.yaml (or
// the file given as the first argument): the program asks for a "payments-dek"
// and names no algorithm; a DES key is refused before the request leaves. The
// server is named as for every example (_common.ts).
//
//     node policy.ts [policy.yaml]

import { Client, CryptographicAlgorithm, Refused } from 'kmipkit';
import { Guard, Mode, Policy } from 'kmipkit-agility';

import { options, retire, symmetricKey, uniqueName } from './_common.ts';

// [example]
async function example(client: Client, guard: Guard): Promise<void> {
  // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to encrypt
  //    and decrypt. The program names no algorithm.
  const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
  console.log(`made ${String(key.uniqueIdentifier)} as the recipe payments-dek says`);
  try {
    // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
    const made = await client.send(symmetricKey(CryptographicAlgorithm.DES, 64));
    await retire(client, String(made.uniqueIdentifier));
    throw new Error('the policy did not refuse a DES key');
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log(`refused, as the policy says: ${error.message}`);
  } finally {
    await retire(client, key.uniqueIdentifier);
  }
}
// [/example]

// [guard]
const policy = Policy.fromFile(process.argv[2] ?? 'docs/agility/samples/payments.yaml');
const guard = new Guard(policy, Mode.ENFORCE);
// The guard is the hook of the client: every request goes through it.
const client = await Client.connect(options(guard.hook));
try {
  await example(client, guard);
} finally {
  await client.close();
}
// [/guard]
