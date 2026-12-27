// Roll out a stricter policy without breaking a running program: first in warn
// mode, where every request still goes out and what the policy would refuse is
// reported; then enforced; then replaced while the program runs, as a refresh
// from outside would. The server is named as for every example (_common.ts).
//
//     node policy-rollout.ts

import type { Identifier } from 'kmipkit';
import { Client, CryptographicAlgorithm, Refused } from 'kmipkit';
import type { Finding } from 'kmipkit-agility';
import { FindingKind, Guard, Mode, Policy } from 'kmipkit-agility';

import { options, retire, symmetricKey } from './_common.ts';

/** The stricter policy: symmetric keys of 256 bits only. */
const STRICT = `format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
`;

/** What it is replaced with: 128 bits allowed again, and reported. */
const RELAXED = `format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
`;

// [report]
const KINDS = new Map<number, string>([
  [FindingKind.REFUSED, 'refused'],
  [FindingKind.WARNED, 'warned'],
  [FindingKind.FILLED, 'filled in'],
]);

/** What the policy found, told on the event loop a moment after. */
function report({ policy, rule, kind, enforced, message }: Finding): void {
  const applied = enforced ? '' : ' (would be, once enforced)';
  console.log(
    `policy ${policy}, rule ${rule}: ${KINDS.get(kind) ?? 'found'}${applied}: ${message}`,
  );
}
// [/report]

/** An AES key of 128 bits: what the stricter policy retires. */
async function shortKey(client: Client): Promise<Identifier> {
  const made = await client.send(symmetricKey(CryptographicAlgorithm.AES, 128));
  return made.uniqueIdentifier;
}

async function example(client: Client, guard: Guard): Promise<void> {
  // [rollout]
  // 1. Warn mode: the key is made, and the finding says what would be refused.
  guard.onFinding(report);
  const first = await shortKey(client);
  console.log(`warn mode: made ${String(first)}`);
  await retire(client, first);

  // 2. Enforced: the same request is refused, and nothing is sent.
  guard.mode = Mode.ENFORCE;
  try {
    await retire(client, await shortKey(client));
    throw new Error('the enforced policy did not refuse a 128-bit key');
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log(`enforced: refused: ${error.message}`);
  }

  // 3. A new policy, put in force while the program runs: the requests sent
  //    from now on follow it.
  guard.setPolicy(Policy.fromYaml(RELAXED));
  const last = await shortKey(client);
  console.log(`policy relaxed: made ${String(last)}`);
  await retire(client, last);
  // [/rollout]
}

// Warn mode: nothing is refused yet, everything is reported.
const guard = new Guard(Policy.fromYaml(STRICT), Mode.WARN);
const client = await Client.connect(options(guard.hook));
try {
  await example(client, guard);
} finally {
  await client.close();
}
