// Which policies each program is given: the central server's clients.yaml, by
// the Common Name of each program's certificate. A policy given to the program
// reaches it (Put), and one no longer given is taken away (Notify, then the
// program reads its set again).
//
// The variables are those of central.ts; the folder of the server is one of the
// example's own.
//
//     node policy-targeting.ts

import { readFileSync } from 'node:fs';

import type { Change, Guard } from 'kmipkit-agility';
import { ChangeKind, Mode, Store } from 'kmipkit-agility';

import {
  centralServer,
  centralSource,
  expect,
  inFolder,
  kindName,
  SAMPLE,
  waitListening,
  write,
} from './_common.ts';

/** A second policy, besides the sample. */
const ORDERS = `format: 1
name: orders
rules:
  - rule: no-rc4
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [RC4]
`;

// [assign]
/** The assignments: the programs whose Common Name starts with `pay-` are given `pay`; every other
 * program, `others`. The first line that matches decides. */
async function assign(folder: string, pay: string, others: string): Promise<void> {
  const text = `format: 1
clients:
  - cn: pay-*
    policies: [${pay}]
  - cn: "*"
    policies: [${others}]
`;
  await write(folder, text, 'clients.yaml');
}
// [/assign]

function given(guard: Guard): void {
  const names = guard.policies().map(({ name }) => name);
  console.log(`given: ${names.join(', ')}`);
}

function told(change: Change): void {
  console.log(`the store: ${change.policy} ${kindName(change.kind)}: ${change.message}`);
}

await inFolder('targeting', async (folder) => {
  await write(folder, readFileSync(SAMPLE, 'utf8'));
  await write(folder, ORDERS, 'orders.yaml');
  await assign(folder, 'payments, orders', 'payments');
  // [targeting]
  // The program: its certificate is that of KMIP_CERT, whose Common Name does
  // not start with pay-: it is given payments only.
  const changes: Change[] = [];
  const central = await centralServer(folder);
  const store = new Store(centralSource(central));
  try {
    const guard = await store.guard(Mode.ENFORCE);
    store.onChange((change) => changes.push(change));
    given(guard);
    await waitListening(central);

    // Every program is given orders too: the server sends it.
    await assign(folder, 'payments, orders', 'payments, orders');
    told(await expect(changes, ChangeKind.APPLIED));
    given(guard);

    // And then no longer: the server tells the program, which reads its set
    // again, and stops applying it.
    await assign(folder, 'payments, orders', 'payments');
    told(await expect(changes, ChangeKind.WITHDRAWN));
    given(guard);
  } finally {
    await store.close();
    await central.close();
  }
  // [/targeting]
});
