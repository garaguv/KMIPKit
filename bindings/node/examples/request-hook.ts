// A rule for the keys the program asks the server to create, in one place: a
// function that sees each request before it leaves (`Options.requestHook`).
// This one refuses a *Create* of any algorithm but AES, or of none, and
// every *Create Key Pair*, and puts the key of a *Create* in a group when
// the program did not name one. *Register*, *Import*, *Derive Key*,
// *Re-key*, *Re-key Key Pair*, *Create Split Key* and *Join Split Key* also
// make keys, and it lets them through: a rule that has to be complete looks
// at them too.
//
//     node request-hook.ts

import type { RequestHook } from 'kmipkit';
import {
  Client,
  createAesKeyRequest,
  CryptographicAlgorithm,
  Item,
  ItemType,
  KeyPurpose,
  Operation,
  Refused,
  Tag,
} from 'kmipkit';

import { main, nameOf, options, retire } from './_common.ts';

// The group the rule puts new keys in.
const GROUP = 'kmipkit-example-by-policy';

/** A copy of `item` with the group in every Attributes that has none. */
function withGroup(item: Item): Item {
  if (item.type !== ItemType.STRUCTURE) return item;
  const copy = Item.structure(item.tag, ...[...item].map(withGroup));
  if (item.tag === Tag.ATTRIBUTES && item.child(Tag.OBJECT_GROUP) === null) {
    copy.add(Item.text(Tag.OBJECT_GROUP, GROUP));
  }
  return copy;
}

/** The rule: given every request message (without the credentials of its header), returns 'send' to
 * send it as it is, `{ refuse }` with the reason to refuse it, or `{ fill }` with the message to send
 * instead. A batch is one message: every request in it is looked at. The message is a copy: changing it
 * changes nothing, only what is returned counts. It may be an async function: the request waits. */
const policy: RequestHook = (message) => {
  const filled = Item.structure(message.tag);
  for (const item of message) {
    const operation = item.child(Tag.OPERATION)?.getEnumeration();
    if (operation === Operation.CREATE_KEY_PAIR) {
      return { refuse: 'key pairs are not allowed, only AES keys' };
    }
    if (operation !== Operation.CREATE) {
      filled.add(item);
      continue;
    }
    const algorithm = item.find(Tag.CRYPTOGRAPHIC_ALGORITHM)?.getEnumeration();
    if (algorithm == null) {
      return { refuse: 'the request does not say the algorithm: only AES is allowed' };
    }
    if (algorithm !== CryptographicAlgorithm.AES) {
      // Refused, not changed: the program asked for this algorithm.
      const named = nameOf(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
      return { refuse: `${named} keys are not allowed, only AES` };
    }
    filled.add(withGroup(item));
  }
  return { fill: filled };
};

await main(async () => {
  // Given where the client is made: every request of this client, and of every
  // client of a pool made with these options, passes through it.
  const client = await Client.connect({ ...options(), requestHook: policy });
  try {
    // 1. A key the rule lets through, filled with the group. What would be sent
    //    shows it, without sending anything.
    const request = createAesKeyRequest(256, KeyPurpose.ENCRYPT);
    if ((await client.previewRequest(request)).includes(GROUP)) {
      console.log(`the request carries the group ${GROUP}, which the program did not write`);
    }
    const { uniqueIdentifier: key } = await client.send(request);
    console.log(`created ${String(key)}`);
    try {
      // 2. A key the rule refuses: nothing reaches the server.
      try {
        const made = await client.createSymmetricKey(
          CryptographicAlgorithm.TRIPLE_DES,
          192,
          KeyPurpose.ENCRYPT,
        );
        console.error('the rule let a Triple DES key through');
        await retire(client, made.uniqueIdentifier);
      } catch (error) {
        if (!(error instanceof Refused)) throw error;
        console.log(`refused: ${error.message}`);
      }

      // 3. Without the rule, requests go as the program wrote them.
      await client.setRequestHook(null);
    } finally {
      await retire(client, key);
    }
    console.log(`destroyed ${String(key)}`);
  } finally {
    await client.close();
  }
});
