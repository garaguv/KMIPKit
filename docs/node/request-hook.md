# Checking requests before they leave

Part of the [Node.js guide](../node.md). What a request hook sees and its
rules are the same in every language: [request-hook.md](../request-hook.md).

> **To allow only some algorithms, do not write a hook.** Write a policy file
> for [`kmipkit-agility`](agility.md), which gives the client its hook. Write
> one yourself for what a policy does not cover: a rule of your own program,
> or a record of what it sends.

A `RequestHook` is a function that is given the request message as an `Item`,
without the credentials of its header, and returns a `Verdict`, or a promise
of one:

| It returns | What happens |
|---|---|
| `'send'` | The message is sent as it is |
| `{ refuse: reason }` | The call is a `Refused` error, with the reason in its message; nothing is sent |
| `{ fill: message }` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)) |

Anything else refuses the request too: a hook that throws, and one that
forgets its `return`. A request that the rule could not judge is not sent.

This one refuses every *Destroy*:

<!-- node-example: bindings/node/tests/guide.ts#hook -->
```ts
const noDestroy: RequestHook = (message) => {
  for (const item of message.children(Tag.BATCH_ITEM)) {
    const operation = item.child(Tag.OPERATION)?.getEnumeration() ?? 0;
    if (valueName(Tag.OPERATION, operation) === 'Destroy') {
      return { refuse: 'this program never destroys keys' };
    }
  }
  return 'send'; // as it is
};
await client.setRequestHook(noDestroy);
try {
  await client.destroy(key);
} catch (error) {
  if (!(error instanceof Refused)) throw error;
  console.log(error.message, error.nothingWasSent);
}
```

<!-- node-output: guide#hook -->
```text
KMIPKit: the request was refused before it was sent: this program never destroys keys true
```

## Filling

The item the hook is given is a copy: changing it changes nothing. A hook that
adds fields builds the message to send and returns it in `fill`:
[`examples/request-hook.ts`](../../bindings/node/examples/request-hook.ts)
puts the key of a *Create* in a group, and refuses any algorithm but AES and
every *Create Key Pair*. It is not a rule for every key: *Register*, *Import*,
*Derive Key*, *Re-key*, *Re-key Key Pair*, *Create Split Key* and *Join Split
Key* also make keys, and it lets them through. A message that changes or takes
away what the program wrote is `Refused`.

## Giving it to a client

`requestHook` in the options: every client of a `Pool` made with them, and an
`AsyncPool`, asks it. On a client or an `AsyncPool` that exists,
`setRequestHook(hook)` sets another, and `setRequestHook(null)` stops asking.
`validateRequest` and `previewRequest` ask it too.

## The rules here

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **It may be asynchronous**, and the request waits for it, without a limit
  of its own. Keep it short: the connection is taken meanwhile.
- **It cannot use the client that asks it**: a `StateError`. It may use
  another client.
- **The message has the values of the request**, key material included for a
  *Register*. It is erased when it is collected, or with `dispose()`.
- It runs in the asynchronous context of the call, so an
  `AsyncLocalStorage` of the program gives what it gave where the call was
  made. For an `AsyncPool` it does not.
