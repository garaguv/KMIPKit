# Interop (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

> [!WARNING]
> ***Reset* may empty the server**: never send it to one with keys that matter.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

Tells the server under test that a test case begins, and that it ends.

```ts
import { InteropFunction, KeyPurpose } from 'kmipkit';

const which = 'SKLC-M-1-21';
await client.interop({
  interopFunction: InteropFunction.BEGIN,
  interopIdentifier: which,
});
const created = await client.createAesKey(256, KeyPurpose.ENCRYPT);
await client.interop({
  interopFunction: InteropFunction.END,
  interopIdentifier: which,
});
console.log(which, 'done with', created.uniqueIdentifier);
```

## Advanced example

A small program that runs several cases. Before each one it puts the server
back as it was, and it sends the end of the case even if the case fails.

```ts
import { Client, InteropFunction, KeyPurpose, KmipError } from 'kmipkit';

/** Runs each case between its *Begin* and its *End*, and says how it went. */
async function run(
  server: Client,
  cases: Record<string, (server: Client) => Promise<unknown>>,
): Promise<Record<string, string>> {
  const results: Record<string, string> = {};
  for (const [interopIdentifier, body] of Object.entries(cases)) {
    const tell = (interopFunction: InteropFunction) =>
      server.interop({ interopFunction, interopIdentifier });
    try {
      await tell(InteropFunction.RESET);
      await tell(InteropFunction.BEGIN);
      try {
        await body(server);
      } finally {
        await tell(InteropFunction.END);
      }
      results[interopIdentifier] = 'passed';
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      results[interopIdentifier] = `failed: ${error.message}`;
    }
  }
  return results;
}

const results = await run(client, {
  'SKLC-M-1-21': async (server) =>
    server.destroy((await server.createAesKey(256, KeyPurpose.ENCRYPT)).uniqueIdentifier),
});
for (const [name, result] of Object.entries(results)) console.log(name, result);
```

*Reset* puts the server as it was at the start of the test session, so it
may delete what the server has. Never send it to a server that is used for
anything but tests.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interopFunction` | `InteropFunction` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `interopIdentifier` | `string` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
