# Discover Versions, sent by the server (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../../node.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 1.7.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

There is nothing to write: the library answers with 3.0, 2.1 and 2.0, in that
order.

```ts
await client.serve({
  onPut(request) {
    console.log('received', request.uniqueIdentifier);
  },
}); // answers Discover Versions too
```

## Advanced example

Shows the answer without a server: a client and a handler in the same
program, joined by `respond`. It is also a way to test a handler.

```ts
import { Client, Item, respond, type Transport, Version, versionName } from 'kmipkit';

// Carries each message of the client to the handler of the same program.
const sameProgram: Transport = {
  exchange: async (request) => (await respond({}, request)).response,
};

async function versions(server: Client, ...asked: number[]): Promise<string[]> {
  const answer = await server.discoverVersions({
    protocolVersions: asked.map((version) => Item.protocolVersion(version as Version)),
  });
  return (answer.protocolVersions ?? []).map(
    (item) => versionName(item.getProtocolVersion() ?? 0) ?? '?',
  );
}

// Here the client plays the part of the server, which is who asks.
const server = await Client.over(sameProgram, Version.V2_1);
try {
  console.log(await versions(server)); // ['3.0', '2.1', '2.0']
  console.log(await versions(server, 0x0104, Version.V2_1)); // ['2.1']: 0x0104 is KMIP 1.4
  console.log(await versions(server, 0x0104)); // []
} finally {
  await server.close();
}
```

A handler with `onDiscoverVersions` is told which versions were asked for, and
answers itself ([how](../../server-requests.md#answering-discover-versions-and-set-endpoint-role)).
The version the server uses in each message is told to
[`onMessage`](../../server-requests.md#what-a-handler-does), before the
functions for its requests; `onQuery` receives it too.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `readonly Item[]` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.PROTOCOL_VERSION`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `readonly Item[] \| null` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.PROTOCOL_VERSION`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
