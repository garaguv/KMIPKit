# Discover Versions (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.discoverVersions` |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

Prints the KMIP versions of the server, the preferred one first.

```ts
import { versionName } from 'kmipkit';

const answer = await client.discoverVersions();
for (const item of answer.protocolVersions ?? []) {
  const version = item.getProtocolVersion();
  if (version !== null) console.log('KMIP', versionName(version));
}
```

## Advanced example

Chooses the version to work with. The program says which ones it accepts, the
preferred one first, and the server answers with those it has too. Then the
program connects with the one that was chosen.

```ts
import { Client, Item, type Options, Version, versionName } from 'kmipkit';

const ACCEPTED = [Version.V3_0, Version.V2_1]; // in the order this program prefers

async function connectWithCommonVersion(settings: Options): Promise<Client> {
  const asked = ACCEPTED.map((version) => Item.protocolVersion(version));
  let answer;
  const first = await Client.connect(settings);
  try {
    answer = await first.discoverVersions({ protocolVersions: asked });
  } finally {
    await first.close();
  }
  const offered = new Set(
    (answer.protocolVersions ?? []).map((item) => item.getProtocolVersion()),
  );
  for (const version of ACCEPTED) {
    if (offered.has(version)) {
      return await Client.connect({ ...settings, version });
    }
  }
  throw new Error('the server has none of the versions this program accepts');
}

const chosen = await connectWithCommonVersion(options);
try {
  console.log('connected with KMIP', versionName(chosen.version));
} finally {
  await chosen.close();
}
```

A client does this by itself when its `Options` have no `version`
([the KMIP version](../connecting.md#the-kmip-version)). Write it only to
choose in another way.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `readonly (Item \| { toItem(): Item })[]` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.PROTOCOL_VERSION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `readonly Item[] \| null` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.PROTOCOL_VERSION`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
